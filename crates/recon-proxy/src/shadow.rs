use crate::error::{ProxyError, Result};
use crate::{build_axum_response, headers_to_recon, normalize_target_url};
use axum::Router;
use axum::body::to_bytes;
use axum::extract::{Request, State};
use axum::response::Response;
use bytes::Bytes;
use chrono::Utc;
use recon_airlock::inspect_outbound;
use recon_core::diff::{SemanticDiff, compute_semantic_diff};
use recon_core::{HeaderEntry, HttpMethod, ResolvedRequest, ResponseSnapshot};
use recon_wire::{WireClient, WireClientConfig};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};
use url::Url;

const MAX_SHADOW_BODY_BYTES: usize = 16 * 1024 * 1024;
const SHADOW_QUEUE_CAPACITY: usize = 256;
const MAX_STORED_FINDINGS: usize = 200;

/// Configuration for Zero-Added-Latency Production Shadow Mirroring (`primary` vs `candidate`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShadowConfig {
    /// Loopback bind address (`127.0.0.1:0` picks an ephemeral port).
    pub bind_addr: SocketAddr,
    /// Authoritative primary upstream base URL whose response is returned to the caller.
    pub primary_url: String,
    /// Candidate upstream base URL mirrored asynchronously in the background.
    pub candidate_url: String,
    /// When false (default), only safe read-only HTTP verbs (`GET`, `HEAD`, `OPTIONS`) are mirrored.
    #[serde(default)]
    pub mirror_mutations: bool,
    /// Volatile JSONPaths excluded from background candidate vs primary semantic diffs.
    #[serde(default)]
    pub volatile_paths: Vec<String>,
}

/// Single semantic difference observed asynchronously between primary and candidate responses.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ShadowFinding {
    /// RFC 3339 capture timestamp.
    pub timestamp: String,
    /// HTTP verb.
    pub method: String,
    /// Path and query mirrored.
    pub path: String,
    /// Primary upstream status code.
    pub primary_status: u16,
    /// Candidate upstream status code.
    pub candidate_status: u16,
    /// Primary latency in milliseconds.
    pub primary_ms: f64,
    /// Candidate latency in milliseconds.
    pub candidate_ms: f64,
    /// Semantic diff (status, headers, body schema/values) respecting `volatile_paths`.
    pub diff: SemanticDiff,
}

/// Live runtime counters for a [`RunningShadowProxy`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShadowStats {
    /// Total requests served from `--primary`.
    pub total_proxied: u64,
    /// Total candidate mirror comparisons completed.
    pub mirrored_count: u64,
    /// Completed mirror checks where `diff.identical == false`.
    pub regressions_count: u64,
    /// Mirror tasks dropped because the bounded `256`-item channel was full.
    pub dropped_count: u64,
    /// Candidate calls that errored or timed out.
    pub candidate_errors: u64,
}

struct MirrorTask {
    method: HttpMethod,
    path_and_query: String,
    req_headers: Vec<HeaderEntry>,
    req_body: Vec<u8>,
    primary_snapshot: ResponseSnapshot,
}

struct ShadowRuntimeState {
    config: ShadowConfig,
    wire: WireClient,
    mirror_tx: mpsc::Sender<MirrorTask>,
    findings: Mutex<VecDeque<ShadowFinding>>,
    total_proxied: AtomicU64,
    mirrored_count: AtomicU64,
    regressions_count: AtomicU64,
    dropped_count: AtomicU64,
    candidate_errors: AtomicU64,
}

/// Handle to a running Shadow Mirror reverse proxy + bounded async diff worker.
pub struct RunningShadowProxy {
    /// Bound loopback socket address.
    pub addr: SocketAddr,
    /// Active shadow configuration.
    pub config: ShadowConfig,
    state: Arc<ShadowRuntimeState>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    server_task: tokio::task::JoinHandle<()>,
    worker_task: tokio::task::JoinHandle<()>,
}

impl RunningShadowProxy {
    /// Returns live counters covering proxied calls, mirrored comparisons, regressions, and drops.
    #[must_use]
    pub fn stats(&self) -> ShadowStats {
        ShadowStats {
            total_proxied: self.state.total_proxied.load(Ordering::Relaxed),
            mirrored_count: self.state.mirrored_count.load(Ordering::Relaxed),
            regressions_count: self.state.regressions_count.load(Ordering::Relaxed),
            dropped_count: self.state.dropped_count.load(Ordering::Relaxed),
            candidate_errors: self.state.candidate_errors.load(Ordering::Relaxed),
        }
    }

    /// Returns newest-first bounded list of recorded candidate regressions/differences.
    #[must_use]
    pub fn findings(&self) -> Vec<ShadowFinding> {
        let guard = self
            .state
            .findings
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.iter().cloned().collect()
    }

    /// Stops both the HTTP listener and background mirror worker cleanly.
    pub fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        self.server_task.abort();
        self.worker_task.abort();
    }
}

impl Drop for RunningShadowProxy {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        self.server_task.abort();
        self.worker_task.abort();
    }
}

/// Starts a Shadow Mirror proxy on `config.bind_addr`. Primary replies synchronously with zero
/// candidate wait; candidate mirroring runs via a bounded `256`-capacity background queue.
pub async fn start_shadow_proxy(config: ShadowConfig) -> Result<RunningShadowProxy> {
    for (label, raw) in [
        ("primary_url", &config.primary_url),
        ("candidate_url", &config.candidate_url),
    ] {
        let parsed = Url::parse(raw)
            .map_err(|e| ProxyError::InvalidConfig(format!("invalid {label} `{raw}`: {e}")))?;
        if !matches!(parsed.scheme(), "http" | "https") {
            return Err(ProxyError::InvalidConfig(format!(
                "{label} scheme `{}` must be http or https",
                parsed.scheme()
            )));
        }
    }

    let listener = TcpListener::bind(config.bind_addr)
        .await
        .map_err(|e| ProxyError::Bind {
            addr: config.bind_addr.to_string(),
            source: e,
        })?;
    let actual_addr = listener.local_addr().map_err(|e| ProxyError::Bind {
        addr: config.bind_addr.to_string(),
        source: e,
    })?;

    let (mirror_tx, mirror_rx) = mpsc::channel::<MirrorTask>(SHADOW_QUEUE_CAPACITY);
    let state = Arc::new(ShadowRuntimeState {
        config: config.clone(),
        wire: WireClient::new(WireClientConfig::default()),
        mirror_tx,
        findings: Mutex::new(VecDeque::with_capacity(MAX_STORED_FINDINGS)),
        total_proxied: AtomicU64::new(0),
        mirrored_count: AtomicU64::new(0),
        regressions_count: AtomicU64::new(0),
        dropped_count: AtomicU64::new(0),
        candidate_errors: AtomicU64::new(0),
    });

    let worker_state = Arc::clone(&state);
    let worker_task = tokio::spawn(run_mirror_worker(worker_state, mirror_rx));

    let app = Router::new()
        .fallback(handle_shadow_request)
        .with_state(Arc::clone(&state));
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

    let server_task = tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async {
                let _ = shutdown_rx.await;
            })
            .await;
    });

    Ok(RunningShadowProxy {
        addr: actual_addr,
        config,
        state,
        shutdown_tx: Some(shutdown_tx),
        server_task,
        worker_task,
    })
}

async fn handle_shadow_request(
    State(state): State<Arc<ShadowRuntimeState>>,
    req: Request,
) -> Response {
    let method_str = req.method().as_str().to_ascii_uppercase();
    let method = HttpMethod::from_token(&method_str);
    let path_and_query = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| "/".to_string());
    let req_headers = headers_to_recon(req.headers(), true);
    let body_bytes = match to_bytes(req.into_body(), MAX_SHADOW_BODY_BYTES).await {
        Ok(b) => b.to_vec(),
        Err(e) => return shadow_error_response(502, &format!("failed reading request body: {e}")),
    };

    let primary_target = normalize_target_url(&state.config.primary_url, &path_and_query);
    let primary_req = ResolvedRequest {
        request_id: "shadow-primary".to_string(),
        request_name: format!("PRIMARY {method_str} {path_and_query}"),
        env_name: "primary".to_string(),
        method: method.clone(),
        url: primary_target,
        headers: req_headers.clone(),
        body: body_bytes.clone(),
        body_text: if body_bytes.is_empty() {
            None
        } else {
            Some(String::from_utf8_lossy(&body_bytes).into_owned())
        },
        timeout_ms: 15_000,
        follow_redirects: false,
    };

    let cleared = match inspect_outbound(primary_req, Vec::new()) {
        Ok(c) => c,
        Err(e) => return shadow_error_response(403, &e.to_string()),
    };

    let primary_resp = match state.wire.send(cleared, &[]).await {
        Ok(r) => r,
        Err(e) => return shadow_error_response(502, &e.to_string()),
    };
    state.total_proxied.fetch_add(1, Ordering::Relaxed);

    if !method.is_mutating() || state.config.mirror_mutations {
        let task = MirrorTask {
            method,
            path_and_query,
            req_headers,
            req_body: body_bytes,
            primary_snapshot: primary_resp.to_snapshot(),
        };
        if state.mirror_tx.try_send(task).is_err() {
            state.dropped_count.fetch_add(1, Ordering::Relaxed);
        }
    }

    build_axum_response(
        primary_resp.status,
        &primary_resp.headers,
        Bytes::from(primary_resp.body),
        &[("X-Recon-Shadow", "primary")],
    )
}

async fn run_mirror_worker(state: Arc<ShadowRuntimeState>, mut rx: mpsc::Receiver<MirrorTask>) {
    while let Some(task) = rx.recv().await {
        let candidate_target =
            normalize_target_url(&state.config.candidate_url, &task.path_and_query);
        let method_str = task.method.as_str().to_string();
        let candidate_req = ResolvedRequest {
            request_id: "shadow-candidate".to_string(),
            request_name: format!("CANDIDATE {method_str} {}", task.path_and_query),
            env_name: "candidate".to_string(),
            method: task.method,
            url: candidate_target,
            headers: task.req_headers,
            body: task.req_body.clone(),
            body_text: if task.req_body.is_empty() {
                None
            } else {
                Some(String::from_utf8_lossy(&task.req_body).into_owned())
            },
            timeout_ms: 15_000,
            follow_redirects: false,
        };

        let Ok(cleared) = inspect_outbound(candidate_req, Vec::new()) else {
            state.candidate_errors.fetch_add(1, Ordering::Relaxed);
            continue;
        };

        let candidate_resp = match state.wire.send(cleared, &[]).await {
            Ok(r) => r,
            Err(_) => {
                state.candidate_errors.fetch_add(1, Ordering::Relaxed);
                continue;
            }
        };

        let candidate_snap = candidate_resp.to_snapshot();
        let diff = compute_semantic_diff(
            &task.primary_snapshot,
            &candidate_snap,
            &state.config.volatile_paths,
        );
        state.mirrored_count.fetch_add(1, Ordering::Relaxed);

        if !diff.identical {
            state.regressions_count.fetch_add(1, Ordering::Relaxed);
            let finding = ShadowFinding {
                timestamp: Utc::now().to_rfc3339(),
                method: method_str,
                path: task.path_and_query,
                primary_status: task.primary_snapshot.status,
                candidate_status: candidate_snap.status,
                primary_ms: task.primary_snapshot.total_ms,
                candidate_ms: candidate_snap.total_ms,
                diff,
            };
            let mut guard = state
                .findings
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if guard.len() >= MAX_STORED_FINDINGS {
                guard.pop_back();
            }
            guard.push_front(finding);
        }
    }
}

fn shadow_error_response(status: u16, msg: &str) -> Response {
    let body = json!({ "error": msg });
    build_axum_response(
        status,
        &[HeaderEntry {
            name: "content-type".to_string(),
            value: "application/json".to_string(),
        }],
        Bytes::from(body.to_string()),
        &[("X-Recon-Shadow", "error")],
    )
}
