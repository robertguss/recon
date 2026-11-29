use crate::error::{ProxyError, Result};
use crate::{
    build_axum_response, headers_to_recon, normalize_target_url, scrubbed_request_headers_for_log,
};
use axum::Router;
use axum::body::to_bytes;
use axum::extract::{Request, State};
use axum::response::Response;
use bytes::Bytes;
use recon_airlock::{MaskConfig, MaskEngine, inspect_outbound, scrub_response_for_ai};
use recon_core::http_file::serialize_http_file;
use recon_core::{BodySpec, HttpMethod, KeyValue, RequestSpec, ResolvedRequest};
use recon_flight::{ActorKind, FlightQuery, FlightStore, NewRunRecord};
use recon_scan::normalize_route_path;
use recon_wire::{WireClient, WireClientConfig};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use url::Url;

const MAX_PROXY_BODY_BYTES: usize = 32 * 1024 * 1024;

/// Configuration for launching a zero-cert localhost capture reverse proxy.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaptureProxyConfig {
    /// Local loopback address to listen on (`127.0.0.1:0` for ephemeral port).
    pub bind_addr: SocketAddr,
    /// Upstream HTTP(S) target origin or base URL (e.g. `http://127.0.0.1:8080`).
    pub upstream_base_url: String,
    /// Environment label recorded in `.recon/flight.db`.
    pub env_name: String,
}

/// Runtime telemetry reported by a [`RunningCaptureProxy`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureStats {
    /// Total requests proxied and persisted into Flight Recorder.
    pub captured_requests: u64,
    /// Number of upstream transport or clearance failures.
    pub upstream_errors: u64,
}

struct CaptureState {
    config: CaptureProxyConfig,
    flight: FlightStore,
    wire: WireClient,
    mask_engine: MaskEngine,
    mask_config: MaskConfig,
    captured_requests: AtomicU64,
    upstream_errors: AtomicU64,
}

/// Handle to a running Capture Reverse Proxy instance.
pub struct RunningCaptureProxy {
    /// Bound loopback socket address.
    pub addr: SocketAddr,
    /// Active proxy configuration.
    pub config: CaptureProxyConfig,
    state: Arc<CaptureState>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<()>,
}

impl RunningCaptureProxy {
    /// Snapshot of captured traffic counters.
    #[must_use]
    pub fn stats(&self) -> CaptureStats {
        CaptureStats {
            captured_requests: self.state.captured_requests.load(Ordering::Relaxed),
            upstream_errors: self.state.upstream_errors.load(Ordering::Relaxed),
        }
    }

    /// Gracefully stops the proxy listener.
    pub fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        self.task.abort();
    }
}

impl Drop for RunningCaptureProxy {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        self.task.abort();
    }
}

/// Starts a localhost reverse proxy forwarding traffic to `config.upstream_base_url` while
/// recording every request/response pair into `flight` with a verified `maskkeel` Airlock receipt.
pub async fn start_capture_proxy(
    config: CaptureProxyConfig,
    flight: FlightStore,
    mask_engine: MaskEngine,
    mask_config: MaskConfig,
) -> Result<RunningCaptureProxy> {
    let parsed_upstream = Url::parse(&config.upstream_base_url).map_err(|e| {
        ProxyError::InvalidConfig(format!(
            "invalid upstream_base_url `{}`: {e}",
            config.upstream_base_url
        ))
    })?;
    if !matches!(parsed_upstream.scheme(), "http" | "https") {
        return Err(ProxyError::InvalidConfig(format!(
            "upstream scheme `{}` must be http or https",
            parsed_upstream.scheme()
        )));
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

    let state = Arc::new(CaptureState {
        config: config.clone(),
        flight,
        wire: WireClient::new(WireClientConfig::default()),
        mask_engine,
        mask_config,
        captured_requests: AtomicU64::new(0),
        upstream_errors: AtomicU64::new(0),
    });

    let app = Router::new()
        .fallback(handle_capture)
        .with_state(Arc::clone(&state));
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

    let task = tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async {
                let _ = shutdown_rx.await;
            })
            .await;
    });

    Ok(RunningCaptureProxy {
        addr: actual_addr,
        config,
        state,
        shutdown_tx: Some(shutdown_tx),
        task,
    })
}

async fn handle_capture(State(state): State<Arc<CaptureState>>, req: Request) -> Response {
    let method_str = req.method().as_str().to_ascii_uppercase();
    let path_and_query = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| "/".to_string());
    let req_headers = headers_to_recon(req.headers(), true);
    let body_bytes = match to_bytes(req.into_body(), MAX_PROXY_BODY_BYTES).await {
        Ok(b) => b.to_vec(),
        Err(e) => {
            state.upstream_errors.fetch_add(1, Ordering::Relaxed);
            return error_json_response(502, &format!("failed reading incoming body: {e}"));
        }
    };

    let target_url = normalize_target_url(&state.config.upstream_base_url, &path_and_query);
    let norm_path = normalize_route_path(&path_and_query);
    let request_id = format!(
        "proxy-{}-{}",
        method_str.to_ascii_lowercase(),
        norm_path.trim_matches('/').replace('/', "-")
    );
    let request_name = format!("{method_str} {norm_path}");
    let body_text = if body_bytes.is_empty() {
        None
    } else {
        Some(String::from_utf8_lossy(&body_bytes).into_owned())
    };

    let resolved = ResolvedRequest {
        request_id: request_id.clone(),
        request_name: request_name.clone(),
        env_name: state.config.env_name.clone(),
        method: HttpMethod::from_token(&method_str),
        url: target_url.clone(),
        headers: req_headers.clone(),
        body: body_bytes,
        body_text: body_text.clone(),
        timeout_ms: 15_000,
        follow_redirects: false,
    };

    let cleared = match inspect_outbound(resolved, Vec::new()) {
        Ok(c) => c,
        Err(e) => {
            state.upstream_errors.fetch_add(1, Ordering::Relaxed);
            return error_json_response(403, &e.to_string());
        }
    };

    let resp = match state.wire.send(cleared, &[]).await {
        Ok(r) => r,
        Err(e) => {
            state.upstream_errors.fetch_add(1, Ordering::Relaxed);
            return error_json_response(502, &e.to_string());
        }
    };

    let airlocked = scrub_response_for_ai(
        &resp.headers,
        &resp.body_text,
        &state.mask_engine,
        &state.mask_config,
        &[],
        &request_name,
        None,
    );

    let safe_req_headers = scrubbed_request_headers_for_log(&req_headers);
    let record_res = state
        .flight
        .record_run(NewRunRecord {
            actor: ActorKind::Cli,
            actor_label: "proxy".to_string(),
            request_id,
            request_name,
            env_name: state.config.env_name.clone(),
            method: method_str,
            url: resp.final_url.clone(),
            status: resp.status,
            protocol: resp.protocol.clone(),
            waterfall: resp.waterfall.clone(),
            tls: resp.tls.clone(),
            req_headers: safe_req_headers,
            req_body: body_text.unwrap_or_default(),
            res_headers: resp.headers.clone(),
            res_body: resp.body_text.clone(),
            wire_bytes: resp.wire_bytes,
            decoded_bytes: resp.decoded_bytes,
            assertions: Vec::new(),
            airlock_receipt: airlocked.receipt,
        })
        .await;

    if record_res.is_ok() {
        state.captured_requests.fetch_add(1, Ordering::Relaxed);
    }

    build_axum_response(
        resp.status,
        &resp.headers,
        Bytes::from(resp.body),
        &[("X-Recon-Captured", "true")],
    )
}

/// Exports captured Flight Recorder runs back into clean Git-diffable `.http` request syntax.
pub async fn export_captured_http(
    flight: &FlightStore,
    env_name: Option<&str>,
    limit: usize,
) -> Result<String> {
    let summaries = flight
        .list_runs(FlightQuery {
            env_name: env_name.map(ToString::to_string),
            limit,
            ..FlightQuery::default()
        })
        .await?;

    let mut unique: BTreeMap<(String, String), RequestSpec> = BTreeMap::new();
    for s in summaries {
        if let Some(env_filter) = env_name
            && s.env_name != env_filter
        {
            continue;
        }
        let Some(rec) = flight.get_run(&s.id).await? else {
            continue;
        };
        let path_part = match Url::parse(&rec.url) {
            Ok(parsed) => match parsed.query() {
                Some(q) => format!("{}?{q}", parsed.path()),
                None => parsed.path().to_string(),
            },
            Err(_) => rec.url.clone(),
        };
        let key = (rec.method.clone(), path_part.clone());
        if unique.contains_key(&key) {
            continue;
        }

        let headers: Vec<KeyValue> = rec
            .req_headers
            .iter()
            .filter(|h| !h.value.starts_with("[REDACTED"))
            .map(|h| KeyValue::new(&h.name, &h.value))
            .collect();
        let body = if rec.req_body.trim().is_empty() {
            BodySpec::None
        } else if rec.req_body.trim_start().starts_with('{')
            || rec.req_body.trim_start().starts_with('[')
        {
            BodySpec::Json(rec.req_body.clone())
        } else {
            BodySpec::Text(rec.req_body.clone())
        };

        unique.insert(
            key,
            RequestSpec {
                id: rec.request_id,
                name: rec.request_name,
                folder: Some("Captured Proxy".to_string()),
                method: HttpMethod::from_token(&rec.method),
                url: format!("{{{{base_url}}}}{path_part}"),
                headers,
                body,
                ..RequestSpec::default()
            },
        );
    }

    let specs: Vec<RequestSpec> = unique.into_values().collect();
    Ok(serialize_http_file(&specs))
}

fn error_json_response(status: u16, msg: &str) -> Response {
    let body = json!({ "error": msg });
    build_axum_response(
        status,
        &[recon_core::HeaderEntry {
            name: "content-type".to_string(),
            value: "application/json".to_string(),
        }],
        Bytes::from(body.to_string()),
        &[("X-Recon-Captured", "error")],
    )
}
