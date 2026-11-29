use crate::error::{ProxyError, Result};
use crate::{build_axum_response, is_hop_or_framing_header};
use axum::Router;
use axum::extract::{Request, State};
use axum::response::Response;
use bytes::Bytes;
use chrono::Utc;
use recon_airlock::{MaskConfig, MaskEngine, scrub_response_for_ai};
use recon_core::HeaderEntry;
use recon_flight::{FlightQuery, FlightStore, RunRecord};
use recon_scan::{normalize_route_path, paths_match};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use url::Url;

/// Schema version tag written into `.recon-mock.json` packs.
pub const MOCK_PACK_SCHEMA: &str = "recon.mock/v1";

/// Deterministic chaos & fault injection knobs for Freeze-to-Mock responses.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChaosConfig {
    /// Fixed artificial delay added to every response in milliseconds.
    #[serde(default)]
    pub latency_ms: u64,
    /// Random jitter in `0..=jitter_ms` added deterministically per request sequence.
    #[serde(default)]
    pub jitter_ms: u64,
    /// Probability `[0.0, 1.0]` of injecting an artificial fault response.
    #[serde(default)]
    pub error_rate: f64,
    /// HTTP status code emitted when a fault is injected (defaults to `503`).
    #[serde(default = "default_error_status")]
    pub error_status: u16,
}

fn default_error_status() -> u16 {
    503
}

impl Default for ChaosConfig {
    fn default() -> Self {
        Self {
            latency_ms: 0,
            jitter_ms: 0,
            error_rate: 0.0,
            error_status: default_error_status(),
        }
    }
}

/// Configuration for starting the localhost Freeze-to-Mock HTTP server.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MockServerConfig {
    /// Loopback bind address (`127.0.0.1:0` picks an ephemeral port).
    pub bind_addr: SocketAddr,
    /// Serve strictly `maskkeel`-scrubbed Zero-PII bodies and headers.
    pub airlock: bool,
    /// Chaos latency and fault injection rules.
    #[serde(default)]
    pub chaos: ChaosConfig,
}

/// Single frozen endpoint entry stored inside a [`MockPack`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MockRouteEntry {
    /// Uppercase HTTP verb (`GET`, `POST`, ...).
    pub method: String,
    /// Canonical normalized route path (`/v1/students`, `/v1/users/{id}`).
    pub path: String,
    /// HTTP status code captured during the frozen run.
    pub status: u16,
    /// Filtered response headers.
    pub headers: Vec<HeaderEntry>,
    /// Response body string.
    pub body: String,
    /// True if headers and body have already passed through `maskkeel` Airlock scrubbing.
    pub airlocked: bool,
    /// Originating Flight Recorder run ID.
    pub source_run_id: String,
    /// True if derived from a pinned golden baseline run.
    pub is_baseline: bool,
}

/// Portable JSON snapshot of recorded endpoints usable offline or in team demos.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MockPack {
    /// Format version (`"recon.mock/v1"`).
    pub schema_version: String,
    /// Workspace display name.
    pub workspace_name: String,
    /// RFC 3339 generation timestamp.
    pub created_at: String,
    /// True when the entire pack was generated with Zero-PII Airlock enabled.
    pub airlocked: bool,
    /// Frozen route entries ordered deterministically by `(method, path)`.
    pub entries: Vec<MockRouteEntry>,
}

/// Runtime telemetry reported by a live [`RunningMockServer`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MockStats {
    /// Total incoming HTTP requests handled.
    pub requests_served: u64,
    /// Artificial fault responses returned due to `ChaosConfig`.
    pub faults_injected: u64,
    /// Requests that matched no frozen `(method, path)` entry and returned `404`.
    pub unmatched_404: u64,
    /// Number of frozen routes active in the mock table.
    pub routes_count: usize,
    /// True if Zero-PII Airlock headers/bodies are active.
    pub airlock: bool,
}

struct MockRuntimeState {
    entries: Vec<MockRouteEntry>,
    config: MockServerConfig,
    seq: AtomicU64,
    requests_served: AtomicU64,
    faults_injected: AtomicU64,
    unmatched_404: AtomicU64,
}

/// Handle to a running localhost Freeze-to-Mock Axum server.
pub struct RunningMockServer {
    /// Bound loopback socket address.
    pub addr: SocketAddr,
    /// Active server configuration.
    pub config: MockServerConfig,
    state: Arc<MockRuntimeState>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<()>,
}

impl RunningMockServer {
    /// Returns live counters for requests served, injected chaos faults, and 404 misses.
    #[must_use]
    pub fn stats(&self) -> MockStats {
        MockStats {
            requests_served: self.state.requests_served.load(Ordering::Relaxed),
            faults_injected: self.state.faults_injected.load(Ordering::Relaxed),
            unmatched_404: self.state.unmatched_404.load(Ordering::Relaxed),
            routes_count: self.state.entries.len(),
            airlock: self.config.airlock,
        }
    }

    /// Signals graceful server shutdown cleanly.
    pub fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        self.task.abort();
    }
}

impl Drop for RunningMockServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        self.task.abort();
    }
}

/// Builds a [`MockPack`] from Flight Recorder history, preferring pinned `is_baseline` runs
/// over non-baseline runs for each `(method, normalized_path)`.
pub async fn build_mock_pack_from_flight(
    flight: &FlightStore,
    workspace_name: &str,
    engine: &MaskEngine,
    mask_cfg: &MaskConfig,
    airlock: bool,
) -> Result<MockPack> {
    let summaries = flight
        .list_runs(FlightQuery {
            limit: 500,
            ..FlightQuery::default()
        })
        .await?;

    let mut chosen: BTreeMap<(String, String), RunRecord> = BTreeMap::new();
    for s in summaries {
        let Some(rec) = flight.get_run(&s.id).await? else {
            continue;
        };
        let norm_path = extract_normalized_path(&rec.url);
        let key = (rec.method.to_ascii_uppercase(), norm_path);
        match chosen.get(&key) {
            None => {
                chosen.insert(key, rec);
            }
            Some(existing) => {
                let replace = (rec.is_baseline && !existing.is_baseline)
                    || (rec.is_baseline == existing.is_baseline && rec.seq > existing.seq);
                if replace {
                    chosen.insert(key, rec);
                }
            }
        }
    }

    let mut entries = Vec::with_capacity(chosen.len());
    for ((method, path), rec) in chosen {
        let filtered_headers: Vec<HeaderEntry> = rec
            .res_headers
            .iter()
            .filter(|h| !is_hop_or_framing_header(&h.name))
            .cloned()
            .collect();
        let (headers, body, entry_airlocked) = if airlock {
            let out = scrub_response_for_ai(
                &filtered_headers,
                &rec.res_body,
                engine,
                mask_cfg,
                &[],
                &rec.request_name,
                None,
            );
            (out.headers, out.body, true)
        } else {
            (filtered_headers, rec.res_body.clone(), false)
        };

        entries.push(MockRouteEntry {
            method,
            path,
            status: rec.status,
            headers,
            body,
            airlocked: entry_airlocked,
            source_run_id: rec.id,
            is_baseline: rec.is_baseline,
        });
    }

    Ok(MockPack {
        schema_version: MOCK_PACK_SCHEMA.to_string(),
        workspace_name: workspace_name.to_string(),
        created_at: Utc::now().to_rfc3339(),
        airlocked: airlock,
        entries,
    })
}

/// Persists a [`MockPack`] to disk as pretty-printed JSON.
pub fn save_mock_pack(path: &Path, pack: &MockPack) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(|e| ProxyError::Io {
            path: parent.display().to_string(),
            source: e,
        })?;
    }
    let json =
        serde_json::to_string_pretty(pack).map_err(|e| ProxyError::Serialization(e.to_string()))?;
    std::fs::write(path, json).map_err(|e| ProxyError::Io {
        path: path.display().to_string(),
        source: e,
    })
}

/// Loads a [`MockPack`] from disk.
pub fn load_mock_pack(path: &Path) -> Result<MockPack> {
    let raw = std::fs::read_to_string(path).map_err(|e| ProxyError::Io {
        path: path.display().to_string(),
        source: e,
    })?;
    serde_json::from_str::<MockPack>(&raw).map_err(|e| ProxyError::Serialization(e.to_string()))
}

/// Binds and starts the localhost Freeze-to-Mock server serving `pack`.
pub async fn start_mock_server(
    config: MockServerConfig,
    pack: MockPack,
) -> Result<RunningMockServer> {
    if !(0.0..=1.0).contains(&config.chaos.error_rate) {
        return Err(ProxyError::InvalidConfig(format!(
            "chaos error_rate {} must be in 0.0..=1.0",
            config.chaos.error_rate
        )));
    }
    if config.chaos.error_rate > 0.0
        && (config.chaos.error_status < 100 || config.chaos.error_status > 599)
    {
        return Err(ProxyError::InvalidConfig(format!(
            "chaos error_status {} must be a valid HTTP status",
            config.chaos.error_status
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

    let state = Arc::new(MockRuntimeState {
        entries: pack.entries,
        config: config.clone(),
        seq: AtomicU64::new(0),
        requests_served: AtomicU64::new(0),
        faults_injected: AtomicU64::new(0),
        unmatched_404: AtomicU64::new(0),
    });

    let app = Router::new()
        .fallback(handle_mock_request)
        .with_state(Arc::clone(&state));
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

    let task = tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async {
                let _ = shutdown_rx.await;
            })
            .await;
    });

    Ok(RunningMockServer {
        addr: actual_addr,
        config,
        state,
        shutdown_tx: Some(shutdown_tx),
        task,
    })
}

async fn handle_mock_request(State(state): State<Arc<MockRuntimeState>>, req: Request) -> Response {
    let seq = state.seq.fetch_add(1, Ordering::Relaxed);
    state.requests_served.fetch_add(1, Ordering::Relaxed);

    let chaos = &state.config.chaos;
    let rand_a = splitmix64(seq.wrapping_mul(0x9e37_79b9).wrapping_add(1));
    let rand_b = splitmix64(rand_a ^ 0x517c_c1b7_2722_0a95);

    let jitter = if chaos.jitter_ms > 0 {
        rand_a % chaos.jitter_ms.saturating_add(1)
    } else {
        0
    };
    let delay_ms = chaos.latency_ms.saturating_add(jitter);
    if delay_ms > 0 {
        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
    }

    let unit_sample = ((rand_b >> 11) as f64) / ((1u64 << 53) as f64);
    let should_fault =
        chaos.error_rate >= 1.0 || (chaos.error_rate > 0.0 && unit_sample < chaos.error_rate);
    if should_fault {
        state.faults_injected.fetch_add(1, Ordering::Relaxed);
        let payload = json!({
            "error": "recon_chaos_injected",
            "status": chaos.error_status,
            "seq": seq,
        });
        let headers = vec![HeaderEntry {
            name: "content-type".to_string(),
            value: "application/json".to_string(),
        }];
        return build_axum_response(
            chaos.error_status,
            &headers,
            Bytes::from(payload.to_string()),
            &[("X-Recon-Mock", "true"), ("X-Recon-Chaos", "injected")],
        );
    }

    let method = req.method().as_str().to_ascii_uppercase();
    let req_path = normalize_route_path(req.uri().path());

    let matched = find_mock_entry(&state.entries, &method, &req_path);
    match matched {
        Some(entry) => {
            let mut extra = vec![("X-Recon-Mock", "true")];
            if state.config.airlock || entry.airlocked {
                extra.push(("X-Recon-Airlock", "zero-pii"));
            }
            build_axum_response(
                entry.status,
                &entry.headers,
                Bytes::from(entry.body.clone()),
                &extra,
            )
        }
        None => {
            state.unmatched_404.fetch_add(1, Ordering::Relaxed);
            let payload = json!({
                "error": "recon_mock_route_not_found",
                "method": method,
                "path": req_path,
            });
            let headers = vec![HeaderEntry {
                name: "content-type".to_string(),
                value: "application/json".to_string(),
            }];
            build_axum_response(
                404,
                &headers,
                Bytes::from(payload.to_string()),
                &[("X-Recon-Mock", "true")],
            )
        }
    }
}

fn find_mock_entry<'a>(
    entries: &'a [MockRouteEntry],
    method: &str,
    norm_path: &str,
) -> Option<&'a MockRouteEntry> {
    if let Some(exact) = entries
        .iter()
        .find(|e| e.method.eq_ignore_ascii_case(method) && e.path == norm_path)
    {
        return Some(exact);
    }
    entries
        .iter()
        .find(|e| e.method.eq_ignore_ascii_case(method) && paths_match(norm_path, &e.path))
}

fn extract_normalized_path(raw_url: &str) -> String {
    match Url::parse(raw_url) {
        Ok(parsed) => normalize_route_path(parsed.path()),
        Err(_) => normalize_route_path(raw_url),
    }
}

fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}
