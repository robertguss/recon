#![forbid(unsafe_code)]

//! Embedded localhost HTTP + WebSocket server exposing the Linear-grade UI, REST API,
//! and real-time Flight Recorder live feed for human + AI agent sessions.

pub mod error;
pub mod routes;
pub mod ws;

use axum::Router;
use axum::routing::{delete, get, post};
use recon_airlock::{MaskConfig, MaskEngine};
use recon_core::Workspace;
use recon_flight::{FlightQuery, FlightStore};
use recon_proto::WsSession;
use recon_proxy::{RunningMockServer, RunningShadowProxy};
use recon_scan::ScanReport;
use recon_wire::{WireClient, WireClientConfig};
use rust_embed::Embed;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use tokio::net::TcpListener;
use tokio::sync::broadcast;
use uuid::Uuid;

pub use error::{Result, ServerError};
pub use ws::LiveEvent;

/// Compiled UI assets embedded directly into the Rust binary.
#[derive(Embed)]
#[folder = "../../ui/dist"]
pub struct UiAssets;

/// Shared server state cloned cheaply across Axum request handlers.
#[derive(Clone)]
pub struct ServerState {
    /// Absolute workspace root.
    pub workspace_root: PathBuf,
    /// Shared Flight Recorder DB handle.
    pub flight: FlightStore,
    /// Wire client.
    pub wire: WireClient,
    /// `maskkeel`-compatible masking engine.
    pub mask_engine: MaskEngine,
    /// Loaded `mask.toml` rules.
    pub mask_config: MaskConfig,
    /// Random per-launch CSRF token protecting mutating `/api/v1/*` calls.
    pub session_token: String,
    /// Broadcast channel streaming live runs to WebSocket clients.
    pub events_tx: broadcast::Sender<LiveEvent>,
    /// Cached repository route & DTO scan report.
    pub last_scan: Arc<RwLock<Option<ScanReport>>>,
    /// Optional running localhost Freeze-to-Mock handle.
    pub mock_handle: Arc<tokio::sync::Mutex<Option<RunningMockServer>>>,
    /// Optional running Shadow Mirror handle.
    pub shadow_handle: Arc<tokio::sync::Mutex<Option<RunningShadowProxy>>>,
    /// Optional interactive WebSocket console session.
    pub ws_session: Arc<tokio::sync::Mutex<Option<WsSession>>>,
    /// Active / recent browser loopback PKCE login sessions keyed by `session_id`.
    pub pkce_sessions: Arc<tokio::sync::Mutex<HashMap<String, routes::PkceSessionRecord>>>,
    /// Bound socket address.
    listen_addr: Arc<SocketAddr>,
}

impl ServerState {
    /// Actual bound loopback address (`127.0.0.1:<port>`).
    #[must_use]
    pub fn listen_addr(&self) -> SocketAddr {
        *self.listen_addr
    }
}

/// Handle to a running `recon-server` instance.
pub struct RunningServer {
    /// Bound loopback socket address.
    pub addr: SocketAddr,
    /// Per-session CSRF token injected into `index.html`.
    pub session_token: String,
    /// Background server + WAL watcher task handle.
    pub task: tokio::task::JoinHandle<()>,
}

/// Starts the localhost HTTP + WebSocket server on `bind_addr` (e.g. `127.0.0.1:0`).
pub async fn start_server(
    bind_addr: SocketAddr,
    workspace_root: PathBuf,
    salt: &str,
) -> Result<RunningServer> {
    let ws = Workspace::load(&workspace_root)?;
    let flight = FlightStore::open(ws.flight_db_path())?;
    let mask_config = ws
        .config
        .mask_config
        .as_ref()
        .map(|rel| workspace_root.join(rel))
        .filter(|p| p.exists())
        .and_then(|p| MaskConfig::load(&p).ok())
        .unwrap_or_default();
    let mask_engine = MaskEngine::new(
        salt,
        mask_config.email_domain.as_deref(),
        mask_config.date_shift_days.unwrap_or(30),
    );

    let listener = TcpListener::bind(bind_addr)
        .await
        .map_err(|e| ServerError::Bind {
            addr: bind_addr.to_string(),
            source: e,
        })?;
    let actual_addr = listener.local_addr().map_err(|e| ServerError::Bind {
        addr: bind_addr.to_string(),
        source: e,
    })?;

    let session_token = Uuid::new_v4().simple().to_string();
    let (events_tx, _) = broadcast::channel::<LiveEvent>(128);

    let state = ServerState {
        workspace_root,
        flight: flight.clone(),
        wire: WireClient::new(WireClientConfig::default()),
        mask_engine,
        mask_config,
        session_token: session_token.clone(),
        events_tx: events_tx.clone(),
        last_scan: Arc::new(RwLock::new(None)),
        mock_handle: Arc::new(tokio::sync::Mutex::new(None)),
        shadow_handle: Arc::new(tokio::sync::Mutex::new(None)),
        ws_session: Arc::new(tokio::sync::Mutex::new(None)),
        pkce_sessions: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
        listen_addr: Arc::new(actual_addr),
    };

    // Lightweight cross-process WAL tailer so external `recon mcp` / `recon send` calls
    // stream live into any connected WebSocket UI automatically.
    let mut last_seq = flight.latest_seq().await.unwrap_or(0);
    let watcher_flight = flight.clone();
    let watcher_tx = events_tx.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_millis(350));
        loop {
            interval.tick().await;
            if let Ok(cur_seq) = watcher_flight.latest_seq().await
                && cur_seq > last_seq
            {
                if let Ok(recent) = watcher_flight
                    .list_runs(FlightQuery {
                        limit: 10,
                        ..FlightQuery::default()
                    })
                    .await
                {
                    for s in recent.into_iter().rev() {
                        if s.seq > last_seq {
                            let _ = watcher_tx.send(LiveEvent::RunRecorded {
                                summary: Box::new(s),
                            });
                        }
                    }
                }
                last_seq = cur_seq;
            }
        }
    });

    let router = build_router(state);
    let task = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    Ok(RunningServer {
        addr: actual_addr,
        session_token,
        task,
    })
}

/// Builds the Axum router (reusable by tests via `tower` or loopback server).
pub fn build_router(state: ServerState) -> Router {
    Router::new()
        .route("/api/v1/workspace", get(routes::get_workspace))
        .route("/api/v1/requests/save", post(routes::save_request))
        .route("/api/v1/requests/{id}", delete(routes::delete_request))
        .route("/api/v1/environments/save", post(routes::save_environment))
        .route("/api/v1/send", post(routes::send_request))
        .route("/api/v1/twin", post(routes::twin_run))
        .route("/api/v1/runs", get(routes::list_runs))
        .route("/api/v1/runs/{id}", get(routes::get_run))
        .route("/api/v1/runs/{id}/airlock", get(routes::get_run_airlock))
        .route("/api/v1/runs/{id}/baseline", post(routes::set_baseline))
        .route("/api/v1/search", get(routes::search_runs))
        .route("/api/v1/diff", post(routes::diff_runs))
        .route(
            "/api/v1/volatile-ignores",
            get(routes::list_volatile_ignores).post(routes::add_volatile_ignore),
        )
        .route(
            "/api/v1/volatile-ignores/{id}",
            delete(routes::delete_volatile_ignore),
        )
        .route("/api/v1/import", post(routes::import_collection))
        .route("/api/v1/typegen", post(routes::typegen_handler))
        .route("/api/v1/codegen", post(routes::codegen_handler))
        .route("/api/v1/jsonpath", post(routes::jsonpath_handler))
        .route(
            "/api/v1/airlock/preview",
            post(routes::airlock_preview_handler),
        )
        .route("/api/v1/ledger/verify", get(routes::verify_ledger))
        .route("/api/v1/scan", post(routes::scan_codebase_handler))
        .route("/api/v1/routes", get(routes::list_code_routes_handler))
        .route("/api/v1/drift", get(routes::get_drift_report_handler))
        .route("/api/v1/drift/sarif", get(routes::get_drift_sarif_handler))
        .route(
            "/api/v1/contracts/infer",
            post(routes::infer_contract_handler),
        )
        .route(
            "/api/v1/contracts/check",
            post(routes::check_contract_handler),
        )
        .route(
            "/api/v1/openapi/export",
            post(routes::export_openapi_handler),
        )
        .route("/api/v1/openapi/check", post(routes::check_openapi_handler))
        .route(
            "/api/v1/capsules/export",
            post(routes::export_capsule_handler),
        )
        .route(
            "/api/v1/capsules/verify",
            post(routes::verify_capsule_handler),
        )
        .route(
            "/api/v1/capsules/reproduce",
            post(routes::reproduce_capsule_handler),
        )
        .route("/api/v1/flows", get(routes::list_flows_handler))
        .route("/api/v1/flows/run", post(routes::run_flow_handler))
        .route("/api/v1/load/run", post(routes::run_load_handler))
        .route("/api/v1/paginate/run", post(routes::run_paginate_handler))
        .route("/api/v1/mock/status", get(routes::mock_status_handler))
        .route("/api/v1/mock/start", post(routes::mock_start_handler))
        .route("/api/v1/mock/stop", post(routes::mock_stop_handler))
        .route("/api/v1/mock/export", post(routes::mock_export_handler))
        .route(
            "/api/v1/shadow/findings",
            get(routes::shadow_findings_handler),
        )
        .route("/api/v1/shadow/start", post(routes::shadow_start_handler))
        .route("/api/v1/shadow/stop", post(routes::shadow_stop_handler))
        .route("/api/v1/sse/stream", post(routes::sse_stream_handler))
        .route("/api/v1/ws/connect", post(routes::ws_connect_handler))
        .route("/api/v1/ws/send", post(routes::ws_send_handler))
        .route("/api/v1/ws/close", post(routes::ws_close_handler))
        .route("/api/v1/ws/status", get(routes::ws_status_handler))
        .route("/api/v1/graphql/run", post(routes::graphql_run_handler))
        .route(
            "/api/v1/graphql/introspect",
            post(routes::graphql_introspect_handler),
        )
        .route("/api/v1/grpc/inspect", post(routes::grpc_inspect_handler))
        .route("/api/v1/grpc/call", post(routes::grpc_call_handler))
        .route("/api/v1/vault/status", get(routes::vault_status_handler))
        .route("/api/v1/vault/init", post(routes::vault_init_handler))
        .route("/api/v1/vault/set", post(routes::vault_set_handler))
        .route("/api/v1/vault/{key}", delete(routes::vault_delete_handler))
        .route(
            "/api/v1/vault/recipients",
            post(routes::vault_add_recipient_handler),
        )
        .route(
            "/api/v1/auth/oauth2/status",
            get(routes::oauth2_status_handler),
        )
        .route(
            "/api/v1/auth/oauth2/token",
            post(routes::oauth2_token_handler),
        )
        .route(
            "/api/v1/auth/oauth2/pkce/start",
            post(routes::oauth2_pkce_start_handler),
        )
        .route(
            "/api/v1/auth/oauth2/pkce/{session_id}",
            get(routes::oauth2_pkce_status_handler),
        )
        .route(
            "/api/v1/auth/oauth2/{profile}",
            delete(routes::oauth2_evict_handler),
        )
        .route(
            "/api/v1/auth/sign/preview",
            post(routes::sign_preview_handler),
        )
        .route(
            "/_sandbox/oauth/authorize",
            get(routes::sandbox_oauth_authorize),
        )
        .route("/_sandbox/oauth/token", post(routes::sandbox_oauth_token))
        .route("/_sandbox/{env}/v1/students", get(routes::sandbox_students))
        .route(
            "/_sandbox/{env}/v1/students-paged",
            get(routes::sandbox_students_paged),
        )
        .route(
            "/_sandbox/{env}/v1/ai/stream",
            get(routes::sandbox_ai_stream).post(routes::sandbox_ai_stream),
        )
        .route("/_sandbox/{env}/graphql", post(routes::sandbox_graphql))
        .route("/_sandbox/ws/echo", get(routes::sandbox_ws_echo))
        .route(
            "/_sandbox/local/v1/enrollments",
            post(routes::sandbox_create_enrollment),
        )
        .route("/ws", get(ws::ws_handler))
        .fallback(routes::static_handler)
        .with_state(state)
}
