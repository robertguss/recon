use crate::ServerState;
use axum::extract::State;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::response::IntoResponse;
use recon_flight::{AgentActivityRecord, AgentApprovalRecord, RunSummary};
use serde::Serialize;

/// Live WebSocket event pushed to connected UI clients.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum LiveEvent {
    /// A new run was recorded (either from UI, CLI, or `recon mcp`).
    RunRecorded {
        /// Run summary row for immediate sidebar insertion.
        summary: Box<RunSummary>,
    },
    /// Active workspace directory switched via UI picker/dropdown or native OS menu.
    WorkspaceSwitched {
        /// New workspace root directory.
        root: String,
        /// Workspace display title.
        name: String,
    },
    /// New AI agent governance activity event logged in SQLite WAL.
    AgentActivity {
        /// Activity row.
        activity: Box<AgentActivityRecord>,
    },
    /// Human-in-the-Loop approval gate requested by a live MCP agent.
    AgentApprovalRequested {
        /// Pending approval row.
        approval: Box<AgentApprovalRecord>,
    },
    /// Human-in-the-Loop approval gate approved, denied, or expired.
    AgentApprovalResolved {
        /// Resolved approval row.
        approval: Box<AgentApprovalRecord>,
    },
    /// Heartbeat ping.
    Heartbeat {
        /// Current SQLite Flight Recorder sequence number.
        seq: i64,
    },
}

/// Upgrades `/ws` connections and streams live `LiveEvent` JSON frames.
pub async fn ws_handler(
    ws: WebSocketUpgrade,
    State(state): State<ServerState>,
) -> impl IntoResponse {
    ws.on_upgrade(|socket| handle_socket(socket, state))
}

async fn handle_socket(mut socket: WebSocket, state: ServerState) {
    let mut rx = state.events_tx.subscribe();
    let initial_seq = state.flight().latest_seq().await.unwrap_or(0);
    if let Ok(text) = serde_json::to_string(&LiveEvent::Heartbeat { seq: initial_seq }) {
        let _ = socket.send(Message::Text(text.into())).await;
    }

    loop {
        tokio::select! {
            evt = rx.recv() => {
                match evt {
                    Ok(ev) => {
                        if let Ok(text) = serde_json::to_string(&ev)
                            && socket.send(Message::Text(text.into())).await.is_err() {
                                break;
                            }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
            incoming = socket.recv() => {
                match incoming {
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Ok(_)) => {}
                    Some(Err(_)) => break,
                }
            }
        }
    }
}
