use crate::error::{ProtoError, Result};
use chrono::Utc;
use futures_util::{SinkExt, StreamExt};
use http::{HeaderName, HeaderValue};
use recon_airlock::{
    ComplianceReceipt, MaskConfig, MaskEngine, inspect_outbound, scrub_response_for_ai,
    scrub_text_secrets,
};
use recon_core::{EnvironmentSpec, RequestSpec, ResolvedRequest, TaintSpan};
use recon_wire::tls::ensure_crypto_provider;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, oneshot};
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;

const MAX_SESSION_FRAMES: usize = 500;

/// Direction of a captured WebSocket frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WsDirection {
    /// Sent from Recon to peer.
    Sent,
    /// Received by Recon from peer.
    Received,
}

/// Single WebSocket frame captured during a live session or one-shot exchange.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WsFrame {
    /// 0-indexed frame number.
    pub seq: u64,
    /// UTC RFC 3339 capture timestamp.
    pub ts_utc: String,
    /// Milliseconds elapsed since handshake completion.
    pub offset_ms: f64,
    /// Sent or Received direction.
    pub direction: WsDirection,
    /// Frame opcode (`text`, `binary`, `pong`, `close`).
    pub opcode: String,
    /// Decoded frame text (or hex summary for binary frames), scrubbed when Airlock is active.
    pub payload: String,
    /// True if payload is valid JSON.
    pub is_json: bool,
}

/// Parameters controlling a one-shot WebSocket send/receive test ([`execute_ws_exchange`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WsExchangeConfig {
    /// Sequence of text/JSON frames sent immediately after WebSocket upgrade completes.
    #[serde(default)]
    pub messages: Vec<String>,
    /// Maximum incoming frames collected before closing cleanly.
    #[serde(default = "default_max_receive")]
    pub max_receive: usize,
    /// Maximum receive window in milliseconds.
    #[serde(default = "default_ws_timeout_ms")]
    pub timeout_ms: u64,
    /// Scrub sent & received frames through `maskkeel` PII Airlock.
    #[serde(default)]
    pub airlock: bool,
}

fn default_max_receive() -> usize {
    10
}
fn default_ws_timeout_ms() -> u64 {
    5_000
}

impl Default for WsExchangeConfig {
    fn default() -> Self {
        Self {
            messages: Vec::new(),
            max_receive: default_max_receive(),
            timeout_ms: default_ws_timeout_ms(),
            airlock: false,
        }
    }
}

/// Result returned after completing a one-shot WebSocket exchange.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WsExchangeReport {
    /// Secret-scrubbed target `ws://` / `wss://` URL.
    pub url: String,
    /// TCP + WebSocket upgrade duration in milliseconds.
    pub connected_ms: f64,
    /// Total exchange duration in milliseconds.
    pub total_ms: f64,
    /// Captured sent and received frames in wire order.
    pub frames: Vec<WsFrame>,
    /// True if PII Airlock scrubbing was applied.
    pub airlocked: bool,
    /// Verifiable Airlock receipt covering captured payloads.
    pub compliance_receipt: ComplianceReceipt,
}

/// Live interactive WebSocket connection handle stored by `recon-server` for UI console use.
pub struct WsSession {
    url: String,
    airlock: bool,
    frames: Arc<Mutex<VecDeque<WsFrame>>>,
    connected: Arc<AtomicBool>,
    tx: mpsc::Sender<String>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<()>,
}

impl WsSession {
    /// Target `ws://` or `wss://` URL.
    #[must_use]
    pub fn url(&self) -> &str {
        &self.url
    }

    /// True if underlying WebSocket stream is still open.
    #[must_use]
    pub fn is_connected(&self) -> bool {
        self.connected.load(Ordering::Relaxed)
    }

    /// True if Airlock scrubbing is active on incoming/outgoing frames.
    #[must_use]
    pub fn airlocked(&self) -> bool {
        self.airlock
    }

    /// Enqueues a text/JSON frame to send over the live WebSocket session.
    pub async fn send_text(&self, text: String) -> Result<()> {
        if !self.is_connected() {
            return Err(ProtoError::WebSocket(
                "WebSocket session is closed".to_string(),
            ));
        }
        self.tx
            .send(text)
            .await
            .map_err(|_| ProtoError::WebSocket("WebSocket writer task closed".to_string()))
    }

    /// Snapshot of bounded frame history (newest at the end).
    #[must_use]
    pub fn frames(&self) -> Vec<WsFrame> {
        self.frames
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .cloned()
            .collect()
    }

    /// Gracefully closes the interactive WebSocket session and cleans up background tasks.
    pub fn close(mut self) {
        self.connected.store(false, Ordering::Relaxed);
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        self.task.abort();
    }
}

impl Drop for WsSession {
    fn drop(&mut self) {
        self.connected.store(false, Ordering::Relaxed);
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        self.task.abort();
    }
}

/// Connects to a WebSocket endpoint, sends `config.messages`, captures up to `config.max_receive`
/// responses, closes cleanly, and returns a firewall-cleared (+ optional Airlock) transcript.
pub async fn execute_ws_exchange(
    workspace_root: Option<&std::path::Path>,
    req: &RequestSpec,
    env: Option<&EnvironmentSpec>,
    config: &WsExchangeConfig,
    mask_engine: &MaskEngine,
    mask_config: &MaskConfig,
) -> Result<WsExchangeReport> {
    let (resolved, taints) = resolve_and_clear_ws_request(workspace_root, req, env).await?;
    let safe_url = scrub_text_secrets(&resolved.url, &taints).0;
    let client_req = build_ws_client_request(&resolved)?;

    ensure_crypto_provider();
    let t0 = Instant::now();
    let timeout_dur = Duration::from_millis(config.timeout_ms.max(500));

    let (mut ws_stream, _) = tokio::time::timeout(timeout_dur, connect_async(client_req))
        .await
        .map_err(|_| ProtoError::Timeout(config.timeout_ms))?
        .map_err(|e| ProtoError::WebSocket(format!("WebSocket connect failed: {e}")))?;

    let connected_ms = t0.elapsed().as_secs_f64() * 1_000.0;
    let mut frames = Vec::new();
    let mut seq = 0u64;

    for msg_text in &config.messages {
        ws_stream
            .send(Message::text(msg_text.clone()))
            .await
            .map_err(|e| ProtoError::WebSocket(format!("WebSocket send failed: {e}")))?;
        let display_payload = if config.airlock {
            scrub_ws_payload(msg_text, mask_engine, mask_config, &taints)
        } else {
            msg_text.clone()
        };
        frames.push(WsFrame {
            seq,
            ts_utc: Utc::now().to_rfc3339(),
            offset_ms: t0.elapsed().as_secs_f64() * 1_000.0,
            direction: WsDirection::Sent,
            opcode: "text".to_string(),
            is_json: is_json_str(&display_payload),
            payload: display_payload,
        });
        seq += 1;
    }

    let deadline = Instant::now() + timeout_dur;
    let mut received = 0usize;
    while received < config.max_receive {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            break;
        }
        match tokio::time::timeout(rem, ws_stream.next()).await {
            Ok(Some(Ok(msg))) => match msg {
                Message::Text(txt) => {
                    let s = txt.to_string();
                    let payload = if config.airlock {
                        scrub_ws_payload(&s, mask_engine, mask_config, &taints)
                    } else {
                        s
                    };
                    frames.push(WsFrame {
                        seq,
                        ts_utc: Utc::now().to_rfc3339(),
                        offset_ms: t0.elapsed().as_secs_f64() * 1_000.0,
                        direction: WsDirection::Received,
                        opcode: "text".to_string(),
                        is_json: is_json_str(&payload),
                        payload,
                    });
                    seq += 1;
                    received += 1;
                }
                Message::Binary(bin) => {
                    let preview = format!("<binary {} bytes>", bin.len());
                    frames.push(WsFrame {
                        seq,
                        ts_utc: Utc::now().to_rfc3339(),
                        offset_ms: t0.elapsed().as_secs_f64() * 1_000.0,
                        direction: WsDirection::Received,
                        opcode: "binary".to_string(),
                        is_json: false,
                        payload: preview,
                    });
                    seq += 1;
                    received += 1;
                }
                Message::Close(_) => break,
                Message::Ping(_) | Message::Pong(_) | Message::Frame(_) => {}
            },
            Ok(Some(Err(e))) => {
                return Err(ProtoError::WebSocket(format!(
                    "WebSocket receive error: {e}"
                )));
            }
            Ok(None) | Err(_) => break,
        }
    }

    let _ = ws_stream.close(None).await;

    let combined = frames
        .iter()
        .map(|f| f.payload.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    let receipt = scrub_response_for_ai(
        &[],
        &combined,
        mask_engine,
        mask_config,
        &taints,
        "websocket",
        None,
    )
    .receipt;

    Ok(WsExchangeReport {
        url: safe_url,
        connected_ms,
        total_ms: t0.elapsed().as_secs_f64() * 1_000.0,
        frames,
        airlocked: config.airlock,
        compliance_receipt: receipt,
    })
}

/// Opens a persistent interactive WebSocket session backed by a clean background read/write task.
pub async fn connect_ws_session(
    workspace_root: Option<&std::path::Path>,
    req: &RequestSpec,
    env: Option<&EnvironmentSpec>,
    airlock: bool,
    mask_engine: MaskEngine,
    mask_config: MaskConfig,
) -> Result<WsSession> {
    let (resolved, taints) = resolve_and_clear_ws_request(workspace_root, req, env).await?;
    let safe_url = scrub_text_secrets(&resolved.url, &taints).0;
    let client_req = build_ws_client_request(&resolved)?;

    ensure_crypto_provider();
    let t0 = Instant::now();
    let (ws_stream, _) = connect_async(client_req)
        .await
        .map_err(|e| ProtoError::WebSocket(format!("WebSocket connect failed: {e}")))?;

    let (mut writer, mut reader) = ws_stream.split();
    let (tx, mut rx) = mpsc::channel::<String>(128);
    let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

    let frames = Arc::new(Mutex::new(VecDeque::with_capacity(MAX_SESSION_FRAMES)));
    let connected = Arc::new(AtomicBool::new(true));
    let seq = Arc::new(AtomicU64::new(0));

    let frames_bg = Arc::clone(&frames);
    let connected_bg = Arc::clone(&connected);
    let seq_bg = Arc::clone(&seq);

    let task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => {
                    let _ = writer.close().await;
                    break;
                }
                maybe_out = rx.recv() => {
                    match maybe_out {
                        Some(msg) => {
                            if writer.send(Message::text(msg.clone())).await.is_err() {
                                break;
                            }
                            let payload = if airlock {
                                scrub_ws_payload(&msg, &mask_engine, &mask_config, &taints)
                            } else {
                                msg
                            };
                            push_session_frame(&frames_bg, &seq_bg, t0, WsDirection::Sent, "text", payload);
                        }
                        None => break,
                    }
                }
                maybe_in = reader.next() => {
                    match maybe_in {
                        Some(Ok(Message::Text(txt))) => {
                            let raw = txt.to_string();
                            let payload = if airlock {
                                scrub_ws_payload(&raw, &mask_engine, &mask_config, &taints)
                            } else {
                                raw
                            };
                            push_session_frame(&frames_bg, &seq_bg, t0, WsDirection::Received, "text", payload);
                        }
                        Some(Ok(Message::Binary(bin))) => {
                            let payload = format!("<binary {} bytes>", bin.len());
                            push_session_frame(&frames_bg, &seq_bg, t0, WsDirection::Received, "binary", payload);
                        }
                        Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break,
                        Some(Ok(_)) => {}
                    }
                }
            }
        }
        connected_bg.store(false, Ordering::Relaxed);
    });

    Ok(WsSession {
        url: safe_url,
        airlock,
        frames,
        connected,
        tx,
        shutdown_tx: Some(shutdown_tx),
        task,
    })
}

fn push_session_frame(
    frames: &Mutex<VecDeque<WsFrame>>,
    seq: &AtomicU64,
    t0: Instant,
    direction: WsDirection,
    opcode: &str,
    payload: String,
) {
    let idx = seq.fetch_add(1, Ordering::Relaxed);
    let frame = WsFrame {
        seq: idx,
        ts_utc: Utc::now().to_rfc3339(),
        offset_ms: t0.elapsed().as_secs_f64() * 1_000.0,
        direction,
        opcode: opcode.to_string(),
        is_json: is_json_str(&payload),
        payload,
    };
    let mut guard = frames
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if guard.len() >= MAX_SESSION_FRAMES {
        guard.pop_front();
    }
    guard.push_back(frame);
}

async fn resolve_and_clear_ws_request(
    workspace_root: Option<&std::path::Path>,
    req: &RequestSpec,
    env: Option<&EnvironmentSpec>,
) -> Result<(ResolvedRequest, Vec<TaintSpan>)> {
    let mut normalized = req.clone();
    normalized.url = normalize_ws_scheme(&normalized.url);
    let (resolved, taints) =
        crate::prepare_proto_request(workspace_root, &normalized, env, None).await?;
    let mut ws_resolved = resolved;
    ws_resolved.url = normalize_ws_scheme(&ws_resolved.url);
    let cleared = inspect_outbound(ws_resolved, taints.clone())?;
    let (wire_req, wire_taints, _) = cleared.into_parts();
    Ok((wire_req, wire_taints))
}

fn normalize_ws_scheme(raw: &str) -> String {
    if let Some(rest) = raw.strip_prefix("http://") {
        format!("ws://{rest}")
    } else if let Some(rest) = raw.strip_prefix("https://") {
        format!("wss://{rest}")
    } else {
        raw.to_string()
    }
}

fn build_ws_client_request(resolved: &ResolvedRequest) -> Result<http::Request<()>> {
    let mut client_req = resolved
        .url
        .as_str()
        .into_client_request()
        .map_err(|e| ProtoError::WebSocket(format!("invalid WebSocket URI: {e}")))?;

    for h in &resolved.headers {
        let lower = h.name.to_ascii_lowercase();
        if lower == "host"
            || lower == "connection"
            || lower == "upgrade"
            || lower.starts_with("sec-websocket-")
        {
            continue;
        }
        let name = HeaderName::from_bytes(h.name.as_bytes())
            .map_err(|e| ProtoError::WebSocket(format!("invalid header `{}`: {e}", h.name)))?;
        let val = HeaderValue::from_str(&h.value)
            .map_err(|e| ProtoError::WebSocket(format!("invalid header value: {e}")))?;
        client_req.headers_mut().insert(name, val);
    }

    Ok(client_req)
}

fn scrub_ws_payload(
    raw: &str,
    mask_engine: &MaskEngine,
    mask_config: &MaskConfig,
    taints: &[TaintSpan],
) -> String {
    let air = scrub_response_for_ai(&[], raw, mask_engine, mask_config, taints, "ws", None);
    air.body
}

fn is_json_str(s: &str) -> bool {
    let trimmed = s.trim_start();
    (trimmed.starts_with('{') || trimmed.starts_with('['))
        && serde_json::from_str::<serde_json::Value>(s).is_ok()
}
