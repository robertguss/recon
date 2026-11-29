use crate::error::{ProtoError, Result};
use crate::transport::open_http_stream;
use http_body_util::BodyExt;
use recon_airlock::{
    ComplianceReceipt, MaskConfig, MaskEngine, inspect_outbound, scrub_response_for_ai,
    scrub_text_secrets,
};
use recon_core::{EnvironmentSpec, HeaderEntry, KeyValue, RequestSpec, TaintSpan};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::time::{Duration, Instant};

/// Configuration for executing and decoding an SSE / AI LLM streaming request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SseRequestConfig {
    /// Maximum SSE events captured before gracefully stopping stream consumption.
    #[serde(default = "default_max_events")]
    pub max_events: usize,
    /// Total stream timeout in milliseconds.
    #[serde(default = "default_sse_timeout_ms")]
    pub timeout_ms: u64,
    /// Scrub chunks, assembled text, and response headers through `maskkeel` PII Airlock.
    #[serde(default)]
    pub airlock: bool,
}

fn default_max_events() -> usize {
    200
}
fn default_sse_timeout_ms() -> u64 {
    15_000
}

impl Default for SseRequestConfig {
    fn default() -> Self {
        Self {
            max_events: default_max_events(),
            timeout_ms: default_sse_timeout_ms(),
            airlock: false,
        }
    }
}

/// Single Server-Sent Event frame with optional extracted LLM token delta.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SseEvent {
    /// 0-indexed sequence index.
    pub index: usize,
    /// Elapsed milliseconds since request dispatch.
    pub offset_ms: f64,
    /// SSE `event:` type (`"message"` by W3C default).
    pub event_type: String,
    /// Optional SSE `id:` cursor.
    pub id: Option<String>,
    /// Event `data:` payload lines joined by `\n`.
    pub data: String,
    /// Extracted OpenAI / Anthropic / Gemini text token delta, if recognized.
    pub token_delta: Option<String>,
    /// Detected AI provider schema (`openai`, `anthropic`, `gemini`) when recognized.
    pub provider_hint: Option<String>,
}

/// Complete SSE stream timeline + AI LLM telemetry (`TTFT`, `tokens/sec`, assembled text, Airlock receipt).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SseStreamReport {
    /// Secret-scrubbed target endpoint URL.
    pub url: String,
    /// Upstream HTTP status code.
    pub status: u16,
    /// Inferred AI streaming provider (`openai`, `anthropic`, `gemini`) when detected.
    pub provider_detected: Option<String>,
    /// Time to first non-empty token/event in milliseconds (`TTFT`).
    pub ttft_ms: Option<f64>,
    /// Total wall duration in milliseconds.
    pub total_ms: f64,
    /// Number of captured SSE events.
    pub events_count: usize,
    /// Number of token-carrying chunks (or data events when plain non-LLM SSE).
    pub tokens_count: usize,
    /// Stream generation throughput (`tokens / generation_secs`).
    pub tokens_per_sec: f64,
    /// Concatenated AI response text (or concatenated data frames for plain SSE).
    pub assembled_text: String,
    /// Ordered event timeline.
    pub events: Vec<SseEvent>,
    /// True if PII Airlock scrubbing was active.
    pub airlocked: bool,
    /// Verified Airlock compliance receipt.
    pub compliance_receipt: ComplianceReceipt,
    /// True if stream ended cleanly via EOF, `[DONE]`, or `max_events`.
    pub completed: bool,
}

/// Streams an HTTP/1.1 or HTTP/2 `text/event-stream` response incrementally through the
/// Outbound Secret Firewall, computing TTFT, tokens/sec, assembled AI text, and Airlock receipt.
pub async fn stream_sse(
    workspace_root: Option<&std::path::Path>,
    req: &RequestSpec,
    env: Option<&EnvironmentSpec>,
    config: &SseRequestConfig,
    mask_engine: &MaskEngine,
    mask_config: &MaskConfig,
) -> Result<SseStreamReport> {
    let mut effective_req = req.clone();
    if !effective_req
        .headers
        .iter()
        .any(|h| h.enabled && h.key.eq_ignore_ascii_case("accept"))
    {
        effective_req
            .headers
            .push(KeyValue::new("Accept", "text/event-stream"));
    }

    let (resolved, taints) =
        crate::prepare_proto_request(workspace_root, &effective_req, env, None).await?;
    let cleared = inspect_outbound(resolved.clone(), taints.clone())?;
    let wire_req = cleared.into_parts().0;
    let safe_url = scrub_text_secrets(&wire_req.url, &taints).0;

    let max_events = config.max_events.max(1);
    let timeout_ms = config.timeout_ms.max(500);
    let start = Instant::now();

    let mut opened = tokio::time::timeout(
        Duration::from_millis(timeout_ms),
        open_http_stream(&wire_req, Some("text/event-stream"), false, false),
    )
    .await
    .map_err(|_| ProtoError::Timeout(timeout_ms))??;

    let mut parser = SseFrameParser::default();
    let mut events: Vec<SseEvent> = Vec::new();
    let mut ttft_ms: Option<f64> = None;
    let mut first_token_elapsed: Option<f64> = None;
    let mut provider_detected: Option<String> = None;
    let mut tokens_count = 0usize;
    let mut completed = false;
    let mut raw_body_on_error = String::new();

    let deadline = start + Duration::from_millis(timeout_ms);

    while events.len() < max_events {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        let frame_res = match tokio::time::timeout(remaining, opened.body.frame()).await {
            Ok(Some(res)) => res,
            Ok(None) => {
                completed = true;
                break;
            }
            Err(_) => {
                if events.is_empty() {
                    return Err(ProtoError::Timeout(timeout_ms));
                }
                break;
            }
        };

        let frame =
            frame_res.map_err(|e| ProtoError::Sse(format!("error reading SSE chunk: {e}")))?;
        let Some(data_bytes) = frame.data_ref() else {
            continue;
        };

        let chunk_str = String::from_utf8_lossy(data_bytes);
        if opened.status >= 400 {
            raw_body_on_error.push_str(&chunk_str);
            continue;
        }

        let offset_ms = start.elapsed().as_secs_f64() * 1_000.0;
        let ready = parser.push_chunk(&chunk_str);
        if process_parsed_frames(
            ready,
            offset_ms,
            max_events,
            config.airlock,
            mask_engine,
            mask_config,
            &taints,
            &mut events,
            &mut ttft_ms,
            &mut first_token_elapsed,
            &mut provider_detected,
            &mut tokens_count,
        ) {
            completed = true;
            break;
        }
    }

    if opened.status >= 400 {
        let scrubbed_err = scrub_text_secrets(&raw_body_on_error, &taints).0;
        return Err(ProtoError::Sse(format!(
            "upstream returned HTTP {}: {}",
            opened.status,
            scrubbed_err.chars().take(400).collect::<String>()
        )));
    }

    if events.len() < max_events
        && !completed
        && let Some(trailing) = parser.finish()
    {
        let offset_ms = start.elapsed().as_secs_f64() * 1_000.0;
        if process_parsed_frames(
            vec![trailing],
            offset_ms,
            max_events,
            config.airlock,
            mask_engine,
            mask_config,
            &taints,
            &mut events,
            &mut ttft_ms,
            &mut first_token_elapsed,
            &mut provider_detected,
            &mut tokens_count,
        ) {
            completed = true;
        }
    }
    if events.len() >= max_events {
        completed = true;
    }

    let total_ms = start.elapsed().as_secs_f64() * 1_000.0;
    let raw_assembled = assemble_events_text(&events);

    let full_airlock = scrub_response_for_ai(
        &opened.headers,
        &raw_assembled,
        mask_engine,
        mask_config,
        &taints,
        "sse_stream",
        None,
    );

    let final_assembled = if config.airlock {
        full_airlock.body
    } else {
        raw_assembled
    };

    if tokens_count == 0 {
        tokens_count = events.len();
    }
    let gen_ms = match first_token_elapsed {
        Some(t0) if total_ms > t0 => total_ms - t0,
        _ => total_ms,
    };
    let tokens_per_sec = if gen_ms > 0.0 && tokens_count > 0 {
        (tokens_count as f64) / (gen_ms / 1_000.0)
    } else {
        0.0
    };

    Ok(SseStreamReport {
        url: safe_url,
        status: opened.status,
        provider_detected,
        ttft_ms,
        total_ms,
        events_count: events.len(),
        tokens_count,
        tokens_per_sec,
        assembled_text: final_assembled,
        events,
        airlocked: config.airlock,
        compliance_receipt: full_airlock.receipt,
        completed,
    })
}

#[expect(
    clippy::too_many_arguments,
    reason = "stream frame consumer updates timeline, TTFT metrics, provider detection, and Airlock scrubbing together"
)]
fn process_parsed_frames(
    frames: Vec<RawSseFrame>,
    offset_ms: f64,
    max_events: usize,
    airlock: bool,
    mask_engine: &MaskEngine,
    mask_config: &MaskConfig,
    taints: &[TaintSpan],
    events: &mut Vec<SseEvent>,
    ttft_ms: &mut Option<f64>,
    first_token_elapsed: &mut Option<f64>,
    provider_detected: &mut Option<String>,
    tokens_count: &mut usize,
) -> bool {
    for raw in frames {
        if events.len() >= max_events {
            return true;
        }
        let trimmed = raw.data.trim();
        if trimmed == "[DONE]" {
            return true;
        }

        let clean_data = if airlock {
            scrub_response_for_ai(
                &[],
                &raw.data,
                mask_engine,
                mask_config,
                taints,
                "sse",
                None,
            )
            .body
        } else {
            raw.data
        };

        let (token_delta, hint) = decode_ai_delta(&clean_data);
        if let Some(ref p) = hint
            && provider_detected.is_none()
        {
            *provider_detected = Some(p.clone());
        }

        if let Some(ref tok) = token_delta
            && !tok.is_empty()
        {
            *tokens_count += 1;
            if first_token_elapsed.is_none() {
                *first_token_elapsed = Some(offset_ms);
            }
        }
        if ttft_ms.is_none() && !clean_data.trim().is_empty() {
            *ttft_ms = Some(offset_ms);
        }

        let idx = events.len();
        events.push(SseEvent {
            index: idx,
            offset_ms,
            event_type: raw.event_type,
            id: raw.id,
            data: clean_data,
            token_delta,
            provider_hint: hint,
        });
    }
    false
}

fn assemble_events_text(events: &[SseEvent]) -> String {
    let has_tokens = events.iter().any(|e| e.token_delta.is_some());
    if has_tokens {
        let mut out = String::new();
        for ev in events {
            if let Some(ref tok) = ev.token_delta {
                out.push_str(tok);
            }
        }
        out
    } else {
        events
            .iter()
            .map(|e| e.data.as_str())
            .collect::<Vec<_>>()
            .join("\n")
    }
}

fn decode_ai_delta(data: &str) -> (Option<String>, Option<String>) {
    let Ok(val) = serde_json::from_str::<Value>(data) else {
        return (None, None);
    };

    // OpenAI Chat Completions stream
    if let Some(content) = val
        .pointer("/choices/0/delta/content")
        .and_then(Value::as_str)
    {
        return (Some(content.to_string()), Some("openai".to_string()));
    }
    // OpenAI Responses API stream
    if val.get("type").and_then(Value::as_str) == Some("response.output_text.delta")
        && let Some(delta) = val.get("delta").and_then(Value::as_str)
    {
        return (Some(delta.to_string()), Some("openai".to_string()));
    }
    // Anthropic Messages stream
    if val.get("type").and_then(Value::as_str) == Some("content_block_delta")
        && let Some(text) = val.pointer("/delta/text").and_then(Value::as_str)
    {
        return (Some(text.to_string()), Some("anthropic".to_string()));
    }
    // Gemini SSE stream
    if let Some(text) = val
        .pointer("/candidates/0/content/parts/0/text")
        .and_then(Value::as_str)
    {
        return (Some(text.to_string()), Some("gemini".to_string()));
    }

    (None, None)
}

#[derive(Debug, Clone)]
struct RawSseFrame {
    event_type: String,
    id: Option<String>,
    data: String,
}

#[derive(Default)]
struct SseFrameParser {
    pending: String,
    event_type: Option<String>,
    id: Option<String>,
    data_lines: Vec<String>,
}

impl SseFrameParser {
    fn push_chunk(&mut self, chunk: &str) -> Vec<RawSseFrame> {
        self.pending.push_str(chunk);
        let mut ready = Vec::new();
        while let Some(pos) = self.pending.find('\n') {
            let line = self.pending[..pos].trim_end_matches('\r').to_string();
            self.pending.drain(..=pos);
            if line.is_empty() {
                if let Some(frame) = self.flush_event() {
                    ready.push(frame);
                }
            } else {
                self.parse_line(&line);
            }
        }
        ready
    }

    fn finish(&mut self) -> Option<RawSseFrame> {
        if !self.pending.trim().is_empty() {
            let leftover = self.pending.trim_end_matches('\r').to_string();
            self.pending.clear();
            self.parse_line(&leftover);
        }
        self.flush_event()
    }

    fn parse_line(&mut self, line: &str) {
        if line.starts_with(':') {
            return;
        }
        let (field, val_raw) = match line.split_once(':') {
            Some((f, rest)) => (f, rest.strip_prefix(' ').unwrap_or(rest)),
            None => (line, ""),
        };
        match field {
            "event" => self.event_type = Some(val_raw.to_string()),
            "data" => self.data_lines.push(val_raw.to_string()),
            "id" if !val_raw.contains('\0') => {
                self.id = Some(val_raw.to_string());
            }
            _ => {}
        }
    }

    fn flush_event(&mut self) -> Option<RawSseFrame> {
        if self.data_lines.is_empty() && self.event_type.is_none() {
            return None;
        }
        let data = self.data_lines.join("\n");
        self.data_lines.clear();
        let event_type = self
            .event_type
            .take()
            .unwrap_or_else(|| "message".to_string());
        let id = self.id.clone();
        Some(RawSseFrame {
            event_type,
            id,
            data,
        })
    }
}

/// Ensures header slice contains `Accept: text/event-stream` cleanly (helper).
#[must_use]
pub fn sse_default_headers() -> Vec<HeaderEntry> {
    vec![HeaderEntry {
        name: "Accept".to_string(),
        value: "text/event-stream".to_string(),
    }]
}
