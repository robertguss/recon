#![forbid(unsafe_code)]

//! Live traffic capture, Freeze-to-Mock virtualization, production Shadow Mirroring,
//! and debounced code-save watch execution for Recon.

pub mod capture;
pub mod error;
pub mod mock;
pub mod shadow;
pub mod watch;

pub use capture::{
    CaptureProxyConfig, CaptureStats, RunningCaptureProxy, export_captured_http,
    start_capture_proxy,
};
pub use error::{ProxyError, Result};
pub use mock::{
    ChaosConfig, MOCK_PACK_SCHEMA, MockPack, MockRouteEntry, MockServerConfig, MockStats,
    RunningMockServer, build_mock_pack_from_flight, load_mock_pack, save_mock_pack,
    start_mock_server,
};
pub use shadow::{
    RunningShadowProxy, ShadowConfig, ShadowFinding, ShadowStats, start_shadow_proxy,
};
pub use watch::{WatchConfig, WatchSelection, run_watch_loop, select_impacted_requests};

use axum::body::Body;
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::Response;
use bytes::Bytes;
use recon_core::HeaderEntry;

pub(crate) fn is_hop_or_framing_header(name: &str) -> bool {
    matches!(
        name.trim().to_ascii_lowercase().as_str(),
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailers"
            | "transfer-encoding"
            | "upgrade"
            | "content-length"
            | "content-encoding"
    )
}

pub(crate) fn headers_to_recon(headers: &HeaderMap, skip_host: bool) -> Vec<HeaderEntry> {
    let mut out = Vec::with_capacity(headers.len());
    for (name, val) in headers {
        let name_str = name.as_str();
        if skip_host && name_str.eq_ignore_ascii_case("host") {
            continue;
        }
        if is_hop_or_framing_header(name_str) {
            continue;
        }
        if let Ok(v_str) = val.to_str() {
            out.push(HeaderEntry {
                name: name_str.to_string(),
                value: v_str.to_string(),
            });
        }
    }
    out
}

pub(crate) fn scrubbed_request_headers_for_log(headers: &[HeaderEntry]) -> Vec<HeaderEntry> {
    headers
        .iter()
        .map(|h| {
            let lower = h.name.to_ascii_lowercase();
            let value = if matches!(
                lower.as_str(),
                "authorization" | "proxy-authorization" | "cookie" | "set-cookie" | "x-api-key"
            ) {
                "[REDACTED:PROXY_HEADER]".to_string()
            } else {
                h.value.clone()
            };
            HeaderEntry {
                name: h.name.clone(),
                value,
            }
        })
        .collect()
}

pub(crate) fn normalize_target_url(base_url: &str, path_and_query: &str) -> String {
    let base = base_url.trim_end_matches('/');
    let suffix = if path_and_query.starts_with('/') {
        path_and_query.to_string()
    } else {
        format!("/{path_and_query}")
    };
    format!("{base}{suffix}")
}

pub(crate) fn build_axum_response(
    status: u16,
    headers: &[HeaderEntry],
    body: Bytes,
    extra_headers: &[(&str, &str)],
) -> Response {
    let status_code = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let mut builder = Response::builder().status(status_code);
    for h in headers {
        if is_hop_or_framing_header(&h.name) {
            continue;
        }
        if let (Ok(hn), Ok(hv)) = (
            HeaderName::from_bytes(h.name.as_bytes()),
            HeaderValue::from_str(&h.value),
        ) {
            builder = builder.header(hn, hv);
        }
    }
    for (k, v) in extra_headers {
        if let (Ok(hn), Ok(hv)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(v),
        ) {
            builder = builder.header(hn, hv);
        }
    }
    builder
        .body(Body::from(body))
        .unwrap_or_else(|_| Response::new(Body::empty()))
}
