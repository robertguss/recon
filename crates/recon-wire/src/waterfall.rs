use recon_core::{AssertionResult, HeaderEntry, ResponseSnapshot};
use serde::{Deserialize, Serialize};

/// Phase-by-phase wire latency breakdown in milliseconds.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct TimingWaterfall {
    /// DNS lookup duration.
    pub dns_ms: f64,
    /// TCP handshake duration.
    pub tcp_ms: f64,
    /// TLS handshake duration (`0.0` for plaintext HTTP).
    pub tls_ms: f64,
    /// Time to first response byte after writing HTTP request.
    pub ttfb_ms: f64,
    /// Response body read & decompression duration.
    pub download_ms: f64,
    /// Total end-to-end duration across redirects.
    pub total_ms: f64,
}

/// Extracted TLS session and peer leaf X.509 certificate metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsCertInfo {
    /// Negotiated TLS version (`TLSv1.3`, `TLSv1.2`).
    pub tls_version: String,
    /// Negotiated cipher suite identifier.
    pub cipher_suite: String,
    /// Negotiated ALPN protocol (`h2` or `http/1.1`).
    pub alpn: String,
    /// Leaf certificate Subject DN.
    pub subject: String,
    /// Leaf certificate Issuer DN.
    pub issuer: String,
    /// DNS Subject Alternative Names.
    pub san_dns: Vec<String>,
    /// Certificate validity start RFC 3339 timestamp.
    pub not_before: String,
    /// Certificate validity end RFC 3339 timestamp.
    pub not_after: String,
    /// Days remaining until certificate expiration (negative if expired).
    pub days_remaining: i64,
}

/// Single HTTP redirect hop observed before reaching the final response.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RedirectHop {
    /// Request URL for that hop.
    pub url: String,
    /// HTTP 3xx status code.
    pub status: u16,
    /// Location target resolved for the next hop.
    pub location: String,
    /// Hop duration in milliseconds.
    pub duration_ms: f64,
}

/// Full executed response, wire telemetry, decoded text, and evaluated assertions.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WireResponse {
    /// Request ID associated with this run.
    pub request_id: String,
    /// Final URL after following any redirects.
    pub final_url: String,
    /// HTTP status code (`200`, `404`, `500`, etc.).
    pub status: u16,
    /// Negotiated wire protocol (`HTTP/1.1` or `HTTP/2`).
    pub protocol: String,
    /// Response headers in wire order.
    pub headers: Vec<HeaderEntry>,
    /// Decoded body bytes.
    pub body: Vec<u8>,
    /// UTF-8 representation of decoded body (lossy placeholder notice for binary payloads).
    pub body_text: String,
    /// Raw compressed payload size transferred over the socket.
    pub wire_bytes: usize,
    /// Uncompressed payload size after gzip/brotli/deflate decoding.
    pub decoded_bytes: usize,
    /// Observed `Content-Encoding` header value (`"identity"` if omitted).
    pub content_encoding: String,
    /// Phase latency waterfall.
    pub waterfall: TimingWaterfall,
    /// Peer TLS/X.509 details (`None` for HTTP).
    pub tls: Option<TlsCertInfo>,
    /// Redirect hops followed prior to final response.
    pub redirects: Vec<RedirectHop>,
    /// Evaluated post-response assertions.
    pub assertions: Vec<AssertionResult>,
}

impl WireResponse {
    /// Converts this wire response into a [`ResponseSnapshot`] for semantic diffing.
    #[must_use]
    pub fn to_snapshot(&self) -> ResponseSnapshot {
        ResponseSnapshot {
            status: self.status,
            headers: self.headers.clone(),
            body_text: self.body_text.clone(),
            total_ms: self.waterfall.total_ms,
        }
    }
}
