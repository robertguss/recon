#![forbid(unsafe_code)]

//! Asynchronous HTTP/1.1 + HTTP/2 client gated by `recon-airlock::FirewallClearedRequest`,
//! providing microsecond DNS/TCP/TLS/TTFB/Download telemetry, X.509 certificate inspection,
//! gzip/brotli/deflate decoding, redirect hop tracking, and parallel Twin-Run diffing.

pub mod client;
pub mod cookies;
pub mod error;
pub mod tls;
pub mod waterfall;

pub use client::{ProxySettings, TwinRunResult, WireClient, WireClientConfig};
pub use cookies::{CookieJar, StoredCookie};
pub use error::{Result, WireError};
pub use tls::TlsClientIdentity;
pub use waterfall::{RedirectHop, TimingWaterfall, TlsCertInfo, WireResponse};
