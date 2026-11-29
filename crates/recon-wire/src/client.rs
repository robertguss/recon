use crate::cookies::CookieJar;
use crate::error::{Result, WireError};
use crate::tls::{TlsClientIdentity, build_tls_config, build_tls_config_with_options, connect_tls};
use crate::waterfall::{RedirectHop, TimingWaterfall, TlsCertInfo, WireResponse};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use flate2::read::{DeflateDecoder, GzDecoder};
use http::header::{
    ACCEPT_ENCODING, AUTHORIZATION, CONTENT_ENCODING, COOKIE, HOST, LOCATION, SET_COOKIE,
    USER_AGENT,
};
use http::{HeaderName, HeaderValue, Method, Request};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::{http1, http2};
use hyper_util::rt::{TokioExecutor, TokioIo};
use recon_airlock::FirewallClearedRequest;
use recon_core::assertions::evaluate_assertions;
use recon_core::diff::{SemanticDiff, compute_semantic_diff};
use recon_core::{AssertionSpec, HeaderEntry};
use rustls::ClientConfig;
use rustls_pki_types::CertificateDer;
use serde::{Deserialize, Serialize};
use std::io::Read;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use url::Url;

/// Outbound HTTP/HTTPS proxy routing configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ProxySettings {
    /// Proxy URL for plain `http://` targets (e.g. `http://127.0.0.1:8888`).
    #[serde(default)]
    pub http_proxy: Option<String>,
    /// Proxy URL for TLS `https://` targets via HTTP `CONNECT` tunneling.
    #[serde(default)]
    pub https_proxy: Option<String>,
    /// Exact hosts, `.domain` suffixes, or `*` bypassing the proxy.
    #[serde(default)]
    pub no_proxy: Vec<String>,
}

/// Client configuration controlling redirects, TLS/mTLS, proxies, and cookies.
#[derive(Debug, Clone, Default)]
pub struct WireClientConfig {
    /// Maximum HTTP 3xx hops followed per request (`0` falls back cleanly to default `10` if via helper; `Default` uses `10`).
    pub max_redirects: usize,
    /// Optional additional trusted CA certificates (for self-signed dev servers or tests).
    pub extra_root_cas: Vec<CertificateDer<'static>>,
    /// Optional custom root CA bundle PEM file path.
    pub ca_pem_path: Option<PathBuf>,
    /// Optional mutual TLS client certificate + key identity.
    pub client_identity: Option<TlsClientIdentity>,
    /// Allow invalid/self-signed TLS certificates (local development only).
    pub insecure_skip_verify: bool,
    /// Optional outbound HTTP / CONNECT proxy configuration.
    pub proxy: Option<ProxySettings>,
    /// Enable automatic RFC 6265 `Cookie` injection & `Set-Cookie` capture.
    pub enable_cookies: bool,
    /// Shared session cookie jar (created fresh if `None`).
    pub cookie_jar: Option<CookieJar>,
}

impl WireClientConfig {
    /// Standard configuration with `max_redirects = 10` and stateless cookies (`enable_cookies = false`).
    #[must_use]
    pub fn standard() -> Self {
        Self {
            max_redirects: 10,
            ..Self::default()
        }
    }
}

/// Output of a parallel cross-environment Twin-Run execution.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TwinRunResult {
    /// Response from environment A (`left`).
    pub left: WireResponse,
    /// Response from environment B (`right`).
    pub right: WireResponse,
    /// Pre-computed semantic diff ignoring configured volatile paths.
    pub diff: SemanticDiff,
}

/// HTTP/1.1 + HTTP/2 client enforcing pre-wire `FirewallClearedRequest` typestate clearance.
#[derive(Clone)]
pub struct WireClient {
    config: WireClientConfig,
    tls_config: Arc<ClientConfig>,
    cookie_jar: CookieJar,
}

impl WireClient {
    /// Validates custom CA / mTLS PEM bundles and creates a configured wire client.
    pub fn try_new(mut config: WireClientConfig) -> Result<Self> {
        if config.max_redirects == 0 {
            config.max_redirects = 10;
        }
        let tls_config = build_tls_config_with_options(
            &config.extra_root_cas,
            config.ca_pem_path.as_deref(),
            config.client_identity.as_ref(),
            config.insecure_skip_verify,
        )
        .map_err(|message| WireError::Tls {
            host: "<tls-config>".to_string(),
            message,
        })?;
        let cookie_jar = config.cookie_jar.clone().unwrap_or_default();
        Ok(Self {
            config,
            tls_config,
            cookie_jar,
        })
    }

    /// Creates a new wire client trusting Mozilla roots plus `config.extra_root_cas`.
    #[must_use]
    pub fn new(mut config: WireClientConfig) -> Self {
        if config.max_redirects == 0 {
            config.max_redirects = 10;
        }
        let cookie_jar = config.cookie_jar.clone().unwrap_or_default();
        let tls_config = build_tls_config_with_options(
            &config.extra_root_cas,
            config.ca_pem_path.as_deref(),
            config.client_identity.as_ref(),
            config.insecure_skip_verify,
        )
        .unwrap_or_else(|_| build_tls_config(&config.extra_root_cas));
        Self {
            config,
            tls_config,
            cookie_jar,
        }
    }

    /// Returns the shared session cookie jar handle.
    #[must_use]
    pub fn cookie_jar(&self) -> &CookieJar {
        &self.cookie_jar
    }

    /// Sends a firewall-cleared HTTP request and evaluates `assertions`.
    pub async fn send(
        &self,
        cleared: FirewallClearedRequest,
        assertions: &[AssertionSpec],
    ) -> Result<WireResponse> {
        let req = cleared.into_parts().0;
        let timeout_ms = req.timeout_ms.max(100);
        let fut = self.send_with_redirects(req, assertions);
        match tokio::time::timeout(Duration::from_millis(timeout_ms), fut).await {
            Ok(inner) => inner,
            Err(_) => Err(WireError::Timeout(timeout_ms)),
        }
    }

    /// Executes two cleared requests concurrently (`tokio::join!`) and computes a semantic diff.
    pub async fn twin_run(
        &self,
        left_req: FirewallClearedRequest,
        right_req: FirewallClearedRequest,
        assertions: &[AssertionSpec],
        volatile_ignores: &[String],
    ) -> Result<TwinRunResult> {
        let (left_res, right_res) = tokio::join!(
            Box::pin(self.send(left_req, assertions)),
            Box::pin(self.send(right_req, assertions))
        );
        let left = left_res?;
        let right = right_res?;
        let diff =
            compute_semantic_diff(&left.to_snapshot(), &right.to_snapshot(), volatile_ignores);
        Ok(TwinRunResult { left, right, diff })
    }

    async fn send_with_redirects(
        &self,
        mut req: recon_core::ResolvedRequest,
        assertions: &[AssertionSpec],
    ) -> Result<WireResponse> {
        let overall_start = Instant::now();
        let mut redirects = Vec::new();

        for hop_idx in 0..=self.config.max_redirects {
            let hop_start = Instant::now();
            let current_url = Url::parse(&req.url).map_err(|e| WireError::InvalidUrl {
                url: req.url.clone(),
                message: e.to_string(),
            })?;
            let origin_before = origin_key(&current_url);

            let jar_cookie = if self.config.enable_cookies
                && !req
                    .headers
                    .iter()
                    .any(|h| h.name.eq_ignore_ascii_case(COOKIE.as_str()))
            {
                self.cookie_jar.cookie_header_for(&current_url)
            } else {
                None
            };

            let single = self
                .send_single_hop(&req, &current_url, jar_cookie.as_deref())
                .await?;
            if self.config.enable_cookies {
                for hdr in &single.headers {
                    if hdr.name.eq_ignore_ascii_case(SET_COOKIE.as_str()) {
                        self.cookie_jar.ingest_set_cookie(&current_url, &hdr.value);
                    }
                }
            }
            let status = single.status;
            let is_redirect = matches!(status, 301 | 302 | 303 | 307 | 308);

            if req.follow_redirects
                && is_redirect
                && let Some(loc_hdr) = single
                    .headers
                    .iter()
                    .find(|h| h.name.eq_ignore_ascii_case(LOCATION.as_str()))
            {
                if hop_idx >= self.config.max_redirects {
                    return Err(WireError::TooManyRedirects(self.config.max_redirects));
                }
                let next_url =
                    current_url
                        .join(&loc_hdr.value)
                        .map_err(|e| WireError::InvalidUrl {
                            url: loc_hdr.value.clone(),
                            message: e.to_string(),
                        })?;
                redirects.push(RedirectHop {
                    url: req.url.clone(),
                    status,
                    location: next_url.to_string(),
                    duration_ms: elapsed_ms(hop_start),
                });

                // Strip Authorization header when redirecting across origins.
                if origin_key(&next_url) != origin_before {
                    req.headers
                        .retain(|h| !h.name.eq_ignore_ascii_case(AUTHORIZATION.as_str()));
                }
                if matches!(status, 301..=303)
                    && req.method != recon_core::HttpMethod::Get
                    && req.method != recon_core::HttpMethod::Head
                {
                    req.method = recon_core::HttpMethod::Get;
                    req.body.clear();
                    req.body_text = None;
                }
                req.url = next_url.to_string();
                continue;
            }

            let mut out = single;
            out.redirects = redirects;
            out.waterfall.total_ms = elapsed_ms(overall_start);
            let snap = out.to_snapshot();
            out.assertions = evaluate_assertions(assertions, &snap);
            return Ok(out);
        }

        Err(WireError::TooManyRedirects(self.config.max_redirects))
    }

    async fn send_single_hop(
        &self,
        req: &recon_core::ResolvedRequest,
        url: &Url,
        jar_cookie: Option<&str>,
    ) -> Result<WireResponse> {
        let scheme = url.scheme();
        if scheme != "http" && scheme != "https" {
            return Err(WireError::InvalidUrl {
                url: req.url.clone(),
                message: format!("unsupported URL scheme `{scheme}`"),
            });
        }

        let host = url.host_str().ok_or_else(|| WireError::InvalidUrl {
            url: req.url.clone(),
            message: "URL has no host".to_string(),
        })?;
        let port = url
            .port_or_known_default()
            .ok_or_else(|| WireError::InvalidUrl {
                url: req.url.clone(),
                message: "URL has unknown default port".to_string(),
            })?;

        let is_https = scheme == "https";
        let path_and_query = match url.query() {
            Some(q) => format!("{}?{q}", url.path()),
            None => url.path().to_string(),
        };
        let host_header = match url.port() {
            Some(p) => format!("{host}:{p}"),
            None => host.to_string(),
        };

        let proxy_opt = select_proxy_for_url(self.config.proxy.as_ref(), url)?;
        let used_proxy = proxy_opt.is_some();
        let (dns_ms, tcp_ms, mut tcp, proxy_auth, proxied_http_uri) = if let Some(proxy) = proxy_opt
        {
            let (d_ms, t_ms, stream) = resolve_and_connect(&proxy.host, proxy.port).await?;
            if is_https {
                (d_ms, t_ms, stream, proxy.auth_header, None)
            } else {
                (d_ms, t_ms, stream, proxy.auth_header, Some(req.url.clone()))
            }
        } else {
            let (d_ms, t_ms, stream) = resolve_and_connect(host, port).await?;
            (d_ms, t_ms, stream, None, None)
        };

        if is_https {
            if used_proxy {
                establish_connect_tunnel(
                    &mut tcp,
                    &format!("{host}:{port}"),
                    proxy_auth.as_deref(),
                )
                .await?;
            }
            let tls_start = Instant::now();
            let (tls_stream, tls_info) = connect_tls(tcp, host, Arc::clone(&self.tls_config))
                .await
                .map_err(|e| WireError::Tls {
                    host: host.to_string(),
                    message: e,
                })?;
            let tls_ms = elapsed_ms(tls_start);
            let is_h2 = tls_info.alpn == "h2";

            if is_h2 {
                let hyper_req =
                    build_hyper_request(req, &req.url, &host_header, true, jar_cookie, None)?;
                self.drive_h2(
                    tls_stream,
                    hyper_req,
                    &req.request_id,
                    &req.url,
                    dns_ms,
                    tcp_ms,
                    tls_ms,
                    Some(tls_info),
                )
                .await
            } else {
                let hyper_req = build_hyper_request(
                    req,
                    &path_and_query,
                    &host_header,
                    false,
                    jar_cookie,
                    None,
                )?;
                self.drive_h1(
                    tls_stream,
                    hyper_req,
                    &req.request_id,
                    &req.url,
                    dns_ms,
                    tcp_ms,
                    tls_ms,
                    Some(tls_info),
                )
                .await
            }
        } else {
            let target_uri = proxied_http_uri.as_deref().unwrap_or(&path_and_query);
            let hyper_req = build_hyper_request(
                req,
                target_uri,
                &host_header,
                false,
                jar_cookie,
                proxy_auth.as_deref(),
            )?;
            self.drive_h1(
                tcp,
                hyper_req,
                &req.request_id,
                &req.url,
                dns_ms,
                tcp_ms,
                0.0,
                None,
            )
            .await
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "wire driver receives pre-measured phase timings, optional TLS metadata, and request metadata"
    )]
    async fn drive_h1<IO>(
        &self,
        stream: IO,
        req: Request<Full<Bytes>>,
        request_id: &str,
        final_url: &str,
        dns_ms: f64,
        tcp_ms: f64,
        tls_ms: f64,
        tls: Option<TlsCertInfo>,
    ) -> Result<WireResponse>
    where
        IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let (mut sender, conn) = http1::handshake(TokioIo::new(stream))
            .await
            .map_err(|e| WireError::Http(e.to_string()))?;
        let conn_task = tokio::spawn(async move {
            let _ = conn.await;
        });

        let ttfb_start = Instant::now();
        let res = sender
            .send_request(req)
            .await
            .map_err(|e| WireError::Http(e.to_string()))?;
        let ttfb_ms = elapsed_ms(ttfb_start);

        let result = collect_response(
            res, request_id, final_url, "HTTP/1.1", dns_ms, tcp_ms, tls_ms, ttfb_ms, tls,
        )
        .await;
        conn_task.abort();
        result
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "wire driver receives pre-measured phase timings, optional TLS metadata, and request metadata"
    )]
    async fn drive_h2<IO>(
        &self,
        stream: IO,
        req: Request<Full<Bytes>>,
        request_id: &str,
        final_url: &str,
        dns_ms: f64,
        tcp_ms: f64,
        tls_ms: f64,
        tls: Option<TlsCertInfo>,
    ) -> Result<WireResponse>
    where
        IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let (mut sender, conn) = http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
            .await
            .map_err(|e| WireError::Http(e.to_string()))?;
        let conn_task = tokio::spawn(async move {
            let _ = conn.await;
        });

        let ttfb_start = Instant::now();
        let res = sender
            .send_request(req)
            .await
            .map_err(|e| WireError::Http(e.to_string()))?;
        let ttfb_ms = elapsed_ms(ttfb_start);

        let result = collect_response(
            res, request_id, final_url, "HTTP/2", dns_ms, tcp_ms, tls_ms, ttfb_ms, tls,
        )
        .await;
        conn_task.abort();
        result
    }
}

fn build_hyper_request(
    req: &recon_core::ResolvedRequest,
    uri: &str,
    host_header: &str,
    is_h2: bool,
    jar_cookie: Option<&str>,
    proxy_auth: Option<&str>,
) -> Result<Request<Full<Bytes>>> {
    let method = Method::from_bytes(req.method.as_str().as_bytes())
        .map_err(|e| WireError::Http(e.to_string()))?;
    let mut builder = Request::builder().method(method).uri(uri);

    if !is_h2
        && !req
            .headers
            .iter()
            .any(|h| h.name.eq_ignore_ascii_case(HOST.as_str()))
    {
        builder = builder.header(HOST, host_header);
    }
    if !req
        .headers
        .iter()
        .any(|h| h.name.eq_ignore_ascii_case(USER_AGENT.as_str()))
    {
        builder = builder.header(USER_AGENT, concat!("recon/", env!("CARGO_PKG_VERSION")));
    }
    if !req
        .headers
        .iter()
        .any(|h| h.name.eq_ignore_ascii_case(ACCEPT_ENCODING.as_str()))
    {
        builder = builder.header(ACCEPT_ENCODING, "gzip, br, deflate");
    }

    for h in &req.headers {
        let name = HeaderName::from_bytes(h.name.as_bytes())
            .map_err(|e| WireError::Http(e.to_string()))?;
        let value = HeaderValue::from_str(&h.value).map_err(|e| WireError::Http(e.to_string()))?;
        builder = builder.header(name, value);
    }

    if let Some(c_val) = jar_cookie
        && !req
            .headers
            .iter()
            .any(|h| h.name.eq_ignore_ascii_case(COOKIE.as_str()))
    {
        let value = HeaderValue::from_str(c_val).map_err(|e| WireError::Http(e.to_string()))?;
        builder = builder.header(COOKIE, value);
    }
    if let Some(pa) = proxy_auth
        && !req
            .headers
            .iter()
            .any(|h| h.name.eq_ignore_ascii_case("proxy-authorization"))
    {
        let value = HeaderValue::from_str(pa).map_err(|e| WireError::Http(e.to_string()))?;
        builder = builder.header("Proxy-Authorization", value);
    }

    builder
        .body(Full::new(Bytes::from(req.body.clone())))
        .map_err(|e| WireError::Http(e.to_string()))
}

#[expect(
    clippy::too_many_arguments,
    reason = "collects hyper response frames alongside pre-measured phase durations"
)]
async fn collect_response(
    res: hyper::Response<hyper::body::Incoming>,
    request_id: &str,
    final_url: &str,
    protocol: &str,
    dns_ms: f64,
    tcp_ms: f64,
    tls_ms: f64,
    ttfb_ms: f64,
    tls: Option<TlsCertInfo>,
) -> Result<WireResponse> {
    let status = res.status().as_u16();
    let mut headers = Vec::new();
    let mut content_encoding = "identity".to_string();

    for (name, val) in res.headers() {
        let v_str = val.to_str().unwrap_or("<binary>").to_string();
        if name
            .as_str()
            .eq_ignore_ascii_case(CONTENT_ENCODING.as_str())
        {
            content_encoding = v_str.to_ascii_lowercase();
        }
        headers.push(HeaderEntry {
            name: name.as_str().to_string(),
            value: v_str,
        });
    }

    let dl_start = Instant::now();
    let collected = res
        .into_body()
        .collect()
        .await
        .map_err(|e| WireError::Http(e.to_string()))?;
    let wire_bytes_vec = collected.to_bytes().to_vec();
    let wire_bytes = wire_bytes_vec.len();
    let body = decompress_body(&wire_bytes_vec, &content_encoding)?;
    let decoded_bytes = body.len();
    let download_ms = elapsed_ms(dl_start);

    let body_text = match String::from_utf8(body.clone()) {
        Ok(s) => s,
        Err(_) => format!("<binary payload: {decoded_bytes} bytes>"),
    };

    Ok(WireResponse {
        request_id: request_id.to_string(),
        final_url: final_url.to_string(),
        status,
        protocol: protocol.to_string(),
        headers,
        body,
        body_text,
        wire_bytes,
        decoded_bytes,
        content_encoding,
        waterfall: TimingWaterfall {
            dns_ms,
            tcp_ms,
            tls_ms,
            ttfb_ms,
            download_ms,
            total_ms: dns_ms + tcp_ms + tls_ms + ttfb_ms + download_ms,
        },
        tls,
        redirects: Vec::new(),
        assertions: Vec::new(),
    })
}

fn decompress_body(raw: &[u8], encoding: &str) -> Result<Vec<u8>> {
    if raw.is_empty() || encoding == "identity" || encoding.is_empty() {
        return Ok(raw.to_vec());
    }
    let primary = encoding.split(',').next().unwrap_or("").trim();
    match primary {
        "gzip" | "x-gzip" => {
            let mut dec = GzDecoder::new(raw);
            let mut out = Vec::new();
            dec.read_to_end(&mut out).map_err(|e| WireError::Decode {
                encoding: encoding.to_string(),
                message: e.to_string(),
            })?;
            Ok(out)
        }
        "deflate" => {
            let mut dec = DeflateDecoder::new(raw);
            let mut out = Vec::new();
            dec.read_to_end(&mut out).map_err(|e| WireError::Decode {
                encoding: encoding.to_string(),
                message: e.to_string(),
            })?;
            Ok(out)
        }
        "br" => {
            let mut dec = brotli::Decompressor::new(raw, 4096);
            let mut out = Vec::new();
            dec.read_to_end(&mut out).map_err(|e| WireError::Decode {
                encoding: encoding.to_string(),
                message: e.to_string(),
            })?;
            Ok(out)
        }
        _ => Ok(raw.to_vec()),
    }
}

fn origin_key(url: &Url) -> String {
    format!(
        "{}://{}:{}",
        url.scheme(),
        url.host_str().unwrap_or(""),
        url.port_or_known_default().unwrap_or(0)
    )
}

fn elapsed_ms(start: Instant) -> f64 {
    start.elapsed().as_secs_f64() * 1_000.0
}

async fn resolve_and_connect(host: &str, port: u16) -> Result<(f64, f64, TcpStream)> {
    let dns_start = Instant::now();
    let addr_str = format!("{host}:{port}");
    let resolved_addrs: Vec<SocketAddr> = tokio::net::lookup_host(&addr_str)
        .await
        .map_err(|e| WireError::Dns {
            host: host.to_string(),
            message: e.to_string(),
        })?
        .collect();
    if resolved_addrs.is_empty() {
        return Err(WireError::Dns {
            host: host.to_string(),
            message: "lookup returned zero addresses".to_string(),
        });
    }
    let dns_ms = elapsed_ms(dns_start);

    let tcp_start = Instant::now();
    let tcp = connect_any_addr(&resolved_addrs).await?;
    let _ = tcp.set_nodelay(true);
    let tcp_ms = elapsed_ms(tcp_start);
    Ok((dns_ms, tcp_ms, tcp))
}

struct SelectedProxy {
    host: String,
    port: u16,
    auth_header: Option<String>,
}

fn select_proxy_for_url(
    proxy_cfg: Option<&ProxySettings>,
    target_url: &Url,
) -> Result<Option<SelectedProxy>> {
    let Some(cfg) = proxy_cfg else {
        return Ok(None);
    };
    let target_host = target_url.host_str().unwrap_or("");
    let target_port = target_url.port_or_known_default().unwrap_or(0);
    if matches_no_proxy(target_host, target_port, &cfg.no_proxy) {
        return Ok(None);
    }

    let raw = if target_url.scheme().eq_ignore_ascii_case("https") {
        cfg.https_proxy
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| cfg.http_proxy.as_deref().filter(|s| !s.trim().is_empty()))
    } else {
        cfg.http_proxy.as_deref().filter(|s| !s.trim().is_empty())
    };

    let Some(proxy_raw) = raw else {
        return Ok(None);
    };
    let parsed = Url::parse(proxy_raw.trim()).map_err(|e| WireError::InvalidUrl {
        url: proxy_raw.to_string(),
        message: format!("invalid proxy URL: {e}"),
    })?;
    let host = parsed
        .host_str()
        .ok_or_else(|| WireError::InvalidUrl {
            url: proxy_raw.to_string(),
            message: "proxy URL missing host".to_string(),
        })?
        .to_string();
    let port = parsed.port_or_known_default().unwrap_or(8080);
    let auth_header = if !parsed.username().is_empty() || parsed.password().is_some() {
        let creds = format!("{}:{}", parsed.username(), parsed.password().unwrap_or(""));
        Some(format!("Basic {}", STANDARD.encode(creds.as_bytes())))
    } else {
        None
    };

    Ok(Some(SelectedProxy {
        host,
        port,
        auth_header,
    }))
}

fn matches_no_proxy(host: &str, port: u16, no_proxy: &[String]) -> bool {
    let h_low = host.to_ascii_lowercase();
    let host_port = format!("{h_low}:{port}");
    for rule in no_proxy {
        let r = rule.trim().to_ascii_lowercase();
        if r.is_empty() {
            continue;
        }
        if r == "*" || r == h_low || r == host_port {
            return true;
        }
        let bare = r.trim_start_matches('.');
        if h_low == bare || h_low.ends_with(&format!(".{bare}")) {
            return true;
        }
    }
    false
}

async fn establish_connect_tunnel(
    tcp: &mut TcpStream,
    authority: &str,
    proxy_auth: Option<&str>,
) -> Result<()> {
    let mut req_str = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
    if let Some(auth) = proxy_auth {
        req_str.push_str(&format!("Proxy-Authorization: {auth}\r\n"));
    }
    req_str.push_str("Proxy-Connection: keep-alive\r\n\r\n");
    tcp.write_all(req_str.as_bytes())
        .await
        .map_err(|e| WireError::Http(format!("proxy CONNECT write failed: {e}")))?;
    tcp.flush()
        .await
        .map_err(|e| WireError::Http(format!("proxy CONNECT flush failed: {e}")))?;

    let mut buf = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    while buf.len() < 16 * 1024 {
        let n = tcp
            .read(&mut byte)
            .await
            .map_err(|e| WireError::Http(format!("proxy CONNECT read failed: {e}")))?;
        if n == 0 {
            return Err(WireError::Http(
                "proxy closed connection during CONNECT handshake".to_string(),
            ));
        }
        buf.push(byte[0]);
        if buf.ends_with(b"\r\n\r\n") || buf.ends_with(b"\n\n") {
            break;
        }
    }

    let head = String::from_utf8_lossy(&buf);
    let status_line = head.lines().next().unwrap_or("");
    let code_ok = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse::<u16>().ok())
        .is_some_and(|code| (200..300).contains(&code));
    if !code_ok {
        return Err(WireError::Http(format!(
            "proxy CONNECT rejected tunnel to {authority}: `{status_line}`"
        )));
    }
    Ok(())
}

async fn connect_any_addr(addrs: &[SocketAddr]) -> Result<TcpStream> {
    let mut last_err: Option<(SocketAddr, std::io::Error)> = None;
    for &addr in addrs {
        match TcpStream::connect(addr).await {
            Ok(stream) => return Ok(stream),
            Err(err) => last_err = Some((addr, err)),
        }
    }
    if let Some((addr, err)) = last_err {
        return Err(WireError::Tcp {
            addr: addr.to_string(),
            message: err.to_string(),
        });
    }
    Err(WireError::Tcp {
        addr: "<empty>".to_string(),
        message: "lookup returned zero addresses".to_string(),
    })
}
