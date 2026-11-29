use crate::error::{ProtoError, Result};
use bytes::Bytes;
use http::header::HOST;
use http::{HeaderName, HeaderValue, Method, Request, Version};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::client::conn::{http1, http2};
use hyper_util::rt::{TokioExecutor, TokioIo};
use recon_core::{HeaderEntry, ResolvedRequest};
use recon_wire::tls::{build_tls_config, connect_tls};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpStream;
use url::Url;

/// Opened HTTP response stream supporting HTTP/1.1, HTTP/2 (ALPN), and HTTP/2 cleartext (h2c).
pub(crate) struct OpenedHttpStream {
    pub status: u16,
    pub headers: Vec<HeaderEntry>,
    pub body: Incoming,
}

/// Sends a resolved HTTP request and returns the unbuffered `hyper::body::Incoming` response
/// frame stream for incremental consumption (SSE frames or gRPC DATA + TRAILERS).
pub(crate) async fn open_http_stream(
    req: &ResolvedRequest,
    default_accept: Option<&str>,
    force_h2: bool,
    force_te_trailers: bool,
) -> Result<OpenedHttpStream> {
    let url = Url::parse(&req.url).map_err(|e| ProtoError::InvalidUrl {
        url: req.url.clone(),
        message: e.to_string(),
    })?;
    let scheme = url.scheme();
    if scheme != "http" && scheme != "https" {
        return Err(ProtoError::InvalidUrl {
            url: req.url.clone(),
            message: format!("unsupported scheme `{scheme}` (expected http or https)"),
        });
    }

    let host = url.host_str().ok_or_else(|| ProtoError::InvalidUrl {
        url: req.url.clone(),
        message: "URL has no host".to_string(),
    })?;
    let port = url
        .port_or_known_default()
        .ok_or_else(|| ProtoError::InvalidUrl {
            url: req.url.clone(),
            message: "URL has unknown default port".to_string(),
        })?;

    let addr_str = format!("{host}:{port}");
    let resolved_addrs: Vec<SocketAddr> = tokio::net::lookup_host(&addr_str)
        .await
        .map_err(|e| ProtoError::Transport(format!("DNS lookup `{host}` failed: {e}")))?
        .collect();
    if resolved_addrs.is_empty() {
        return Err(ProtoError::Transport(format!(
            "DNS returned zero addresses for `{host}`"
        )));
    }

    let tcp = connect_any_addr(&resolved_addrs).await?;
    let _ = tcp.set_nodelay(true);

    let path_and_query = match url.query() {
        Some(q) => format!("{}?{q}", url.path()),
        None => url.path().to_string(),
    };
    let host_header = match url.port() {
        Some(p) => format!("{host}:{p}"),
        None => host.to_string(),
    };

    if scheme == "https" {
        let tls_cfg = build_tls_config(&[]);
        let (tls_stream, tls_info) = connect_tls(tcp, host, Arc::clone(&tls_cfg))
            .await
            .map_err(|e| ProtoError::Transport(format!("TLS handshake `{host}` failed: {e}")))?;

        let use_h2 = force_h2 || tls_info.alpn == "h2";
        if use_h2 {
            let hyper_req = build_request(
                req,
                &req.url,
                &host_header,
                true,
                default_accept,
                force_te_trailers,
            )?;
            let (mut sender, conn) =
                http2::handshake(TokioExecutor::new(), TokioIo::new(tls_stream))
                    .await
                    .map_err(|e| ProtoError::Transport(format!("HTTP/2 handshake failed: {e}")))?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            let resp = sender
                .send_request(hyper_req)
                .await
                .map_err(|e| ProtoError::Transport(format!("HTTP/2 request failed: {e}")))?;
            return Ok(extract_opened(resp));
        }

        let hyper_req = build_request(
            req,
            &path_and_query,
            &host_header,
            false,
            default_accept,
            force_te_trailers,
        )?;
        let (mut sender, conn) = http1::handshake(TokioIo::new(tls_stream))
            .await
            .map_err(|e| ProtoError::Transport(format!("HTTP/1.1 handshake failed: {e}")))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let resp = sender
            .send_request(hyper_req)
            .await
            .map_err(|e| ProtoError::Transport(format!("HTTP/1.1 request failed: {e}")))?;
        return Ok(extract_opened(resp));
    }

    if force_h2 {
        let hyper_req = build_request(
            req,
            &req.url,
            &host_header,
            true,
            default_accept,
            force_te_trailers,
        )?;
        let (mut sender, conn) = http2::handshake(TokioExecutor::new(), TokioIo::new(tcp))
            .await
            .map_err(|e| ProtoError::Transport(format!("HTTP/2 h2c handshake failed: {e}")))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let resp = sender
            .send_request(hyper_req)
            .await
            .map_err(|e| ProtoError::Transport(format!("HTTP/2 request failed: {e}")))?;
        return Ok(extract_opened(resp));
    }

    let hyper_req = build_request(
        req,
        &path_and_query,
        &host_header,
        false,
        default_accept,
        force_te_trailers,
    )?;
    let (mut sender, conn) = http1::handshake(TokioIo::new(tcp))
        .await
        .map_err(|e| ProtoError::Transport(format!("HTTP/1.1 handshake failed: {e}")))?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let resp = sender
        .send_request(hyper_req)
        .await
        .map_err(|e| ProtoError::Transport(format!("HTTP/1.1 request failed: {e}")))?;
    Ok(extract_opened(resp))
}

fn build_request(
    req: &ResolvedRequest,
    uri: &str,
    host_header: &str,
    is_h2: bool,
    default_accept: Option<&str>,
    force_te_trailers: bool,
) -> Result<Request<Full<Bytes>>> {
    let method = Method::from_bytes(req.method.as_str().as_bytes())
        .map_err(|e| ProtoError::Transport(format!("invalid HTTP method: {e}")))?;

    let mut builder = Request::builder().method(method).uri(uri);
    if is_h2 {
        builder = builder.version(Version::HTTP_2);
    } else {
        builder = builder.header(HOST, host_header);
    }

    let mut has_accept = false;
    let mut has_ua = false;
    let mut has_te = false;

    for h in &req.headers {
        let lower = h.name.to_ascii_lowercase();
        if is_h2
            && matches!(
                lower.as_str(),
                "host" | "connection" | "keep-alive" | "transfer-encoding"
            )
        {
            continue;
        }
        if lower == "accept" {
            has_accept = true;
        }
        if lower == "user-agent" {
            has_ua = true;
        }
        if lower == "te" {
            has_te = true;
        }
        let name = HeaderName::from_bytes(h.name.as_bytes())
            .map_err(|e| ProtoError::Transport(format!("invalid header `{}`: {e}", h.name)))?;
        let val = HeaderValue::from_str(&h.value).map_err(|e| {
            ProtoError::Transport(format!("invalid header value `{}`: {e}", h.name))
        })?;
        builder = builder.header(name, val);
    }

    if let Some(accept) = default_accept
        && !has_accept
    {
        builder = builder.header("accept", accept);
    }
    if force_te_trailers && !has_te {
        builder = builder.header("te", "trailers");
    }
    if !has_ua {
        builder = builder.header("user-agent", "recon-proto/0.1");
    }

    builder
        .body(Full::new(Bytes::from(req.body.clone())))
        .map_err(|e| ProtoError::Transport(format!("failed constructing request: {e}")))
}

fn extract_opened(resp: http::Response<Incoming>) -> OpenedHttpStream {
    let status = resp.status().as_u16();
    let headers = header_map_to_entries(resp.headers());
    OpenedHttpStream {
        status,
        headers,
        body: resp.into_body(),
    }
}

pub(crate) fn header_map_to_entries(map: &http::HeaderMap) -> Vec<HeaderEntry> {
    map.iter()
        .filter_map(|(k, v)| {
            v.to_str().ok().map(|s| HeaderEntry {
                name: k.as_str().to_string(),
                value: s.to_string(),
            })
        })
        .collect()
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
        return Err(ProtoError::Transport(format!(
            "TCP connect `{addr}` failed: {err}"
        )));
    }
    Err(ProtoError::Transport(
        "DNS lookup returned zero addresses".to_string(),
    ))
}
