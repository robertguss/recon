use crate::error::{ProtoError, Result};
use crate::transport::header_map_to_entries;
use bytes::{BufMut, Bytes, BytesMut};
use flate2::read::GzDecoder;
use http::{HeaderName, HeaderValue, Method, Request, Version};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http2;
use hyper_util::rt::{TokioExecutor, TokioIo};
use prost::Message as _;
use prost_reflect::{DescriptorPool, DynamicMessage, MethodDescriptor};
use recon_airlock::{
    ComplianceReceipt, MaskConfig, MaskEngine, inspect_outbound, scrub_response_for_ai,
    scrub_text_secrets,
};
use recon_core::{
    AuthConfig, BodySpec, EnvironmentSpec, HeaderEntry, HttpMethod, KeyValue, RequestSpec,
};
use recon_wire::tls::{build_tls_config, connect_tls};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;
use std::io::Read;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use url::Url;

/// Metadata for a single RPC method parsed cleanly from `.proto` files via `protox`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrpcMethodInfo {
    /// Fully qualified gRPC service name (e.g. `student.v1.StudentService`).
    pub service: String,
    /// RPC method identifier (e.g. `GetStudent`).
    pub method: String,
    /// Canonical HTTP/2 wire path (`/<service>/<method>`).
    pub full_path: String,
    /// Input protobuf message full name.
    pub input_type: String,
    /// Output protobuf message full name.
    pub output_type: String,
    /// True if client streaming RPC.
    pub client_streaming: bool,
    /// True if server streaming RPC.
    pub server_streaming: bool,
}

/// Service & RPC method catalog returned by [`inspect_proto_files`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrpcSchemaSummary {
    /// Discovered gRPC service names.
    pub services: Vec<String>,
    /// Discovered unary and streaming methods across services.
    pub methods: Vec<GrpcMethodInfo>,
}

/// Input specification for invoking a unary or server-streaming gRPC method natively without `protoc`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GrpcCallRequest {
    /// Target endpoint base URL (`http://127.0.0.1:50051` or `https://grpc.example.com`).
    pub endpoint: String,
    /// `.proto` source file paths compiled purely in Rust via `protox`.
    pub proto_files: Vec<PathBuf>,
    /// Optional import root directories (parent dirs of `proto_files` are included automatically).
    #[serde(default)]
    pub include_dirs: Vec<PathBuf>,
    /// gRPC service name (`pkg.Service` or bare `Service` when unambiguous).
    pub service: String,
    /// RPC method name.
    pub method: String,
    /// JSON request payload automatically encoded into protobuf wire bytes via `prost-reflect`.
    #[serde(default)]
    pub request_json: Value,
    /// Custom HTTP/2 metadata headers (`{{template}}` vars supported).
    #[serde(default)]
    pub metadata: Vec<KeyValue>,
    /// Optional auth configuration.
    #[serde(default)]
    pub auth: AuthConfig,
    /// Request timeout in milliseconds.
    #[serde(default = "default_grpc_timeout_ms")]
    pub timeout_ms: u64,
    /// Scrub decoded protobuf response JSON messages & trailers via `maskkeel` PII Airlock.
    #[serde(default)]
    pub airlock: bool,
}

fn default_grpc_timeout_ms() -> u64 {
    15_000
}

/// Decoded native gRPC response containing status/trailers, unary/streamed JSON messages, and Airlock receipt.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GrpcCallResponse {
    /// Secret-scrubbed target endpoint URL.
    pub endpoint: String,
    /// Invoked HTTP/2 wire path (`/<service>/<method>`).
    pub full_path: String,
    /// Numeric `grpc-status` code (`0` = `OK`).
    pub grpc_status: i32,
    /// Human-readable status code name (`OK`, `NOT_FOUND`, `INVALID_ARGUMENT`, ...).
    pub grpc_status_name: String,
    /// Optional percent-decoded `grpc-message` error text.
    pub grpc_message: Option<String>,
    /// Total RPC duration in milliseconds.
    pub total_ms: f64,
    /// Decoded JSON response messages (`1` item for unary; `N` items for server-streaming).
    pub messages: Vec<Value>,
    /// HTTP/2 response headers.
    pub response_headers: Vec<HeaderEntry>,
    /// HTTP/2 response trailers.
    pub response_trailers: Vec<HeaderEntry>,
    /// True if Airlock PII scrubbing was applied.
    pub airlocked: bool,
    /// Verifiable Airlock receipt.
    pub compliance_receipt: ComplianceReceipt,
}

/// Compiles `proto_files` purely in Rust (`protox`, zero external `protoc` required) and lists
/// every gRPC service and method.
pub fn inspect_proto_files(
    proto_files: &[PathBuf],
    include_dirs: &[PathBuf],
) -> Result<GrpcSchemaSummary> {
    let pool = compile_descriptor_pool(proto_files, include_dirs)?;
    let mut services = Vec::new();
    let mut methods = Vec::new();

    for svc in pool.services() {
        let svc_name = svc.full_name().to_string();
        services.push(svc_name.clone());
        for m in svc.methods() {
            methods.push(GrpcMethodInfo {
                service: svc_name.clone(),
                method: m.name().to_string(),
                full_path: format!("/{}/{}", svc.full_name(), m.name()),
                input_type: m.input().full_name().to_string(),
                output_type: m.output().full_name().to_string(),
                client_streaming: m.is_client_streaming(),
                server_streaming: m.is_server_streaming(),
            });
        }
    }

    Ok(GrpcSchemaSummary { services, methods })
}

/// Invokes a unary or server-streaming gRPC endpoint natively over HTTP/2 (`h2` or `h2c`)
/// behind Recon's Outbound Secret Firewall and optional `maskkeel` PII Airlock.
pub async fn invoke_grpc(
    workspace_root: Option<&std::path::Path>,
    call: &GrpcCallRequest,
    env: Option<&EnvironmentSpec>,
    mask_engine: &MaskEngine,
    mask_config: &MaskConfig,
) -> Result<GrpcCallResponse> {
    let t0 = Instant::now();
    let pool = compile_descriptor_pool(&call.proto_files, &call.include_dirs)?;
    let method_desc = find_method_descriptor(&pool, &call.service, &call.method)?;
    let full_path = format!(
        "/{}/{}",
        method_desc.parent_service().full_name(),
        method_desc.name()
    );

    let json_input = if call.request_json.is_null() {
        "{}".to_string()
    } else {
        serde_json::to_string(&call.request_json)
            .map_err(|e| ProtoError::Serialization(e.to_string()))?
    };

    let mut de = serde_json::Deserializer::from_str(&json_input);
    let dyn_req = DynamicMessage::deserialize(method_desc.input(), &mut de).map_err(|e| {
        ProtoError::Grpc(format!(
            "failed encoding JSON into {}: {e}",
            method_desc.input().full_name()
        ))
    })?;
    let encoded_proto = dyn_req.encode_to_vec();
    let framed_body = encode_grpc_frame(&encoded_proto);

    let mut headers = call.metadata.clone();
    headers.retain(|h| !h.key.eq_ignore_ascii_case("content-type"));
    headers.push(KeyValue::new("content-type", "application/grpc"));
    headers.push(KeyValue::new("te", "trailers"));

    let target_url = format!("{}{}", call.endpoint.trim_end_matches('/'), full_path);
    let req_spec = RequestSpec {
        id: "grpc".to_string(),
        name: format!("gRPC {full_path}"),
        method: HttpMethod::Post,
        url: target_url,
        headers,
        auth: call.auth.clone(),
        body: BodySpec::None,
        timeout_ms: call.timeout_ms.max(500),
        follow_redirects: false,
        ..RequestSpec::default()
    };

    let (resolved, taints) =
        crate::prepare_proto_request(workspace_root, &req_spec, env, None).await?;
    let cleared = inspect_outbound(resolved, taints.clone())?;
    let (mut wire_req, _, _) = cleared.into_parts();
    wire_req.body = framed_body;

    let timeout_ms = call.timeout_ms.max(500);
    let raw_grpc = tokio::time::timeout(Duration::from_millis(timeout_ms), send_h2_grpc(&wire_req))
        .await
        .map_err(|_| ProtoError::Timeout(timeout_ms))??;

    let decoded_msgs = decode_grpc_frames(method_desc.output(), &raw_grpc.body_bytes)?;
    let mut raw_values = Vec::with_capacity(decoded_msgs.len());
    for msg in decoded_msgs {
        let val = serde_json::to_value(&msg).map_err(|e| {
            ProtoError::Serialization(format!("failed serializing protobuf to JSON: {e}"))
        })?;
        raw_values.push(val);
    }

    let combined_json = serde_json::to_string(&raw_values).unwrap_or_else(|_| "[]".to_string());
    let combined_airlock = scrub_response_for_ai(
        &raw_grpc.headers,
        &combined_json,
        mask_engine,
        mask_config,
        &taints,
        method_desc.output().name(),
        None,
    );

    let final_messages = if call.airlock {
        serde_json::from_str::<Vec<Value>>(&combined_airlock.body).unwrap_or(raw_values)
    } else {
        raw_values
    };

    let (grpc_status, grpc_message) = parse_grpc_status(&raw_grpc.headers, &raw_grpc.trailers);

    let safe_endpoint = scrub_text_secrets(&call.endpoint, &taints).0;

    Ok(GrpcCallResponse {
        endpoint: safe_endpoint,
        full_path,
        grpc_status,
        grpc_status_name: grpc_status_label(grpc_status).to_string(),
        grpc_message,
        total_ms: t0.elapsed().as_secs_f64() * 1_000.0,
        messages: final_messages,
        response_headers: if call.airlock {
            combined_airlock.headers
        } else {
            raw_grpc.headers
        },
        response_trailers: raw_grpc.trailers,
        airlocked: call.airlock,
        compliance_receipt: combined_airlock.receipt,
    })
}

struct RawH2GrpcResponse {
    headers: Vec<HeaderEntry>,
    trailers: Vec<HeaderEntry>,
    body_bytes: Vec<u8>,
}

async fn send_h2_grpc(req: &recon_core::ResolvedRequest) -> Result<RawH2GrpcResponse> {
    let url = Url::parse(&req.url).map_err(|e| ProtoError::InvalidUrl {
        url: req.url.clone(),
        message: e.to_string(),
    })?;
    let scheme = url.scheme();
    if scheme != "http" && scheme != "https" {
        return Err(ProtoError::InvalidUrl {
            url: req.url.clone(),
            message: format!("unsupported gRPC endpoint scheme `{scheme}`"),
        });
    }
    let host = url.host_str().ok_or_else(|| ProtoError::InvalidUrl {
        url: req.url.clone(),
        message: "gRPC endpoint URL missing host".to_string(),
    })?;
    let port = url
        .port_or_known_default()
        .ok_or_else(|| ProtoError::InvalidUrl {
            url: req.url.clone(),
            message: "gRPC endpoint URL unknown port".to_string(),
        })?;

    let addr_str = format!("{host}:{port}");
    let target_addr: SocketAddr = tokio::net::lookup_host(&addr_str)
        .await
        .map_err(|e| ProtoError::Transport(format!("DNS lookup `{host}` failed: {e}")))?
        .next()
        .ok_or_else(|| {
            ProtoError::Transport(format!("DNS returned zero addresses for `{host}`"))
        })?;

    let tcp = TcpStream::connect(target_addr)
        .await
        .map_err(|e| ProtoError::Transport(format!("TCP connect `{target_addr}` failed: {e}")))?;
    let _ = tcp.set_nodelay(true);

    let mut builder = Request::builder()
        .method(Method::POST)
        .uri(&req.url)
        .version(Version::HTTP_2);

    for h in &req.headers {
        let lower = h.name.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "host" | "connection" | "keep-alive" | "transfer-encoding"
        ) {
            continue;
        }
        let name = HeaderName::from_bytes(h.name.as_bytes())
            .map_err(|e| ProtoError::Grpc(format!("invalid metadata key `{}`: {e}", h.name)))?;
        let val = HeaderValue::from_str(&h.value)
            .map_err(|e| ProtoError::Grpc(format!("invalid metadata value `{}`: {e}", h.name)))?;
        builder = builder.header(name, val);
    }

    let hyper_req = builder
        .body(Full::new(Bytes::from(req.body.clone())))
        .map_err(|e| ProtoError::Grpc(format!("failed constructing gRPC HTTP/2 request: {e}")))?;

    let resp = if scheme == "https" {
        let tls_cfg = build_tls_config(&[]);
        let (tls_stream, _) = connect_tls(tcp, host, Arc::clone(&tls_cfg))
            .await
            .map_err(|e| ProtoError::Transport(format!("TLS handshake `{host}` failed: {e}")))?;
        let (mut sender, conn) = http2::handshake(TokioExecutor::new(), TokioIo::new(tls_stream))
            .await
            .map_err(|e| ProtoError::Transport(format!("gRPC HTTP/2 TLS handshake failed: {e}")))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        sender
            .send_request(hyper_req)
            .await
            .map_err(|e| ProtoError::Transport(format!("gRPC HTTP/2 send failed: {e}")))?
    } else {
        let (mut sender, conn) = http2::handshake(TokioExecutor::new(), TokioIo::new(tcp))
            .await
            .map_err(|e| ProtoError::Transport(format!("gRPC h2c handshake failed: {e}")))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        sender
            .send_request(hyper_req)
            .await
            .map_err(|e| ProtoError::Transport(format!("gRPC h2c send failed: {e}")))?
    };

    let headers = header_map_to_entries(resp.headers());
    let mut trailers = Vec::new();
    let mut body_bytes = Vec::new();
    let mut incoming = resp.into_body();

    while let Some(frame_res) = incoming.frame().await {
        let frame = frame_res
            .map_err(|e| ProtoError::Transport(format!("failed reading gRPC HTTP/2 frame: {e}")))?;
        if let Some(data) = frame.data_ref() {
            body_bytes.extend_from_slice(data);
        } else if let Some(tr) = frame.trailers_ref() {
            trailers.extend(header_map_to_entries(tr));
        }
    }

    Ok(RawH2GrpcResponse {
        headers,
        trailers,
        body_bytes,
    })
}

fn compile_descriptor_pool(
    proto_files: &[PathBuf],
    include_dirs: &[PathBuf],
) -> Result<DescriptorPool> {
    if proto_files.is_empty() {
        return Err(ProtoError::ProtoCompile(
            "provide at least one `.proto` file path".to_string(),
        ));
    }

    let mut inc_set: BTreeSet<PathBuf> = BTreeSet::new();
    for dir in include_dirs {
        inc_set.insert(dir.clone());
    }
    for pf in proto_files {
        if !pf.is_file() {
            return Err(ProtoError::Io {
                path: pf.display().to_string(),
                source: std::io::Error::new(std::io::ErrorKind::NotFound, "proto file not found"),
            });
        }
        if let Some(parent) = pf.parent() {
            inc_set.insert(if parent.as_os_str().is_empty() {
                PathBuf::from(".")
            } else {
                parent.to_path_buf()
            });
        }
    }

    let includes: Vec<PathBuf> = inc_set.into_iter().collect();
    let fds = protox::compile(proto_files, &includes)
        .map_err(|e| ProtoError::ProtoCompile(e.to_string()))?;

    DescriptorPool::from_file_descriptor_set(fds)
        .map_err(|e| ProtoError::ProtoCompile(format!("descriptor pool error: {e}")))
}

fn find_method_descriptor(
    pool: &DescriptorPool,
    service_query: &str,
    method_name: &str,
) -> Result<MethodDescriptor> {
    let svc_clean = service_query.trim().trim_start_matches('/');
    let matched_svc = pool
        .get_service_by_name(svc_clean)
        .or_else(|| {
            pool.services().find(|s| {
                s.full_name().eq_ignore_ascii_case(svc_clean)
                    || s.name().eq_ignore_ascii_case(svc_clean)
            })
        })
        .ok_or_else(|| {
            ProtoError::Grpc(format!("gRPC service `{svc_clean}` not found in .proto"))
        })?;

    matched_svc
        .methods()
        .find(|m| m.name() == method_name || m.name().eq_ignore_ascii_case(method_name))
        .ok_or_else(|| {
            ProtoError::Grpc(format!(
                "gRPC method `{method_name}` not found on service `{}`",
                matched_svc.full_name()
            ))
        })
}

/// Encodes a protobuf byte slice into a 5-byte gRPC Length-Prefixed Message frame.
#[must_use]
pub fn encode_grpc_frame(payload: &[u8]) -> Vec<u8> {
    let mut out = BytesMut::with_capacity(5 + payload.len());
    out.put_u8(0);
    out.put_u32(payload.len() as u32);
    out.extend_from_slice(payload);
    out.to_vec()
}

fn decode_grpc_frames(
    output_desc: prost_reflect::MessageDescriptor,
    bytes: &[u8],
) -> Result<Vec<DynamicMessage>> {
    let mut messages = Vec::new();
    let mut cursor = 0usize;

    while cursor < bytes.len() {
        if cursor + 5 > bytes.len() {
            return Err(ProtoError::Grpc(
                "truncated 5-byte gRPC frame header in response body".to_string(),
            ));
        }
        let compressed = bytes[cursor];
        let len = u32::from_be_bytes([
            bytes[cursor + 1],
            bytes[cursor + 2],
            bytes[cursor + 3],
            bytes[cursor + 4],
        ]) as usize;
        cursor += 5;

        if cursor + len > bytes.len() {
            return Err(ProtoError::Grpc(format!(
                "truncated gRPC message body (expected {len} bytes, {} remaining)",
                bytes.len() - cursor
            )));
        }
        let slice = &bytes[cursor..cursor + len];
        cursor += len;

        let msg_bytes: Vec<u8> = match compressed {
            0 => slice.to_vec(),
            1 => {
                let mut dec = GzDecoder::new(slice);
                let mut uncomp = Vec::new();
                dec.read_to_end(&mut uncomp).map_err(|e| {
                    ProtoError::Grpc(format!("failed gunzipping compressed gRPC frame: {e}"))
                })?;
                uncomp
            }
            other => {
                return Err(ProtoError::Grpc(format!(
                    "unsupported gRPC compression flag {other}"
                )));
            }
        };

        let dyn_msg = DynamicMessage::decode(output_desc.clone(), msg_bytes.as_slice())
            .map_err(|e| ProtoError::Grpc(format!("protobuf decode failed: {e}")))?;
        messages.push(dyn_msg);
    }

    Ok(messages)
}

fn parse_grpc_status(headers: &[HeaderEntry], trailers: &[HeaderEntry]) -> (i32, Option<String>) {
    let status_val = trailers
        .iter()
        .rev()
        .find(|h| h.name.eq_ignore_ascii_case("grpc-status"))
        .or_else(|| {
            headers
                .iter()
                .rev()
                .find(|h| h.name.eq_ignore_ascii_case("grpc-status"))
        })
        .and_then(|h| h.value.trim().parse::<i32>().ok())
        .unwrap_or(0);

    let msg_val = trailers
        .iter()
        .rev()
        .find(|h| h.name.eq_ignore_ascii_case("grpc-message"))
        .or_else(|| {
            headers
                .iter()
                .rev()
                .find(|h| h.name.eq_ignore_ascii_case("grpc-message"))
        })
        .map(|h| percent_decode_simple(&h.value));

    (status_val, msg_val)
}

fn percent_decode_simple(raw: &str) -> String {
    url::form_urlencoded::parse(format!("m={raw}").as_bytes())
        .find(|(k, _)| k == "m")
        .map(|(_, v)| v.into_owned())
        .unwrap_or_else(|| raw.to_string())
}

fn grpc_status_label(code: i32) -> &'static str {
    match code {
        0 => "OK",
        1 => "CANCELLED",
        2 => "UNKNOWN",
        3 => "INVALID_ARGUMENT",
        4 => "DEADLINE_EXCEEDED",
        5 => "NOT_FOUND",
        6 => "ALREADY_EXISTS",
        7 => "PERMISSION_DENIED",
        8 => "RESOURCE_EXHAUSTED",
        9 => "FAILED_PRECONDITION",
        10 => "ABORTED",
        11 => "OUT_OF_RANGE",
        12 => "UNIMPLEMENTED",
        13 => "INTERNAL",
        14 => "UNAVAILABLE",
        15 => "DATA_LOSS",
        16 => "UNAUTHENTICATED",
        _ => "UNKNOWN_STATUS",
    }
}
