use axum::Router;
use axum::extract::ws::{Message as AxumWsMsg, WebSocketUpgrade};
use axum::http::{HeaderMap, HeaderValue};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use bytes::Bytes;
use http::{Response as HttpResponse, StatusCode};
use hyper::body::{Body as HttpBodyTrait, Frame, Incoming};
use hyper::server::conn::http2;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use recon_airlock::{MaskConfig, MaskEngine, MaskStrategy};
use recon_core::{
    AuthConfig, EnvValue, EnvironmentSpec, HmacAlgorithm, HmacEncoding, HttpMethod, KeyValue,
    RequestSpec,
};
use recon_proto::{
    GraphQlRequest, GrpcCallRequest, ProtoError, SseRequestConfig, WsExchangeConfig,
    encode_grpc_frame, execute_graphql, execute_ws_exchange, inspect_proto_files,
    introspect_graphql, invoke_grpc, reflect_grpc_endpoint, stream_sse,
};
use recon_wire::{WireClient, WireClientConfig};
use serde_json::json;
use std::convert::Infallible;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::task::{Context, Poll};
use tempfile::TempDir;
use tokio::net::TcpListener;

struct FramedGrpcTestBody {
    data: Option<Bytes>,
    trailers: Option<HeaderMap>,
}

impl HttpBodyTrait for FramedGrpcTestBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<std::result::Result<Frame<Self::Data>, Self::Error>>> {
        if let Some(d) = self.data.take() {
            return Poll::Ready(Some(Ok(Frame::data(d))));
        }
        if let Some(tr) = self.trailers.take() {
            return Poll::Ready(Some(Ok(Frame::trailers(tr))));
        }
        Poll::Ready(None)
    }
}

async fn start_axum_test_server(app: Router) -> Result<SocketAddr, std::io::Error> {
    let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    Ok(addr)
}

#[tokio::test]
async fn sse_openai_and_anthropic_stream_ttft_and_airlock() {
    async fn sse_openai() -> impl IntoResponse {
        let chunks = concat!(
            "data: {\"id\":\"1\",\"choices\":[{\"delta\":{\"content\":\"Hello \"}}]}\n\n",
            "data: {\"id\":\"1\",\"choices\":[{\"delta\":{\"content\":\"elena@westminster.edu\"}}]}\n\n",
            "data: {\"id\":\"1\",\"choices\":[{\"delta\":{\"content\":\"!\"}}]}\n\n",
            "data: [DONE]\n\n"
        );
        (
            StatusCode::OK,
            [(http::header::CONTENT_TYPE, "text/event-stream")],
            chunks,
        )
    }

    async fn sse_anthropic() -> impl IntoResponse {
        let chunks = concat!(
            "event: message_start\ndata: {\"type\":\"message_start\"}\n\n",
            "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"Hi \"}}\n\n",
            "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"Claude\"}}\n\n",
            "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
        );
        (
            StatusCode::OK,
            [(http::header::CONTENT_TYPE, "text/event-stream")],
            chunks,
        )
    }

    let addr = start_axum_test_server(
        Router::new()
            .route("/openai", get(sse_openai))
            .route("/anthropic", get(sse_anthropic)),
    )
    .await
    .unwrap();

    let mut mask_cfg = MaskConfig::default();
    mask_cfg
        .columns
        .insert("email".to_string(), MaskStrategy::Email);
    let engine = MaskEngine::new("sse-salt", Some("example.edu"), 30);

    let oai_req = RequestSpec {
        id: "sse-1".to_string(),
        name: "OpenAI Stream".to_string(),
        method: HttpMethod::Get,
        url: format!("http://{addr}/openai"),
        ..RequestSpec::default()
    };
    let oai_rep = stream_sse(
        None,
        &oai_req,
        None,
        &SseRequestConfig {
            airlock: true,
            ..SseRequestConfig::default()
        },
        &engine,
        &mask_cfg,
    )
    .await
    .expect("OpenAI SSE succeeds");
    assert_eq!(oai_rep.provider_detected.as_deref(), Some("openai"));
    assert_eq!(oai_rep.tokens_count, 3);
    assert!(oai_rep.ttft_ms.is_some());
    assert!(oai_rep.completed);
    assert!(!oai_rep.assembled_text.contains("elena@westminster.edu"));
    assert!(oai_rep.compliance_receipt.verified_zero_leak);

    let ant_req = RequestSpec {
        id: "sse-2".to_string(),
        name: "Anthropic Stream".to_string(),
        method: HttpMethod::Get,
        url: format!("http://{addr}/anthropic"),
        ..RequestSpec::default()
    };
    let ant_rep = stream_sse(
        None,
        &ant_req,
        None,
        &SseRequestConfig {
            airlock: true,
            ..SseRequestConfig::default()
        },
        &engine,
        &mask_cfg,
    )
    .await
    .expect("Anthropic SSE succeeds");
    assert_eq!(ant_rep.provider_detected.as_deref(), Some("anthropic"));
    assert_eq!(ant_rep.assembled_text, "Hi Claude");
}

#[tokio::test]
async fn websocket_exchange_echo_airlock_and_firewall() {
    async fn ws_handler(ws: WebSocketUpgrade) -> impl IntoResponse {
        ws.on_upgrade(|mut socket| async move {
            while let Some(Ok(msg)) = socket.recv().await {
                if let AxumWsMsg::Text(txt) = msg {
                    let reply =
                        json!({ "echo": txt.as_str(), "email": "real.ws@corp.com" }).to_string();
                    let _ = socket.send(AxumWsMsg::Text(reply.into())).await;
                }
            }
        })
    }

    let addr = start_axum_test_server(Router::new().route("/ws", get(ws_handler)))
        .await
        .unwrap();
    let mut mask_cfg = MaskConfig::default();
    mask_cfg
        .columns
        .insert("email".to_string(), MaskStrategy::Email);
    let engine = MaskEngine::new("ws-salt", Some("example.edu"), 30);

    let req = RequestSpec {
        id: "ws-echo".to_string(),
        name: "WS Echo".to_string(),
        method: HttpMethod::Get,
        url: format!("ws://{addr}/ws"),
        ..RequestSpec::default()
    };

    let rep = execute_ws_exchange(
        None,
        &req,
        None,
        &WsExchangeConfig {
            messages: vec!["hello".to_string()],
            max_receive: 1,
            timeout_ms: 3_000,
            airlock: true,
        },
        &engine,
        &mask_cfg,
    )
    .await
    .expect("ws exchange succeeds");

    assert_eq!(rep.frames.len(), 2);
    assert!(!rep.frames[1].payload.contains("real.ws@corp.com"));
    assert!(rep.compliance_receipt.verified_zero_leak);

    // Host-scoped secret must be rejected BEFORE connecting over WS!
    let mut env = EnvironmentSpec {
        name: "local".to_string(),
        ..EnvironmentSpec::default()
    };
    env.variables.insert(
        "PROD_WS_KEY".to_string(),
        EnvValue::secret(
            "sk_ws_secret",
            "PROD_WS_KEY",
            vec!["wss.prod.example".to_string()],
        ),
    );
    let fw_req = RequestSpec {
        id: "ws-fw".to_string(),
        name: "WS Leak".to_string(),
        method: HttpMethod::Get,
        url: format!("ws://{addr}/ws"),
        headers: vec![KeyValue::new("Authorization", "Bearer {{PROD_WS_KEY}}")],
        ..RequestSpec::default()
    };
    let err = execute_ws_exchange(
        None,
        &fw_req,
        Some(&env),
        &WsExchangeConfig::default(),
        &engine,
        &mask_cfg,
    )
    .await;
    assert!(matches!(err, Err(ProtoError::Firewall(_))));
}

#[tokio::test]
async fn graphql_introspection_and_query_with_partial_errors() {
    async fn gql_handler(axum::Json(body): axum::Json<serde_json::Value>) -> impl IntoResponse {
        let query = body["query"].as_str().unwrap_or("");
        if query.contains("__schema") {
            axum::Json(json!({
                "data": {
                    "__schema": {
                        "queryType": { "name": "Query" },
                        "mutationType": { "name": "Mutation" },
                        "subscriptionType": null,
                        "types": [
                            {
                                "kind": "OBJECT",
                                "name": "Query",
                                "fields": [
                                    {
                                        "name": "student",
                                        "description": "Lookup one student",
                                        "args": [{ "name": "id", "type": { "kind": "NON_NULL", "ofType": { "kind": "SCALAR", "name": "ID" } } }],
                                        "type": { "kind": "OBJECT", "name": "Student" }
                                    }
                                ]
                            },
                            {
                                "kind": "OBJECT",
                                "name": "Mutation",
                                "fields": [
                                    {
                                        "name": "enrollStudent",
                                        "args": [],
                                        "type": { "kind": "SCALAR", "name": "Boolean" }
                                    }
                                ]
                            },
                            {
                                "kind": "OBJECT",
                                "name": "Student",
                                "fields": [{ "name": "id" }, { "name": "email" }]
                            }
                        ]
                    }
                }
            }))
        } else {
            axum::Json(json!({
                "data": { "student": { "id": "001", "email": "real.gql@westminster.edu" } },
                "errors": [{ "message": "gpa field restricted", "path": ["student", "gpa"] }]
            }))
        }
    }

    let addr = start_axum_test_server(Router::new().route("/graphql", post(gql_handler)))
        .await
        .unwrap();
    let url = format!("http://{addr}/graphql");
    let wire = WireClient::new(WireClientConfig::default());

    let schema = introspect_graphql(None, &url, &[], &Default::default(), None, &wire)
        .await
        .expect("introspect succeeds");
    assert_eq!(schema.queries.len(), 1);
    assert_eq!(schema.queries[0].name, "student");
    assert_eq!(schema.mutations.len(), 1);

    let mut mask_cfg = MaskConfig::default();
    mask_cfg
        .columns
        .insert("email".to_string(), MaskStrategy::Email);
    let engine = MaskEngine::new("gql-salt", Some("example.edu"), 30);

    let res = execute_graphql(
        None,
        &GraphQlRequest {
            url,
            query: "query { student(id: \"001\") { id email } }".to_string(),
            variables: None,
            operation_name: None,
            headers: Vec::new(),
            auth: Default::default(),
            timeout_ms: 5_000,
            airlock: true,
        },
        None,
        &wire,
        &engine,
        &mask_cfg,
    )
    .await
    .expect("execute_graphql succeeds");

    assert!(res.has_errors);
    assert_eq!(res.errors.len(), 1);
    assert!(!res.data.to_string().contains("real.gql@westminster.edu"));
    assert!(res.compliance_receipt.verified_zero_leak);
}

#[tokio::test]
async fn grpc_unary_and_server_streaming_zero_protoc() {
    let dir = TempDir::new().unwrap();
    let proto_path = dir.path().join("echo.proto");
    std::fs::write(
        &proto_path,
        r#"syntax = "proto3";
package test.v1;

message EchoRequest {
  string message = 1;
}

message EchoReply {
  string message = 1;
  string email = 2;
}

service EchoService {
  rpc Echo (EchoRequest) returns (EchoReply);
  rpc StreamEcho (EchoRequest) returns (stream EchoReply);
}
"#,
    )
    .unwrap();

    let summary =
        inspect_proto_files(std::slice::from_ref(&proto_path), &[]).expect("inspect proto");
    assert_eq!(summary.services, vec!["test.v1.EchoService"]);
    assert_eq!(summary.methods.len(), 2);

    // Build real protobuf response bytes dynamically with prost_reflect for our in-process H2 gRPC server!
    let fds = protox::compile(
        std::slice::from_ref(&proto_path),
        &[dir.path().to_path_buf()],
    )
    .unwrap();
    let pool = prost_reflect::DescriptorPool::from_file_descriptor_set(fds).unwrap();
    let reply_desc = pool.get_message_by_name("test.v1.EchoReply").unwrap();

    let make_reply_bytes = |msg: &str, email: &str| -> Vec<u8> {
        let mut dm = prost_reflect::DynamicMessage::new(reply_desc.clone());
        dm.set_field_by_name("message", prost_reflect::Value::String(msg.to_string()));
        dm.set_field_by_name("email", prost_reflect::Value::String(email.to_string()));
        prost::Message::encode_to_vec(&dm)
    };

    let r1 = make_reply_bytes("unary-ok", "unary.real@westminster.edu");
    let r2 = make_reply_bytes("stream-1", "s1.real@westminster.edu");
    let r3 = make_reply_bytes("stream-2", "s2.real@westminster.edu");

    let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .unwrap();
    let grpc_addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let r1_c = r1.clone();
            let r2_c = r2.clone();
            let r3_c = r3.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: http::Request<Incoming>| {
                    let path = req.uri().path().to_string();
                    let bytes = if path.ends_with("/StreamEcho") {
                        let mut combined = encode_grpc_frame(&r2_c);
                        combined.extend_from_slice(&encode_grpc_frame(&r3_c));
                        Bytes::from(combined)
                    } else {
                        Bytes::from(encode_grpc_frame(&r1_c))
                    };
                    async move {
                        let mut trailers = HeaderMap::new();
                        trailers.insert("grpc-status", HeaderValue::from_static("0"));
                        trailers.insert("grpc-message", HeaderValue::from_static("OK"));
                        let body = FramedGrpcTestBody {
                            data: Some(bytes),
                            trailers: Some(trailers),
                        };
                        Ok::<_, Infallible>(
                            HttpResponse::builder()
                                .status(200)
                                .header("content-type", "application/grpc")
                                .body(body)
                                .unwrap(),
                        )
                    }
                });
                let _ = http2::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(tcp), svc)
                    .await;
            });
        }
    });

    let mut mask_cfg = MaskConfig::default();
    mask_cfg
        .columns
        .insert("email".to_string(), MaskStrategy::Email);
    let engine = MaskEngine::new("grpc-salt", Some("example.edu"), 30);

    // 1. Unary gRPC + Zero-PII Airlock
    let unary = invoke_grpc(
        None,
        &GrpcCallRequest {
            endpoint: format!("http://{grpc_addr}"),
            proto_files: vec![proto_path.clone()],
            include_dirs: Vec::new(),
            service: "test.v1.EchoService".to_string(),
            method: "Echo".to_string(),
            request_json: json!({ "message": "ping" }),
            metadata: Vec::new(),
            auth: Default::default(),
            timeout_ms: 5_000,
            airlock: true,
            ..GrpcCallRequest::default()
        },
        None,
        &engine,
        &mask_cfg,
    )
    .await
    .expect("unary gRPC succeeds");

    assert_eq!(unary.grpc_status, 0);
    assert_eq!(unary.messages.len(), 1);
    assert!(
        !unary.messages[0]
            .to_string()
            .contains("unary.real@westminster.edu")
    );
    assert!(unary.compliance_receipt.verified_zero_leak);

    // 2. Server-streaming gRPC + Zero-PII Airlock
    let stream_resp = invoke_grpc(
        None,
        &GrpcCallRequest {
            endpoint: format!("http://{grpc_addr}"),
            proto_files: vec![proto_path],
            include_dirs: Vec::new(),
            service: "EchoService".to_string(),
            method: "StreamEcho".to_string(),
            request_json: json!({ "message": "stream" }),
            metadata: Vec::new(),
            auth: Default::default(),
            timeout_ms: 5_000,
            airlock: true,
            ..GrpcCallRequest::default()
        },
        None,
        &engine,
        &mask_cfg,
    )
    .await
    .expect("server-streaming gRPC succeeds");

    assert_eq!(stream_resp.grpc_status, 0);
    assert_eq!(stream_resp.messages.len(), 2);
    let all_json = serde_json::to_string(&stream_resp.messages).unwrap();
    assert!(!all_json.contains("s1.real@westminster.edu"));
    assert!(!all_json.contains("s2.real@westminster.edu"));
}

#[tokio::test]
async fn graphql_and_sse_use_age_vault_and_hmac_auth() {
    async fn echo_headers_gql(hdrs: HeaderMap) -> impl IntoResponse {
        let auth = hdrs
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let sig = hdrs
            .get("x-gql-sig")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        axum::Json(json!({
            "data": { "auth": auth, "signed": !sig.is_empty() }
        }))
    }

    async fn echo_headers_sse(hdrs: HeaderMap) -> impl IntoResponse {
        let auth = hdrs
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let body = format!(
            "data: {{\"choices\":[{{\"delta\":{{\"content\":\"{}\"}}}}]}}\n\ndata: [DONE]\n\n",
            if auth == "Bearer vault_gql_secret_123" {
                "auth-ok"
            } else {
                "auth-missing"
            }
        );
        (
            StatusCode::OK,
            [(
                axum::http::header::CONTENT_TYPE,
                HeaderValue::from_static("text/event-stream"),
            )],
            body,
        )
    }

    let addr = start_axum_test_server(
        Router::new()
            .route("/graphql", post(echo_headers_gql))
            .route("/sse", get(echo_headers_sse)),
    )
    .await
    .unwrap();

    let dir = TempDir::new().unwrap();
    recon_auth::init_vault(dir.path(), &[]).unwrap();
    recon_auth::vault_set_secret(
        dir.path(),
        "GQL_TOKEN",
        "vault_gql_secret_123",
        vec!["127.0.0.1".to_string()],
        false,
        None,
    )
    .unwrap();

    let mut env = EnvironmentSpec {
        name: "local".to_string(),
        ..EnvironmentSpec::default()
    };
    env.variables.insert(
        "API_TOKEN".to_string(),
        EnvValue::Plain("age://GQL_TOKEN".to_string()),
    );

    let wire = WireClient::new(WireClientConfig::default());
    let engine = MaskEngine::new("proto-auth", None, 30);
    let mask_cfg = MaskConfig::default();

    // GraphQL with HMAC auth + age:// secret header
    let gql_res = execute_graphql(
        Some(dir.path()),
        &GraphQlRequest {
            url: format!("http://{addr}/graphql"),
            query: "{ ping }".to_string(),
            variables: None,
            operation_name: None,
            headers: vec![KeyValue::new("Authorization", "Bearer {{API_TOKEN}}")],
            auth: AuthConfig::Hmac {
                secret: "age://GQL_TOKEN".to_string(),
                algorithm: HmacAlgorithm::Sha256,
                header_name: "X-Gql-Sig".to_string(),
                timestamp_header: None,
                payload_template: "{method}:{path}".to_string(),
                encoding: HmacEncoding::Hex,
            },
            timeout_ms: 5_000,
            airlock: true,
        },
        Some(&env),
        &wire,
        &engine,
        &mask_cfg,
    )
    .await
    .expect("GraphQL with age:// and HMAC succeeds");
    assert_eq!(gql_res.data["signed"], true);

    // SSE with age:// secret injected cleanly and firewall-cleared for 127.0.0.1
    let sse_req = RequestSpec {
        id: "sse-age".to_string(),
        name: "SSE Age".to_string(),
        method: HttpMethod::Get,
        url: format!("http://{addr}/sse"),
        headers: vec![KeyValue::new("Authorization", "Bearer {{API_TOKEN}}")],
        ..RequestSpec::default()
    };
    let sse_res = stream_sse(
        Some(dir.path()),
        &sse_req,
        Some(&env),
        &SseRequestConfig {
            airlock: true,
            ..SseRequestConfig::default()
        },
        &engine,
        &mask_cfg,
    )
    .await
    .expect("SSE with age:// succeeds");
    assert_eq!(sse_res.assembled_text, "auth-ok");
}

#[tokio::test]
async fn grpc_server_reflection_discovers_and_invokes_without_proto_files() {
    use prost::Message as _;

    #[derive(Clone, PartialEq, prost::Message)]
    struct ReflReq {
        #[prost(string, tag = "1")]
        host: String,
        #[prost(string, optional, tag = "3")]
        file_by_filename: Option<String>,
        #[prost(string, optional, tag = "4")]
        file_containing_symbol: Option<String>,
        #[prost(string, optional, tag = "7")]
        list_services: Option<String>,
    }
    #[derive(Clone, PartialEq, prost::Message)]
    struct FileDescResp {
        #[prost(bytes = "vec", repeated, tag = "1")]
        file_descriptor_proto: Vec<Vec<u8>>,
    }
    #[derive(Clone, PartialEq, prost::Message)]
    struct SvcItem {
        #[prost(string, tag = "1")]
        name: String,
    }
    #[derive(Clone, PartialEq, prost::Message)]
    struct ListSvcResp {
        #[prost(message, repeated, tag = "1")]
        service: Vec<SvcItem>,
    }
    #[derive(Clone, PartialEq, prost::Message)]
    struct ReflResp {
        #[prost(string, tag = "1")]
        valid_host: String,
        #[prost(message, optional, tag = "4")]
        file_descriptor_response: Option<FileDescResp>,
        #[prost(message, optional, tag = "6")]
        list_services_response: Option<ListSvcResp>,
    }

    let dir = TempDir::new().unwrap();
    let proto_path = dir.path().join("refl.proto");
    std::fs::write(
        &proto_path,
        r#"syntax = "proto3";
package reflect.v1;

message PingReq { string text = 1; }
message PingReply { string text = 1; }

service PingService {
  rpc StreamPing (PingReq) returns (stream PingReply);
}
"#,
    )
    .unwrap();

    let fds = protox::compile(
        std::slice::from_ref(&proto_path),
        &[dir.path().to_path_buf()],
    )
    .unwrap();
    let pool = prost_reflect::DescriptorPool::from_file_descriptor_set(fds.clone()).unwrap();
    let reply_desc = pool.get_message_by_name("reflect.v1.PingReply").unwrap();
    let fdp_bytes = fds.file[0].encode_to_vec();

    let make_reply = |t: &str| {
        let mut dm = prost_reflect::DynamicMessage::new(reply_desc.clone());
        dm.set_field_by_name("text", prost_reflect::Value::String(t.to_string()));
        dm.encode_to_vec()
    };
    let s1 = make_reply("frame-a");
    let s2 = make_reply("frame-b");

    let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .unwrap();
    let grpc_addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let fdp_c = fdp_bytes.clone();
            let s1_c = s1.clone();
            let s2_c = s2.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: http::Request<Incoming>| {
                    let path = req.uri().path().to_string();
                    let fdp_c2 = fdp_c.clone();
                    let s1_c2 = s1_c.clone();
                    let s2_c2 = s2_c.clone();
                    async move {
                        let body_bytes = http_body_util::BodyExt::collect(req.into_body())
                            .await
                            .unwrap()
                            .to_bytes();

                        let mut trailers = HeaderMap::new();
                        trailers.insert("grpc-status", HeaderValue::from_static("0"));
                        trailers.insert("grpc-message", HeaderValue::from_static("OK"));

                        if path == "/grpc.reflection.v1.ServerReflection/ServerReflectionInfo" {
                            // Unimplemented on v1 -> test automatic fallback to v1alpha!
                            trailers.insert("grpc-status", HeaderValue::from_static("12"));
                            trailers
                                .insert("grpc-message", HeaderValue::from_static("use v1alpha"));
                            let body = FramedGrpcTestBody {
                                data: Some(Bytes::new()),
                                trailers: Some(trailers),
                            };
                            return Ok::<_, Infallible>(
                                HttpResponse::builder()
                                    .status(200)
                                    .header("content-type", "application/grpc")
                                    .body(body)
                                    .unwrap(),
                            );
                        }

                        if path == "/grpc.reflection.v1alpha.ServerReflection/ServerReflectionInfo"
                        {
                            let msg_slice = &body_bytes[5..];
                            let decoded = ReflReq::decode(msg_slice).unwrap();
                            let reply_msg = if decoded.list_services.is_some() {
                                ReflResp {
                                    valid_host: "127.0.0.1".to_string(),
                                    file_descriptor_response: None,
                                    list_services_response: Some(ListSvcResp {
                                        service: vec![SvcItem {
                                            name: "reflect.v1.PingService".to_string(),
                                        }],
                                    }),
                                }
                            } else {
                                ReflResp {
                                    valid_host: "127.0.0.1".to_string(),
                                    file_descriptor_response: Some(FileDescResp {
                                        file_descriptor_proto: vec![fdp_c2],
                                    }),
                                    list_services_response: None,
                                }
                            };
                            let framed = encode_grpc_frame(&reply_msg.encode_to_vec());
                            let body = FramedGrpcTestBody {
                                data: Some(Bytes::from(framed)),
                                trailers: Some(trailers),
                            };
                            return Ok::<_, Infallible>(
                                HttpResponse::builder()
                                    .status(200)
                                    .header("content-type", "application/grpc")
                                    .body(body)
                                    .unwrap(),
                            );
                        }

                        let mut combined = encode_grpc_frame(&s1_c2);
                        combined.extend_from_slice(&encode_grpc_frame(&s2_c2));
                        let body = FramedGrpcTestBody {
                            data: Some(Bytes::from(combined)),
                            trailers: Some(trailers),
                        };
                        Ok::<_, Infallible>(
                            HttpResponse::builder()
                                .status(200)
                                .header("content-type", "application/grpc")
                                .body(body)
                                .unwrap(),
                        )
                    }
                });
                let _ = http2::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(tcp), svc)
                    .await;
            });
        }
    });

    let endpoint = format!("http://{grpc_addr}");
    let refl = reflect_grpc_endpoint(None, &endpoint, &[], &Default::default(), None, 5_000)
        .await
        .expect("reflection succeeds with v1alpha fallback");
    assert_eq!(refl.protocol_version, "v1alpha");
    assert_eq!(refl.schema.services, vec!["reflect.v1.PingService"]);
    assert_eq!(refl.schema.methods[0].method, "StreamPing");

    let mask_cfg = MaskConfig::default();
    let engine = MaskEngine::new("refl-salt", Some("example.edu"), 30);
    let call_resp = invoke_grpc(
        None,
        &GrpcCallRequest {
            endpoint,
            service: "reflect.v1.PingService".to_string(),
            method: "StreamPing".to_string(),
            request_json: json!({ "text": "hi" }),
            use_reflection: true,
            ..GrpcCallRequest::default()
        },
        None,
        &engine,
        &mask_cfg,
    )
    .await
    .expect("invoke via reflection succeeds");

    assert_eq!(call_resp.grpc_status, 0);
    assert_eq!(call_resp.messages.len(), 2);
    assert_eq!(call_resp.stream_frames.len(), 2);
    assert_eq!(call_resp.stream_frames[0].index, 0);
    assert_eq!(call_resp.stream_frames[0].payload["text"], "frame-a");
    assert_eq!(call_resp.stream_frames[1].payload["text"], "frame-b");
}
