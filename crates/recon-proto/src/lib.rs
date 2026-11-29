#![forbid(unsafe_code)]

//! Modern real-time and schema-typed protocol clients for Recon:
//! - SSE & AI/LLM stream inspector ([`sse`]) with TTFT, tokens/sec, and Airlock PII scrubbing
//! - Interactive & scripted WebSocket client ([`ws_client`])
//! - GraphQL introspection & execution studio ([`graphql`])
//! - Pure-Rust zero-`protoc` native gRPC unary & server-streaming client ([`grpc`])

pub mod error;
pub mod graphql;
pub mod grpc;
pub mod sse;
pub mod transport;
pub mod ws_client;

pub use error::{ProtoError, Result};
pub use graphql::{
    GraphQlArgInfo, GraphQlFieldInfo, GraphQlRequest, GraphQlResponse, GraphQlSchemaSummary,
    GraphQlTypeInfo, execute_graphql, introspect_graphql, query_is_mutation,
};
pub use grpc::{
    GrpcCallRequest, GrpcCallResponse, GrpcMethodInfo, GrpcReflectionResult, GrpcSchemaSummary,
    GrpcStreamFrame, encode_grpc_frame, inspect_proto_files, invoke_grpc, reflect_grpc_endpoint,
};
pub use sse::{SseEvent, SseRequestConfig, SseStreamReport, sse_default_headers, stream_sse};
pub use ws_client::{
    WsDirection, WsExchangeConfig, WsExchangeReport, WsFrame, WsSession, connect_ws_session,
    execute_ws_exchange,
};

pub(crate) async fn prepare_proto_request(
    workspace_root: Option<&std::path::Path>,
    req: &recon_core::RequestSpec,
    env: Option<&recon_core::EnvironmentSpec>,
    wire: Option<&recon_wire::WireClient>,
) -> Result<(recon_core::ResolvedRequest, Vec<recon_core::TaintSpan>)> {
    if let Some(root) = workspace_root {
        let owned_wire;
        let wire_ref = match wire {
            Some(w) => w,
            None => {
                owned_wire = recon_wire::WireClient::new(recon_wire::WireClientConfig::default());
                &owned_wire
            }
        };
        match Box::pin(recon_auth::prepare_request(root, req, env, wire_ref, None)).await {
            Ok(res) => Ok(res),
            Err(recon_auth::AuthError::Firewall(fw)) => Err(ProtoError::Firewall(fw)),
            Err(other) => Err(ProtoError::Auth(other)),
        }
    } else {
        Ok(recon_core::template::resolve_request(req, env, None)?)
    }
}
