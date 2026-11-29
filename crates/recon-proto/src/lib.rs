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
    GrpcCallRequest, GrpcCallResponse, GrpcMethodInfo, GrpcSchemaSummary, encode_grpc_frame,
    inspect_proto_files, invoke_grpc,
};
pub use sse::{SseEvent, SseRequestConfig, SseStreamReport, sse_default_headers, stream_sse};
pub use ws_client::{
    WsDirection, WsExchangeConfig, WsExchangeReport, WsFrame, WsSession, connect_ws_session,
    execute_ws_exchange,
};
