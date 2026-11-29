use thiserror::Error;

/// Typed errors returned by Recon's modern protocol clients (`SSE`, `WebSocket`, `GraphQL`, `gRPC`).
#[derive(Debug, Error)]
pub enum ProtoError {
    /// Invalid or non-HTTP/WebSocket target URL.
    #[error("invalid endpoint URL `{url}`: {message}")]
    InvalidUrl {
        /// Target URL input.
        url: String,
        /// Parse/validation failure detail.
        message: String,
    },

    /// Pre-wire Outbound Secret Leak Firewall rejected transmission.
    #[error(transparent)]
    Firewall(#[from] recon_airlock::AirlockError),

    /// Authentication, secret provider, or cryptographic signing error.
    #[error(transparent)]
    Auth(#[from] recon_auth::AuthError),

    /// Core template, auth, or JSONPath error.
    #[error(transparent)]
    Core(#[from] recon_core::CoreError),

    /// Underlying HTTP wire transport error.
    #[error(transparent)]
    Wire(#[from] recon_wire::WireError),

    /// Socket/TLS/HTTP2 transport error.
    #[error("transport error: {0}")]
    Transport(String),

    /// Server-Sent Events streaming or parse error.
    #[error("SSE stream error: {0}")]
    Sse(String),

    /// WebSocket handshake, framing, or channel error.
    #[error("WebSocket error: {0}")]
    WebSocket(String),

    /// GraphQL query or schema introspection failure.
    #[error("GraphQL error: {0}")]
    GraphQl(String),

    /// Failed compiling `.proto` definitions via `protox`.
    #[error("proto compilation error: {0}")]
    ProtoCompile(String),

    /// gRPC encoding, decoding, or protocol framing error.
    #[error("gRPC protocol error: {0}")]
    Grpc(String),

    /// JSON/Protobuf serialization error.
    #[error("serialization error: {0}")]
    Serialization(String),

    /// Agent policy denied protocol call.
    #[error("agent policy denied execution: {0}")]
    PolicyDenied(String),

    /// Operation exceeded configured timeout.
    #[error("protocol operation timed out after {0} ms")]
    Timeout(u64),

    /// Filesystem I/O error (reading `.proto` or `.graphql` files).
    #[error("io error at `{path}`: {source}")]
    Io {
        /// File path involved.
        path: String,
        /// Underlying OS error.
        #[source]
        source: std::io::Error,
    },
}

/// Convenience result alias for `recon-proto`.
pub type Result<T> = std::result::Result<T, ProtoError>;
