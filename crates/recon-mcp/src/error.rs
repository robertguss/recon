use thiserror::Error;

/// Typed errors returned by `recon-mcp`.
#[derive(Debug, Error)]
pub enum McpError {
    /// I/O error reading/writing JSON-RPC stream.
    #[error("MCP transport I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Underlying workspace error.
    #[error("workspace error: {0}")]
    Core(#[from] recon_core::CoreError),

    /// Flight recorder persistence error.
    #[error("flight store error: {0}")]
    Flight(#[from] recon_flight::FlightError),

    /// Airlock / firewall error.
    #[error("airlock error: {0}")]
    Airlock(#[from] recon_airlock::AirlockError),

    /// Wire transport error.
    #[error("wire error: {0}")]
    Wire(#[from] recon_wire::WireError),
}

/// Crate result alias.
pub type Result<T> = std::result::Result<T, McpError>;
