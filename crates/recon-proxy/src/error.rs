use thiserror::Error;

/// Errors raised by Freeze-to-Mock, Capture Proxy, Shadow Mirror, or Watch Mode.
#[derive(Debug, Error)]
pub enum ProxyError {
    /// Failed to bind a localhost TCP socket.
    #[error("failed to bind proxy listener `{addr}`: {source}")]
    Bind {
        /// Requested bind address.
        addr: String,
        /// Underlying socket I/O error.
        #[source]
        source: std::io::Error,
    },

    /// Upstream HTTP forwarding or clearance failure.
    #[error("upstream request error: {0}")]
    Upstream(String),

    /// Filesystem watcher setup or event error.
    #[error("file watcher error: {0}")]
    Watcher(String),

    /// Flight Recorder persistence failure.
    #[error("flight store error: {0}")]
    Flight(#[from] recon_flight::FlightError),

    /// Codebase route scan error.
    #[error("scan error: {0}")]
    Scan(#[from] recon_scan::ScanError),

    /// Core workspace/HTTP parsing error.
    #[error("core error: {0}")]
    Core(#[from] recon_core::CoreError),

    /// File or disk I/O error.
    #[error("io error at `{path}`: {source}")]
    Io {
        /// Path involved.
        path: String,
        /// Underlying OS error.
        #[source]
        source: std::io::Error,
    },

    /// Mock pack or payload serialization error.
    #[error("serialization error: {0}")]
    Serialization(String),

    /// Invalid configuration input (e.g. malformed upstream URL or chaos rate).
    #[error("invalid proxy configuration: {0}")]
    InvalidConfig(String),
}

/// Convenience result alias for `recon-proxy`.
pub type Result<T> = std::result::Result<T, ProxyError>;
