use thiserror::Error;

/// Typed errors produced during HTTP wire execution.
#[derive(Debug, Error)]
pub enum WireError {
    /// Invalid target URL.
    #[error("invalid URL `{url}`: {message}")]
    InvalidUrl {
        /// Original URL string.
        url: String,
        /// Reason.
        message: String,
    },

    /// DNS lookup failed or returned zero addresses.
    #[error("DNS resolution failed for `{host}`: {message}")]
    Dns {
        /// Target host.
        host: String,
        /// System or lookup diagnostic.
        message: String,
    },

    /// TCP connect failed.
    #[error("TCP connection failed to `{addr}`: {message}")]
    Tcp {
        /// Target socket address or host:port.
        addr: String,
        /// Diagnostic.
        message: String,
    },

    /// TLS handshake or certificate verification error.
    #[error("TLS handshake failed with `{host}`: {message}")]
    Tls {
        /// SNI hostname.
        host: String,
        /// Diagnostic.
        message: String,
    },

    /// HTTP framing or protocol error.
    #[error("HTTP protocol error: {0}")]
    Http(String),

    /// Response exceeded timeout budget.
    #[error("request timed out after {0}ms")]
    Timeout(u64),

    /// Decompression error for `Content-Encoding`.
    #[error("failed to decode `{encoding}` response body: {message}")]
    Decode {
        /// Header encoding string (`gzip`, `br`, `deflate`).
        encoding: String,
        /// Underlying decoder message.
        message: String,
    },

    /// Exceeded maximum redirect hop budget.
    #[error("exceeded maximum redirects ({0})")]
    TooManyRedirects(usize),
}

/// Crate result alias.
pub type Result<T> = std::result::Result<T, WireError>;
