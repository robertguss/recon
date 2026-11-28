use thiserror::Error;

/// Typed errors returned by `recon-contracts`.
#[derive(Debug, Error)]
pub enum ContractError {
    /// Filesystem I/O failure.
    #[error("contract I/O error at `{path}`: {source}")]
    Io {
        /// Path that failed.
        path: String,
        /// Underlying OS error.
        #[source]
        source: std::io::Error,
    },

    /// YAML serialization or deserialization error.
    #[error("YAML error: {0}")]
    Yaml(#[from] serde_yaml_ng::Error),

    /// JSON serialization or deserialization error.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    /// Malformed or incomplete contract definition.
    #[error("invalid ODCS contract: {0}")]
    InvalidContract(String),

    /// Bug capsule export blocked because raw PII or secrets remained after scrubbing.
    #[error("zero-PII verification failed: {0}")]
    ZeroLeakViolation(String),

    /// Airlock / firewall failure.
    #[error("airlock error: {0}")]
    Airlock(#[from] recon_airlock::AirlockError),

    /// Live HTTP wire replay failure.
    #[error("wire replay error: {0}")]
    Wire(#[from] recon_wire::WireError),

    /// Scanner error.
    #[error("scanner error: {0}")]
    Scan(#[from] recon_scan::ScanError),

    /// URL parse error during capsule replay target rewrite.
    #[error("invalid replay base URL: {0}")]
    Url(#[from] url::ParseError),
}

/// Crate result alias.
pub type Result<T> = std::result::Result<T, ContractError>;
