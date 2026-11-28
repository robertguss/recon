use thiserror::Error;

/// Typed errors returned by `recon-flight`.
#[derive(Debug, Error)]
pub enum FlightError {
    /// SQLite database or migration failure.
    #[error("flight database error: {0}")]
    Sqlite(#[from] rusqlite::Error),

    /// Filesystem setup failure when creating `.recon/`.
    #[error("flight storage I/O error at `{path}`: {source}")]
    Io {
        /// Path involved.
        path: String,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },

    /// Worker thread closed or dropped unexpectedly.
    #[error("flight recorder worker unavailable: {0}")]
    Worker(String),

    /// JSON serialization/deserialization failure on stored telemetry.
    #[error("flight serialization error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Crate result alias.
pub type Result<T> = std::result::Result<T, FlightError>;
