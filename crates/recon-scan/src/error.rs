use thiserror::Error;

/// Typed errors returned by `recon-scan`.
#[derive(Debug, Error)]
pub enum ScanError {
    /// Filesystem I/O failure while reading repository files or writing `.http` sync updates.
    #[error("scan I/O error at `{path}`: {source}")]
    Io {
        /// File or directory path.
        path: String,
        /// Underlying OS error.
        #[source]
        source: std::io::Error,
    },

    /// Repository traversal error from `.gitignore`-aware walker.
    #[error("repository walk error: {0}")]
    Walk(String),

    /// Language parser initialization or syntax analysis error.
    #[error("parse error in `{context}`: {message}")]
    Parse {
        /// File or parser context.
        context: String,
        /// Failure reason.
        message: String,
    },

    /// Collection sync error.
    #[error("collection sync error: {0}")]
    Sync(String),
}

/// Crate result alias.
pub type Result<T> = std::result::Result<T, ScanError>;
