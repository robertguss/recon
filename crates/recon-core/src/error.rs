use thiserror::Error;

/// Typed error returned by `recon-core` operations.
#[derive(Debug, Error)]
pub enum CoreError {
    /// Failed to read or write a workspace, collection, or environment file.
    #[error("I/O error at `{path}`: {source}")]
    Io {
        /// Path involved in the failing filesystem operation.
        path: String,
        /// Underlying OS I/O error.
        #[source]
        source: std::io::Error,
    },

    /// Invalid `.recon.toml`, environment TOML, or `.http` request syntax.
    #[error("parse error in `{context}`: {message}")]
    Parse {
        /// File path or format name.
        context: String,
        /// Human-readable diagnostic.
        message: String,
    },

    /// Invalid URL after template resolution.
    #[error("invalid URL `{url}`: {source}")]
    InvalidUrl {
        /// Raw URL string before parsing failed.
        url: String,
        /// Underlying URL parser error.
        #[source]
        source: url::ParseError,
    },

    /// Invalid JSONPath expression.
    #[error("invalid JSONPath `{expr}`: {message}")]
    InvalidJsonPath {
        /// Original JSONPath string.
        expr: String,
        /// Specific syntax problem.
        message: String,
    },

    /// External collection import failure.
    #[error("failed to import {format} payload: {message}")]
    Import {
        /// Format being imported (`curl`, `postman`, `insomnia`, `bruno`, `openapi`, `har`).
        format: String,
        /// Explanation of what failed.
        message: String,
    },

    /// Serialization failure.
    #[error("serialization error: {0}")]
    Serialize(String),
}

/// Crate result alias.
pub type Result<T> = std::result::Result<T, CoreError>;
