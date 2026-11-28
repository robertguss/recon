use thiserror::Error;

/// Typed errors emitted by `recon-airlock`.
#[derive(Debug, Error)]
pub enum AirlockError {
    /// Failed to read or parse `mask.toml`.
    #[error("mask config error at `{path}`: {message}")]
    Config {
        /// Config path.
        path: String,
        /// Explanation.
        message: String,
    },

    /// Outbound request tried to leak a scoped secret.
    #[error("outbound secret firewall blocked {count} violation(s)")]
    FirewallBlocked {
        /// Total violations flagged.
        count: usize,
        /// Structured violation list.
        violations: Vec<crate::firewall::SecretViolation>,
    },

    /// Internal URL parse failure during host inspection.
    #[error("invalid URL in firewall check `{url}`: {message}")]
    InvalidUrl {
        /// Target URL.
        url: String,
        /// Parse diagnostic.
        message: String,
    },
}

/// Crate result alias.
pub type Result<T> = std::result::Result<T, AirlockError>;
