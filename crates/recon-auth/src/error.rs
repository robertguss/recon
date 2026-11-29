use recon_airlock::AirlockError;
use recon_core::CoreError;
use recon_wire::WireError;
use thiserror::Error;

/// Unified error type for `recon-auth` cryptographic vaults, secret providers, request signers, and OAuth 2.0 flows.
#[derive(Debug, Error)]
pub enum AuthError {
    /// Core workspace/template error.
    #[error("core error: {0}")]
    Core(#[from] CoreError),

    /// Outbound Secret Leak Firewall blocked a secret-bearing call (e.g., OAuth token fetch).
    #[error("{0}")]
    Firewall(#[from] AirlockError),

    /// Underlying HTTP wire transport failure.
    #[error("wire transport error: {0}")]
    Wire(#[from] WireError),

    /// Filesystem or stdio I/O failure.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// JSON serialization/deserialization error.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    /// Encrypted Age vault error.
    #[error("vault error: {0}")]
    Vault(String),

    /// External or local secret provider error (`env://`, `file://`, `op://`, `keychain://`).
    #[error("secret provider `{provider}` failed: {message}")]
    SecretProvider {
        /// Provider scheme (`env`, `file`, `age`, `op`, `keychain`).
        provider: String,
        /// Human-readable diagnostic message (never includes secret bytes).
        message: String,
    },

    /// OAuth 2.0 / PKCE authorization or token lifecycle error.
    #[error("OAuth 2.0 error: {0}")]
    OAuth2(String),

    /// Request signing error (AWS SigV4 / HMAC).
    #[error("signing error: {0}")]
    Signing(String),
}

/// Convenience result alias for `recon-auth`.
pub type Result<T> = std::result::Result<T, AuthError>;
