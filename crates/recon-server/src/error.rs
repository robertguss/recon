use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use recon_airlock::SecretViolation;
use serde_json::json;
use thiserror::Error;

/// Typed errors returned by `recon-server`.
#[derive(Debug, Error)]
pub enum ServerError {
    /// Failed to bind TCP listener on localhost.
    #[error("failed to bind loopback listener on `{addr}`: {source}")]
    Bind {
        /// Address string.
        addr: String,
        /// Underlying OS socket error.
        #[source]
        source: std::io::Error,
    },

    /// Workspace loading or serialization error.
    #[error("workspace error: {0}")]
    Core(#[from] recon_core::CoreError),

    /// Flight Recorder database error.
    #[error("flight store error: {0}")]
    Flight(#[from] recon_flight::FlightError),

    /// Airlock / firewall failure.
    #[error("airlock error: {0}")]
    Airlock(#[from] recon_airlock::AirlockError),

    /// Wire transport error.
    #[error("wire error: {0}")]
    Wire(#[from] recon_wire::WireError),

    /// Invalid or inaccessible workspace directory.
    #[error("invalid workspace directory `{path}`: {message}")]
    InvalidWorkspace {
        /// Directory path.
        path: String,
        /// Explanation.
        message: String,
    },
}

/// API error envelope convertible into an Axum HTTP response.
pub enum ApiError {
    /// Outbound Secret Firewall intercepted the request before connecting.
    FirewallBlocked(Vec<SecretViolation>),
    /// Unauthorized cross-site mutation missing session token.
    Unauthorized,
    /// Invalid client payload or query.
    BadRequest(String),
    /// Entity not found.
    NotFound(String),
    /// Internal runtime error.
    Internal(String),
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        match self {
            Self::FirewallBlocked(violations) => (
                StatusCode::FORBIDDEN,
                Json(json!({
                    "code": "E_FIREWALL_BLOCKED",
                    "message": format!("Outbound Secret Leak Firewall blocked {} violation(s) before connecting.", violations.len()),
                    "violations": violations
                })),
            )
                .into_response(),
            Self::Unauthorized => (
                StatusCode::UNAUTHORIZED,
                Json(json!({
                    "code": "E_UNAUTHORIZED",
                    "message": "Missing or invalid X-Recon-Token header"
                })),
            )
                .into_response(),
            Self::BadRequest(msg) => (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "code": "E_BAD_REQUEST",
                    "message": msg
                })),
            )
                .into_response(),
            Self::NotFound(msg) => (
                StatusCode::NOT_FOUND,
                Json(json!({
                    "code": "E_NOT_FOUND",
                    "message": msg
                })),
            )
                .into_response(),
            Self::Internal(msg) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({
                    "code": "E_INTERNAL",
                    "message": msg
                })),
            )
                .into_response(),
        }
    }
}

/// Crate result alias.
pub type Result<T> = std::result::Result<T, ServerError>;
