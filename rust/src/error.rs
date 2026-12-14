//! Unified error types and HTTP status mappings for `hyperion-core`.

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use qa_fuzzer::FuzzError;
use universal_decompiler::DecompileError;

/// Structured JSON error payload returned by all HTTP API endpoints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiErrorBody {
    /// Stable machine-readable `snake_case` error code.
    pub error: String,
    /// Human-readable error explanation.
    pub message: String,
}

/// Top-level error enum for `hyperion-core` library, vault, CLI, and HTTP API.
#[derive(Debug, Error)]
pub enum CoreError {
    /// Invalid request parameter or configuration value.
    #[error("invalid request: {0}")]
    InvalidRequest(String),

    /// Requested target or showcase sample does not exist.
    #[error("resource not found: {0}")]
    NotFound(String),

    /// Error raised by the `qa-fuzzer` engine.
    #[error("fuzzer error: {0}")]
    Fuzzer(#[from] FuzzError),

    /// Error raised by the `universal-decompiler` pipeline.
    #[error("decompiler error: {0}")]
    Decompiler(#[from] DecompileError),

    /// Cryptographic or audit vault error.
    #[error("vault error: {0}")]
    Vault(String),

    /// Serialization or JSON decoding error.
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),

    /// I/O or network bind failure.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    /// Background blocking task join failure.
    #[error("worker execution failed: {0}")]
    TaskJoin(String),

    /// Synchronization lock was poisoned.
    #[error("internal state lock poisoned")]
    LockPoisoned,
}

/// Convenience result alias for `hyperion-core`.
pub type CoreResult<T> = Result<T, CoreError>;

impl CoreError {
    /// Returns the HTTP status code and machine-readable error code for this error.
    #[must_use]
    pub fn http_status_and_code(&self) -> (StatusCode, &'static str) {
        match self {
            Self::InvalidRequest(_) | Self::Json(_) => (StatusCode::BAD_REQUEST, "invalid_request"),
            Self::NotFound(_) => (StatusCode::NOT_FOUND, "not_found"),
            Self::Fuzzer(FuzzError::UnknownTarget(_)) => (StatusCode::NOT_FOUND, "unknown_target"),
            Self::Fuzzer(_) => (StatusCode::BAD_REQUEST, "fuzzer_error"),
            Self::Decompiler(DecompileError::UnknownSample(_)) => {
                (StatusCode::NOT_FOUND, "unknown_sample")
            }
            Self::Decompiler(_) => (StatusCode::BAD_REQUEST, "decompiler_error"),
            Self::Vault(_) => (StatusCode::INTERNAL_SERVER_ERROR, "vault_error"),
            Self::Io(_) => (StatusCode::INTERNAL_SERVER_ERROR, "io_error"),
            Self::TaskJoin(_) => (StatusCode::INTERNAL_SERVER_ERROR, "task_join_error"),
            Self::LockPoisoned => (StatusCode::INTERNAL_SERVER_ERROR, "lock_poisoned"),
        }
    }
}

impl IntoResponse for CoreError {
    fn into_response(self) -> Response {
        let (status, code) = self.http_status_and_code();
        let body = ApiErrorBody {
            error: code.to_string(),
            message: self.to_string(),
        };
        (status, Json(body)).into_response()
    }
}
