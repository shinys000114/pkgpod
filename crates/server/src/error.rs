// SPDX-License-Identifier: AGPL-3.0-only
use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use pkgpod_model::{Error, Problem};
use pkgpod_storage::Error as ObjectError;
use std::sync::atomic::{AtomicU64, Ordering};

pub struct ApiError(pub StatusCode, pub &'static str, pub String);
pub type ApiResult<T> = Result<T, ApiError>;
impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        static SEQUENCE: AtomicU64 = AtomicU64::new(1);
        let sequence = SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let id = format!("{now:x}-{sequence:x}");
        let problem = Problem::new(self.0.as_u16(), self.1, self.2, id.clone());
        let mut response = (
            self.0,
            [
                ("content-type", "application/problem+json"),
                ("x-request-id", id.as_str()),
            ],
            Json(problem),
        )
            .into_response();
        if self.0 == StatusCode::TOO_MANY_REQUESTS {
            let wait = 60 - (now / 1_000_000_000 % 60) as u64;
            response.headers_mut().insert("retry-after", wait.into());
        }
        response
    }
}
pub fn bad(message: impl Into<String>) -> ApiError {
    ApiError(StatusCode::BAD_REQUEST, "invalid_input", message.into())
}
pub fn internal(e: impl std::fmt::Display) -> ApiError {
    eprintln!("pkgpod: {e}");
    ApiError(
        StatusCode::INTERNAL_SERVER_ERROR,
        "internal",
        "Storage operation failed. See the server log.".into(),
    )
}
impl From<Error> for ApiError {
    fn from(e: Error) -> Self {
        let (status, code) = match &e {
            Error::Unauthenticated => (StatusCode::UNAUTHORIZED, "unauthenticated"),
            Error::RateLimited => (StatusCode::TOO_MANY_REQUESTS, "rate_limited"),
            Error::Forbidden => (StatusCode::FORBIDDEN, "forbidden"),
            Error::ApprovalRequired => (StatusCode::CONFLICT, "approval_required"),
            Error::Expired => (StatusCode::GONE, "plan_expired"),
            Error::Policy(_) => (StatusCode::CONFLICT, "policy_rejected"),
            Error::NotFound => (StatusCode::NOT_FOUND, "not_found"),
            Error::Invalid(_) => return bad(e.to_string()),
            Error::Conflict(_) => (StatusCode::CONFLICT, "version_conflict"),
            Error::Reused => (StatusCode::CONFLICT, "request_reused"),
            Error::Exists => (StatusCode::CONFLICT, "already_exists"),
            Error::CheckEvidence { .. } => {
                eprintln!("pkgpod: {e}");
                (StatusCode::INTERNAL_SERVER_ERROR, "invalid_check_evidence")
            }
            Error::CheckRead(_) => {
                eprintln!("pkgpod: {e}");
                return Self(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "check_read_failed",
                    "Stored check results could not be read. See the server log.".into(),
                );
            }
            Error::Internal(_) => return internal(e),
        };
        Self(status, code, e.to_string())
    }
}
impl From<ObjectError> for ApiError {
    fn from(e: ObjectError) -> Self {
        let (status, code) = match e {
            ObjectError::Input(err) => return crate::transfer::failure(err),
            ObjectError::TooLarge => (StatusCode::PAYLOAD_TOO_LARGE, "too_large"),
            ObjectError::Io(ref err) if err.kind() == std::io::ErrorKind::StorageFull => {
                return Self(
                    StatusCode::INSUFFICIENT_STORAGE,
                    "storage_full",
                    "Insufficient free space above the configured reserve".into(),
                );
            }
            ObjectError::Range => (StatusCode::RANGE_NOT_SATISFIABLE, "invalid_range"),
            ObjectError::InvalidDigest => return bad(e.to_string()),
            _ => return internal(e),
        };
        Self(status, code, e.to_string())
    }
}

impl From<std::io::Error> for ApiError {
    fn from(e: std::io::Error) -> Self {
        internal(e)
    }
}
