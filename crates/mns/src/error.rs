//! Error responses (TS 32.158 §6.6; `ErrorResponseDefault`, TS 28.623).

use axum::response::{IntoResponse, Response};
use http::{StatusCode, header};
use serde_json::{Value, json};

/// The media type of error bodies (TS 32.158 §6.6.3).
pub const ERROR_JSON: &str = "application/vnd.3gpp.error+json";

#[derive(Debug, Clone)]
pub struct MnsError {
    pub status: StatusCode,
    pub kind: &'static str,
    pub reason: Option<&'static str>,
    pub title: String,
    pub bad: Option<(&'static str, Vec<String>)>,
}

impl MnsError {
    fn new(status: StatusCode, kind: &'static str, title: impl Into<String>) -> Self {
        MnsError {
            status,
            kind,
            reason: None,
            title: title.into(),
            bad: None,
        }
    }

    pub fn with_reason(mut self, reason: &'static str) -> Self {
        self.reason = Some(reason);
        self
    }

    /// `badAttributes`, `badObjects` or `badQueryParams`.
    pub fn with_bad(mut self, field: &'static str, items: Vec<String>) -> Self {
        self.bad = Some((field, items));
        self
    }

    /// 400 `VALIDATION_ERROR`.
    pub fn validation(title: impl Into<String>) -> Self {
        MnsError::new(StatusCode::BAD_REQUEST, "VALIDATION_ERROR", title)
    }

    /// 404: the target resource does not exist.
    pub fn not_found(title: impl Into<String>) -> Self {
        MnsError::new(StatusCode::NOT_FOUND, "IE_NOT_FOUND", title)
    }

    /// 422 `REQUEST_OBJECT_TREE_MISMATCH`.
    pub fn tree_mismatch(title: impl Into<String>) -> Self {
        MnsError::new(StatusCode::UNPROCESSABLE_ENTITY, "REQUEST_OBJECT_TREE_MISMATCH", title)
    }

    /// 403 `MODIFICATION_NOT_ALLOWED`: understood, but this NF refuses it.
    pub fn not_allowed(title: impl Into<String>) -> Self {
        MnsError::new(StatusCode::FORBIDDEN, "MODIFICATION_NOT_ALLOWED", title)
    }

    /// 409 `DELETION_NOT_ALLOWED`.
    pub fn deletion_not_allowed(title: impl Into<String>) -> Self {
        MnsError::new(StatusCode::CONFLICT, "DELETION_NOT_ALLOWED", title)
    }

    /// 500 `SERVER_LIMITATION`.
    pub fn limitation(title: impl Into<String>) -> Self {
        MnsError::new(StatusCode::INTERNAL_SERVER_ERROR, "SERVER_LIMITATION", title)
    }

    /// 415, for a patch format this producer does not support.
    pub fn unsupported_media(title: impl Into<String>) -> Self {
        MnsError::new(StatusCode::UNSUPPORTED_MEDIA_TYPE, "VALIDATION_ERROR", title)
    }

    pub fn body(&self) -> Value {
        let mut body = json!({
            "status": self.status.as_u16().to_string(),
            "type": self.kind,
            "title": self.title,
        });
        if let Some(reason) = self.reason {
            body["reason"] = json!(reason);
        }
        if let Some((field, items)) = &self.bad {
            body[*field] = json!(items);
        }
        body
    }
}

impl IntoResponse for MnsError {
    fn into_response(self) -> Response {
        (
            self.status,
            [(header::CONTENT_TYPE, ERROR_JSON)],
            self.body().to_string(),
        )
            .into_response()
    }
}

impl std::fmt::Display for MnsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} {}: {}", self.status.as_u16(), self.kind, self.title)
    }
}

impl std::error::Error for MnsError {}
