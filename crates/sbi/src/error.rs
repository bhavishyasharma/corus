use axum::response::{IntoResponse, Response};
use corus_sbi_models::{InvalidParam, ProblemDetails};
use http::{StatusCode, header};

use crate::APPLICATION_PROBLEM_JSON;

/// Protocol and application error causes from TS 29.500 Table 5.2.7.2-1,
/// with the HTTP status each one uses. API-specific causes go in
/// [`Cause::Other`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Cause {
    InvalidApi,
    InvalidMsgFormat,
    InvalidQueryParam,
    MandatoryQueryParamMissing,
    MandatoryIeIncorrect,
    MandatoryIeMissing,
    UnspecifiedMsgFailure,
    ResourceUriStructureNotFound,
    SystemFailure,
    NfCongestion,
    /// Any other cause string, with its HTTP status.
    Other(StatusCode, String),
}

impl Cause {
    pub fn as_str(&self) -> &str {
        match self {
            Cause::InvalidApi => "INVALID_API",
            Cause::InvalidMsgFormat => "INVALID_MSG_FORMAT",
            Cause::InvalidQueryParam => "INVALID_QUERY_PARAM",
            Cause::MandatoryQueryParamMissing => "MANDATORY_QUERY_PARAM_MISSING",
            Cause::MandatoryIeIncorrect => "MANDATORY_IE_INCORRECT",
            Cause::MandatoryIeMissing => "MANDATORY_IE_MISSING",
            Cause::UnspecifiedMsgFailure => "UNSPECIFIED_MSG_FAILURE",
            Cause::ResourceUriStructureNotFound => "RESOURCE_URI_STRUCTURE_NOT_FOUND",
            Cause::SystemFailure => "SYSTEM_FAILURE",
            Cause::NfCongestion => "NF_CONGESTION",
            Cause::Other(_, cause) => cause,
        }
    }

    pub fn status(&self) -> StatusCode {
        match self {
            Cause::InvalidApi | Cause::ResourceUriStructureNotFound => StatusCode::NOT_FOUND,
            Cause::InvalidMsgFormat
            | Cause::InvalidQueryParam
            | Cause::MandatoryQueryParamMissing
            | Cause::MandatoryIeIncorrect
            | Cause::MandatoryIeMissing
            | Cause::UnspecifiedMsgFailure => StatusCode::BAD_REQUEST,
            Cause::SystemFailure => StatusCode::INTERNAL_SERVER_ERROR,
            Cause::NfCongestion => StatusCode::SERVICE_UNAVAILABLE,
            Cause::Other(status, _) => *status,
        }
    }
}

/// An SBI error response: an HTTP status and a `ProblemDetails` body.
#[derive(Debug, Clone, thiserror::Error)]
#[error("{status}: {}", problem.cause.as_deref().unwrap_or("no cause"))]
pub struct SbiError {
    pub status: StatusCode,
    /// Boxed: `ProblemDetails` is large, and errors travel in `Result`s.
    pub problem: Box<ProblemDetails>,
}

impl SbiError {
    /// An error with a cause and a human-readable detail.
    pub fn new(cause: Cause, detail: impl Into<String>) -> Self {
        let status = cause.status();
        let problem = ProblemDetails {
            status: Some(i64::from(status.as_u16())),
            cause: Some(cause.as_str().to_string()),
            detail: Some(detail.into()),
            title: status.canonical_reason().map(str::to_string),
            ..Default::default()
        };
        SbiError {
            status,
            problem: Box::new(problem),
        }
    }

    /// An error with no cause, for statuses that TS 29.500 gives no
    /// application error for (such as 404 for a resource that does not
    /// exist, or 405).
    pub fn without_cause(status: StatusCode, detail: impl Into<String>) -> Self {
        let problem = ProblemDetails {
            status: Some(i64::from(status.as_u16())),
            detail: Some(detail.into()),
            title: status.canonical_reason().map(str::to_string),
            ..Default::default()
        };
        SbiError {
            status,
            problem: Box::new(problem),
        }
    }

    /// Add an invalid parameter (a JSON pointer to the IE, and why).
    pub fn with_invalid_param(mut self, param: impl Into<String>, reason: impl Into<String>) -> Self {
        self.problem.invalid_params.push(InvalidParam {
            param: param.into(),
            reason: Some(reason.into()),
        });
        self
    }

    pub fn cause(&self) -> Option<&str> {
        self.problem.cause.as_deref()
    }
}

impl IntoResponse for SbiError {
    fn into_response(self) -> Response {
        match serde_json::to_vec(&self.problem) {
            Ok(body) => (self.status, [(header::CONTENT_TYPE, APPLICATION_PROBLEM_JSON)], body).into_response(),
            Err(_) => self.status.into_response(),
        }
    }
}
