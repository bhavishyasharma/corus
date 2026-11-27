//! Call other NFs' SBI APIs.

use std::time::Duration;

use corus_sbi_models::ProblemDetails;
use http::{HeaderMap, Method, StatusCode, header};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::{APPLICATION_JSON, APPLICATION_PROBLEM_JSON, SbiError};

/// Default time to wait for a response.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);

/// An HTTP/2 client for SBI requests. Cheap to clone; clones share connections.
#[derive(Debug, Clone)]
pub struct SbiClient {
    http: reqwest::Client,
}

/// A successful response: status, headers, and the decoded body if there was one.
#[derive(Debug)]
pub struct SbiResponse<T> {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Option<T>,
}

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    /// The request did not complete: connection, timeout or protocol failure.
    #[error("SBI request failed: {0}")]
    Transport(#[from] reqwest::Error),
    /// The peer answered with an error status.
    #[error("SBI peer returned {0}")]
    Problem(SbiError),
    /// The peer answered with a success status and a body that does not parse.
    #[error("SBI response body from {status} does not parse: {source}")]
    InvalidBody { status: StatusCode, source: SbiError },
}

impl SbiClient {
    pub fn new() -> Result<Self, ClientError> {
        Self::with_timeout(DEFAULT_TIMEOUT)
    }

    pub fn with_timeout(timeout: Duration) -> Result<Self, ClientError> {
        let http = reqwest::Client::builder()
            .http2_prior_knowledge()
            .timeout(timeout)
            .build()?;
        Ok(SbiClient { http })
    }

    pub async fn get<T: DeserializeOwned>(&self, url: &str) -> Result<SbiResponse<T>, ClientError> {
        self.send::<(), T>(Method::GET, url, None).await
    }

    pub async fn delete<T: DeserializeOwned>(&self, url: &str) -> Result<SbiResponse<T>, ClientError> {
        self.send::<(), T>(Method::DELETE, url, None).await
    }

    pub async fn put<B: Serialize, T: DeserializeOwned>(
        &self,
        url: &str,
        body: &B,
    ) -> Result<SbiResponse<T>, ClientError> {
        self.send(Method::PUT, url, Some((APPLICATION_JSON, body))).await
    }

    pub async fn post<B: Serialize, T: DeserializeOwned>(
        &self,
        url: &str,
        body: &B,
    ) -> Result<SbiResponse<T>, ClientError> {
        self.send(Method::POST, url, Some((APPLICATION_JSON, body))).await
    }

    /// PATCH with a JSON Patch (RFC 6902) document.
    pub async fn patch<B: Serialize, T: DeserializeOwned>(
        &self,
        url: &str,
        patch: &B,
    ) -> Result<SbiResponse<T>, ClientError> {
        self.send(Method::PATCH, url, Some((crate::APPLICATION_JSON_PATCH, patch)))
            .await
    }

    /// Send a request with an optional JSON body of the given media type.
    pub async fn send<B: Serialize, T: DeserializeOwned>(
        &self,
        method: Method,
        url: &str,
        body: Option<(&str, &B)>,
    ) -> Result<SbiResponse<T>, ClientError> {
        let mut request = self.http.request(method, url);
        if let Some((content_type, body)) = body {
            let bytes = serde_json::to_vec(body).expect("SBI request bodies serialize");
            request = request.header(header::CONTENT_TYPE, content_type).body(bytes);
        }
        let response = request.send().await?;
        let status = response.status();
        let headers = response.headers().clone();
        let content_type = headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let bytes = response.bytes().await?;

        if !status.is_success() {
            let problem = if content_type.starts_with(APPLICATION_PROBLEM_JSON) {
                serde_json::from_slice(&bytes).unwrap_or_default()
            } else {
                ProblemDetails {
                    status: Some(i64::from(status.as_u16())),
                    ..Default::default()
                }
            };
            return Err(ClientError::Problem(SbiError {
                status,
                problem: Box::new(problem),
            }));
        }

        let body = if bytes.is_empty() {
            None
        } else {
            Some(crate::json::parse(&bytes).map_err(|source| ClientError::InvalidBody { status, source })?)
        };
        Ok(SbiResponse { status, headers, body })
    }
}
