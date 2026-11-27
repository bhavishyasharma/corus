//! Serve an SBI API.

use std::future::Future;

use axum::Router;
use axum::response::{IntoResponse, Response};
use http::{StatusCode, Uri};
use tokio::net::TcpListener;

use crate::{Cause, SbiError};

/// Serve `router` on `listener` until `shutdown` completes, then finish
/// in-flight requests and return.
///
/// Connections may use HTTP/2 with prior knowledge (h2c), which is what SBI
/// peers send, or HTTP/1.1 for tools like `curl` without `--http2-prior-knowledge`.
/// Unknown paths and methods get `ProblemDetails` responses.
pub async fn serve<F>(listener: TcpListener, router: Router, shutdown: F) -> std::io::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let router = router
        .fallback(not_found)
        .method_not_allowed_fallback(method_not_allowed);
    axum::serve(listener, router).with_graceful_shutdown(shutdown).await
}

async fn not_found(uri: Uri) -> SbiError {
    SbiError::new(
        Cause::ResourceUriStructureNotFound,
        format!("no resource at {}", uri.path()),
    )
}

async fn method_not_allowed(uri: Uri) -> Response {
    let mut err = SbiError::new(
        Cause::UnspecifiedMsgFailure,
        format!("method not allowed on {}", uri.path()),
    );
    // TS 29.500 defines no cause for 405, so send status and detail only.
    err.status = StatusCode::METHOD_NOT_ALLOWED;
    err.problem.status = Some(405);
    err.problem.cause = None;
    err.problem.title = StatusCode::METHOD_NOT_ALLOWED.canonical_reason().map(str::to_string);
    err.into_response()
}
