//! Serve an SBI API.

use std::future::Future;

use axum::Router;
use axum::serve::ListenerExt;
use http::{StatusCode, Uri};
use tokio::net::TcpListener;

use crate::{Cause, SbiError};

/// Serve `router` on `listener` until `shutdown` completes, then finish
/// in-flight requests and return.
///
/// Connections may use HTTP/2 with prior knowledge (h2c), which is what SBI
/// peers send, or HTTP/1.1 for tools like `curl` without `--http2-prior-knowledge`.
/// Unknown paths and methods get `ProblemDetails` responses. Connections
/// are TCP_NODELAY.
pub async fn serve<F>(listener: TcpListener, router: Router, shutdown: F) -> std::io::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let router = router
        .fallback(not_found)
        .method_not_allowed_fallback(method_not_allowed);
    serve_as_is(listener, router, shutdown).await
}

/// [`serve`], with `router`'s own fallback: for a proxy (the SCP), which
/// takes every path.
pub async fn serve_as_is<F>(listener: TcpListener, router: Router, shutdown: F) -> std::io::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    // Without TCP_NODELAY, small HTTP/2 frames wait on Nagle's algorithm
    // and the peer's delayed ACK: some 40 ms a request.
    let listener = listener.tap_io(|tcp| {
        if let Err(e) = tcp.set_nodelay(true) {
            tracing::warn!(error = %e, "setting TCP_NODELAY failed");
        }
    });
    axum::serve(listener, router).with_graceful_shutdown(shutdown).await
}

async fn not_found(uri: Uri) -> SbiError {
    SbiError::new(
        Cause::ResourceUriStructureNotFound,
        format!("no resource at {}", uri.path()),
    )
}

async fn method_not_allowed(uri: Uri) -> SbiError {
    SbiError::without_cause(
        StatusCode::METHOD_NOT_ALLOWED,
        format!("method not allowed on {}", uri.path()),
    )
}
