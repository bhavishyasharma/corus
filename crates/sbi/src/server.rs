//! Serve an SBI API.

use std::future::Future;
use std::net::SocketAddr;
use std::time::Duration;

use axum::Router;
use axum::serve::ListenerExt;
use http::{StatusCode, Uri};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;

use crate::tls::Tls;
use crate::{Cause, SbiError};

/// Serve `router` on `listener` until `shutdown` completes, then finish
/// in-flight requests and return.
///
/// With this process's TLS identity ([`crate::tls::install`]), connections
/// are mutually authenticated TLS ([`serve_with`]). Without, they may use
/// HTTP/2 with prior knowledge (h2c), which is what SBI peers send, or
/// HTTP/1.1 for tools like `curl` without `--http2-prior-knowledge`.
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
    serve_with(listener, router, crate::tls::installed().cloned(), shutdown).await
}

/// Serve `router` as it is on `listener`: over mutually authenticated TLS
/// with `tls`, which requires a client certificate from its trust anchors
/// and takes a renewed certificate for new connections; else in cleartext.
pub async fn serve_with<F>(listener: TcpListener, router: Router, tls: Option<Tls>, shutdown: F) -> std::io::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    match tls {
        Some(tls) => {
            let listener = TlsListener::start(listener, tls)?;
            axum::serve(listener, router).with_graceful_shutdown(shutdown).await
        }
        None => {
            let listener = listener.tap_io(|tcp| nodelay(tcp));
            axum::serve(listener, router).with_graceful_shutdown(shutdown).await
        }
    }
}

// Without TCP_NODELAY, small HTTP/2 frames wait on Nagle's algorithm and
// the peer's delayed ACK: some 40 ms a request.
fn nodelay(tcp: &TcpStream) {
    if let Err(e) = tcp.set_nodelay(true) {
        tracing::warn!(error = %e, "setting TCP_NODELAY failed");
    }
}

/// How long a client has to complete the TLS handshake.
const HANDSHAKE: Duration = Duration::from_secs(10);

/// TLS connections, handshaken apart from the accept loop so that a slow
/// client holds up nobody else.
struct TlsListener {
    local: SocketAddr,
    accepted: mpsc::Receiver<(TlsStream<TcpStream>, SocketAddr)>,
    task: tokio::task::JoinHandle<()>,
}

impl TlsListener {
    fn start(listener: TcpListener, tls: Tls) -> std::io::Result<Self> {
        let local = listener.local_addr()?;
        let (tx, accepted) = mpsc::channel(64);
        let task = tokio::spawn(async move {
            loop {
                let (tcp, peer) = match listener.accept().await {
                    Ok(c) => c,
                    Err(e) => {
                        tracing::warn!(error = %e, "accepting a connection failed");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                };
                nodelay(&tcp);
                let acceptor = TlsAcceptor::from(tls.server_config());
                let tx = tx.clone();
                tokio::spawn(async move {
                    match tokio::time::timeout(HANDSHAKE, acceptor.accept(tcp)).await {
                        Ok(Ok(stream)) => {
                            let _ = tx.send((stream, peer)).await;
                        }
                        Ok(Err(e)) => tracing::debug!(%peer, error = %e, "TLS handshake failed"),
                        Err(_) => tracing::debug!(%peer, "TLS handshake timed out"),
                    }
                });
            }
        });
        Ok(TlsListener { local, accepted, task })
    }
}

impl Drop for TlsListener {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl axum::serve::Listener for TlsListener {
    type Io = TlsStream<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        match self.accepted.recv().await {
            Some(connection) => connection,
            // The accept task holds the sender until it is aborted.
            None => std::future::pending().await,
        }
    }

    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        Ok(self.local)
    }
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
