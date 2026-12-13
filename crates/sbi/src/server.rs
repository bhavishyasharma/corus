//! Serve an SBI API.

use std::convert::Infallible;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::FromRequestParts;
use axum::extract::connect_info::{ConnectInfo, Connected};
use axum::serve::IncomingStream;
use http::{StatusCode, Uri};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;

use crate::tls::{Identity, Tls};
use crate::{Cause, SbiError};

/// Serve `router` on `listener` until `shutdown` completes, then finish
/// in-flight requests and return.
///
/// With this process's TLS identity ([`crate::tls::install`]), connections
/// are mutually authenticated TLS ([`serve_with`]). Without, they may use
/// HTTP/2 with prior knowledge (h2c), which is what SBI peers send, or
/// HTTP/1.1 for tools like `curl` without `--http2-prior-knowledge`.
/// Unknown paths and methods get `ProblemDetails` responses. Connections
/// are TCP_NODELAY. Over TLS, a request to a service is refused unless the
/// client's certificate names one of its consumers' NF types
/// ([`crate::authz`]). Every NF also takes the NRF's NF status
/// notifications here ([`crate::nfstatus`]).
pub async fn serve<F>(listener: TcpListener, router: Router, shutdown: F) -> std::io::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    // The NRF's NF status notifications, for what the NF discovered.
    let router = router
        .merge(crate::nfstatus::router())
        .fallback(not_found)
        .method_not_allowed_fallback(method_not_allowed)
        .layer(axum::middleware::from_fn(crate::authz::authorize));
    let served = serve_as_is(listener, router, shutdown).await;
    crate::nfstatus::leave().await;
    served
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
/// Handlers learn the client's certificate from [`ClientIdentity`].
pub async fn serve_with<F>(listener: TcpListener, router: Router, tls: Option<Tls>, shutdown: F) -> std::io::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let service = router.into_make_service_with_connect_info::<Client>();
    match tls {
        Some(tls) => {
            let listener = TlsListener::start(listener, tls)?;
            axum::serve(listener, service).with_graceful_shutdown(shutdown).await
        }
        None => {
            axum::serve(PlainListener(listener), service)
                .with_graceful_shutdown(shutdown)
                .await
        }
    }
}

/// A connection's client: its address, whether it came over TLS, and what
/// its certificate, if it presented one, says of it.
#[derive(Debug, Clone)]
pub struct Client {
    pub addr: SocketAddr,
    pub tls: bool,
    pub identity: Option<Arc<Identity>>,
}

impl Connected<IncomingStream<'_, TlsListener>> for Client {
    fn connect_info(stream: IncomingStream<'_, TlsListener>) -> Self {
        stream.remote_addr().clone()
    }
}

impl Connected<IncomingStream<'_, PlainListener>> for Client {
    fn connect_info(stream: IncomingStream<'_, PlainListener>) -> Self {
        stream.remote_addr().clone()
    }
}

/// The client as its connection authenticated it, for a handler that
/// authorizes by it (TS 33.501 §13.3.0).
#[derive(Debug, Clone, Default)]
pub enum ClientIdentity {
    /// In cleartext, where NDS/IP or physical security authenticates
    /// (TS 33.501 §13.1), or a request that did not come through
    /// [`serve_with`].
    #[default]
    Cleartext,
    /// Over TLS without a client certificate (allowed only with
    /// [`crate::tls::TlsConfig::optional_client_certificate`]).
    Anonymous,
    /// Over TLS with this certificate.
    Certificate(Arc<Identity>),
}

impl ClientIdentity {
    /// The certificate's identity, if there is one.
    pub fn certificate(&self) -> Option<&Identity> {
        match self {
            ClientIdentity::Certificate(identity) => Some(identity),
            _ => None,
        }
    }
}

impl<S: Send + Sync> FromRequestParts<S> for ClientIdentity {
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut http::request::Parts, _: &S) -> Result<Self, Infallible> {
        Ok(match parts.extensions.get::<ConnectInfo<Client>>() {
            Some(ConnectInfo(Client {
                tls: true, identity, ..
            })) => match identity {
                Some(identity) => ClientIdentity::Certificate(identity.clone()),
                None => ClientIdentity::Anonymous,
            },
            _ => ClientIdentity::Cleartext,
        })
    }
}

/// TCP connections in cleartext, TCP_NODELAY.
struct PlainListener(TcpListener);

impl axum::serve::Listener for PlainListener {
    type Io = TcpStream;
    type Addr = Client;

    async fn accept(&mut self) -> (TcpStream, Client) {
        let (tcp, addr) = axum::serve::Listener::accept(&mut self.0).await;
        nodelay(&tcp);
        (
            tcp,
            Client {
                addr,
                tls: false,
                identity: None,
            },
        )
    }

    fn local_addr(&self) -> std::io::Result<Client> {
        Ok(Client {
            addr: self.0.local_addr()?,
            tls: false,
            identity: None,
        })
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
    accepted: mpsc::Receiver<(TlsStream<TcpStream>, Client)>,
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
                            let identity = stream
                                .get_ref()
                                .1
                                .peer_certificates()
                                .and_then(|chain| chain.first())
                                .map(|cert| Arc::new(Identity::of(cert)));
                            let client = Client {
                                addr: peer,
                                tls: true,
                                identity,
                            };
                            let _ = tx.send((stream, client)).await;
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
    type Addr = Client;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        match self.accepted.recv().await {
            Some(connection) => connection,
            // The accept task holds the sender until it is aborted.
            None => std::future::pending().await,
        }
    }

    fn local_addr(&self) -> std::io::Result<Client> {
        Ok(Client {
            addr: self.local,
            tls: true,
            identity: None,
        })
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
