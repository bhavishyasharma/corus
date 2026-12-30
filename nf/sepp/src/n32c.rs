//! A connection of N32-c's, as its client: HTTP/2 over mutual TLS, closed
//! when the procedure is done (TS 29.573 §4.3.2.4).
//!
//! Its own, not an [`SbiClient`](corus_sbi::client::SbiClient)'s, because
//! PRINS's keys come from the TLS connection that the parameters were
//! exchanged on (TS 33.501 §13.2.4.4.1), which reqwest does not show.

use std::sync::Arc;
use std::time::Duration;

use corus_sbi::client::{CONNECT_TIMEOUT, DEFAULT_TIMEOUT};
use corus_sbi::server::Exported;
use http::{Request, header};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Bytes;
use hyper::client::conn::http2::{SendRequest, handshake};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::pki_types::ServerName;
use serde_json::Value;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::handshake::describe;
use crate::prins::EXPORTER;
use crate::{PeerState, Sepp};

/// The largest answer taken.
const LARGEST: usize = 4 * 1024 * 1024;

/// Why a procedure failed, with the peer's cause if it refused.
#[derive(Debug)]
pub(crate) struct Failure {
    pub why: String,
    pub cause: Option<String>,
}

impl From<String> for Failure {
    fn from(why: String) -> Self {
        Failure { why, cause: None }
    }
}

impl From<&str> for Failure {
    fn from(why: &str) -> Self {
        why.to_string().into()
    }
}

async fn within<T>(limit: Duration, what: &str, work: impl Future<Output = Result<T, Failure>>) -> Result<T, Failure> {
    tokio::time::timeout(limit, work)
        .await
        .unwrap_or_else(|_| Err(format!("{what} timed out").into()))
}

#[derive(Debug)]
pub(crate) struct Connection {
    http: SendRequest<Full<Bytes>>,
    root: String,
    /// N32-f's master key, if over TLS 1.3.
    pub key: Option<Exported>,
}

impl Connection {
    pub async fn open(sepp: &Sepp, peer: &PeerState) -> Result<Self, Failure> {
        let (fqdn, port) = (peer.config.fqdn.trim_end_matches('.'), peer.config.port);
        let tcp = within(CONNECT_TIMEOUT, "connecting", async {
            let at = corus_sbi::client::resolve(fqdn, port).await.map_err(|e| describe(&e))?;
            Ok(TcpStream::connect(&at[..]).await.map_err(|e| describe(&e))?)
        })
        .await?;
        tcp.set_nodelay(true).map_err(|e| describe(&e))?;
        within(DEFAULT_TIMEOUT, "the TLS handshake", async {
            let name = ServerName::try_from(fqdn.to_string()).map_err(|e| describe(&e))?;
            let tls = TlsConnector::from(Arc::new(sepp.tls.client_config()))
                .connect(name, tcp)
                .await
                .map_err(|e| describe(&e))?;
            let key = Exported::of(tls.get_ref().1, EXPORTER);
            let (http, connection) = handshake(TokioExecutor::new(), TokioIo::new(tls))
                .await
                .map_err(|e| describe(&e))?;
            // It ends when `http` is dropped.
            tokio::spawn(async move {
                if let Err(e) = connection.await {
                    tracing::debug!(error = %describe(&e), "an N32-c connection failed");
                }
            });
            Ok(Connection {
                http,
                root: format!("https://{fqdn}:{port}"),
                key,
            })
        })
        .await
    }

    /// POST `body` to `path`: the body of a successful answer.
    pub async fn post(&mut self, path: &str, body: &Value) -> Result<Bytes, Failure> {
        let request = Request::post(format!("{}{path}", self.root))
            .header(header::CONTENT_TYPE, corus_sbi::APPLICATION_JSON)
            .header(header::ACCEPT, "application/json, application/problem+json")
            .body(Full::from(body.to_string()))
            .map_err(|e| describe(&e))?;
        within(DEFAULT_TIMEOUT, "the request", async {
            let answer = self.http.send_request(request).await.map_err(|e| describe(&e))?;
            let status = answer.status();
            let body = Limited::new(answer.into_body(), LARGEST)
                .collect()
                .await
                .map_err(|e| describe(&*e))?
                .to_bytes();
            if status.is_success() {
                return Ok(body);
            }
            let problem: Value = serde_json::from_slice(&body).unwrap_or_default();
            let cause = problem["cause"].as_str().map(str::to_string);
            Err(Failure {
                why: format!("{status} {}", cause.as_deref().unwrap_or_default()),
                cause,
            })
        })
        .await
    }
}
