//! A connection of N32-c's, as its client: HTTP/2 over mutual TLS, closed
//! when the procedure is done (TS 29.573 §4.3.2.4).
//!
//! Its own, not an [`SbiClient`](corus_sbi::client::SbiClient)'s, because
//! PRINS's keys come from the TLS connection that the parameters were
//! exchanged on (TS 33.501 §13.2.4.4.1), which reqwest does not show.

use corus_sbi::client::DEFAULT_TIMEOUT;
use corus_sbi::server::Exported;
use http::{Request, header};
use http_body_util::Full;
use hyper::body::Bytes;
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::handshake::describe;
use crate::prins::EXPORTER;
use crate::ri::{self, Http, Tunnel, within};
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

#[derive(Debug)]
pub(crate) struct Connection {
    http: Http,
    /// To the roaming intermediary, if the connection is through one.
    _intermediary: Option<Http>,
    /// The purposes that the intermediary allows, if it says so.
    pub purposes: Option<Vec<String>>,
    root: String,
    /// N32-f's master key, if over TLS 1.3.
    pub key: Option<Exported>,
}

impl Connection {
    /// To `peer`, end to end, through the roaming intermediary if there is
    /// one.
    pub async fn open(sepp: &Sepp, peer: &PeerState) -> Result<Self, Failure> {
        let (fqdn, port) = (peer.config.fqdn.trim_end_matches('.'), peer.config.port);
        if let Some(ri) = &peer.ri {
            let Tunnel { io, http, purposes } = ri.tunnel(sepp, peer).await?;
            let connection = Connection::over(sepp, fqdn, port, io).await?;
            return Ok(Connection {
                _intermediary: Some(http),
                purposes,
                ..connection
            });
        }
        Connection::over(sepp, fqdn, port, ri::tcp(fqdn, port).await?).await
    }

    async fn over<S>(sepp: &Sepp, fqdn: &str, port: u16, io: S) -> Result<Self, Failure>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        within(DEFAULT_TIMEOUT, "the TLS handshake", async {
            let tls = ri::tls(sepp, fqdn, io).await?;
            Ok(Connection {
                key: Exported::of(tls.get_ref().1, EXPORTER),
                http: ri::http(tls).await?,
                _intermediary: None,
                purposes: None,
                root: format!("https://{fqdn}:{port}"),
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
            let body = ri::body(answer.into_body(), LARGEST).await?;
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
