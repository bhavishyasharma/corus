//! The roaming intermediary (RI) next to this SEPP (TS 29.573 §5.5, §7;
//! ADR 0026): an HTTP/2 proxy, over mutual TLS with trust anchors of its
//! own.
//!
//! - N32-c goes through it by `CONNECT` ([`Ri::tunnel`]): TLS to the
//!   partner's SEPP is end to end in it.
//! - N32-f's requests go to it as to a proxy ([`Ri::send`]): it reads
//!   them, and may change them ([`crate::modify`]).
//!
//! The specification has the `CONNECT` over TCP, and does not speak of TLS
//! there. Here it is over TLS too.

use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use corus_sbi::client::{CONNECT_TIMEOUT, DEFAULT_TIMEOUT};
use corus_sbi::interconnect::PlmnDomain;
use http::{HeaderMap, Request, StatusCode, header};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::client::conn::http2::{SendRequest, handshake};
use hyper::upgrade::Upgraded;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::pki_types::ServerName;
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use crate::config::Intermediary;
use crate::handshake::describe;
use crate::modify::{self, Keys};
use crate::n32c::Failure;
use crate::n32f::LARGEST;
use crate::{PeerState, Sepp};

const CONNECT_REQUEST: &str = "3gpp-connect-req-info";
const CONNECT_RESPONSE: &str = "3gpp-connect-resp-info";

pub(crate) type Http = SendRequest<Full<Bytes>>;

/// Why a request had no answer, and whether it was not even sent.
#[derive(Debug)]
pub(crate) struct NoAnswer {
    pub why: String,
    pub unsent: bool,
}

#[derive(Debug)]
pub struct Ri {
    pub config: Intermediary,
    /// What it signs with.
    pub(crate) keys: Keys,
    /// The same as partners are told (`ipxProviderSecInfoList`).
    pub(crate) security: Vec<Value>,
    /// N32-f's connection to it.
    http: Mutex<Option<Http>>,
}

pub(crate) async fn within<T>(
    limit: Duration,
    what: &str,
    work: impl Future<Output = Result<T, Failure>>,
) -> Result<T, Failure> {
    tokio::time::timeout(limit, work)
        .await
        .unwrap_or_else(|_| Err(format!("{what} timed out").into()))
}

pub(crate) async fn tcp(fqdn: &str, port: u16) -> Result<TcpStream, Failure> {
    within(CONNECT_TIMEOUT, "connecting", async {
        let at = corus_sbi::client::resolve(fqdn, port).await.map_err(|e| describe(&e))?;
        let tcp = TcpStream::connect(&at[..]).await.map_err(|e| describe(&e))?;
        tcp.set_nodelay(true).map_err(|e| describe(&e))?;
        Ok(tcp)
    })
    .await
}

/// TLS to `fqdn` over `io`, with this SEPP's identity on N32.
pub(crate) async fn tls<S: AsyncRead + AsyncWrite + Unpin>(
    sepp: &Sepp,
    fqdn: &str,
    io: S,
) -> Result<TlsStream<S>, Failure> {
    let name = ServerName::try_from(fqdn.to_string()).map_err(|e| describe(&e))?;
    let connector = TlsConnector::from(Arc::new(sepp.tls.client_config()));
    Ok(connector.connect(name, io).await.map_err(|e| describe(&e))?)
}

/// HTTP/2 over `io`. The connection ends when what sends on it is dropped.
pub(crate) async fn http<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(io: S) -> Result<Http, Failure> {
    let (http, connection) = handshake(TokioExecutor::new(), TokioIo::new(io))
        .await
        .map_err(|e| describe(&e))?;
    tokio::spawn(async move {
        if let Err(e) = connection.await {
            tracing::debug!(error = %describe(&e), "a connection over N32 failed");
        }
    });
    Ok(http)
}

/// An answer's body, if it is not too large.
pub(crate) async fn body(body: Incoming, largest: usize) -> Result<Bytes, Failure> {
    let body = Limited::new(body, largest).collect().await.map_err(|e| describe(&*e))?;
    Ok(body.to_bytes())
}

/// The values of the parameters `name` of one of the `3gpp-Connect-*-Info`
/// headers (TS 29.573 §7.3).
fn parameters<'a>(headers: &'a HeaderMap, name: &'static str) -> impl Iterator<Item = String> + 'a {
    let values = headers.get_all(CONNECT_RESPONSE).iter().filter_map(|v| v.to_str().ok());
    values.flat_map(|v| v.split(';')).filter_map(move |parameter| {
        let (n, value) = parameter.split_once('=')?;
        n.trim().eq_ignore_ascii_case(name).then(|| value.trim().to_string())
    })
}

impl Ri {
    pub(crate) fn new(config: Intermediary) -> Self {
        let node = |n: &crate::config::Node| {
            let mut info = json!({ "ipxProviderId": n.fqdn });
            for (name, list) in [
                ("certificateList", &n.certificates),
                ("rawPublicKeyList", &n.public_keys),
            ] {
                if !list.is_empty() {
                    info[name] = json!(list);
                }
            }
            info
        };
        let security: Vec<Value> = config.nodes.iter().map(node).collect();
        let parsed: Vec<_> = security
            .iter()
            .filter_map(|i| serde_json::from_value(i.clone()).ok())
            .collect();
        Ri {
            keys: modify::keys(&parsed),
            security,
            config,
            http: Mutex::default(),
        }
    }

    /// Its operator's domain: `authorizedIpxId`.
    pub fn domain(&self) -> &str {
        self.config.domain()
    }

    fn connection(&self) -> MutexGuard<'_, Option<Http>> {
        self.http.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Close N32-f's connection to it, once the requests on it are done.
    pub(crate) fn disconnect(&self) {
        self.connection().take();
    }

    async fn dial(&self, sepp: &Sepp) -> Result<Http, Failure> {
        let fqdn = self.config.fqdn.trim_end_matches('.');
        let dialed = async {
            let tcp = tcp(fqdn, self.config.port).await?;
            within(DEFAULT_TIMEOUT, "the TLS handshake", async {
                http(tls(sepp, fqdn, tcp).await?).await
            })
            .await
        };
        dialed
            .await
            .map_err(|e: Failure| format!("the roaming intermediary {fqdn}: {}", e.why).into())
    }

    /// Send one of N32-f's requests by way of it.
    pub(crate) async fn send(
        &self,
        sepp: &Sepp,
        request: Request<Full<Bytes>>,
    ) -> Result<(StatusCode, HeaderMap, Vec<u8>), NoAnswer> {
        let unsent = |why| NoAnswer { why, unsent: true };
        let open = self.connection().clone().filter(|c| !c.is_closed());
        let mut connection = match open {
            Some(connection) => connection,
            None => {
                let new = self.dial(sepp).await.map_err(|e| unsent(e.why))?;
                *self.connection() = Some(new.clone());
                new
            }
        };
        let answered = async {
            connection.ready().await.map_err(|e| unsent(describe(&e)))?;
            let sent = |why| NoAnswer { why, unsent: false };
            let answer = connection.send_request(request).await.map_err(|e| NoAnswer {
                unsent: e.is_canceled(),
                why: describe(&e),
            })?;
            let (parts, incoming) = answer.into_parts();
            let body = body(incoming, LARGEST).await.map_err(|e| sent(e.why))?;
            Ok((parts.status, parts.headers, body.to_vec()))
        };
        let answered = tokio::time::timeout(DEFAULT_TIMEOUT, answered).await;
        let answered = answered.unwrap_or_else(|_| {
            Err(NoAnswer {
                why: "the request timed out".into(),
                unsent: false,
            })
        });
        if answered.is_err() {
            // The connection may be dead without having said so. Others'
            // requests on it go on.
            self.disconnect();
        }
        answered
    }

    /// A connection to `peer`'s SEPP through it (TS 29.573 §5.5.2), and the
    /// purposes it allows if it says so. The connection lasts as long as
    /// the [`Http`].
    pub(crate) async fn tunnel(&self, sepp: &Sepp, peer: &PeerState) -> Result<Tunnel, Failure> {
        let fqdn = peer.config.fqdn.trim_end_matches('.');
        let plmn = &sepp.config.plmns[0];
        let mut info = format!(
            "connect-purpose=n32c;originating-network-id={}-{};sender-fqdn={}",
            plmn.mcc, plmn.mnc, sepp.config.fqdn
        );
        for purpose in &peer.config.purposes {
            info.push_str(&format!(";intended-n32-purpose={purpose}"));
        }
        let request = Request::connect(format!("{fqdn}:{}", peer.config.port))
            .header(CONNECT_REQUEST, info)
            .body(Full::default())
            .map_err(|e| describe(&e))?;
        let mut http = self.dial(sepp).await?;
        within(DEFAULT_TIMEOUT, "CONNECT", async {
            let mut answer = http.send_request(request).await.map_err(|e| describe(&e))?;
            if !answer.status().is_success() {
                return Err(self.refusal(answer).await);
            }
            let purposes: Vec<String> = parameters(answer.headers(), "allowed-n32-purpose").collect();
            // It may lead to another SEPP of the partner's than the one
            // asked for, which this SEPP must know to trust what it says.
            if let Some(other) = parameters(answer.headers(), "p-sepp-fqdn").find(|n| !n.eq_ignore_ascii_case(fqdn)) {
                return Err(format!("the roaming intermediary leads to {other}, not to {fqdn}").into());
            }
            let io = hyper::upgrade::on(&mut answer).await.map_err(|e| describe(&e))?;
            Ok(Tunnel {
                io: TokioIo::new(io),
                http,
                purposes: (!purposes.is_empty()).then_some(purposes),
            })
        })
        .await
    }

    /// Why it refused a `CONNECT` (TS 29.573 §5.5.2.2, §7.4), and which RI
    /// it was: there may be one behind it.
    async fn refusal(&self, answer: http::Response<Incoming>) -> Failure {
        let status = answer.status();
        let server = answer.headers().get(header::SERVER).and_then(|v| v.to_str().ok());
        let who = server.unwrap_or(&self.config.fqdn).to_string();
        let body = body(answer.into_body(), 64 * 1024).await.unwrap_or_default();
        let problem: Value = serde_json::from_slice(&body).unwrap_or_default();
        let text = |name: &str| problem[name].as_str().map(|t| format!(" {t}")).unwrap_or_default();
        Failure {
            why: format!(
                "{who} refused the connection: {status}{}{}",
                text("cause"),
                text("detail")
            ),
            // Not the partner's SEPP's.
            cause: None,
        }
    }
}

pub(crate) struct Tunnel {
    pub io: TokioIo<Upgraded>,
    pub http: Http,
    pub purposes: Option<Vec<String>>,
}

/// Whether `domain` could be an RI operator's: no PLMN's.
pub(crate) fn is_domain(domain: &str) -> bool {
    corus_sbi::nrf::is_fqdn(domain) && PlmnDomain::of_fqdn(domain).is_none()
}
