//! The MMTel application server (TS 22.173, TS 24.173): the telephony
//! supplementary services of the IMS, which the S-CSCF involves over ISC
//! by the users' iFCs (TS 24.229 §5.7).
//!
//! - **Sessions.** A request from the S-CSCF names the served user and
//!   the session case in P-Served-User (RFC 5502). The AS acts as a proxy
//!   that stays on the path (Record-Route) and sends the request back to
//!   the S-CSCF along the Route the S-CSCF gave it. The services act on
//!   it in between ([`session`]): OIP and OIR, CDIV, ICB and OCB.
//! - **Registrations.** Third-party REGISTERs tell it which users are
//!   registered ([`services`]); their settings come from the HSS over
//!   N71 ([`hss`]), which notifies changes to them at the SBI server.
//! - **Ut.** The users manage their settings over XCAP, authenticated
//!   with AKMA ([`ut`]).
//! - **Conferences.** The AS is the focus of the conferences of its
//!   factory URI, and the MRF mixes them ([`focus`]).
//!
//! It registers with the NRF as an `IMS_AS`.

pub mod config;
pub mod focus;
pub mod hss;
pub mod managed;
pub mod services;
pub mod session;
pub mod simservs;
pub mod ut;
pub mod xcap;

use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Context;
use axum::Router;
use axum::extract::State;
use axum::routing::post;
use corus_cscf::proxy::overloaded;
use corus_cscf::{ForwardOptions, Locator, Proxy, ProxyConfig, Target, TrustDomain, public_identity, reply};
use corus_sbi::client::SbiClient;
use corus_sbi::nrf::NrfClient;
use corus_sip::ims::{P_ASSOCIATED_URI, P_SERVED_USER, expires};
use corus_sip::{Endpoint, Inbound, Message, Method, NameAddr, Request, ServerHandle, Uri};
use http::StatusCode;
use serde_json::Value;
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use uuid::Uuid;

pub use config::Config;

use crate::services::{ServiceData, Users};

/// Where the HSS notifies changes of the users' settings.
pub const SETTINGS_CALLBACK: &str = "/nimsas-callbacks/v1/repository-data";

/// A subscription closer than this to its end is renewed at the next
/// registration refresh.
const RENEW: chrono::Duration = chrono::Duration::hours(1);

/// The session case of a request (RFC 5502 `sescase`, TS 24.229
/// `orig-cdiv`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionCase {
    Originating,
    Terminating,
    /// Originating for a user that diverted a terminating request.
    OriginatingCdiv,
}

/// The user a request is served for, from P-Served-User.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Served {
    pub impu: String,
    pub case: SessionCase,
    pub registered: bool,
}

impl Served {
    pub fn parse(request: &Request) -> Option<Served> {
        let value = request.headers.get(P_SERVED_USER)?;
        let user = NameAddr::parse(value).ok()?;
        let case = if user.params.has("orig-cdiv") {
            SessionCase::OriginatingCdiv
        } else {
            match user.params.value("sescase")? {
                c if c.eq_ignore_ascii_case("orig") => SessionCase::Originating,
                c if c.eq_ignore_ascii_case("term") => SessionCase::Terminating,
                _ => return None,
            }
        };
        let registered = !user
            .params
            .value("regstate")
            .is_some_and(|r| r.eq_ignore_ascii_case("unreg"));
        Some(Served {
            impu: public_identity(&user.uri),
            case,
            registered,
        })
    }
}

#[derive(Debug)]
pub struct MmtelAs {
    pub config: Config,
    pub proxy: Proxy,
    pub hss: hss::Hss,
    pub users: Users,
    pub ut: ut::Ut,
    pub focus: focus::Focus,
    trust: Option<TrustDomain>,
    pub nf_instance_id: Uuid,
    /// Where the HSS notifies changes of settings.
    pub callback_uri: String,
    me: std::sync::Weak<MmtelAs>,
}

impl MmtelAs {
    /// Builds the AS on a bound SIP endpoint, with its SBI server at
    /// `sbi`.
    pub fn new(endpoint: Endpoint, config: Config, sbi: SocketAddr) -> anyhow::Result<Arc<MmtelAs>> {
        let Uri::Sip(uri) = Uri::parse(&config.name).context("the AS name must be a SIP URI")? else {
            anyhow::bail!("the AS name must be a sip: URI");
        };
        let trust = if config.sip.trusted.is_empty() {
            None
        } else {
            Some(TrustDomain::parse(&config.sip.trusted).map_err(anyhow::Error::msg)?)
        };
        let mut proxy_config = ProxyConfig::new(uri);
        proxy_config.aliases = config.sip.aliases.clone();
        let locator = Arc::new(Locator::new(config.sip.hosts.clone()));
        let proxy = Proxy::new(endpoint, locator, proxy_config);
        let client = SbiClient::for_nf("IMS_AS", config.nrf.as_ref())?;
        let nrf = config.nrf.as_ref().map(|n| NrfClient::new(client.clone(), &n.api_root));
        let nf_instance_id = config
            .nrf
            .as_ref()
            .and_then(|n| n.nf_instance_id)
            .unwrap_or_else(Uuid::new_v4);
        let advertised = config
            .nrf
            .as_ref()
            .map_or(sbi, |n| corus_sbi::nrf::advertised_addr(n, sbi));
        let callback_uri = format!("{}://{advertised}{SETTINGS_CALLBACK}", corus_sbi::tls::scheme());
        Ok(Arc::new_cyclic(|me| MmtelAs {
            ut: ut::Ut::new(client.clone(), nrf.clone(), config.ut.clone()),
            hss: hss::Hss::new(
                client,
                nrf,
                config.hss.api_root.clone(),
                config.hss.service_indication.clone(),
            ),
            config,
            proxy,
            users: Users::default(),
            focus: focus::Focus::default(),
            trust,
            nf_instance_id,
            callback_uri,
            me: me.clone(),
        }))
    }

    /// The settings of the user an identity belongs to: kept for a
    /// registered user, else read from the HSS.
    pub async fn settings(&self, impu: &str) -> Option<ServiceData> {
        if let Some(user) = self.users.get(impu)
            && user.data.is_some()
        {
            return user.data;
        }
        match self.hss.settings(impu).await {
            Ok(data) => data,
            Err(e) => {
                tracing::warn!(%impu, error = %e, "settings not read");
                None
            }
        }
    }

    async fn request(self: Arc<Self>, server: ServerHandle) {
        let Some(_admission) = self.proxy.admit() else {
            server.respond(overloaded(server.request()));
            return;
        };
        if server.request().method == Method::Cancel {
            self.proxy.cancel(server);
            return;
        }
        if let Some(trust) = &self.trust
            && !trust.trusts(server.peer().addr.ip())
        {
            tracing::info!(peer = %server.peer().addr, "a request from outside the trust domain");
            server.respond(reply(server.request(), 403, "Forbidden"));
            return;
        }
        let mut request = server.request().clone();
        if let Err(r) = self.proxy.validate(&request) {
            server.respond(r);
            return;
        }
        if self.proxy.preprocess_route(&mut request).is_err() {
            server.respond(reply(&request, 400, "Bad Request"));
            return;
        }
        if request.method == Method::Register {
            self.register(server, request);
            return;
        }
        let in_dialog = request.to().ok().is_some_and(|t| t.tag().is_some());
        // For the focus: a new request to the factory or a conference
        // (whatever route it came by), or one in a call with the focus.
        if let Some(addressed) = focus::addressed(&self, &request)
            && (!in_dialog || !request.headers.contains("Route"))
        {
            focus::serve(&self, server, request, addressed).await;
            return;
        }
        if in_dialog {
            let options = ForwardOptions::default();
            self.proxy
                .forward(server, request, vec![Target::as_is()], &options)
                .await;
            return;
        }
        let Some(served) = Served::parse(&request) else {
            tracing::info!(method = %request.method, "an initial request without P-Served-User");
            server.respond(reply(&request, 403, "Forbidden"));
            return;
        };
        tracing::info!(served = served.impu, case = ?served.case, method = %request.method, "serving a session");
        self.serve_session(server, request, served).await;
    }

    /// An initial request for a served user: the services, then back to
    /// the S-CSCF.
    async fn serve_session(&self, server: ServerHandle, request: Request, served: Served) {
        session::serve(self, server, request, served).await;
    }

    /// A third-party REGISTER (TS 24.229 §5.4.1.7).
    fn register(&self, server: ServerHandle, request: Request) {
        let Some(impu) = request.to().ok().map(|t| public_identity(&t.uri)) else {
            server.respond(reply(&request, 400, "Bad Request"));
            return;
        };
        let seconds = expires(&request.headers).ok().flatten().unwrap_or(0);
        let set = registration_set(&request);
        let mut ok = reply(&request, 200, "OK");
        ok.headers.set("Expires", seconds.to_string());
        server.respond(ok);
        let me = self.me.clone();
        if seconds == 0 {
            if let Some(user) = self.users.deregistered(&impu) {
                tracing::info!(%impu, "deregistered");
                if let Some(s) = user.subscription {
                    tokio::spawn(async move {
                        if let Some(me) = me.upgrade() {
                            me.hss.unsubscribe(&s).await;
                        }
                    });
                }
            }
            return;
        }
        let until = Instant::now() + Duration::from_secs(seconds.into());
        let known = self.users.registered(&impu, until, &set);
        let renew = self.users.get(&impu).is_none_or(|u| {
            u.subscription
                .as_ref()
                .is_none_or(|s| s.expires.is_some_and(|e| e - RENEW < chrono::Utc::now()))
        });
        if !known {
            tracing::info!(%impu, "registered");
        }
        if renew {
            tokio::spawn(async move {
                if let Some(me) = me.upgrade() {
                    me.follow(&impu).await;
                }
            });
        }
    }

    /// Subscribes to changes of a registered user's settings and reads
    /// them.
    async fn follow(&self, impu: &str) {
        let old = self.users.get(impu).and_then(|u| u.subscription);
        match self.hss.subscribe(impu, &self.callback_uri, self.nf_instance_id).await {
            Ok(s) => self.users.set_subscription(impu, s),
            Err(e) => tracing::warn!(%impu, error = %e, "no subscription to the settings"),
        }
        if let Some(old) = old {
            self.hss.unsubscribe(&old).await;
        }
        match self.hss.settings(impu).await {
            Ok(data) => self.users.set_data(impu, data),
            Err(e) => tracing::warn!(%impu, error = %e, "settings not read"),
        }
    }
}

/// The identities of the registration set, from the P-Associated-URI of
/// the 200 the S-CSCF included (`message/sip`, alone or in
/// `multipart/mixed`).
fn registration_set(request: &Request) -> Vec<String> {
    let content_type = request
        .headers
        .get("Content-Type")
        .unwrap_or_default()
        .to_ascii_lowercase();
    let parts: Vec<&[u8]> = if content_type.starts_with("message/sip") {
        vec![&request.body]
    } else if content_type.starts_with("multipart/mixed") {
        let Some(boundary) = content_type
            .split(';')
            .find_map(|p| p.trim().strip_prefix("boundary="))
            .map(|b| b.trim_matches('"').to_owned())
        else {
            return Vec::new();
        };
        let body = String::from_utf8_lossy(&request.body).into_owned();
        return body
            .split(&format!("--{boundary}"))
            .filter_map(|part| part.split_once("\r\n\r\n").map(|(_, m)| m.to_owned()))
            .flat_map(|m| associated(m.as_bytes()))
            .collect();
    } else {
        Vec::new()
    };
    parts.into_iter().flat_map(associated).collect()
}

fn associated(message: &[u8]) -> Vec<String> {
    match Message::parse_datagram(message) {
        Ok(Message::Response(r)) => r
            .name_addrs(P_ASSOCIATED_URI)
            .unwrap_or_default()
            .iter()
            .map(|n| public_identity(&n.uri))
            .collect(),
        _ => Vec::new(),
    }
}

/// Binds the SIP endpoint and the SBI server and serves until `shutdown`
/// completes.
pub async fn run<F>(config: Config, shutdown: F) -> anyhow::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let (endpoint, inbound) = Endpoint::bind(corus_sip::Config::new(config.sip.bind))
        .await
        .with_context(|| format!("binding SIP on {}", config.sip.bind))?;
    let listener = TcpListener::bind(config.sbi.bind)
        .await
        .with_context(|| format!("binding {}", config.sbi.bind))?;
    let sbi = listener.local_addr()?;
    let mmtel = MmtelAs::new(endpoint, config, sbi)?;
    serve(mmtel, inbound, listener, shutdown).await
}

/// Serves until `shutdown` completes, registering with the NRF (if
/// configured) meanwhile.
pub async fn serve<F>(
    mmtel: Arc<MmtelAs>,
    mut inbound: mpsc::Receiver<Inbound>,
    listener: TcpListener,
    shutdown: F,
) -> anyhow::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let sip = mmtel
        .proxy
        .endpoint()
        .local_addr(corus_sip::Transport::Udp)
        .context("no UDP address")?;
    let registration = mmtel.config.nrf.as_ref().map(|nrf_config| {
        let client = SbiClient::for_nf("IMS_AS", Some(nrf_config)).expect("the NRF client was made before");
        let nrf = NrfClient::new(client, &nrf_config.api_root);
        let profile = corus_cscf::nrf::profile(mmtel.nf_instance_id, "IMS_AS", nrf_config, sip, &[]);
        corus_cscf::nrf::register(nrf, profile)
    });

    let tu = mmtel.clone();
    let sip_task = tokio::spawn(async move {
        while let Some(item) = inbound.recv().await {
            let a = tu.clone();
            tokio::spawn(async move {
                match item {
                    Inbound::Request(server) => a.request(server).await,
                    Inbound::Ack(ack, _) if focus::takes_ack(&a, &ack) => {}
                    Inbound::Ack(ack, _) => {
                        if let Err(e) = a.proxy.forward_ack(ack).await {
                            tracing::debug!(error = %e, "ACK not forwarded");
                        }
                    }
                    Inbound::Response(r, _) => {
                        if let Err(e) = a.proxy.forward_response(r).await {
                            tracing::debug!(error = %e, "response not forwarded");
                        }
                    }
                }
            });
        }
    });
    let expiry_task = tokio::spawn(expire(mmtel.clone()));
    let ut_task = match mmtel.config.ut.bind {
        Some(bind) => {
            let ut = TcpListener::bind(bind)
                .await
                .with_context(|| format!("binding Ut on {bind}"))?;
            Some(tokio::spawn(ut::serve(mmtel.clone(), ut, std::future::pending())))
        }
        None => None,
    };
    tracing::info!(%sip, sbi = ?listener.local_addr().ok(), name = mmtel.config.name, nf_instance_id = %mmtel.nf_instance_id, "MMTel AS serving");
    let result = corus_sbi::server::serve(listener, router(mmtel.clone()), shutdown).await;
    sip_task.abort();
    expiry_task.abort();
    if let Some(task) = ut_task {
        task.abort();
    }
    if let Some(registration) = registration {
        registration.stop().await;
    }
    result.context("serving SBI")
}

/// Forgets users whose registration has ended without a deregistration.
async fn expire(mmtel: Arc<MmtelAs>) {
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    loop {
        tick.tick().await;
        for user in mmtel.users.expire(Instant::now()) {
            tracing::info!(impu = user.impu, "registration expired");
            if let Some(s) = user.subscription {
                mmtel.hss.unsubscribe(&s).await;
            }
        }
    }
}

fn router(mmtel: Arc<MmtelAs>) -> Router {
    Router::new()
        .route(SETTINGS_CALLBACK, post(settings_changed))
        .with_state(mmtel)
}

/// The HSS's notification of changed settings (TS 29.503
/// `ModificationNotification`).
async fn settings_changed(State(mmtel): State<Arc<MmtelAs>>, axum::Json(body): axum::Json<Value>) -> StatusCode {
    for item in body["notifyItems"].as_array().into_iter().flatten() {
        let Some(impu) = item["resourceId"].as_str().and_then(|r| mmtel.users.watching(r)) else {
            continue;
        };
        for change in item["changes"].as_array().into_iter().flatten() {
            let data = match change["op"].as_str() {
                Some("REMOVE") => None,
                _ => hss::service_data(&change["newValue"]),
            };
            tracing::info!(%impu, sequence = ?data.as_ref().map(|d| d.sequence), "settings changed");
            mmtel.users.set_data(&impu, data);
        }
    }
    StatusCode::NO_CONTENT
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(extra: &str, body: &str) -> Request {
        let text = format!(
            "REGISTER sip:as.ims SIP/2.0\r\n\
             Via: SIP/2.0/UDP 192.0.2.1;branch=z9hG4bKa\r\n\
             From: <sip:scscf.ims>;tag=1\r\n\
             To: <sip:a@ims>\r\n\
             Call-ID: c\r\n\
             CSeq: 1 REGISTER\r\n\
             {extra}Content-Length: {}\r\n\r\n{body}",
            body.len()
        );
        match Message::parse_datagram(text.as_bytes()).unwrap() {
            Message::Request(r) => r,
            _ => unreachable!(),
        }
    }

    #[test]
    fn served_users() {
        let r = request("P-Served-User: <sip:a@ims>;sescase=term;regstate=unreg\r\n", "");
        assert_eq!(
            Served::parse(&r),
            Some(Served {
                impu: "sip:a@ims".into(),
                case: SessionCase::Terminating,
                registered: false
            })
        );
        let r = request("P-Served-User: <tel:+1555>;orig-cdiv;regstate=reg\r\n", "");
        assert_eq!(Served::parse(&r).unwrap().case, SessionCase::OriginatingCdiv);
        assert_eq!(Served::parse(&request("", "")), None);
    }

    #[test]
    fn registration_sets_from_the_response() {
        let ok = "SIP/2.0 200 OK\r\n\
                  Via: SIP/2.0/UDP 192.0.2.9;branch=z9hG4bKb\r\n\
                  From: <sip:a@ims>;tag=2\r\n\
                  To: <sip:a@ims>;tag=3\r\n\
                  Call-ID: r\r\n\
                  CSeq: 1 REGISTER\r\n\
                  P-Associated-URI: <sip:a@ims>, <tel:+1555>\r\n\
                  Content-Length: 0\r\n\r\n";
        let r = request("Content-Type: message/sip\r\n", ok);
        assert_eq!(registration_set(&r), ["sip:a@ims", "tel:+1555"]);
        let multi = format!("--b\r\nContent-Type: message/sip\r\n\r\n{ok}\r\n--b--\r\n");
        let r = request("Content-Type: multipart/mixed;boundary=b\r\n", &multi);
        assert_eq!(registration_set(&r), ["sip:a@ims", "tel:+1555"]);
    }
}
