//! The Serving-CSCF (TS 23.228 §4.6.3, TS 24.229 §5.4).
//!
//! It is the registrar of the IMS ([`registrar`]) and the session control
//! of the users registered with it ([`session`]), which involves the
//! application servers their iFCs name over ISC ([`ifc`], [`isc`]). It speaks SIP to the CSCFs and the SBI
//! to the HSS (TS 29.562; no Cx), which tells it when a user is
//! deregistered by the network. It notices a P-CSCF that has lost or
//! cannot reach its UEs and has them restored ([`restoration`]).

pub mod config;
pub mod hss;
pub mod ifc;
pub mod isc;
pub mod managed;
pub mod regevent;
pub mod registrar;
pub mod restoration;
pub mod session;

use std::collections::HashMap;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Context;
use axum::Router;
use axum::extract::State;
use axum::routing::post;
use corus_cscf::proxy::overloaded;
use corus_cscf::{Locator, Proxy, ProxyConfig, TrustDomain, reply};
use corus_sbi::client::SbiClient;
use corus_sbi::nrf::NrfClient;
use corus_sbi_models::Ifc;
use corus_sip::{Endpoint, Inbound, Method, ServerHandle, Uri};
use http::StatusCode;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use uuid::Uuid;

pub use config::Config;

use crate::hss::Hss;
use crate::registrar::Registrar;

/// The path of the deregistration notification callback (TS 29.562
/// §5.2.2.2.2: the HSS posts `DeregistrationData` to the
/// `deregCallbackUri`).
pub const DEREG_CALLBACK: &str = "/nscscf-callbacks/v1/deregistration";

/// Serialises the REGISTERs of one IMPI.
const UE_LOCKS: usize = 256;

#[derive(Debug)]
pub struct Scscf {
    pub config: Config,
    pub proxy: Proxy,
    pub hss: Hss,
    pub registrar: Registrar,
    pub notifier: regevent::Notifier,
    /// The P-CSCFs considered unreachable.
    pub unreachable: restoration::Unreachable,
    pub trust: TrustDomain,
    /// The requests at application servers.
    pub isc: isc::AtAs,
    /// The shared iFC sets, by `cscfFilterSetId`.
    pub ifc_sets: HashMap<u64, Vec<Ifc>>,
    /// The Route to the I-CSCF, if configured.
    pub icscf: Option<corus_sip::NameAddr>,
    /// The Route to the BGCF, if configured.
    pub bgcf: Option<corus_sip::NameAddr>,
    /// The Route to the alternative P-CSCF of PCF based P-CSCF
    /// restoration, if configured.
    pub alternative: Option<corus_sip::NameAddr>,
    pub nf_instance_id: Uuid,
    /// Where the HSS notifies deregistrations.
    pub callback_uri: String,
    ue_locks: Vec<tokio::sync::Mutex<()>>,
    me: std::sync::Weak<Scscf>,
}

impl Scscf {
    /// A handle to this S-CSCF for tasks that may outlive a request.
    pub fn self_handle(&self) -> std::sync::Weak<Scscf> {
        self.me.clone()
    }

    fn ue_lock(&self, impi: &str) -> &tokio::sync::Mutex<()> {
        use std::hash::{Hash, Hasher};
        let mut h = std::collections::hash_map::DefaultHasher::new();
        impi.hash(&mut h);
        &self.ue_locks[(h.finish() as usize) % UE_LOCKS]
    }

    /// Whether a URI is a home domain this S-CSCF registers users of.
    fn serves_domain(&self, uri: &Uri) -> bool {
        let Uri::Sip(u) = uri else {
            return false;
        };
        u.user.is_none()
            && (self.config.domains.is_empty()
                || self
                    .config
                    .domains
                    .iter()
                    .any(|d| d.eq_ignore_ascii_case(&u.host.to_string())))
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
        self.unreachable.heard_from(server.peer().addr, server.request());
        let mut request = server.request().clone();
        if let Err(r) = self.proxy.validate(&request) {
            server.respond(r);
            return;
        }
        let mine = match self.proxy.preprocess_route(&mut request) {
            Ok(mine) => mine,
            Err(_) => {
                server.respond(reply(&request, 400, "Bad Request"));
                return;
            }
        };
        // Back from an application server.
        if let Some(token) = mine.as_ref().and_then(isc::token) {
            isc::returned(&self, server, request, &token).await;
            return;
        }
        let originating = mine.as_ref().is_some_and(session::is_originating);
        // Routed through (a request inside a dialog): on to the next
        // Route, or to the remote target when this S-CSCF was the last
        // (an AS that is the far end, such as a conference focus).
        let in_dialog = request.to().ok().is_some_and(|t| t.tag().is_some());
        let routed =
            request.headers.contains("Route") || (in_dialog && mine.is_some() && !self.proxy.is_me(&request.uri));
        if request.method != Method::Register && routed && !originating {
            self.proxy
                .forward(
                    server,
                    request,
                    vec![corus_cscf::Target::as_is()],
                    &corus_cscf::ForwardOptions::default(),
                )
                .await;
            return;
        }
        match request.method {
            Method::Register if self.serves_domain(&request.uri) => {
                registrar::register(&self, server, request).await;
            }
            Method::Register => server.respond(reply(&request, 403, "Forbidden")),
            Method::Options if self.proxy.is_me(&request.uri) || self.serves_domain(&request.uri) => {
                let mut r = reply(&request, 200, "OK");
                r.headers.push("Allow", "REGISTER, OPTIONS, CANCEL, ACK, SUBSCRIBE");
                server.respond(r);
            }
            Method::Subscribe
                if regevent::is_reg_subscribe(&request)
                    && (request.to().ok().is_some_and(|t| t.tag().is_some())
                        || self
                            .registrar
                            .by_impu(&corus_cscf::public_identity(&request.uri))
                            .is_some()) =>
            {
                regevent::subscribe(&self, server, request).await;
            }
            _ if originating => session::originating(&self, server, request).await,
            _ if self.names_user(&request.uri) => session::terminating(&self, server, request).await,
            _ => server.respond(reply(&request, 404, "Not Found")),
        }
    }

    /// Whether a Request-URI names a user of a home domain.
    fn names_user(&self, uri: &Uri) -> bool {
        match uri {
            Uri::Tel(_) => true,
            Uri::Sip(u) => {
                u.user.is_some()
                    && (self.config.domains.is_empty()
                        || self
                            .config
                            .domains
                            .iter()
                            .any(|d| d.eq_ignore_ascii_case(&u.host.to_string())))
            }
            Uri::Other(_) => false,
        }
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
    serve(endpoint, inbound, listener, config, shutdown).await
}

/// Serves on a bound SIP endpoint and SBI listener until `shutdown`
/// completes, registering with the NRF (if configured) meanwhile.
pub async fn serve<F>(
    endpoint: Endpoint,
    mut inbound: mpsc::Receiver<Inbound>,
    listener: TcpListener,
    config: Config,
    shutdown: F,
) -> anyhow::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let sbi: SocketAddr = listener.local_addr()?;
    let uri = Uri::parse(&config.name).context("the S-CSCF name must be a SIP URI")?;
    let Uri::Sip(uri) = uri else {
        anyhow::bail!("the S-CSCF name must be a sip: URI");
    };
    let trust = TrustDomain::parse(&config.sip.trusted).map_err(anyhow::Error::msg)?;
    let icscf = config
        .icscf
        .as_deref()
        .map(|n| loose_route(n, "the I-CSCF"))
        .transpose()?;
    let bgcf = config.bgcf.as_deref().map(|n| loose_route(n, "the BGCF")).transpose()?;
    let alternative = config
        .restoration
        .alternative_pcscf
        .as_deref()
        .map(|n| loose_route(n, "the alternative P-CSCF"))
        .transpose()?;
    let mut proxy_config = ProxyConfig::new(uri);
    proxy_config.aliases = config.sip.aliases.clone();
    let locator = Arc::new(Locator::new(config.sip.hosts.clone()));
    let proxy = Proxy::new(endpoint, locator, proxy_config);

    let client = SbiClient::for_nf("SCSCF", config.nrf.as_ref())?;
    let nf_instance_id = config
        .nrf
        .as_ref()
        .and_then(|n| n.nf_instance_id)
        .unwrap_or_else(Uuid::new_v4);
    let nrf = config.nrf.as_ref().map(|n| NrfClient::new(client.clone(), &n.api_root));
    let registration = config.nrf.as_ref().zip(nrf.clone()).map(|(nrf_config, nrf)| {
        let profile = corus_cscf::nrf::profile(nf_instance_id, corus_cscf::nrf::SCSCF, nrf_config, sbi, &[]);
        corus_cscf::nrf::register(nrf, profile)
    });
    let advertised = config
        .nrf
        .as_ref()
        .map_or(sbi, |n| corus_sbi::nrf::advertised_addr(n, sbi));
    let callback_uri = format!("{}://{advertised}{DEREG_CALLBACK}", corus_sbi::tls::scheme());

    let ifc_sets = config.ifc_sets.iter().map(|s| (s.id, s.ifcs.clone())).collect();
    let scscf = Arc::new_cyclic(|me| Scscf {
        isc: isc::AtAs::default(),
        ifc_sets,
        hss: Hss::new(client, nrf, config.hss.api_root.clone()),
        config,
        proxy,
        registrar: Registrar::default(),
        trust,
        icscf,
        bgcf,
        alternative,
        nf_instance_id,
        callback_uri,
        ue_locks: (0..UE_LOCKS).map(|_| Default::default()).collect(),
        notifier: regevent::Notifier::default(),
        unreachable: restoration::Unreachable::default(),
        me: me.clone(),
    });

    let sip = scscf.clone();
    let sip_task = tokio::spawn(async move {
        while let Some(item) = inbound.recv().await {
            let s = sip.clone();
            tokio::spawn(async move {
                match item {
                    Inbound::Request(server) => s.request(server).await,
                    Inbound::Ack(ack, _) => {
                        if let Err(e) = s.proxy.forward_ack(ack).await {
                            tracing::debug!(error = %e, "ACK not forwarded");
                        }
                    }
                    Inbound::Response(r, _) => {
                        if let Err(e) = s.proxy.forward_response(r).await {
                            tracing::debug!(error = %e, "response not forwarded");
                        }
                    }
                }
            });
        }
    });
    let expiry_task = tokio::spawn(expire(scscf.clone()));

    tracing::info!(
        sip = ?scscf.proxy.endpoint().local_addr(corus_sip::Transport::Udp),
        %sbi,
        name = scscf.config.name,
        %nf_instance_id,
        "S-CSCF serving"
    );
    let result = corus_sbi::server::serve(listener, router(scscf.clone()), shutdown).await;
    sip_task.abort();
    expiry_task.abort();
    if let Some(registration) = registration {
        registration.stop().await;
    }
    result.context("serving SBI")
}

/// A Route to a SIP URI, with `lr`.
fn loose_route(name: &str, what: &str) -> anyhow::Result<corus_sip::NameAddr> {
    match Uri::parse(name).with_context(|| format!("{what} must be a SIP URI"))? {
        Uri::Sip(mut u) => {
            u.params.set("lr", None);
            Ok(corus_sip::NameAddr::new(Uri::Sip(u)))
        }
        _ => anyhow::bail!("{what} must be a sip: URI"),
    }
}

/// Expires bindings each second; the HSS hears of registrations whose
/// last binding expired (`TIMEOUT_DEREGISTRATION`).
async fn expire(scscf: Arc<Scscf>) {
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    loop {
        tick.tick().await;
        let now = Instant::now();
        scscf.notifier.expire(now);
        scscf.isc.expire(now);
        for registration in scscf.registrar.expire(now) {
            let impi = registration.impi.clone();
            tracing::info!(%impi, "registration expired");
            scscf.notifier.ended(&scscf, &registration, regevent::Ended::Expired);
            isc::register(&scscf, &registration, ifc::RegisterType::De, None, None);
            let body = json!({
                "imsRegistrationType": "TIMEOUT_DEREGISTRATION",
                "cscfServerName": scscf.config.name,
            });
            if let Err(e) = scscf.hss.registration(&format!("impi-{impi}"), body).await {
                tracing::warn!(%impi, error = %e, "expiry not recorded at the HSS");
            }
        }
    }
}

fn router(scscf: Arc<Scscf>) -> Router {
    Router::new()
        .route(DEREG_CALLBACK, post(deregistered))
        .with_state(scscf)
}

/// The HSS's deregistration notification (TS 29.562 §5.2.2.2.2): the
/// user's registrations here end. The UE learns of it at its next
/// refresh, until the reg event package (RFC 3680) is served.
async fn deregistered(State(scscf): State<Arc<Scscf>>, axum::Json(body): axum::Json<Value>) -> StatusCode {
    let reason = body["deregReason"]["reasonCode"].as_str().unwrap_or("unknown");
    let mut impis: Vec<String> = body["impi"].as_str().map(str::to_owned).into_iter().collect();
    if let Some(more) = body["associatedImpis"].as_array() {
        impis.extend(more.iter().filter_map(|i| i.as_str().map(str::to_owned)));
    }
    for impi in impis {
        if let Some(registration) = scscf.registrar.remove(&impi) {
            tracing::info!(%impi, %reason, "deregistered by the HSS");
            scscf
                .notifier
                .ended(&scscf, &registration, regevent::Ended::Deactivated);
            isc::register(&scscf, &registration, ifc::RegisterType::De, None, None);
        }
    }
    StatusCode::NO_CONTENT
}
