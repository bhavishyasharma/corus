//! Security Edge Protection Proxy (TS 23.501 §6.2.17, TS 33.501 §5.9.3.2,
//! TS 29.573; ADR 0025): the one way between this PLMN's NFs and those of
//! its partners.
//!
//! It listens twice:
//!
//! - on the **SBI**, for the PLMN's own NFs and SCP: a request with a
//!   partner's NF in `3gpp-Sbi-Target-apiRoot` goes to that partner's SEPP
//!   ([`forward`]);
//! - on **N32**, for the partners' SEPPs, always over mutual TLS with the
//!   SEPP's inter-domain certificate, trusting each partner's CA for that
//!   partner's PLMNs only ([`corus_sbi::interconnect`]): the handshake
//!   (N32-c, [`handshake`]), and the partners' NFs' requests (N32-f).
//!
//! NFs that do not use `3gpp-Sbi-Target-apiRoot` may have partners' NFs
//! under this SEPP's name instead ([`telescopic`]).
//!
//! Partners may see this PLMN's NFs by hidden names only ([`hiding`]).
//!
//! N32-f is protected with TLS, or, for partners reached through roaming
//! intermediaries, with PRINS (ADR 0026): the SEPPs agree on keys
//! ([`prins`]) and exchange each message as an encrypted object ([`n32f`]),
//! which goes by way of the intermediary next to this SEPP ([`ri`]) and has
//! what intermediaries changed in it ([`modify`]). The contexts the
//! handshakes agree on are kept in memory; lost ones are negotiated again.

pub mod config;
pub mod forward;
pub mod handshake;
pub mod hiding;
pub mod jwe;
pub mod managed;
pub mod modify;
mod n32c;
pub mod n32f;
pub mod placement;
pub mod prins;
pub mod reformat;
pub mod rename;
pub mod ri;
pub mod telescopic;

use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use anyhow::Context as _;
use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::routing::{get, post};
use corus_sbi::client::SbiClient;
use corus_sbi::interconnect::{PlmnAnchors, PlmnDomain, is_under};
use corus_sbi::nrf::{NrfClient, Registration, advertised, nf_profile};
use corus_sbi::tls::{Identity, Tls};
use tokio::net::TcpListener;
use tokio::sync::{Notify, watch};

pub use config::Config;
use config::{Peer, domains};
use handshake::{Exchange, N32Context};
use hiding::Hiding;
use modify::Rules;
use ri::Ri;
use telescopic::Telescope;

/// How often a handshake is tried with the partners without a context.
const RETRY_EVERY: Duration = Duration::from_secs(10);

/// A partner's SEPP, and what was agreed with it.
#[derive(Debug)]
pub struct PeerState {
    pub config: Peer,
    pub plmns: Vec<PlmnDomain>,
    context: Mutex<Option<Arc<N32Context>>>,
    /// Held while this SEPP negotiates.
    negotiating: tokio::sync::Mutex<()>,
    /// Whether a request of this SEPP's awaits its answer (TS 29.573
    /// §5.2.2, collisions).
    awaiting: AtomicBool,
    /// The parameter exchange with it, for PRINS.
    exchange: Mutex<Exchange>,
    /// Notified of a new context.
    arrived: Notify,
    /// Whether it is being told of a message that was not processed.
    telling: AtomicBool,
    /// The roaming intermediary that it is reached through.
    pub ri: Option<Arc<Ri>>,
    /// What that may change in its messages.
    pub(crate) rules: Rules,
    /// What its own may, if this SEPP knows without being told.
    pub(crate) partner_rules: Option<Rules>,
    /// Whether an intermediary has told not to connect to it again. A
    /// handshake that it starts ends that.
    barred: AtomicBool,
    /// What it is told PRINS encrypts, made when it is first needed.
    protection_policy: OnceLock<serde_json::Value>,
    bucket: Mutex<Bucket>,
}

/// A token bucket of a second's requests.
#[derive(Debug)]
struct Bucket {
    tokens: f64,
    at: Instant,
}

impl PeerState {
    fn new(config: Peer, intermediaries: &[Arc<Ri>]) -> anyhow::Result<Self> {
        let rules = |m: &[_]| Rules::configured(m).map_err(anyhow::Error::msg);
        let is_its = |r: &&Arc<Ri>| {
            config
                .intermediary
                .as_deref()
                .is_some_and(|i| i.eq_ignore_ascii_case(&r.config.fqdn))
        };
        Ok(PeerState {
            ri: intermediaries.iter().find(is_its).cloned(),
            rules: rules(&config.modifiable)?,
            partner_rules: config.partner_modifiable.as_deref().map(rules).transpose()?,
            barred: AtomicBool::new(false),
            plmns: domains(&config.plmns)?,
            bucket: Mutex::new(Bucket {
                tokens: config.max_requests_per_second.unwrap_or(0).into(),
                at: Instant::now(),
            }),
            config,
            context: Mutex::default(),
            negotiating: tokio::sync::Mutex::default(),
            awaiting: AtomicBool::new(false),
            exchange: Mutex::default(),
            arrived: Notify::new(),
            telling: AtomicBool::new(false),
            protection_policy: OnceLock::new(),
        })
    }

    /// The N32 context with it, if there is one.
    pub fn context(&self) -> Option<Arc<N32Context>> {
        self.context.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    fn set_context(&self, context: Option<Arc<N32Context>>) {
        // The old one's N32-f connections close with its client.
        *self.context.lock().unwrap_or_else(|e| e.into_inner()) = context;
        self.arrived.notify_waiters();
    }

    /// The context, waiting for one if there is none.
    async fn context_within(&self, limit: Duration) -> Option<Arc<N32Context>> {
        let mut arrived = std::pin::pin!(self.arrived.notified());
        arrived.as_mut().enable();
        if self.context().is_none() {
            let _ = tokio::time::timeout(limit, arrived).await;
        }
        self.context()
    }

    /// Drop `context`, unless another has replaced it.
    fn forget(&self, context: &Arc<N32Context>) {
        let mut current = self.context.lock().unwrap_or_else(|e| e.into_inner());
        if current.as_ref().is_some_and(|c| Arc::ptr_eq(c, context)) {
            *current = None;
        }
    }

    fn exchange(&self) -> MutexGuard<'_, Exchange> {
        self.exchange.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Whether a connection of the client with this certificate brings its
    /// messages of N32-f: its SEPP, or the intermediary before it.
    fn is_reached_by(&self, client: &Identity, fqdns: &[String]) -> bool {
        match &self.ri {
            Some(ri) => client.dns_names.iter().any(|n| is_under(n, ri.domain())),
            None => fqdns.iter().any(|f| client.has_dns_name(f)),
        }
    }

    /// Whether the partner may send a request now (its rate limit).
    fn admit(&self) -> bool {
        let Some(rate) = self.config.max_requests_per_second.map(f64::from) else {
            return true;
        };
        let mut bucket = self.bucket.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        bucket.tokens = (bucket.tokens + now.duration_since(bucket.at).as_secs_f64() * rate).min(rate);
        bucket.at = now;
        if bucket.tokens < 1.0 {
            return false;
        }
        bucket.tokens -= 1.0;
        true
    }

    /// Whether it is being told of a message that was not processed.
    pub fn is_being_told(&self) -> bool {
        self.telling.load(Ordering::Acquire)
    }

    fn awaiting(&self) -> bool {
        self.awaiting.load(Ordering::Acquire)
    }
}

/// The SEPP's shared state.
#[derive(Debug)]
pub struct Sepp {
    pub config: Config,
    pub nf_instance_id: uuid::Uuid,
    /// The SEPP's PLMN.
    pub plmns: Vec<PlmnDomain>,
    pub peers: Vec<PeerState>,
    /// Its identity on N32.
    tls: Tls,
    anchors: Arc<PlmnAnchors>,
    /// To this PLMN's NFs, through the SCP if there is one.
    client: SbiClient,
    /// If it gives partners' NFs telescopic FQDNs.
    pub(crate) telescope: Option<Telescope>,
    /// If it hides this PLMN's NFs from partners.
    pub(crate) hiding: Option<Hiding>,
}

/// The SBI: requests of this PLMN's NFs for partners', and the SEPP's own
/// service.
fn sbi_router(sepp: Arc<Sepp>) -> Router {
    Router::new()
        .route(telescopic::MAPPING, get(telescopic::mapping))
        .route_layer(axum::middleware::from_fn(corus_sbi::authz::authorize))
        .fallback(forward::outbound)
        .with_state(sepp)
}

/// N32: the handshake, and the partners' NFs' requests.
fn n32_router(sepp: Arc<Sepp>) -> Router {
    Router::new()
        .route(handshake::EXCHANGE_CAPABILITY, post(handshake::exchange_capability))
        .route(handshake::EXCHANGE_PARAMS, post(handshake::exchange_params))
        .route(handshake::N32F_TERMINATE, post(handshake::n32f_terminate))
        .route(handshake::N32F_ERROR, post(handshake::n32f_error))
        .route(
            n32f::PROCESS,
            post(n32f::process)
                .options(n32f::options)
                .layer(DefaultBodyLimit::max(n32f::LARGEST)),
        )
        .fallback(forward::inbound)
        .with_state(sepp)
}

/// Negotiate with every partner this SEPP starts handshakes with, whenever
/// there is no context with it, or its keys are nearly used up.
async fn keep(sepp: Arc<Sepp>) {
    let mut every = tokio::time::interval(RETRY_EVERY);
    loop {
        every.tick().await;
        let mut tasks = tokio::task::JoinSet::new();
        for i in 0..sepp.peers.len() {
            let peer = &sepp.peers[i];
            if !peer.config.initiate || peer.barred.load(Ordering::Acquire) {
                continue;
            }
            let context = peer.context();
            let keys = context.as_ref().and_then(|c| c.prins.as_ref()?.current());
            if context.is_none() || keys.is_some_and(|k| k.worn()) {
                let sepp = sepp.clone();
                tasks.spawn(async move {
                    if sepp.peers[i].context().is_some() {
                        return handshake::renew(&sepp, &sepp.peers[i]).await;
                    }
                    if let Err(e) = handshake::context(&sepp, &sepp.peers[i]).await {
                        let why = e.problem.detail.unwrap_or_default();
                        tracing::warn!(peer = %sepp.peers[i].config.fqdn, %why, "no N32 context");
                    }
                });
            }
        }
        while tasks.join_next().await.is_some() {}
    }
}

/// Bind the configured addresses and serve until `shutdown` completes.
pub async fn run<F>(config: Config, shutdown: F) -> anyhow::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let bind = async |addr| TcpListener::bind(addr).await.with_context(|| format!("binding {addr}"));
    let (sbi, n32) = (bind(config.sbi.bind).await?, bind(config.n32.bind).await?);
    serve(sbi, n32, config, shutdown).await
}

/// Serve on listeners already bound until `shutdown` completes, registered
/// with the NRF (if configured) meanwhile.
pub async fn serve<F>(sbi: TcpListener, n32: TcpListener, config: Config, shutdown: F) -> anyhow::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    serve_with(sbi, n32, config, shutdown, |_| {}).await
}

/// [`serve`], handing the SEPP's state to `started` first.
pub async fn serve_with<F>(
    sbi: TcpListener,
    n32: TcpListener,
    config: Config,
    shutdown: F,
    started: impl FnOnce(Arc<Sepp>),
) -> anyhow::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let config = config.with_defaults();
    config.check()?;
    let anchors = Arc::new(config.anchors()?);
    let files = config
        .n32
        .tls
        .clone()
        .context("N32 needs the SEPP's certificate (TS 33.501 §13.1.2)")?;
    let tls = Tls::load_by_plmn(files, anchors.clone()).context("the SEPP's certificate on N32")?;
    for peer in &config.peers {
        if let Some(address) = peer.address {
            corus_sbi::client::learn(&peer.fqdn, address);
        }
    }
    for ri in &config.intermediaries {
        if let Some(address) = ri.address {
            corus_sbi::client::learn(&ri.fqdn, address);
        }
    }
    let intermediaries: Vec<Arc<Ri>> = config
        .intermediaries
        .iter()
        .cloned()
        .map(Ri::new)
        .map(Arc::new)
        .collect();

    let local = sbi.local_addr()?;
    let n32_local = n32.local_addr()?;
    let nf_instance_id = config
        .nrf
        .as_ref()
        .and_then(|n| n.nf_instance_id)
        .unwrap_or_else(uuid::Uuid::new_v4);
    let partners = domains(&config.peers.iter().flat_map(|p| p.plmns.clone()).collect::<Vec<_>>())?;
    let telescope = config.telescopic.as_ref().map(|t| {
        let https = corus_sbi::tls::installed().is_some();
        Telescope::new(&config.fqdn, local.port(), https, partners, &t.nfs)
    });
    let wildcard = format!("*.{}", config.fqdn);
    if telescope.is_some()
        && corus_sbi::tls::installed()
            .is_some_and(|t| !t.identity().dns_names.iter().any(|n| n.eq_ignore_ascii_case(&wildcard)))
    {
        tracing::warn!("NFs cannot use telescopic FQDNs: the SBI certificate is not for {wildcard}");
    }
    let services: &[_] = if telescope.is_some() {
        &[telescopic::SERVICE]
    } else {
        &[]
    };
    let registration = config.nrf.as_ref().map(|nrf_config| {
        let nrf = NrfClient::new(SbiClient::new()?, &nrf_config.api_root);
        let profile = nf_profile(nf_instance_id, "SEPP", advertised(nrf_config, local), services);
        anyhow::Ok(Registration::start(
            nrf,
            with_sepp_info(&profile, &config, local.port())?,
        ))
    });
    let registration = registration.transpose()?;
    let sepp = Arc::new(Sepp {
        client: SbiClient::new()?.with_scp(config.nrf.as_ref().and_then(|n| n.scp.as_deref())),
        plmns: domains(&config.plmns)?,
        peers: config
            .peers
            .iter()
            .cloned()
            .map(|p| PeerState::new(p, &intermediaries))
            .collect::<anyhow::Result<_>>()?,
        nf_instance_id,
        tls: tls.clone(),
        anchors,
        telescope,
        hiding: config.hiding()?,
        config,
    });
    started(sepp.clone());
    tracing::info!(sbi = %local, n32 = %n32_local, %nf_instance_id, fqdn = %sepp.config.fqdn, "SEPP serving");

    let (stop, stopped) = watch::channel(false);
    let until = |mut stopped: watch::Receiver<bool>| async move {
        let _ = stopped.wait_for(|s| *s).await;
    };
    let reload = tls.watch();
    let keeper = tokio::spawn(keep(sepp.clone()));
    let stopping = {
        let sepp = sepp.clone();
        let keeper = keeper.abort_handle();
        tokio::spawn(async move {
            shutdown.await;
            keeper.abort();
            handshake::terminate_all(&sepp).await;
            let _ = stop.send(true);
        })
    };
    let result = tokio::try_join!(
        corus_sbi::server::serve_as_is(sbi, sbi_router(sepp.clone()), until(stopped.clone())),
        corus_sbi::server::serve_exporting(n32, n32_router(sepp.clone()), tls, prins::EXPORTER, until(stopped)),
    );
    stopping.abort();
    keeper.abort();
    reload.abort();
    if let Some(registration) = registration {
        registration.stop().await;
    }
    result.map(drop).context("serving")
}

/// The profile with what a SEPP says of itself (TS 29.510 `SeppInfo`): the
/// PLMNs and SNPNs reachable through it, and for what.
fn with_sepp_info(
    profile: &corus_sbi_models::NnrfNfManagementNfProfile,
    config: &Config,
    port: u16,
) -> anyhow::Result<corus_sbi_models::NnrfNfManagementNfProfile> {
    let mut doc = serde_json::to_value(profile)?;
    let mut info = serde_json::json!({ "seppPorts": { corus_sbi::tls::scheme(): port } });
    let mut plmns: Vec<&config::Plmn> = Vec::new();
    let mut purposes: Vec<&String> = Vec::new();
    for peer in &config.peers {
        plmns.extend(peer.plmns.iter().filter(|p| !plmns.contains(p)).collect::<Vec<_>>());
        purposes.extend(
            peer.purposes
                .iter()
                .filter(|p| !purposes.contains(p))
                .collect::<Vec<_>>(),
        );
    }
    let (snpns, mut plmns): (Vec<_>, Vec<_>) = plmns.into_iter().partition(|p| p.nid.is_some());
    // Without a list it would reach any PLMN: a dummy says none.
    let none = config::Plmn {
        mcc: "000".into(),
        mnc: "00".into(),
        nid: None,
    };
    if plmns.is_empty() && !snpns.is_empty() {
        plmns.push(&none);
    }
    for (name, networks) in [("remotePlmnList", plmns), ("remoteSnpnList", snpns)] {
        if !networks.is_empty() {
            info[name] = serde_json::json!(networks);
        }
    }
    if !purposes.is_empty() {
        info["n32Purposes"] = serde_json::json!(purposes);
    }
    doc["seppInfo"] = info;
    doc["fqdn"] = serde_json::json!(config.fqdn);
    let is_snpn = config.plmns.iter().any(|p| p.nid.is_some());
    let list = if is_snpn { "snpnList" } else { "plmnList" };
    doc[list] = serde_json::json!(config.plmns);
    Ok(serde_json::from_value(doc)?)
}
