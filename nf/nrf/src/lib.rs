//! Network Repository Function (TS 23.501 §6.2.6, TS 29.510).
//!
//! Implemented so far: the `Nnrf_NFManagement` service's NF register, update,
//! heartbeat, deregister and read operations ([`nfm`]), with NFs marked
//! `SUSPENDED` when their heartbeats stop, and its NF status subscriptions
//! and notifications ([`subscriptions`]); the `Nnrf_NFDiscovery` service's
//! NF discover operation ([`disc`]); and `Nnrf_AccessToken` ([`token`]);
//! these two also for and from other PLMNs ([`interplmn`]).
//! Profiles and subscriptions are held in memory.

pub mod config;
pub mod disc;
pub mod interplmn;
pub mod managed;
pub mod nfm;
pub mod registry;
pub mod subscriptions;
pub mod token;

use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Context;
use http::{HeaderMap, Uri, header};
use tokio::net::TcpListener;

pub use config::Config;
use registry::Registry;

/// How often to look for NFs whose heartbeats are overdue.
const HEARTBEAT_CHECK_INTERVAL: Duration = Duration::from_secs(1);

/// The NRF's shared state.
#[derive(Debug)]
pub struct Nrf {
    pub config: Config,
    pub registry: Registry,
    pub subscriptions: subscriptions::Subscriptions,
    /// Tokens of other PLMNs' NRFs ([`interplmn`]).
    pub partner_tokens: interplmn::Tokens,
}

impl Nrf {
    pub fn new(config: Config) -> Self {
        let registry = Registry::new(config.nf_management.clone());
        Nrf {
            config,
            registry,
            subscriptions: Default::default(),
            partner_tokens: Default::default(),
        }
    }

    /// The URI prefix of this NRF's NF management API, such as
    /// `http://nrf.example.org/nnrf-nfm/v1`: from the configured `api-root`,
    /// or else from the authority the request was sent to.
    pub fn api_root(&self, headers: &HeaderMap, uri: &Uri) -> String {
        let root = match &self.config.sbi.api_root {
            Some(root) => root.trim_end_matches('/').to_string(),
            None => {
                let authority = uri
                    .authority()
                    .map(|a| a.to_string())
                    .or_else(|| headers.get(header::HOST)?.to_str().ok().map(str::to_string))
                    .unwrap_or_else(|| self.config.sbi.bind.to_string());
                format!("{}://{authority}", corus_sbi::tls::scheme())
            }
        };
        format!("{root}{}", nfm::BASE_PATH)
    }
}

/// Bind the configured address and serve until `shutdown` completes.
pub async fn run<F>(config: Config, shutdown: F) -> anyhow::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let listener = TcpListener::bind(config.sbi.bind)
        .await
        .with_context(|| format!("binding {}", config.sbi.bind))?;
    serve(listener, config, shutdown).await
}

/// Serve on an already bound listener until `shutdown` completes.
pub async fn serve<F>(listener: TcpListener, config: Config, shutdown: F) -> anyhow::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    // Its own services' tokens are for producers of its PLMNs.
    config.check()?;
    corus_sbi::interconnect::serves(config.plmn_list.iter().filter_map(|p| p.domain()));
    let nrf = Arc::new(Nrf::new(config));
    tracing::info!(addr = %listener.local_addr()?, "NRF serving SBI");
    let watchdog = tokio::spawn(watch_heartbeats(nrf.clone()));
    let notifier = nrf
        .registry
        .changes()
        .map(|changes| tokio::spawn(subscriptions::notify(nrf.clone(), changes)));
    let result = corus_sbi::server::serve(
        listener,
        nfm::router(nrf.clone())
            .merge(subscriptions::router(nrf.clone()))
            .merge(disc::router(nrf.clone()))
            .merge(token::router(nrf)),
        shutdown,
    )
    .await;
    watchdog.abort();
    if let Some(notifier) = notifier {
        notifier.abort();
    }
    result.context("serving SBI")
}

/// Mark NFs `SUSPENDED` when their heartbeats are overdue (TS 29.510
/// §5.2.2.3.2), and remove expired subscriptions.
async fn watch_heartbeats(nrf: Arc<Nrf>) {
    let mut tick = tokio::time::interval(HEARTBEAT_CHECK_INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tick.tick().await;
        for id in nrf.registry.suspend_overdue(Instant::now()) {
            tracing::warn!(nf_instance_id = %id, "heartbeat overdue; NF suspended");
        }
        for id in nrf.subscriptions.expire(std::time::SystemTime::now()) {
            tracing::info!(subscription = %id, "NF status subscription expired");
        }
    }
}
