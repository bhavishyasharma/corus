//! Charging Function (TS 32.290, TS 32.291).
//!
//! Implemented so far: `Nchf_ConvergedCharging` ([`charging`]) for PDU
//! sessions: the SMF opens a charging session per PDU session and reports
//! its usage; online, the CHF grants volume from the subscriber's balance.
//! Each closed session leaves a charging record in the CDR file. And
//! `Nchf_SpendingLimitControl` ([`spending`]): policy counters of each
//! subscriber's charged usage, for the PCF. The CHF registers with the NRF
//! when one is configured.

pub mod charging;
pub mod config;
pub mod managed;
pub mod spending;

use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex};

use anyhow::Context;
use corus_sbi::client::SbiClient;
use corus_sbi::nrf::{NrfClient, Registration, Service, advertised_addr, nf_profile};
use serde_json::Value;
use tokio::net::TcpListener;

pub use config::Config;

/// The services this CHF offers.
pub const SERVICES: &[Service] = &[
    Service {
        name: "nchf-convergedcharging",
        api_version_in_uri: "v3",
        api_full_version: "3.3.2",
    },
    Service {
        name: "nchf-spendinglimitcontrol",
        api_version_in_uri: "v1",
        api_full_version: "1.4.0",
    },
];

/// The CHF's shared state.
#[derive(Debug)]
pub struct Chf {
    pub config: Config,
    pub nf_instance_id: uuid::Uuid,
    sessions: Mutex<HashMap<String, charging::Session>>,
    /// Online charging: what is left of each subscriber's balance.
    balances: Mutex<HashMap<String, u64>>,
    /// The charging records written, in order.
    records: Mutex<Vec<Value>>,
    /// Each subscriber's charged usage so far, in octets.
    spent: Mutex<HashMap<String, u64>>,
    subscriptions: Mutex<HashMap<String, spending::Subscription>>,
    client: SbiClient,
}

impl Chf {
    fn sessions(&self) -> std::sync::MutexGuard<'_, HashMap<String, charging::Session>> {
        self.sessions.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The number of open charging sessions.
    pub fn session_count(&self) -> usize {
        self.sessions().len()
    }

    /// What is left of a subscriber's balance, if the CHF has seen it.
    pub fn balance_of(&self, supi: &str) -> Option<u64> {
        self.balances
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(supi)
            .copied()
    }

    /// A subscriber's charged usage so far, in octets.
    pub fn spent_by(&self, supi: &str) -> u64 {
        self.spent
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(supi)
            .copied()
            .unwrap_or(0)
    }

    /// The number of spending limit subscriptions.
    pub fn subscription_count(&self) -> usize {
        self.subscriptions.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    /// The charging records of the sessions closed so far.
    pub fn records(&self) -> Vec<Value> {
        self.records.lock().unwrap_or_else(|e| e.into_inner()).clone()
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

/// Serve on an already bound listener until `shutdown` completes,
/// registering with the NRF (if configured) meanwhile.
pub async fn serve<F>(listener: TcpListener, config: Config, shutdown: F) -> anyhow::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    serve_with(listener, config, shutdown, |_| {}).await
}

/// [`serve`], handing the CHF's state to `started` first.
pub async fn serve_with<F>(
    listener: TcpListener,
    config: Config,
    shutdown: F,
    started: impl FnOnce(Arc<Chf>),
) -> anyhow::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    config.validate()?;
    let local = listener.local_addr()?;
    let nf_instance_id = config
        .nrf
        .as_ref()
        .and_then(|n| n.nf_instance_id)
        .unwrap_or_else(uuid::Uuid::new_v4);
    let registration = match &config.nrf {
        Some(nrf_config) => {
            let nrf = NrfClient::new(SbiClient::new()?, &nrf_config.api_root);
            let profile = nf_profile(nf_instance_id, "CHF", advertised_addr(nrf_config, local), SERVICES);
            Some(Registration::start(nrf, profile))
        }
        None => None,
    };
    let client = SbiClient::for_nf(config.nrf.as_ref())?;
    let chf = Arc::new(Chf {
        config,
        nf_instance_id,
        sessions: Mutex::default(),
        balances: Mutex::default(),
        records: Mutex::default(),
        spent: Mutex::default(),
        subscriptions: Mutex::default(),
        client,
    });
    started(chf.clone());
    tracing::info!(addr = %local, %nf_instance_id, online = chf.config.online.is_some(), "CHF serving SBI");
    let router = charging::router(chf.clone()).merge(spending::router(chf));
    let result = corus_sbi::server::serve(listener, router, shutdown).await;
    if let Some(registration) = registration {
        registration.stop().await;
    }
    result.context("serving SBI")
}
