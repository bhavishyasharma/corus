//! Unified Data Management (TS 23.501 §6.2.7, TS 29.503).
//!
//! Implemented so far: `Nudm_SubscriberDataManagement` for access and
//! mobility, SMF selection and session management data ([`sdm`]), and the
//! `Nudm_UEAuthentication` service ([`ueau`]):
//! 5G-AKA authentication vectors with SQN management and resynchronisation,
//! and authentication result recording. SUCIs with the null protection
//! scheme are resolved ([`suci`]). Subscription data is read from the UDR
//! configured in [`config::UdrConfig`].

pub mod config;
pub mod sdm;
pub mod suci;
pub mod udr;
pub mod ueau;

use std::future::Future;
use std::sync::Arc;

use anyhow::Context;
use corus_sbi::client::SbiClient;
use corus_sbi::nrf::{NrfClient, Registration, Service, advertised_addr, nf_profile};
use tokio::net::TcpListener;

pub use config::Config;
use udr::UdrClient;
use uuid::Uuid;

/// The services this UDM offers.
pub const SERVICES: &[Service] = &[
    Service {
        name: "nudm-ueau",
        api_version_in_uri: "v1",
        api_full_version: "1.4.0",
    },
    Service {
        name: "nudm-sdm",
        api_version_in_uri: "v2",
        api_full_version: "2.4.2",
    },
];

/// Number of locks that serialise SQN claims per UE (see [`Udm::ue_lock`]).
const UE_LOCKS: usize = 256;

/// The UDM's shared state.
#[derive(Debug)]
pub struct Udm {
    pub config: Config,
    pub udr: UdrClient,
    ue_locks: Vec<tokio::sync::Mutex<()>>,
}

impl Udm {
    pub fn new(config: Config, udr: UdrClient) -> Self {
        Udm {
            config,
            udr,
            ue_locks: (0..UE_LOCKS).map(|_| tokio::sync::Mutex::new(())).collect(),
        }
    }

    /// A lock that requests for one UE share (as do some other UEs: the
    /// locks are striped by a hash of the SUPI, so memory stays bounded).
    /// It keeps requests through this UDM from racing for the UE's SQN;
    /// across UDM instances the UDR's conditional update does that.
    pub fn ue_lock(&self, supi: &str) -> &tokio::sync::Mutex<()> {
        use std::hash::{BuildHasher, BuildHasherDefault, DefaultHasher};
        let hash = BuildHasherDefault::<DefaultHasher>::default().hash_one(supi);
        &self.ue_locks[(hash % UE_LOCKS as u64) as usize]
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
    let local = listener.local_addr()?;
    let client = SbiClient::for_nf(config.nrf.as_ref())?;
    let nrf = config.nrf.as_ref().map(|n| NrfClient::new(client.clone(), &n.api_root));
    let udr = match (&config.udr.api_root, &nrf) {
        (Some(root), _) => UdrClient::fixed(client.clone(), root),
        (None, Some(nrf)) => UdrClient::discovered(client.clone(), nrf.clone()),
        (None, None) => anyhow::bail!("configure [udr] api-root or an [nrf] to discover the UDR through"),
    };
    let registration = config.nrf.as_ref().zip(nrf).map(|(nrf_config, nrf)| {
        let id = nrf_config.nf_instance_id.unwrap_or_else(Uuid::new_v4);
        Registration::start(nrf, nf_profile(id, "UDM", advertised_addr(nrf_config, local), SERVICES))
    });

    let udm = Arc::new(Udm::new(config, udr));
    tracing::info!(addr = %local, "UDM serving SBI");
    let result = corus_sbi::server::serve(listener, ueau::router(udm.clone()).merge(sdm::router(udm)), shutdown).await;
    if let Some(registration) = registration {
        registration.stop().await;
    }
    result.context("serving SBI")
}
