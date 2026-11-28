//! Unified Data Management (TS 23.501 §6.2.7, TS 29.503).
//!
//! Implemented so far: the `Nudm_UEAuthentication` service ([`ueau`]):
//! 5G-AKA authentication vectors with SQN management and resynchronisation,
//! and authentication result recording. SUCIs with the null protection
//! scheme are resolved ([`suci`]). Subscription data is read from the UDR
//! configured in [`config::UdrConfig`].

pub mod config;
pub mod suci;
pub mod udr;
pub mod ueau;

use std::future::Future;
use std::sync::Arc;

use anyhow::Context;
use corus_sbi::client::SbiClient;
use tokio::net::TcpListener;

pub use config::Config;
use udr::UdrClient;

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
    let udr = UdrClient::new(SbiClient::new()?, &config.udr.api_root);
    let udm = Arc::new(Udm::new(config, udr));
    tracing::info!(addr = %listener.local_addr()?, udr = %udm.config.udr.api_root, "UDM serving SBI");
    corus_sbi::server::serve(listener, ueau::router(udm), shutdown)
        .await
        .context("serving SBI")
}
