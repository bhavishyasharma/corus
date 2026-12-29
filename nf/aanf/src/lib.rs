//! AKMA Anchor Function (TS 33.535, TS 29.535).
//!
//! The AUSF registers the K_AKMA and A-KID it derives after each primary
//! authentication (`Naanf_AKMA_AnchorKey_Register`); AFs in the operator's
//! network exchange an A-KID for their application key K_AF
//! (`Naanf_AKMA_ApplicationKey_Get`); a context can be removed
//! (`Naanf_AKMA_Context_Remove`). See [`akma`].
//!
//! The AKMA contexts are held in memory: a restarted AAnF has none until
//! the UEs authenticate again. Not yet: GPSI (`AKMA_GPSI_Support`), the
//! UDM's roaming status, notifications of AKMA service disabling.

pub mod akma;
pub mod config;
pub mod managed;

use std::future::Future;
use std::sync::Arc;

use anyhow::Context;
use corus_sbi::client::SbiClient;
use corus_sbi::nrf::{NrfClient, Registration, Service, advertised, nf_profile};
use tokio::net::TcpListener;
use uuid::Uuid;

pub use config::Config;

/// The services this AAnF offers.
pub const SERVICES: &[Service] = &[Service {
    name: "naanf-akma",
    api_version_in_uri: "v1",
    api_full_version: "1.2.0",
}];

/// The AAnF's shared state.
#[derive(Debug)]
pub struct Aanf {
    pub config: Config,
    pub nf_instance_id: Uuid,
    contexts: akma::Contexts,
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
    let local = listener.local_addr()?;
    let client = SbiClient::for_nf("AANF", config.nrf.as_ref())?;
    let nf_instance_id = config
        .nrf
        .as_ref()
        .and_then(|n| n.nf_instance_id)
        .unwrap_or_else(Uuid::new_v4);
    let registration = config.nrf.as_ref().map(|nrf_config| {
        let nrf = NrfClient::new(client.clone(), &nrf_config.api_root);
        let profile = nf_profile(nf_instance_id, "AANF", advertised(nrf_config, local), SERVICES);
        Registration::start(nrf, profile)
    });

    let aanf = Arc::new(Aanf {
        config,
        nf_instance_id,
        contexts: Default::default(),
    });
    tracing::info!(addr = %local, %nf_instance_id, "AAnF serving SBI");
    let result = corus_sbi::server::serve(listener, akma::router(aanf), shutdown).await;
    if let Some(registration) = registration {
        registration.stop().await;
    }
    result.context("serving SBI")
}
