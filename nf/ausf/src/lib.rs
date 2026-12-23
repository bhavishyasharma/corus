//! Authentication Server Function (TS 23.501 §6.2.8, TS 29.509).
//!
//! Implemented so far: the `Nausf_UEAuthentication` service for 5G-AKA
//! and EAP-AKA' ([`ueauth`]), and AKMA key derivation and registration
//! with the AAnF ([`akma`]). The UDM is configured or discovered through the NRF, and
//! the AUSF registers with the NRF when one is configured.

pub mod akma;
pub mod config;
pub mod keys;
pub mod managed;
pub mod serving_network;
pub mod ueauth;

use std::future::Future;
use std::sync::Arc;

use anyhow::Context;
use corus_sbi::client::SbiClient;
use corus_sbi::nrf::{NrfClient, Registration, Service, advertised, nf_profile};
use corus_sbi::{Cause, SbiError};
use tokio::net::TcpListener;
use uuid::Uuid;

pub use config::Config;

/// The services this AUSF offers.
pub const SERVICES: &[Service] = &[Service {
    name: "nausf-auth",
    api_version_in_uri: "v1",
    api_full_version: "1.4.0",
}];

/// The AUSF's shared state.
#[derive(Debug)]
pub struct Ausf {
    pub config: Config,
    pub nf_instance_id: Uuid,
    pub client: SbiClient,
    pub nrf: Option<NrfClient>,
    contexts: ueauth::Contexts,
    /// The latest K_AUSF of each SUPI.
    pub keys: keys::Keys,
}

impl Ausf {
    /// The UDM to use: configured, or else discovered through the NRF.
    pub async fn udm_api_root(&self) -> Result<String, SbiError> {
        if let Some(root) = &self.config.udm.api_root {
            return Ok(root.trim_end_matches('/').to_string());
        }
        let Some(nrf) = &self.nrf else {
            return Err(SbiError::new(
                Cause::SystemFailure,
                "no UDM configured and no NRF to discover one",
            ));
        };
        match nrf.discover_api_root("UDM", "AUSF", "nudm-ueau").await {
            Ok(Some(root)) => Ok(root),
            Ok(None) => Err(SbiError::new(Cause::SystemFailure, "no UDM found through the NRF")),
            Err(e) => {
                tracing::error!(error = %e, "UDM discovery failed");
                Err(SbiError::new(Cause::SystemFailure, "UDM discovery failed"))
            }
        }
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
    let local = listener.local_addr()?;
    let client = SbiClient::for_nf(config.nrf.as_ref())?;
    let nf_instance_id = config
        .nrf
        .as_ref()
        .and_then(|n| n.nf_instance_id)
        .unwrap_or_else(Uuid::new_v4);
    let nrf = config.nrf.as_ref().map(|n| NrfClient::new(client.clone(), &n.api_root));
    let registration = config.nrf.as_ref().zip(nrf.clone()).map(|(nrf_config, nrf)| {
        let profile = nf_profile(nf_instance_id, "AUSF", advertised(nrf_config, local), SERVICES);
        Registration::start(nrf, profile)
    });

    if config.plmn_list.is_empty() {
        tracing::warn!("no PLMNs configured: any serving network name is taken (TS 33.501 §6.1.2)");
    }
    let ausf = Arc::new(Ausf {
        config,
        nf_instance_id,
        client,
        nrf,
        contexts: Default::default(),
        keys: Default::default(),
    });
    tracing::info!(addr = %local, %nf_instance_id, "AUSF serving SBI");
    let result = corus_sbi::server::serve(listener, ueauth::router(ausf), shutdown).await;
    if let Some(registration) = registration {
        registration.stop().await;
    }
    result.context("serving SBI")
}
