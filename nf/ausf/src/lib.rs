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
pub mod protection;
pub mod serving_network;
pub mod store;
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
pub const SERVICES: &[Service] = &[
    Service {
        name: "nausf-auth",
        api_version_in_uri: "v1",
        api_full_version: "1.4.0",
    },
    Service {
        name: "nausf-sorprotection",
        api_version_in_uri: "v1",
        api_full_version: "1.4.0",
    },
    Service {
        name: "nausf-upuprotection",
        api_version_in_uri: "v1",
        api_full_version: "1.4.1",
    },
];

/// The AUSF's shared state.
#[derive(Debug)]
pub struct Ausf {
    pub config: Config,
    pub nf_instance_id: Uuid,
    pub client: SbiClient,
    pub nrf: Option<NrfClient>,
    /// Authentications in progress and K_AUSF: in the UDSF if there is one.
    pub store: Arc<store::Store>,
    /// The latest K_AUSF of each SUPI.
    pub keys: keys::Keys,
}

/// The subscriber a UDM is to serve (TS 23.501 §6.3.8).
#[derive(Debug, Clone, Copy)]
pub struct Subscriber<'a> {
    pub supi_or_suci: &'a str,
    /// The routing indicator the SEAF gave, else the SUCI's.
    pub routing_indicator: Option<&'a str>,
    /// The UDM group the SEAF gave.
    pub udm_group_id: Option<&'a str>,
}

impl Subscriber<'_> {
    fn discovery(&self) -> Vec<(&'static str, String)> {
        corus_sbi::nrf::subscriber_params(self.supi_or_suci, self.routing_indicator, self.udm_group_id)
    }
}

impl Ausf {
    /// The UDM for a subscriber: configured, or else discovered through
    /// the NRF by the subscriber (TS 23.501 §6.3.8).
    pub async fn udm_api_root(&self, subscriber: &Subscriber<'_>) -> Result<String, SbiError> {
        if let Some(root) = &self.config.udm.api_root {
            return Ok(root.trim_end_matches('/').to_string());
        }
        let Some(nrf) = &self.nrf else {
            return Err(SbiError::new(
                Cause::SystemFailure,
                "no UDM configured and no NRF to discover one",
            ));
        };
        match nrf
            .discover_api_root_with("UDM", "AUSF", "nudm-ueau", &subscriber.discovery())
            .await
        {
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
    let client = SbiClient::for_nf("AUSF", config.nrf.as_ref())?;
    let nf_instance_id = config
        .nrf
        .as_ref()
        .and_then(|n| n.nf_instance_id)
        .unwrap_or_else(Uuid::new_v4);
    let nrf = config.nrf.as_ref().map(|n| NrfClient::new(client.clone(), &n.api_root));
    let registration = config.nrf.as_ref().zip(nrf.clone()).map(|(nrf_config, nrf)| {
        let mut profile = nf_profile(nf_instance_id, "AUSF", advertised(nrf_config, local), SERVICES);
        profile.ausf_info = config.ausf_info.clone();
        Registration::start(nrf, profile)
    });

    if config.plmn_list.is_empty() {
        tracing::warn!("no PLMNs configured: any serving network name is taken (TS 33.501 §6.1.2)");
    }
    // The AUSFs of a group share their state; others, the default Realm.
    let realm = config
        .ausf_info
        .as_ref()
        .and_then(|i| i.group_id.as_deref())
        .map_or_else(|| "ausf".to_string(), |g| format!("ausf-{g}"));
    let store = Arc::new(store::Store::new(
        client.clone(),
        nrf.clone(),
        config.udsf.api_root.clone(),
        realm,
    ));
    let ausf = Arc::new(Ausf {
        config,
        nf_instance_id,
        client,
        nrf,
        keys: keys::Keys::new(store.clone()),
        store,
    });
    tracing::info!(addr = %local, %nf_instance_id, "AUSF serving SBI");
    let result = corus_sbi::server::serve(
        listener,
        ueauth::router(ausf.clone()).merge(protection::router(ausf)),
        shutdown,
    )
    .await;
    if let Some(registration) = registration {
        registration.stop().await;
    }
    result.context("serving SBI")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udm_discovery() {
        let by = |supi_or_suci, routing_indicator, udm_group_id| {
            Subscriber {
                supi_or_suci,
                routing_indicator,
                udm_group_id,
            }
            .discovery()
        };
        let suci = "suci-0-001-01-0012-0-0-0000000001";
        assert_eq!(by(suci, None, None), [("routing-indicator", "0012".to_string())]);
        assert_eq!(by(suci, Some("7"), None), [("routing-indicator", "7".to_string())]);
        let nai = "suci-1-my-plant.example-84-0-0-robot-7";
        assert_eq!(by(nai, None, None), [("routing-indicator", "84".to_string())]);
        assert_eq!(
            by("imsi-001010000000001", None, Some("udm-a")),
            [
                ("supi", "imsi-001010000000001".to_string()),
                ("group-id-list", "udm-a".to_string())
            ]
        );
    }
}
