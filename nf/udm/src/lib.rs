//! Unified Data Management (TS 23.501 §6.2.7, TS 29.503).
//!
//! Implemented so far: `Nudm_SubscriberDataManagement` for access and
//! mobility, SMF selection and session management data ([`sdm`]), with
//! the data that subscribers share ([`shared`]),
//! subscriptions to their changes ([`sdm_subscriptions`]), steering of
//! roaming information and UE parameters updates in them ([`ue_update`]),
//! and the `Nudm_UEAuthentication` service ([`ueau`]):
//! 5G-AKA authentication vectors with SQN management and resynchronisation,
//! and authentication result recording; `Nudm_UEContextManagement` for the
//! AMF of 3GPP access and the SMFs of PDU sessions ([`uecm`]); and
//! `Nudm_EventExposure` ([`ee`]), which takes subscriptions to the serving
//! AMF and reports events of its own ([`ee_events`]). Which optional features of a service are in use is negotiated
//! ([`features`]). SUCIs are resolved ([`suci`]): the null scheme, and ECIES
//! Profiles A and B with the configured home network keys. Subscription data is read from the UDR
//! configured in [`config::UdrConfig`].

pub mod config;
pub mod ee;
pub mod ee_events;
mod ee_groups;
pub mod features;
pub mod identifiers;
pub mod managed;
pub mod mt;
pub mod pp;
pub mod sdm;
pub mod sdm_subscriptions;
pub mod shared;
pub mod smsf_registration;
pub mod suci;
pub mod udr;
pub mod ue_update;
pub mod ueau;
pub mod uecm;
pub mod withdrawal;

use std::collections::HashMap;
use std::future::Future;
use std::sync::Arc;

use anyhow::Context;
use corus_crypto::protection::{ProtectionKey, ProtectionKeys};
use corus_crypto::tuak;
use corus_sbi::client::SbiClient;
use corus_sbi::nrf::{NrfClient, Registration, Service, advertised, nf_profile};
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
    Service {
        name: "nudm-uecm",
        api_version_in_uri: "v1",
        api_full_version: "1.4.2",
    },
    Service {
        name: "nudm-ee",
        api_version_in_uri: "v1",
        api_full_version: "1.4.1",
    },
    Service {
        name: "nudm-pp",
        api_version_in_uri: "v1",
        api_full_version: "1.4.1",
    },
    Service {
        name: "nudm-mt",
        api_version_in_uri: "v1",
        api_full_version: "1.3.1",
    },
];

/// Number of locks that serialise SQN claims per UE (see [`Udm::ue_lock`]).
const UE_LOCKS: usize = 256;

/// The UDM's shared state.
#[derive(Debug)]
pub struct Udm {
    pub config: Config,
    pub udr: UdrClient,
    /// For the AMFs (event exposure) and the subscribers' callbacks.
    pub client: SbiClient,
    /// For requests that an AMF answers once it has paged the UE.
    pub paging_client: SbiClient,
    /// To find AMFs by NF instance ID.
    pub nrf: Option<NrfClient>,
    /// This UDM's NF instance ID.
    pub nf_instance_id: Uuid,
    pub keys: Keys,
    ue_locks: Vec<tokio::sync::Mutex<()>>,
}

/// The secret keys the UDM works with, from the files of its configuration.
#[derive(Debug, Default)]
pub struct Keys {
    /// The home network private keys for SUCIs.
    pub suci: suci::HomeNetworkKeys,
    /// The keys that subscribers' K, OPc and TOPc are protected with.
    pub protection: ProtectionKeys,
    /// The parameters of TUAK, by `algorithmId` in lower case.
    pub tuak: HashMap<String, tuak::Parameters>,
}

impl Keys {
    pub fn load(config: &Config) -> anyhow::Result<Self> {
        let protection = config
            .key_protection
            .iter()
            .map(|k| ProtectionKey::from_file(&k.id, &k.key_file).with_context(|| format!("key protection {}", k.id)))
            .collect::<anyhow::Result<Vec<_>>>()?;
        let mut tuak = HashMap::from([("tuak".to_string(), tuak::Parameters::default())]);
        for set in &config.tuak {
            let id = set.id.to_ascii_lowercase();
            let parameters = tuak::Parameters {
                res_bits: set.res_bits,
                iterations: set.keccak_iterations,
            };
            anyhow::ensure!(
                parameters.valid() && !id.is_empty() && id != "milenage",
                "TUAK parameters {id:?}: an ID of their own, a RES of 32, 64 or 128 bits, and an iteration at least"
            );
            tuak.insert(id, parameters);
        }
        Ok(Keys {
            tuak,
            suci: suci::HomeNetworkKeys::load(&config.suci)?,
            protection: ProtectionKeys::new(protection)?,
        })
    }
}

impl Udm {
    pub fn new(
        config: Config,
        udr: UdrClient,
        client: SbiClient,
        paging_client: SbiClient,
        nrf: Option<NrfClient>,
        nf_instance_id: Uuid,
        keys: Keys,
    ) -> Self {
        Udm {
            config,
            udr,
            client,
            paging_client,
            nrf,
            nf_instance_id,
            keys,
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

    /// The apiRoot of an AUSF service (`nausf-sorprotection`,
    /// `nausf-upuprotection`) for the UE: the configured AUSF, else the one
    /// that last authenticated the UE (its authentication status), else
    /// one the NRF finds for the SUPI.
    pub async fn ausf_api_root(&self, supi: &str, service: &str) -> Result<String, corus_sbi::SbiError> {
        use corus_sbi::{Cause, SbiError};
        if let Some(root) = &self.config.ausf.api_root {
            return Ok(root.trim_end_matches('/').to_string());
        }
        let nrf = self
            .nrf
            .as_ref()
            .ok_or_else(|| SbiError::new(Cause::SystemFailure, "no AUSF configured and no NRF"))?;
        let status = self
            .udr
            .get(&format!("{supi}/authentication-data/authentication-status"))
            .await
            .ok()
            .flatten();
        if let Some(id) = status.as_ref().and_then(|s| s["nfInstanceId"].as_str())
            && let Ok(Some(root)) = nrf.instance_api_root(id, service).await
        {
            return Ok(root);
        }
        let params = corus_sbi::nrf::subscriber_params(supi, None, None);
        nrf.discover_api_root_with("AUSF", "UDM", service, &params)
            .await
            .ok()
            .flatten()
            .ok_or_else(|| SbiError::new(Cause::SystemFailure, format!("no AUSF found for {service}")))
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
    let keys = Keys::load(&config)?;
    let client = SbiClient::for_nf(config.nrf.as_ref())?;
    let scp = config.nrf.as_ref().and_then(|n| n.scp.as_deref());
    let paging_client = SbiClient::with_timeout(mt::PAGING_TIMEOUT)?.with_scp(scp);
    let nrf = config.nrf.as_ref().map(|n| NrfClient::new(client.clone(), &n.api_root));
    let udr = match (&config.udr.api_root, &nrf) {
        (Some(root), _) => UdrClient::fixed(client.clone(), root),
        (None, Some(nrf)) => UdrClient::discovered(client.clone(), nrf.clone()),
        (None, None) => anyhow::bail!("configure [udr] api-root or an [nrf] to discover the UDR through"),
    };
    let id = config
        .nrf
        .as_ref()
        .and_then(|n| n.nf_instance_id)
        .unwrap_or_else(Uuid::new_v4);
    let registration = config.nrf.as_ref().zip(nrf.clone()).map(|(nrf_config, nrf)| {
        let mut profile = nf_profile(id, "UDM", advertised(nrf_config, local), SERVICES);
        profile.udm_info = config.udm_info.clone();
        let profile = corus_sbi::features::advertise(&profile, features::OF_SERVICES);
        Registration::start(nrf, profile)
    });

    let udm = Arc::new(Udm::new(config, udr, client, paging_client, nrf, id, keys));
    tracing::info!(addr = %local, "UDM serving SBI");
    let result = corus_sbi::server::serve(
        listener,
        ueau::router(udm.clone())
            .merge(sdm::router(udm.clone()))
            .merge(shared::router(udm.clone()))
            .merge(identifiers::router(udm.clone()))
            .merge(ue_update::router(udm.clone()))
            .merge(sdm_subscriptions::router(udm.clone()))
            .merge(uecm::router(udm.clone()))
            .merge(withdrawal::router(udm.clone()))
            .merge(smsf_registration::router(udm.clone()))
            .merge(ee::router(udm.clone()))
            .merge(ee_groups::router(udm.clone()))
            .merge(pp::router(udm.clone()))
            .merge(mt::router(udm)),
        shutdown,
    )
    .await;
    if let Some(registration) = registration {
        registration.stop().await;
    }
    result.context("serving SBI")
}
