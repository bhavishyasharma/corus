//! Home Subscriber Server for the IMS (TS 23.228, TS 29.562; ADR 0020).
//!
//! A UDC application front end: it keeps no subscriber data. IMS profiles,
//! identities and the S-CSCF assignment are in the UDR, read and written
//! over Ud ([`repository`]). Authentication vectors come from the UDM
//! (`Nudm_UEAU` GetHssAv, [`udm`]), so the subscriber's keys never reach
//! the HSS. Instances are interchangeable.
//!
//! Served so far, to the CSCFs and IMS ASs:
//!
//! - `Nhss_imsUEAU` ([`ueau`]): IMS AKA vectors.
//! - `Nhss_imsUECM` ([`uecm`]): Authorize, and S-CSCF registration and
//!   deregistration.
//! - `Nhss_imsSDM` ([`sdm`]): profile, identities, location and status;
//!   repository data ([`repodata`]), and subscriptions to changes of it
//!   and of the registration status ([`changes`]).

pub mod changes;
pub mod config;
pub mod managed;
pub mod repodata;
pub mod repository;
pub mod sdm;
pub mod udm;
pub mod ueau;
pub mod uecm;

use std::future::Future;
use std::sync::Arc;

use anyhow::Context;
use axum::Router;
use corus_sbi::client::SbiClient;
use corus_sbi::nrf::{NrfClient, Registration, Service, advertised, nf_profile};
use corus_sbi::{Cause, SbiError};
use tokio::net::TcpListener;
use uuid::Uuid;

pub use config::Config;
use repository::Repository;

/// The services this HSS offers.
pub const SERVICES: &[Service] = &[
    Service {
        name: "nhss-ims-uecm",
        api_version_in_uri: "v1",
        api_full_version: "1.3.1",
    },
    Service {
        name: "nhss-ims-sdm",
        api_version_in_uri: "v1",
        api_full_version: "1.3.1",
    },
    Service {
        name: "nhss-ims-ueau",
        api_version_in_uri: "v1",
        api_full_version: "1.3.0",
    },
];

/// Locks that serialise one subscriber's updates through this HSS.
const UE_LOCKS: usize = 256;

/// The HSS's shared state.
#[derive(Debug)]
pub struct Hss {
    pub config: Config,
    pub nf_instance_id: Uuid,
    pub client: SbiClient,
    pub nrf: Option<NrfClient>,
    pub repository: Repository,
    ue_locks: Vec<tokio::sync::Mutex<()>>,
}

impl Hss {
    /// The UDM for vectors (`Nudm_UEAU`): configured, or else discovered
    /// through the NRF.
    pub async fn udm_api_root(&self) -> Result<String, SbiError> {
        self.udm_service_root("nudm-ueau").await
    }

    /// The apiRoot of the UDM for `service`: configured, or found
    /// through the NRF.
    pub async fn udm_service_root(&self, service: &str) -> Result<String, SbiError> {
        if let Some(root) = &self.config.udm.api_root {
            return Ok(root.trim_end_matches('/').to_string());
        }
        let Some(nrf) = &self.nrf else {
            return Err(SbiError::new(
                Cause::SystemFailure,
                "no UDM configured and no NRF to discover one",
            ));
        };
        match nrf.discover_api_root("UDM", "HSS", service).await {
            Ok(Some(root)) => Ok(root),
            Ok(None) => Err(SbiError::new(Cause::SystemFailure, "no UDM found through the NRF")),
            Err(e) => {
                tracing::error!(error = %e, "UDM discovery failed");
                Err(SbiError::new(Cause::SystemFailure, "UDM discovery failed"))
            }
        }
    }

    /// The lock for a subscriber's run-time state. Updates from other HSS
    /// instances are not serialised with it.
    pub fn ue_lock(&self, supi: &str) -> &tokio::sync::Mutex<()> {
        use std::hash::{BuildHasher, BuildHasherDefault, DefaultHasher};
        let hash = BuildHasherDefault::<DefaultHasher>::default().hash_one(supi);
        &self.ue_locks[(hash % UE_LOCKS as u64) as usize]
    }
}

pub fn router(hss: Arc<Hss>) -> Router {
    ueau::router(hss.clone())
        .merge(uecm::router(hss.clone()))
        .merge(sdm::router(hss.clone()))
        .merge(repodata::router(hss.clone()))
        .merge(changes::router(hss))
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
    let client = SbiClient::for_nf("HSS", config.nrf.as_ref())?;
    let nf_instance_id = config
        .nrf
        .as_ref()
        .and_then(|n| n.nf_instance_id)
        .unwrap_or_else(Uuid::new_v4);
    let nrf = config.nrf.as_ref().map(|n| NrfClient::new(client.clone(), &n.api_root));
    let registration = config.nrf.as_ref().zip(nrf.clone()).map(|(nrf_config, nrf)| {
        let mut profile = nf_profile(nf_instance_id, "HSS", advertised(nrf_config, local), SERVICES);
        if let Some(info) = &config.hss_info {
            profile.hss_info_list.insert("1".into(), info.clone());
        }
        Registration::start(nrf, profile)
    });

    let hss = Arc::new(Hss {
        repository: Repository::new(config.ud.clone()),
        config,
        nf_instance_id,
        client,
        nrf,
        ue_locks: (0..UE_LOCKS).map(|_| Default::default()).collect(),
    });
    tracing::info!(addr = %local, %nf_instance_id, "HSS serving SBI");
    let result = corus_sbi::server::serve(listener, router(hss), shutdown).await;
    if let Some(registration) = registration {
        registration.stop().await;
    }
    result.context("serving SBI")
}

/// TS 29.562 `USER_NOT_FOUND`.
pub(crate) fn user_not_found(identity: &impl std::fmt::Display) -> SbiError {
    SbiError::new(
        Cause::Other(http::StatusCode::NOT_FOUND, "USER_NOT_FOUND".into()),
        format!("no IMS subscription for {identity}"),
    )
}

/// TS 29.562 `IDENTITIES_DO_NOT_MATCH`.
pub(crate) fn identities_do_not_match(impi: &str) -> SbiError {
    SbiError::new(
        Cause::Other(http::StatusCode::FORBIDDEN, "IDENTITIES_DO_NOT_MATCH".into()),
        format!("{impi} is not this public identity's private identity"),
    )
}
