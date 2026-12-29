//! Network Exposure Function (TS 23.501 §6.2.5, TS 23.502 §4.15): the T8
//! APIs (TS 29.122) for AFs.
//!
//! Implemented so far:
//!
//! - Monitoring events (`MonitoringEvent`, [`monitoring`]): a UE's
//!   location, reachability and loss of connectivity, through the UDM
//!   (Nudm_EE) and the AMF serving the UE.
//! - QoS for an AF's flows with a UE (`AsSessionWithQoS`, [`as_session`]),
//!   through the PCF of the UE's PDU session (Npcf_PolicyAuthorization).
//!
//! With CAPIF configured ([`capif`]), the NEF registers with the CAPIF core
//! function, publishes these APIs, and serves only AFs with its access
//! tokens.
//!
//! Subscriptions are kept in memory. Not yet: groups of UEs, IPv6 UE
//! addresses (the SMF has no IPv6 sessions yet), and the other T8 and Nnef
//! APIs.

pub mod as_session;
pub mod capif;
pub mod config;
pub mod managed;
pub mod monitoring;

use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex};

use anyhow::Context;
use corus_sbi::client::SbiClient;
use corus_sbi::nrf::{Endpoint, NrfClient, Registration, advertised, nf_profile};
use corus_sbi::{Cause, SbiError};
use tokio::net::TcpListener;

pub use config::Config;

/// The NEF's state.
#[derive(Debug)]
pub struct Nef {
    pub config: Config,
    client: SbiClient,
    /// For notifications to AFs: T8 is not an SBI interface, so these go
    /// directly, over HTTP/1.1 or whatever the AF negotiates, not through
    /// the SCP with HTTP/2 prior knowledge. With the SBI's client trust
    /// anchors (the AFs' CAs), over mutually authenticated TLS.
    af_client: reqwest::Client,
    nrf: Option<NrfClient>,
    /// This NEF's apiRoot, for its callback and self links.
    api_root: String,
    subscriptions: Mutex<HashMap<String, monitoring::Subscription>>,
    as_sessions: Mutex<HashMap<String, as_session::Session>>,
    /// The NEF as a CAPIF API provider, if configured.
    pub capif: Option<capif::Provider>,
}

impl Nef {
    /// The number of monitoring event subscriptions.
    pub fn subscription_count(&self) -> usize {
        self.monitoring().len()
    }

    /// The number of AS session with QoS subscriptions.
    pub fn as_session_count(&self) -> usize {
        self.as_sessions().len()
    }

    fn monitoring(&self) -> std::sync::MutexGuard<'_, HashMap<String, monitoring::Subscription>> {
        self.subscriptions.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Notify an AF: directly, as plain HTTP (see `af_client`).
    async fn notify_af(&self, destination: &str, notification: &serde_json::Value) -> Result<(), reqwest::Error> {
        self.af_client
            .post(destination)
            .json(notification)
            .send()
            .await?
            .error_for_status()
            .map(drop)
    }

    fn as_sessions(&self) -> std::sync::MutexGuard<'_, HashMap<String, as_session::Session>> {
        self.as_sessions.lock().unwrap_or_else(|e| e.into_inner())
    }

    async fn udm_api_root(&self) -> Result<String, SbiError> {
        if let Some(root) = &self.config.udm.api_root {
            return Ok(root.trim_end_matches('/').to_string());
        }
        let nrf = self
            .nrf
            .as_ref()
            .ok_or_else(|| SbiError::new(Cause::SystemFailure, "no UDM configured and no NRF"))?;
        nrf.discover_api_root("UDM", "NEF", "nudm-ee")
            .await
            .map_err(|e| {
                tracing::warn!(error = %e, "UDM discovery failed");
                SbiError::new(Cause::SystemFailure, "UDM discovery failed")
            })?
            .ok_or_else(|| SbiError::new(Cause::SystemFailure, "no UDM found through the NRF"))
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

/// [`serve`], handing the NEF's state to `started` first.
pub async fn serve_with<F>(
    listener: TcpListener,
    config: Config,
    shutdown: F,
    started: impl FnOnce(Arc<Nef>),
) -> anyhow::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let local = listener.local_addr()?;
    let client = SbiClient::for_nf("NEF", config.nrf.as_ref())?;
    let nrf = config.nrf.as_ref().map(|n| NrfClient::new(client.clone(), &n.api_root));
    let registration = config.nrf.as_ref().zip(nrf.clone()).map(|(nrf_config, nrf)| {
        let id = nrf_config.nf_instance_id.unwrap_or_else(uuid::Uuid::new_v4);
        Registration::start(nrf, nf_profile(id, "NEF", advertised(nrf_config, local), &[]))
    });
    // By its FQDN over "https" (TS 33.310 §6.1.3c.3 NOTE 2).
    let api_root = config
        .nrf
        .as_ref()
        .map_or_else(|| Endpoint::from(local), |n| advertised(n, local))
        .api_root();
    let capif = config.capif.clone().map(capif::Provider::new).transpose()?;
    if capif.is_none() {
        tracing::warn!("no [capif]: the T8 APIs are open to any AF");
    }
    let nef = Arc::new(Nef {
        capif,
        config,
        client,
        af_client: {
            corus_sbi::tls::crypto_provider();
            let builder = reqwest::Client::builder().timeout(std::time::Duration::from_secs(10));
            // Over TLS, presenting the NEF's certificate and checking the
            // AF's against the AFs' CAs (TS 33.501 §12.2).
            match corus_sbi::tls::installed().and_then(|tls| tls.client_config_toward_clients()) {
                Some(tls) => builder.tls_backend_preconfigured(tls),
                None => builder,
            }
            .build()?
        },
        nrf,
        api_root,
        subscriptions: Mutex::default(),
        as_sessions: Mutex::default(),
    });
    started(nef.clone());
    tracing::info!(addr = %local, "NEF serving T8 and SBI");
    tokio::spawn(capif::join(nef.clone()));
    let routes = monitoring::router(nef.clone())
        .merge(as_session::router(nef.clone()))
        .layer(axum::middleware::from_fn_with_state(nef, capif::authorize));
    let result = corus_sbi::server::serve(listener, routes, shutdown).await;
    if let Some(registration) = registration {
        registration.stop().await;
    }
    result.context("serving")
}
