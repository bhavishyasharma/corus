//! Unified Data Repository (TS 23.501 §6.2.11, TS 29.504).
//!
//! Implemented so far: the authentication data of subscription data
//! (authentication subscription, with SQN updates by JSON Patch, and
//! authentication status), kept in PostgreSQL or in memory ([`store`]).

pub mod api;
pub mod config;
pub mod provision;
pub mod store;

use std::future::Future;

use anyhow::Context;
use corus_sbi::client::SbiClient;
use corus_sbi::nrf::{NrfClient, NrfConfig, Registration, Service, advertised_addr, nf_profile};
use tokio::net::TcpListener;

pub use config::Config;
use config::StoreConfig;
pub use store::SubscriberStore;

/// The services this UDR offers.
pub const SERVICES: &[Service] = &[Service {
    name: "nudr-dr",
    api_version_in_uri: "v2",
    api_full_version: "2.4.2",
}];

/// Open the configured subscriber store.
pub async fn open_store(config: &StoreConfig) -> anyhow::Result<SubscriberStore> {
    match config {
        StoreConfig::Memory => Ok(SubscriberStore::memory()),
        StoreConfig::Postgres { url, max_connections } => SubscriberStore::postgres(url, *max_connections)
            .await
            .context("opening the PostgreSQL subscriber store"),
    }
}

/// Open the configured store, bind the configured address and serve until
/// `shutdown` completes.
pub async fn run<F>(config: Config, shutdown: F) -> anyhow::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    if matches!(config.store, StoreConfig::Memory) {
        tracing::warn!("subscriber store is in memory; data is lost on restart");
    }
    let store = open_store(&config.store).await?;
    let listener = TcpListener::bind(config.sbi.bind)
        .await
        .with_context(|| format!("binding {}", config.sbi.bind))?;
    serve_registered(listener, store, config.nrf, shutdown).await
}

/// Serve `store` on an already bound listener until `shutdown` completes.
pub async fn serve<F>(listener: TcpListener, store: SubscriberStore, shutdown: F) -> anyhow::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    serve_registered(listener, store, None, shutdown).await
}

/// Like [`serve`], registered with the NRF meanwhile if `nrf` is given.
pub async fn serve_registered<F>(
    listener: TcpListener,
    store: SubscriberStore,
    nrf: Option<NrfConfig>,
    shutdown: F,
) -> anyhow::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let local = listener.local_addr()?;
    let registration = match nrf {
        Some(nrf_config) => {
            let client = NrfClient::new(SbiClient::new()?, &nrf_config.api_root);
            let id = nrf_config.nf_instance_id.unwrap_or_else(uuid::Uuid::new_v4);
            let profile = nf_profile(id, "UDR", advertised_addr(&nrf_config, local), SERVICES);
            Some(Registration::start(client, profile))
        }
        None => None,
    };
    tracing::info!(addr = %local, "UDR serving SBI");
    let result = corus_sbi::server::serve(listener, api::router(store), shutdown).await;
    if let Some(registration) = registration {
        registration.stop().await;
    }
    result.context("serving SBI")
}
