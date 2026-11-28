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
use tokio::net::TcpListener;

pub use config::Config;
use config::StoreConfig;
pub use store::SubscriberStore;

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
    serve(listener, store, shutdown).await
}

/// Serve `store` on an already bound listener until `shutdown` completes.
pub async fn serve<F>(listener: TcpListener, store: SubscriberStore, shutdown: F) -> anyhow::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    tracing::info!(addr = %listener.local_addr()?, "UDR serving SBI");
    corus_sbi::server::serve(listener, api::router(store), shutdown)
        .await
        .context("serving SBI")
}
