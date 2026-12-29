//! corus operator console: subscriber provisioning for operators and the
//! web GUI.
//!
//! The console is not a 3GPP network function and exposes no SBI. It
//! writes the subscriber store that the UDR serves (as a UDC provisioning
//! system writes the UDR's data store, TS 23.335), with documents in the
//! TS 29.505 subscription data and TS 29.519 policy data models. It loads those models from the 3GPP OpenAPI
//! files at start ([`spec`]), serves them as JSON Schemas for the GUI to
//! build forms from, and checks every write against them ([`api`]).

pub mod api;
pub mod auth;
pub mod config;
pub mod consistency;
pub mod gui;
pub mod spec;

use std::future::Future;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::Context;
use axum::Router;
use corus_crypto::protection::ProtectionKey;
use corus_subscriber_store::SubscriberStore;
use tokio::net::TcpListener;

pub use config::Config;
use config::Operator;
use spec::{Catalogue, Source};

#[derive(Debug)]
pub struct Console {
    pub store: SubscriberStore,
    pub catalogue: Catalogue,
    pub operators: Vec<Operator>,
    pub gui_dir: Option<PathBuf>,
    /// What subscribers' keys are protected with.
    pub key_protection: Option<ProtectionKey>,
}

impl Console {
    /// Load the data models and open the store.
    pub async fn start(config: &Config) -> anyhow::Result<Arc<Self>> {
        config.check()?;
        let store = corus_subscriber_store::open(&config.store).await?;
        Self::with_store(config, store)
    }

    /// Like [`Console::start`], on an already open store.
    pub fn with_store(config: &Config, store: SubscriberStore) -> anyhow::Result<Arc<Self>> {
        let source = match &config.spec_dir {
            Some(dir) => Source::Dir(dir.clone()),
            None => Source::Embedded,
        };
        let catalogue =
            Catalogue::load(source, &config.resources).context("loading the TS 29.505 and TS 29.519 data models")?;
        tracing::info!(
            spec = %catalogue.spec,
            resources = ?catalogue.resources.keys().collect::<Vec<_>>(),
            "data models loaded"
        );
        let key_protection = config
            .key_protection
            .as_ref()
            .map(|k| ProtectionKey::from_file(&k.id, &k.key_file).with_context(|| format!("key protection {}", k.id)))
            .transpose()?;
        if key_protection.is_none() {
            tracing::warn!("no [key-protection]: subscribers' keys are stored in the clear");
        }
        Ok(Arc::new(Console {
            store,
            catalogue,
            operators: config.operators.clone(),
            gui_dir: config.gui_dir.clone(),
            key_protection,
        }))
    }
}

pub fn router(console: Arc<Console>) -> Router {
    api::router(console.clone()).fallback_service(Router::new().fallback(gui::serve).with_state(console))
}

/// Serve until `shutdown` completes.
pub async fn serve<F>(listener: TcpListener, console: Arc<Console>, shutdown: F) -> anyhow::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    tracing::info!(addr = %listener.local_addr()?, "console serving");
    axum::serve(listener, router(console))
        .with_graceful_shutdown(shutdown)
        .await
        .context("serving the console")
}
