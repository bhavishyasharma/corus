//! The subscriber store: subscription data as TS 29.505 documents, kept in
//! PostgreSQL or in memory ([`store`]), and provisioning subscribers in it
//! ([`provision`]).
//!
//! The UDR serves the store through Nudr_DR. Provisioning is not an NF
//! operation (TS 29.505 defines none), so provisioning tools such as the
//! `corus-udr subscriber` CLI and `corus-console` write the store directly
//! through this crate, as a UDC provisioning system writes the UDR's data
//! store (TS 23.335).

pub mod groups;
pub mod protect;
pub mod provision;
pub mod resource;
pub mod store;

use anyhow::Context;
use serde::Deserialize;

pub use store::{Change, Key, Op, SubscriberStore, Write};

/// Where subscription data is kept.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum StoreConfig {
    /// In memory: lost on restart. For tests and labs.
    #[default]
    Memory,
    /// PostgreSQL. The schema is created or migrated on start.
    #[serde(rename_all = "kebab-case")]
    Postgres {
        /// Such as `postgres://corus:secret@localhost/corus`.
        url: String,
        #[serde(default = "default_max_connections")]
        max_connections: u32,
    },
}

fn default_max_connections() -> u32 {
    10
}

/// Open the configured subscriber store.
pub async fn open(config: &StoreConfig) -> anyhow::Result<SubscriberStore> {
    match config {
        StoreConfig::Memory => Ok(SubscriberStore::memory()),
        StoreConfig::Postgres { url, max_connections } => SubscriberStore::postgres(url, *max_connections)
            .await
            .context("opening the PostgreSQL subscriber store"),
    }
}
