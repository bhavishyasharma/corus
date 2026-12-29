//! Unified Data Repository (TS 23.501 §6.2.11, TS 29.504).
//!
//! Implemented so far: the authentication data of subscription data
//! (authentication subscription, with SQN updates by JSON Patch, and
//! authentication status), the provisioned access and mobility, SMF
//! selection and session management data (TS 29.505), and the UE's access
//! and mobility and session management policy data (TS 29.519), kept in
//! PostgreSQL or in memory ([`store`]); identity data and the UE's context
//! data, which the UDM writes ([`context`]); groups of UEs
//! ([`group_data`]); and subscriptions to policy
//! data changes ([`subscriptions`]) and to provisioned subscription data
//! changes ([`data_subscriptions`]); Ud for the HSS ([`ud`],
//! TS 29.335, ADR 0020); and the NF group serving a subscriber, for NRF
//! discovery ([`group_id_map`]).

pub mod api;
pub mod config;
pub mod context;
pub mod data_subscriptions;
pub mod group_data;
pub mod group_id_map;
pub mod managed;
pub mod parameter_provision;
pub mod subscriptions;
pub mod ud;
pub mod ud_soap;

use std::future::Future;
use std::sync::Arc;

use anyhow::Context;
use corus_sbi::client::SbiClient;
use corus_sbi::features::Features;
use corus_sbi::nrf::{NrfClient, NrfConfig, Registration, Service, advertised, nf_profile};
use tokio::net::TcpListener;

pub use config::Config;
use config::StoreConfig;
pub use corus_subscriber_store::{SubscriberStore, groups, protect, provision, store};

/// The services this UDR offers.
pub const SERVICES: &[Service] = &[
    Service {
        name: "nudr-dr",
        api_version_in_uri: "v2",
        api_full_version: "2.4.2",
    },
    Service {
        name: "nudr-group-id-map",
        api_version_in_uri: "v1",
        api_full_version: "1.2.1",
    },
];

/// The optional features this UDR supports (TS 29.504 §6.1.8): the
/// authentication status per serving network (`PerUePerSnAuthStatus`, 12).
const FEATURES: &[(&str, Features)] = &[("nudr-dr", Features::of(&[12]))];

/// How the UDR serves, besides its store.
#[derive(Debug, Default)]
pub struct Options {
    /// The NRF to register with.
    pub nrf: Option<NrfConfig>,
    /// The NF group serving this UDR's subscribers, by NF type
    /// ([`group_id_map`]).
    pub group_ids: std::collections::BTreeMap<String, String>,
    /// How long a consumer may keep provisioned data.
    pub cache_max_age: std::time::Duration,
}

/// The UDR's shared state.
#[derive(Debug)]
pub struct Udr {
    pub store: SubscriberStore,
    pub subscriptions: subscriptions::Subscriptions,
    /// Subscriptions to subscription data changes.
    pub data_subscriptions: subscriptions::Subscriptions,
    /// Of those to a group's identifiers, what the subscriber last knew.
    known_groups: subscriptions::Subscriptions,
    client: SbiClient,
}

/// Open the configured subscriber store.
pub async fn open_store(config: &StoreConfig) -> anyhow::Result<SubscriberStore> {
    corus_subscriber_store::open(config).await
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
    let ud = match config.ud {
        Some(ud) => {
            let ud_listener = TcpListener::bind(ud.bind)
                .await
                .with_context(|| format!("binding Ud {}", ud.bind))?;
            tracing::info!(addr = %ud.bind, "UDR serving Ud");
            let mut tasks = vec![tokio::spawn(ud::serve(
                ud_listener,
                store.clone(),
                ud.front_ends.clone(),
            ))];
            if let Some(soap_bind) = ud.soap_bind {
                let soap_listener = TcpListener::bind(soap_bind)
                    .await
                    .with_context(|| format!("binding Ud SOAP {soap_bind}"))?;
                let changes = store.changes().await.context("following the store's changes")?;
                tracing::info!(addr = %soap_bind, "UDR serving Ud subscriptions");
                let soap = ud_soap::Soap::new(ud.front_ends);
                let store = store.clone();
                tasks.push(tokio::spawn(async move {
                    if let Err(e) = ud_soap::serve(soap_listener, soap, store, changes).await {
                        tracing::error!(error = %e, "Ud SOAP server");
                    }
                }));
            }
            Some(tasks)
        }
        None => None,
    };
    let options = Options {
        nrf: config.nrf,
        group_ids: config.group_ids,
        cache_max_age: std::time::Duration::from_secs(config.cache_max_age),
    };
    let result = serve_with(listener, store, options, shutdown).await;
    for task in ud.into_iter().flatten() {
        task.abort();
    }
    result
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
    let options = Options {
        nrf,
        ..Default::default()
    };
    serve_with(listener, store, options, shutdown).await
}

/// Like [`serve`], as `options` say.
pub async fn serve_with<F>(
    listener: TcpListener,
    store: SubscriberStore,
    options: Options,
    shutdown: F,
) -> anyhow::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let Options {
        nrf,
        group_ids,
        cache_max_age,
    } = options;
    let local = listener.local_addr()?;
    let registration = match &nrf {
        Some(nrf_config) => {
            let client = NrfClient::new(SbiClient::new()?, &nrf_config.api_root);
            let id = nrf_config.nf_instance_id.unwrap_or_else(uuid::Uuid::new_v4);
            let profile = nf_profile(id, "UDR", advertised(nrf_config, local), SERVICES);
            let profile = corus_sbi::features::advertise(&profile, FEATURES);
            Some(Registration::start(client, profile))
        }
        None => None,
    };
    let udr = Arc::new(Udr {
        store: store.clone(),
        subscriptions: Default::default(),
        data_subscriptions: Default::default(),
        known_groups: Default::default(),
        client: SbiClient::for_nf("UDR", nrf.as_ref())?,
    });
    let changes = store.changes().await.context("following the store's changes")?;
    let notifier = tokio::spawn(subscriptions::notify_changes(udr.clone(), changes));
    tracing::info!(addr = %local, "UDR serving SBI");
    let router = api::router(store.clone(), cache_max_age)
        .merge(group_id_map::router(store.clone(), group_ids))
        .merge(parameter_provision::router(store.clone()))
        .merge(group_data::router(store.clone()))
        .merge(context::router(store, cache_max_age))
        .merge(data_subscriptions::router(udr.clone()))
        .merge(subscriptions::router(udr));
    let result = corus_sbi::server::serve(listener, router, shutdown).await;
    notifier.abort();
    if let Some(registration) = registration {
        registration.stop().await;
    }
    result.context("serving SBI")
}
