//! NF status subscriptions of an NF's own (TS 29.510 §5.2.2.5, §5.2.2.6):
//! what [`crate::nrf::NrfClient`] discovers follows the NFs as they
//! register, change and deregister, rather than only when the discovery
//! result expires.
//!
//! - Discovering NFs of a type, an NF subscribes to that type's status at
//!   the NRF ([`watch`]), as the requester it discovered as; once per NRF
//!   and type.
//! - A notification ([`router`], `POST` [`CALLBACK_PATH`], which
//!   [`crate::server::serve`] serves for every NF) from the NRF (its
//!   certificate names the type, or in cleartext) drops the discovery
//!   results for that type, or that name the NF; the next discovery asks
//!   the NRF again. One for a subscription this NF does not have is 404
//!   (§5.2.2.6.2).
//! - The callback is this worker's own where it has one ([`set_worker`]:
//!   an NF whose workers share a Service): by its DNS name, which the
//!   shared certificate covers, or in cleartext by its address. Else the
//!   NF's, from the profile it registers ([`default_callback_root`]).
//!   Without either, the NF does not subscribe.
//! - Subscriptions are renewed before they expire, made again if the NRF
//!   no longer knows them, and removed when the worker stops serving
//!   ([`leave`]) or the NF deregisters.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::time::{Duration, Instant, SystemTime};

use axum::Router;
use axum::response::{IntoResponse, Response};
use http::{StatusCode, header};
use serde_json::{Value, json};

use crate::client::{ClientError, SbiClient};
use crate::server::ClientIdentity;

/// Where the NRF sends notifications, under the NF's (or worker's) apiRoot.
pub const CALLBACK_PATH: &str = "/corus-callbacks/v1/nf-status";

const VALIDITY: Duration = Duration::from_secs(3600);
const RENEW_BEFORE: Duration = Duration::from_secs(600);
const CHECK_EVERY: Duration = Duration::from_secs(30);

/// A discovery cache: query → (until, result).
pub(crate) type Cache = Mutex<HashMap<String, (Instant, corus_sbi_models::SearchResult)>>;

#[derive(Debug, Clone)]
struct Subscription {
    /// From `Location`; None while being made.
    uri: Option<String>,
    id: Option<String>,
    expires: SystemTime,
    requester: String,
}

#[derive(Default)]
struct State {
    /// To remove the subscriptions with ([`leave`]).
    client: Option<SbiClient>,
    /// By (NRF apiRoot, NF type).
    subscriptions: HashMap<(String, String), Subscription>,
    /// The discovery caches to clear.
    caches: Vec<Weak<Cache>>,
    renewing: bool,
}

static STATE: std::sync::LazyLock<Mutex<State>> = std::sync::LazyLock::new(Default::default);
static WORKER: RwLock<Option<(Option<String>, std::net::SocketAddr)>> = RwLock::new(None);
static NF_ROOT: RwLock<Option<String>> = RwLock::new(None);

fn state() -> std::sync::MutexGuard<'static, State> {
    STATE.lock().unwrap_or_else(|e| e.into_inner())
}

/// This worker's own DNS name, if it has one, and address (its SBI's),
/// where the NRF's notifications for its subscriptions reach it rather
/// than another worker (which would refuse them, losing the
/// subscription).
pub fn set_worker(name: Option<&str>, address: std::net::SocketAddr) {
    *WORKER.write().unwrap_or_else(|e| e.into_inner()) = Some((name.map(str::to_string), address));
}

/// The NF's apiRoot, from the profile it registers: the callback without
/// one of the worker's own.
pub fn default_callback_root(root: &str) {
    let mut current = NF_ROOT.write().unwrap_or_else(|e| e.into_inner());
    if current.is_none() {
        *current = Some(root.trim_end_matches('/').to_string());
    }
}

fn callback_root() -> Option<String> {
    let scheme = crate::tls::scheme();
    let worker = WORKER.read().unwrap_or_else(|e| e.into_inner()).clone();
    // Over TLS by name: a certificate names no addresses.
    let worker = worker.and_then(|(name, address)| match name {
        Some(name) => Some(format!("{scheme}://{name}:{}", address.port())),
        None if scheme == "http" => Some(format!("{scheme}://{address}")),
        None => None,
    });
    worker.or_else(|| NF_ROOT.read().unwrap_or_else(|e| e.into_inner()).clone())
}

/// Clear `cache` too when NFs change.
pub(crate) fn track(cache: &Arc<Cache>) {
    let mut s = state();
    s.caches.retain(|c| c.strong_count() > 0);
    s.caches.push(Arc::downgrade(cache));
}

/// Subscribe to the status of NFs of `nf_type` at the NRF at `nrf`, as a
/// requester of `requester` type, unless subscribed already.
pub(crate) fn watch(client: &SbiClient, nrf: &str, nf_type: &str, requester: &str) {
    if callback_root().is_none() {
        return;
    }
    let key = (nrf.to_string(), nf_type.to_string());
    {
        let mut s = state();
        if s.subscriptions.contains_key(&key) {
            return;
        }
        s.subscriptions.insert(
            key.clone(),
            Subscription {
                uri: None,
                id: None,
                expires: SystemTime::now() + VALIDITY,
                requester: requester.to_string(),
            },
        );
        s.client.get_or_insert_with(|| client.clone());
        if !s.renewing {
            s.renewing = true;
            tokio::spawn(keep(client.clone()));
        }
    }
    let client = client.clone();
    let requester = requester.to_string();
    tokio::spawn(async move { subscribe(&client, &key, &requester).await });
}

fn rfc3339(t: SystemTime) -> String {
    chrono::DateTime::<chrono::Utc>::from(t).to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

fn parse_time(v: &Value) -> Option<SystemTime> {
    let t = chrono::DateTime::parse_from_rfc3339(v.as_str()?).ok()?;
    Some(t.with_timezone(&chrono::Utc).into())
}

async fn subscribe(client: &SbiClient, key: &(String, String), requester: &str) {
    let (nrf, nf_type) = key;
    let Some(root) = callback_root() else {
        state().subscriptions.remove(key);
        return;
    };
    let mut data = json!({
        "nfStatusNotificationUri": format!("{root}{CALLBACK_PATH}"),
        "subscrCond": { "nfType": nf_type },
        "reqNfType": requester,
        "validityTime": rfc3339(SystemTime::now() + VALIDITY),
    });
    if let Some(id) = crate::tls::installed().and_then(|t| t.nf_instance_id()) {
        data["reqNfInstanceId"] = json!(id);
    }
    match client
        .post::<_, Value>(&format!("{nrf}/nnrf-nfm/v1/subscriptions"), &data)
        .await
    {
        Ok(created) => {
            let body = created.body.unwrap_or_default();
            let uri = created
                .headers
                .get(header::LOCATION)
                .and_then(|l| l.to_str().ok())
                .map(str::to_string);
            let id = body["subscriptionId"].as_str().map(str::to_string);
            let expires = parse_time(&body["validityTime"]).unwrap_or_else(|| SystemTime::now() + VALIDITY);
            tracing::info!(%nf_type, subscription = ?id, "subscribed to the status of NFs");
            state().subscriptions.insert(
                key.clone(),
                Subscription {
                    uri,
                    id,
                    expires,
                    requester: requester.to_string(),
                },
            );
        }
        Err(e) => {
            // Asked again at the next discovery of the type.
            tracing::warn!(%nf_type, error = %e, "subscribing to the status of NFs failed");
            state().subscriptions.remove(key);
        }
    }
}

/// Renew subscriptions as they near their end; make again those the NRF
/// no longer knows.
async fn keep(client: SbiClient) {
    let mut tick = tokio::time::interval(CHECK_EVERY);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tick.tick().await;
        let due: Vec<((String, String), String, String)> = state()
            .subscriptions
            .iter()
            .filter(|(_, s)| s.expires <= SystemTime::now() + RENEW_BEFORE)
            .filter_map(|(k, s)| Some((k.clone(), s.uri.clone()?, s.requester.clone())))
            .collect();
        for (key, uri, requester) in due {
            let asked = SystemTime::now() + VALIDITY;
            let patch = json!([{ "op": "replace", "path": "/validityTime", "value": rfc3339(asked) }]);
            match client.patch::<_, Value>(&uri, &patch).await {
                Ok(r) => {
                    let expires = r.body.and_then(|b| parse_time(&b["validityTime"])).unwrap_or(asked);
                    if let Some(s) = state().subscriptions.get_mut(&key) {
                        s.expires = expires;
                    }
                }
                Err(ClientError::Problem(p)) if p.status == StatusCode::NOT_FOUND => {
                    tracing::info!(nf_type = %key.1, "the NRF no longer knows the subscription; subscribing again");
                    state().subscriptions.remove(&key);
                    watch(&client, &key.0, &key.1, &requester);
                }
                Err(e) => tracing::warn!(nf_type = %key.1, error = %e, "renewing an NF status subscription failed"),
            }
        }
    }
}

/// Remove this NF's subscriptions at the NRF (it deregisters).
pub(crate) async fn remove_all(client: &SbiClient) {
    let uris: Vec<String> = state().subscriptions.drain().filter_map(|(_, s)| s.uri).collect();
    for uri in uris {
        if let Err(e) = client.delete::<Value>(&uri).await {
            tracing::debug!(%uri, error = %e, "removing an NF status subscription");
        }
    }
}

/// Remove this worker's subscriptions at the NRF: it stops serving
/// ([`crate::server::serve`]).
pub async fn leave() {
    let client = state().client.clone();
    if let Some(client) = client {
        remove_all(&client).await;
    }
}

/// The NF types this NF is subscribed to.
pub fn watching() -> Vec<String> {
    let mut types: Vec<String> = state()
        .subscriptions
        .iter()
        .filter(|(_, s)| s.id.is_some())
        .map(|((_, t), _)| t.clone())
        .collect();
    types.sort();
    types.dedup();
    types
}

/// Whether `id` is one of this NF's subscriptions; while one is being
/// made, its ID is not known yet, and any is taken.
fn knows(id: &str) -> bool {
    state()
        .subscriptions
        .values()
        .any(|s| s.id.is_none() || s.id.as_deref() == Some(id))
}

/// Drop discovery results for `nf_type`, or that name `nf_instance_id`.
fn forget(nf_type: Option<&str>, nf_instance_id: &str) {
    let caches: Vec<Arc<Cache>> = state().caches.iter().filter_map(Weak::upgrade).collect();
    for cache in caches {
        cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|query, (_, result)| {
                let of_type = nf_type.is_some_and(|t| query.starts_with(&format!("target-nf-type={t}&")));
                let names = result
                    .nf_instances
                    .iter()
                    .any(|p| p.nf_instance_id.0.to_string() == nf_instance_id);
                !of_type && !names
            });
    }
}

/// The callback route, for every NF ([`crate::server::serve`]).
pub fn router() -> Router {
    Router::new().route(CALLBACK_PATH, axum::routing::post(notified))
}

async fn notified(client: ClientIdentity, axum::Json(data): axum::Json<Value>) -> Response {
    let refuse =
        |status: StatusCode, detail: &str| crate::SbiError::without_cause(status, detail.to_string()).into_response();
    match &client {
        ClientIdentity::Cleartext => {}
        ClientIdentity::Certificate(identity) if identity.has_type("NRF") => {}
        _ => return refuse(StatusCode::FORBIDDEN, "notifications are the NRF's"),
    }
    if let Some(id) = data["subscriptionContext"]["subscriptionId"].as_str()
        && !knows(id)
    {
        return refuse(StatusCode::NOT_FOUND, "no such subscription");
    }
    let Some(nf_instance_id) = data["nfInstanceUri"].as_str().and_then(|u| u.rsplit('/').next()) else {
        return refuse(StatusCode::BAD_REQUEST, "no nfInstanceUri");
    };
    let nf_type = data["nfProfile"]["nfType"]
        .as_str()
        .or_else(|| data["completeNfProfile"]["nfType"].as_str());
    tracing::info!(event = %data["event"], %nf_instance_id, ?nf_type, "NF status notified");
    forget(nf_type, nf_instance_id);
    StatusCode::NO_CONTENT.into_response()
}
