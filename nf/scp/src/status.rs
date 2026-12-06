//! The SCP's subscriptions to NF status at the NRF (TS 29.510 §5.2.2.5):
//! for each NF type it keeps complete profiles of, one subscription to the
//! complete profiles of that type (`completeProfileSubscription`), so that
//! what it keeps follows the NFs as they register, change and deregister.
//!
//! - A notification ([`notified`], `POST` [`CALLBACK_PATH`]) from the NRF
//!   (its certificate names the type, or in cleartext) drops what the SCP
//!   found of the NF and its type; the next request discovers again. One
//!   for a subscription that is not the SCP's is 404 (§5.2.2.6.2).
//! - Each worker subscribes for itself, at its own address
//!   ([`crate::Config::worker_name`]): a notification is for the worker
//!   whose subscription it is.
//! - A subscription is renewed before it expires (`PATCH` of its
//!   `validityTime`, §5.2.2.5.6), made again if the NRF no longer knows it,
//!   and removed when the SCP stops.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use axum::extract::State;
use axum::response::{IntoResponse, Response};
use corus_sbi::client::ClientError;
use corus_sbi::server::ClientIdentity;
use http::{StatusCode, header};
use serde_json::{Value, json};

use crate::Scp;

/// Where the NRF sends notifications, under the SCP's apiRoot.
pub const CALLBACK_PATH: &str = "/scp-callbacks/v1/nf-status";

/// Validity asked for; renewed when less than [`RENEW_BEFORE`] is left.
const VALIDITY: Duration = Duration::from_secs(3600);
const RENEW_BEFORE: Duration = Duration::from_secs(600);
const CHECK_EVERY: Duration = Duration::from_secs(30);

#[derive(Debug, Clone)]
struct Subscription {
    /// The subscription's URI, from `Location`; None while being made.
    uri: Option<String>,
    id: Option<String>,
    expires: SystemTime,
}

/// By NF type.
#[derive(Debug, Default)]
pub struct Subscriptions {
    by_type: Mutex<HashMap<String, Subscription>>,
}

impl Subscriptions {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Subscription>> {
        self.by_type.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Subscribe to NFs of `nf_type`, unless the SCP is already.
    pub(crate) fn watch(&self, scp: &Arc<Scp>, nf_type: &str) {
        if nf_type.is_empty() || scp.config.nrf.is_none() {
            return;
        }
        {
            let mut by_type = self.lock();
            if by_type.contains_key(nf_type) {
                return;
            }
            by_type.insert(
                nf_type.to_string(),
                Subscription {
                    uri: None,
                    id: None,
                    expires: SystemTime::now() + VALIDITY,
                },
            );
        }
        let (scp, nf_type) = (scp.clone(), nf_type.to_string());
        tokio::spawn(async move { subscribe(&scp, &nf_type).await });
    }

    /// Whether `id` is one of the SCP's subscriptions; while one is being
    /// made, its ID is not known yet, and any is taken.
    fn knows(&self, id: &str) -> bool {
        self.lock()
            .values()
            .any(|s| s.id.is_none() || s.id.as_deref() == Some(id))
    }

    /// The NF types the SCP is subscribed to at the NRF.
    pub fn watching(&self) -> Vec<String> {
        let mut types: Vec<String> = self
            .lock()
            .iter()
            .filter(|(_, s)| s.id.is_some())
            .map(|(t, _)| t.clone())
            .collect();
        types.sort();
        types
    }

    /// Remove every subscription at the NRF.
    pub(crate) async fn remove_all(&self, scp: &Scp) {
        let uris: Vec<String> = self.lock().drain().filter_map(|(_, s)| s.uri).collect();
        for uri in uris {
            if let Err(e) = scp.client.delete::<Value>(&uri).await {
                tracing::debug!(%uri, error = %e, "removing an NF status subscription");
            }
        }
    }
}

fn rfc3339(t: SystemTime) -> String {
    chrono::DateTime::<chrono::Utc>::from(t).to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

fn parse_time(v: &Value) -> Option<SystemTime> {
    let t = chrono::DateTime::parse_from_rfc3339(v.as_str()?).ok()?;
    Some(t.with_timezone(&chrono::Utc).into())
}

/// Where this worker is reached alone (by its name; in cleartext, by its
/// address too: a certificate names no addresses), else the SCP's apiRoot:
/// the notifications for its subscriptions are its own, which another
/// worker would refuse (404), losing them.
fn callback_root(scp: &Scp) -> String {
    let Some(ip) = scp.config.worker else {
        return scp.api_root.clone();
    };
    let scheme = corus_sbi::tls::scheme();
    let port = scp.config.sbi.bind.port();
    match &scp.config.worker_name {
        Some(name) => format!("{scheme}://{name}:{port}"),
        None if scheme == "http" => format!("{scheme}://{}", std::net::SocketAddr::new(ip, port)),
        None => scp.api_root.clone(),
    }
}

/// Make the subscription to `nf_type` at the NRF (NFStatusSubscribe).
async fn subscribe(scp: &Arc<Scp>, nf_type: &str) {
    let Some(nrf) = &scp.config.nrf else {
        return;
    };
    let url = format!("{}/nnrf-nfm/v1/subscriptions", nrf.api_root.trim_end_matches('/'));
    let data = json!({
        "nfStatusNotificationUri": format!("{}{CALLBACK_PATH}", callback_root(scp)),
        "subscrCond": { "nfType": nf_type },
        "reqNfType": "SCP",
        "reqNfInstanceId": scp.nf_instance_id,
        "completeProfileSubscription": true,
        "validityTime": rfc3339(SystemTime::now() + VALIDITY),
    });
    match scp.client.post::<_, Value>(&url, &data).await {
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
            scp.status
                .lock()
                .insert(nf_type.to_string(), Subscription { uri, id, expires });
        }
        Err(e) => {
            // Asked again at the next discovery.
            tracing::warn!(%nf_type, error = %e, "subscribing to the status of NFs failed");
            scp.status.lock().remove(nf_type);
        }
    }
}

/// Renew the subscriptions as they near their end; make again those the
/// NRF no longer knows.
pub(crate) async fn keep(scp: Arc<Scp>) {
    let mut tick = tokio::time::interval(CHECK_EVERY);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tick.tick().await;
        let due: Vec<(String, String)> = scp
            .status
            .lock()
            .iter()
            .filter(|(_, s)| s.expires <= SystemTime::now() + RENEW_BEFORE)
            .filter_map(|(t, s)| Some((t.clone(), s.uri.clone()?)))
            .collect();
        for (nf_type, uri) in due {
            let asked = SystemTime::now() + VALIDITY;
            let patch = json!([{ "op": "replace", "path": "/validityTime", "value": rfc3339(asked) }]);
            match scp.client.patch::<_, Value>(&uri, &patch).await {
                Ok(r) => {
                    let expires = r.body.and_then(|b| parse_time(&b["validityTime"])).unwrap_or(asked);
                    if let Some(s) = scp.status.lock().get_mut(&nf_type) {
                        s.expires = expires;
                    }
                }
                Err(ClientError::Problem(p)) if p.status == StatusCode::NOT_FOUND => {
                    tracing::info!(%nf_type, "the NRF no longer knows the subscription; subscribing again");
                    scp.status.lock().remove(&nf_type);
                    scp.status.watch(&scp, &nf_type);
                }
                Err(e) => tracing::warn!(%nf_type, error = %e, "renewing an NF status subscription failed"),
            }
        }
    }
}

/// `POST` [`CALLBACK_PATH`]: an NF status notification (NFStatusNotify,
/// TS 29.510 §5.2.2.6.2).
pub async fn notified(
    State(scp): State<Arc<Scp>>,
    client: ClientIdentity,
    axum::Json(data): axum::Json<Value>,
) -> Response {
    let refuse = |status: StatusCode, detail: &str| {
        corus_sbi::SbiError::without_cause(status, detail.to_string()).into_response()
    };
    match &client {
        ClientIdentity::Cleartext => {}
        ClientIdentity::Certificate(identity) if identity.has_type("NRF") => {}
        _ => return refuse(StatusCode::FORBIDDEN, "notifications are the NRF's"),
    }
    if let Some(id) = data["subscriptionContext"]["subscriptionId"].as_str()
        && !scp.status.knows(id)
    {
        return refuse(StatusCode::NOT_FOUND, "no such subscription");
    }
    let Some(nf_instance_id) = data["nfInstanceUri"].as_str().and_then(|u| u.rsplit('/').next()) else {
        return refuse(StatusCode::BAD_REQUEST, "no nfInstanceUri");
    };
    let profile = data
        .get("completeNfProfile")
        .or_else(|| data.get("nfProfile"))
        .unwrap_or(&Value::Null);
    let nf_type = profile["nfType"].as_str();
    tracing::info!(event = %data["event"], %nf_instance_id, ?nf_type, "NF status notified");
    scp.forget(nf_type, nf_instance_id);
    StatusCode::NO_CONTENT.into_response()
}
