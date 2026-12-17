//! Subscriptions to policy data changes (TS 29.519 §5.2.11, §5.2.12;
//! `policy-data/subs-to-notify`): an NF, such as the PCF, names the
//! resources it monitors, and the UDR notifies it when they change
//! (`PolicyDataChangeNotification`), however they changed: through the
//! UDR, or written into the store by a provisioning tool. The UDR learns of
//! changes from the store's change feed.
//!
//! Subscriptions are kept in the UDR's memory: they are lost when it
//! restarts, and each UDR instance notifies only the subscriptions made to
//! it.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use corus_sbi::{Cause, Json, SbiError};
use corus_sbi_models::PolicyDataSubscription;
use corus_subscriber_store::Change;
use corus_subscriber_store::resource::{POLICY_AM_DATA, POLICY_SM_DATA, POLICY_UE_POLICY_SET};
use http::{HeaderMap, StatusCode, Uri, header};
use serde_json::{Value, json};
use tokio::sync::broadcast;

use crate::Udr;
use crate::api::BASE_PATH;

/// The policy data subscriptions, by subscription ID.
#[derive(Debug, Default)]
pub struct Subscriptions(Mutex<HashMap<String, Value>>);

impl Subscriptions {
    pub fn count(&self) -> usize {
        self.lock().len()
    }

    pub(crate) fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Value>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
}

pub fn router(udr: Arc<Udr>) -> Router {
    Router::new()
        .route(&format!("{BASE_PATH}/policy-data/subs-to-notify"), post(create))
        .route(
            &format!("{BASE_PATH}/policy-data/subs-to-notify/{{subsId}}"),
            get(read).put(replace).delete(remove),
        )
        .with_state(udr)
}

fn not_found(id: &str) -> SbiError {
    SbiError::without_cause(StatusCode::NOT_FOUND, format!("no policy data subscription {id}"))
}

/// Check a `PolicyDataSubscription` against its model.
fn check(body: &Value) -> Result<(), SbiError> {
    let s: PolicyDataSubscription = serde_json::from_value(body.clone()).map_err(|e| {
        let cause = if e.to_string().starts_with("missing field") {
            Cause::MandatoryIeMissing
        } else {
            Cause::MandatoryIeIncorrect
        };
        SbiError::new(cause, format!("PolicyDataSubscription: {e}"))
    })?;
    if s.monitored_resource_uris.is_empty() {
        return Err(
            SbiError::new(Cause::MandatoryIeIncorrect, "monitoredResourceUris is empty")
                .with_invalid_param("/monitoredResourceUris", "empty"),
        );
    }
    Ok(())
}

/// `CreateIndividualPolicyDataSubscription` (TS 29.519 §5.2.11.3.1).
async fn create(
    State(udr): State<Arc<Udr>>,
    headers: HeaderMap,
    uri: Uri,
    Json(mut body): Json<Value>,
) -> Result<Response, SbiError> {
    check(&body)?;
    let id = uuid::Uuid::new_v4().to_string();
    body["subsId"] = json!(id);
    tracing::info!(
        subscription = %id,
        resources = ?body["monitoredResourceUris"],
        "policy data subscription created"
    );
    udr.subscriptions.lock().insert(id.clone(), body.clone());
    let authority = uri
        .authority()
        .map(ToString::to_string)
        .or_else(|| headers.get(header::HOST)?.to_str().ok().map(str::to_string))
        .unwrap_or_default();
    let location = format!(
        "{}://{authority}{BASE_PATH}/policy-data/subs-to-notify/{id}",
        corus_sbi::tls::scheme()
    );
    Ok((StatusCode::CREATED, [(header::LOCATION, location)], Json(body)).into_response())
}

/// `ReadIndividualPolicySubscriptionData`.
async fn read(State(udr): State<Arc<Udr>>, Path(id): Path<String>) -> Result<Json<Value>, SbiError> {
    udr.subscriptions
        .lock()
        .get(&id)
        .cloned()
        .map(Json)
        .ok_or_else(|| not_found(&id))
}

/// `ReplaceIndividualPolicyDataSubscription` (§5.2.12.3.2).
async fn replace(
    State(udr): State<Arc<Udr>>,
    Path(id): Path<String>,
    Json(mut body): Json<Value>,
) -> Result<Json<Value>, SbiError> {
    check(&body)?;
    body["subsId"] = json!(id);
    let mut subscriptions = udr.subscriptions.lock();
    let current = subscriptions.get_mut(&id).ok_or_else(|| not_found(&id))?;
    *current = body.clone();
    Ok(Json(body))
}

/// `DeleteIndividualPolicyDataSubscription` (§5.2.12.3.1).
async fn remove(State(udr): State<Arc<Udr>>, Path(id): Path<String>) -> Result<StatusCode, SbiError> {
    match udr.subscriptions.lock().remove(&id) {
        Some(_) => {
            tracing::info!(subscription = %id, "policy data subscription deleted");
            Ok(StatusCode::NO_CONTENT)
        }
        None => Err(not_found(&id)),
    }
}

/// The TS 29.519 name of a policy data resource in the store, and the
/// field of `PolicyDataChangeNotification` that carries it.
fn policy_resource(resource: &str) -> Option<(&'static str, &'static str)> {
    match resource {
        POLICY_AM_DATA => Some(("am-data", "amPolicyData")),
        POLICY_SM_DATA => Some(("sm-data", "smPolicyData")),
        POLICY_UE_POLICY_SET => Some(("ue-policy-set", "uePolicySet")),
        _ => None,
    }
}

/// The monitored URI of `subscription` that covers `resource` of `ue_id`,
/// and the changed resource's URI: the resource itself, or the UE's whole
/// policy data.
fn covering(subscription: &Value, ue_id: &str, resource: &str) -> Option<String> {
    let ue = format!("/policy-data/ues/{ue_id}");
    let one = format!("{ue}/{resource}");
    subscription["monitoredResourceUris"]
        .as_array()?
        .iter()
        .filter_map(Value::as_str)
        .map(|u| u.trim_end_matches('/'))
        .find_map(|u| {
            if u.ends_with(&one) {
                Some(u.to_string())
            } else if u.ends_with(&ue) {
                Some(format!("{u}/{resource}"))
            } else {
                None
            }
        })
}

/// Notify subscribers of each policy data change on `changes`, and of each
/// subscription data change ([`crate::data_subscriptions`]), until the feed
/// ends.
pub async fn notify_changes(udr: Arc<Udr>, mut changes: broadcast::Receiver<Change>) {
    loop {
        let key = match changes.recv().await {
            Ok(change) => change.key,
            Err(broadcast::error::RecvError::Lagged(missed)) => {
                tracing::warn!(missed, "data changes missed; their subscribers are not notified");
                continue;
            }
            Err(broadcast::error::RecvError::Closed) => return,
        };
        crate::data_subscriptions::notify(&udr, &key).await;
        let Some((resource, field)) = policy_resource(&key.resource) else {
            continue;
        };
        // (notification URI, notification so far, the changed resource's URI)
        let targets: Vec<(String, Value, String)> = udr
            .subscriptions
            .lock()
            .values()
            .filter_map(|s| {
                let uri = covering(s, &key.ue_id, resource)?;
                let target = s["notificationUri"].as_str()?.to_string();
                let mut notification = json!({ "ueId": key.ue_id });
                if let Some(id) = s.get("notifId") {
                    notification["notifId"] = id.clone();
                }
                Some((target, notification, uri))
            })
            .collect();
        if targets.is_empty() {
            continue;
        }
        let doc = match udr.store.get(&key).await {
            Ok(doc) => doc,
            Err(e) => {
                tracing::warn!(ue = %key.ue_id, error = ?e, "reading changed policy data failed");
                continue;
            }
        };
        for (target, mut notification, uri) in targets {
            match &doc {
                Some(doc) => notification[field] = doc.clone(),
                None => notification["delResources"] = json!([uri]),
            }
            let client = udr.client.clone();
            tokio::spawn(async move {
                match client.post::<_, Value>(&target, &json!([notification])).await {
                    Ok(_) => tracing::info!(%target, resource = %uri, "policy data change notified"),
                    Err(e) => tracing::warn!(%target, error = %e, "policy data change notification failed"),
                }
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn covering_uris() {
        let s = json!({ "monitoredResourceUris": [
            "http://udr/nudr-dr/v2/policy-data/ues/imsi-1/am-data",
            "http://udr/nudr-dr/v2/policy-data/ues/imsi-2/",
        ] });
        assert_eq!(
            covering(&s, "imsi-1", "am-data").as_deref(),
            Some("http://udr/nudr-dr/v2/policy-data/ues/imsi-1/am-data")
        );
        assert_eq!(covering(&s, "imsi-1", "sm-data"), None);
        assert_eq!(
            covering(&s, "imsi-2", "sm-data").as_deref(),
            Some("http://udr/nudr-dr/v2/policy-data/ues/imsi-2/sm-data")
        );
        assert_eq!(covering(&s, "imsi-12", "am-data"), None, "not a prefix match");
    }
}
