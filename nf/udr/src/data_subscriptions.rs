//! Subscriptions to subscription data changes (TS 29.505
//! `subscription-data/subs-to-notify`, `SubscriptionDataSubscriptions`):
//! the UDM subscribes on behalf of its SDM subscribers, names the
//! provisioned data (or the UE's SMF or SMSF registrations, for the UE
//! context in SMF or SMSF data) it monitors, and the UDR notifies it of each change
//! (`DataChangeNotify`), however the data changed: through the UDR, or
//! written into the store by a provisioning tool. The notification carries
//! the subscription, with the UDM's `sdmSubscription`, so that the UDM keeps
//! no state of its own for it.
//!
//! Like the policy data subscriptions ([`crate::subscriptions`]), these are
//! kept in the UDR's memory.

use std::collections::HashMap;
use std::sync::Arc;

use axum::Router;
use axum::extract::{Path, Query, State};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use corus_sbi::{Cause, Json, SbiError};
use corus_sbi_models::SubscriptionDataSubscriptions;
use corus_subscriber_store::Key;
use corus_subscriber_store::resource::{
    AM_DATA, CONTEXT_SMF_REGISTRATION, CONTEXT_SMSF_3GPP_ACCESS, SM_DATA, SMF_SELECTION_DATA, SMS_DATA, SMS_MNG_DATA,
};
use http::{HeaderMap, StatusCode, Uri, header};
use serde_json::{Value, json};

use crate::Udr;
use crate::api::BASE_PATH;

pub fn router(udr: Arc<Udr>) -> Router {
    Router::new()
        .route(
            &format!("{BASE_PATH}/subscription-data/subs-to-notify"),
            post(create).get(query),
        )
        .route(
            &format!("{BASE_PATH}/subscription-data/subs-to-notify/{{subsId}}"),
            get(read).delete(remove),
        )
        .with_state(udr)
}

fn not_found(id: &str) -> SbiError {
    SbiError::without_cause(StatusCode::NOT_FOUND, format!("no subscription data subscription {id}"))
}

/// `SubscriptionDataSubscriptions` (create).
async fn create(
    State(udr): State<Arc<Udr>>,
    headers: HeaderMap,
    uri: Uri,
    Json(mut body): Json<Value>,
) -> Result<Response, SbiError> {
    let s: SubscriptionDataSubscriptions = serde_json::from_value(body.clone()).map_err(|e| {
        let cause = if e.to_string().starts_with("missing field") {
            Cause::MandatoryIeMissing
        } else {
            Cause::MandatoryIeIncorrect
        };
        SbiError::new(cause, format!("SubscriptionDataSubscriptions: {e}"))
    })?;
    if s.monitored_resource_uris.is_empty() {
        return Err(
            SbiError::new(Cause::MandatoryIeIncorrect, "monitoredResourceUris is empty")
                .with_invalid_param("/monitoredResourceUris", "empty"),
        );
    }
    let id = uuid::Uuid::new_v4().to_string();
    body["subscriptionId"] = json!(id);
    tracing::info!(
        subscription = %id,
        resources = ?body["monitoredResourceUris"],
        "subscription data subscription created"
    );
    udr.data_subscriptions.lock().insert(id.clone(), body.clone());
    let authority = uri
        .authority()
        .map(ToString::to_string)
        .or_else(|| headers.get(header::HOST)?.to_str().ok().map(str::to_string))
        .unwrap_or_default();
    let location = format!(
        "{}://{authority}{BASE_PATH}/subscription-data/subs-to-notify/{id}",
        corus_sbi::tls::scheme()
    );
    Ok((StatusCode::CREATED, [(header::LOCATION, location)], Json(body)).into_response())
}

/// `QuerySubsToNotify` (`?ue-id=`): the UE's subscriptions.
async fn query(
    State(udr): State<Arc<Udr>>,
    Query(params): Query<HashMap<String, String>>,
) -> Result<Json<Vec<Value>>, SbiError> {
    let ue_id = params.get("ue-id").ok_or_else(|| {
        SbiError::new(Cause::MandatoryQueryParamMissing, "ue-id is missing").with_invalid_param("ue-id", "missing")
    })?;
    Ok(Json(
        udr.data_subscriptions
            .lock()
            .values()
            .filter(|s| s["ueId"].as_str() == Some(ue_id))
            .cloned()
            .collect(),
    ))
}

async fn read(State(udr): State<Arc<Udr>>, Path(id): Path<String>) -> Result<Json<Value>, SbiError> {
    udr.data_subscriptions
        .lock()
        .get(&id)
        .cloned()
        .map(Json)
        .ok_or_else(|| not_found(&id))
}

/// `RemovesubscriptionDataSubscriptions`.
async fn remove(State(udr): State<Arc<Udr>>, Path(id): Path<String>) -> Result<StatusCode, SbiError> {
    match udr.data_subscriptions.lock().remove(&id) {
        Some(_) => {
            tracing::info!(subscription = %id, "subscription data subscription deleted");
            Ok(StatusCode::NO_CONTENT)
        }
        None => Err(not_found(&id)),
    }
}

/// Whether `resource` is data a subscription may monitor: provisioned
/// data, or an SMF or SMSF registration.
fn monitorable(resource: &str) -> bool {
    [
        AM_DATA,
        SMF_SELECTION_DATA,
        SM_DATA,
        SMS_DATA,
        SMS_MNG_DATA,
        CONTEXT_SMF_REGISTRATION,
        CONTEXT_SMSF_3GPP_ACCESS,
    ]
    .contains(&resource)
}

/// The monitored URI of `subscription` that covers the changed `key`, and
/// the changed resource's URI: provisioned data
/// (`…/subscription-data/{ueId}/{servingPlmnId}/provisioned-data/…`), the
/// resource itself or the UE's whole provisioned data; an SMF registration
/// (`…/subscription-data/{ueId}/context-data/smf-registrations`), the
/// registration of the PDU session.
fn covering(subscription: &Value, key: &Key) -> Option<String> {
    let ue = format!("/subscription-data/{}/", key.ue_id);
    let resource = &*key.resource;
    subscription["monitoredResourceUris"]
        .as_array()?
        .iter()
        .filter_map(Value::as_str)
        .map(|u| u.trim_end_matches('/'))
        .filter(|u| u.contains(&ue))
        .find_map(|u| {
            if resource == CONTEXT_SMF_REGISTRATION {
                u.ends_with("/context-data/smf-registrations")
                    .then(|| format!("{u}/{}", key.key))
            } else if resource == CONTEXT_SMSF_3GPP_ACCESS {
                u.ends_with("/context-data/smsf-3gpp-access").then(|| u.to_string())
            } else if u.ends_with(&format!("/provisioned-data/{resource}")) {
                Some(u.to_string())
            } else if u.ends_with("/provisioned-data") {
                Some(format!("{u}/{resource}"))
            } else {
                None
            }
        })
}

/// Notify the subscribers to a changed resource, if it may be monitored.
pub(crate) async fn notify(udr: &Arc<Udr>, key: &Key) {
    if !monitorable(&key.resource) {
        return;
    }
    // (callback, subscription, the changed resource's URI)
    let targets: Vec<(String, Value, String)> = udr
        .data_subscriptions
        .lock()
        .values()
        .filter_map(|s| {
            let uri = covering(s, key)?;
            Some((s["callbackReference"].as_str()?.to_string(), s.clone(), uri))
        })
        .collect();
    if targets.is_empty() {
        return;
    }
    let doc = match udr.store.get(key).await {
        Ok(doc) => doc,
        Err(e) => {
            tracing::warn!(ue = %key.ue_id, error = ?e, "reading changed subscription data failed");
            return;
        }
    };
    for (target, subscription, uri) in targets {
        let change = match &doc {
            Some(doc) => json!({ "op": "REPLACE", "path": "", "newValue": doc }),
            None => json!({ "op": "REMOVE", "path": "" }),
        };
        let mut notification = json!({
            "ueId": key.ue_id,
            "notifyItems": [{ "resourceId": uri, "changes": [change] }],
            "subscriptionDataSubscriptions": [subscription],
        });
        if let Some(sdm) = subscription.get("sdmSubscription") {
            notification["sdmSubscription"] = sdm.clone();
        }
        if let Some(original) = subscription.get("originalCallbackReference") {
            notification["originalCallbackReference"] = json!([original]);
        }
        let client = udr.client.clone();
        tokio::spawn(async move {
            match client.post::<_, Value>(&target, &notification).await {
                Ok(_) => tracing::info!(%target, resource = %uri, "subscription data change notified"),
                Err(e) => tracing::warn!(%target, error = %e, "subscription data change notification failed"),
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn covering_uris() {
        let s = json!({ "monitoredResourceUris": [
            "http://udr/nudr-dr/v2/subscription-data/imsi-1/00101/provisioned-data/sm-data",
            "http://udr/nudr-dr/v2/subscription-data/imsi-2/00101/provisioned-data",
            "http://udr/nudr-dr/v2/subscription-data/imsi-2/context-data/smf-registrations",
        ]});
        assert_eq!(
            covering(&s, &Key::new("imsi-1", SM_DATA)).as_deref(),
            Some("http://udr/nudr-dr/v2/subscription-data/imsi-1/00101/provisioned-data/sm-data")
        );
        assert_eq!(covering(&s, &Key::new("imsi-1", AM_DATA)), None);
        assert_eq!(
            covering(&s, &Key::new("imsi-2", AM_DATA)).as_deref(),
            Some("http://udr/nudr-dr/v2/subscription-data/imsi-2/00101/provisioned-data/am-data")
        );
        assert_eq!(covering(&s, &Key::new("imsi-3", SM_DATA)), None);
        let smsf = "http://udr/nudr-dr/v2/subscription-data/imsi-4/context-data/smsf-3gpp-access";
        assert_eq!(
            covering(
                &json!({ "monitoredResourceUris": [smsf] }),
                &Key::new("imsi-4", CONTEXT_SMSF_3GPP_ACCESS)
            )
            .as_deref(),
            Some(smsf)
        );
        assert_eq!(
            covering(&s, &Key::new("imsi-2", CONTEXT_SMF_REGISTRATION).with_key("5")).as_deref(),
            Some("http://udr/nudr-dr/v2/subscription-data/imsi-2/context-data/smf-registrations/5")
        );
        assert_eq!(
            covering(&s, &Key::new("imsi-1", CONTEXT_SMF_REGISTRATION).with_key("5")),
            None
        );
        assert!(!monitorable(corus_subscriber_store::resource::POLICY_SM_DATA));
    }
}
