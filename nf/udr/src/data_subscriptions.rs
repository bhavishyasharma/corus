//! Subscriptions to subscription data changes (TS 29.505
//! `subscription-data/subs-to-notify`, `SubscriptionDataSubscriptions`):
//! the UDM subscribes on behalf of its SDM subscribers, names the
//! provisioned data (or the UE's AMF, SMF or SMSF registrations, for the UE
//! context in AMF, SMF or SMSF data; or shared data) it monitors, and the UDR notifies it of each change
//! (`DataChangeNotify`), however the data changed: through the UDR, or
//! written into the store by a provisioning tool. The notification carries
//! the subscription, with the UDM's `sdmSubscription`, so that the UDM keeps
//! no state of its own for it. A subscription ends at its `expiry`, if it
//! has one.
//!
//! Like the policy data subscriptions ([`crate::subscriptions`]), these are
//! kept in the UDR's memory.

use std::collections::HashMap;
use std::sync::{Arc, MutexGuard};

use axum::Router;
use axum::extract::{Path, Query, State};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use chrono::{DateTime, Utc};
use corus_sbi::{Cause, Json, SbiError, apply_patch};
use corus_sbi_models::{PatchItem, SubscriptionDataSubscriptions};
use corus_subscriber_store::Key;
use corus_subscriber_store::resource::{
    AM_DATA, CONTEXT_AMF_3GPP_ACCESS, CONTEXT_SMF_REGISTRATION, CONTEXT_SMSF_3GPP_ACCESS, PP_DATA, PP_DATA_STORE,
    SHARED_DATA, SM_DATA, SMF_SELECTION_DATA, SMS_DATA, SMS_MNG_DATA, TRACE_DATA,
};
use http::{HeaderMap, StatusCode, Uri, header};
use serde_json::{Value, json};

use crate::Udr;
use crate::api::BASE_PATH;

pub fn router(udr: Arc<Udr>) -> Router {
    Router::new()
        .route(
            &format!("{BASE_PATH}/subscription-data/subs-to-notify"),
            post(create).get(query).delete(remove_multiple),
        )
        .route(
            &format!("{BASE_PATH}/subscription-data/subs-to-notify/{{subsId}}"),
            get(read).patch(modify).delete(remove),
        )
        .with_state(udr)
}

fn not_found(id: &str) -> SbiError {
    SbiError::without_cause(StatusCode::NOT_FOUND, format!("no subscription data subscription {id}"))
}

/// The subscriptions, without those that have expired.
fn live(udr: &Udr) -> MutexGuard<'_, HashMap<String, Value>> {
    let now = Utc::now();
    let mut subscriptions = udr.data_subscriptions.lock();
    subscriptions.retain(|id, s| {
        let expired = s["expiry"]
            .as_str()
            .and_then(|t| DateTime::parse_from_rfc3339(t).ok())
            .is_some_and(|t| t <= now);
        if expired {
            tracing::info!(subscription = %id, "subscription data subscription expired");
        }
        !expired
    });
    subscriptions
}

/// Check a `SubscriptionDataSubscriptions` against its model.
fn check(body: &Value) -> Result<(), SbiError> {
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
    Ok(())
}

/// `SubscriptionDataSubscriptions` (create).
async fn create(
    State(udr): State<Arc<Udr>>,
    headers: HeaderMap,
    uri: Uri,
    Json(mut body): Json<Value>,
) -> Result<Response, SbiError> {
    check(&body)?;
    let id = uuid::Uuid::new_v4().to_string();
    body["subscriptionId"] = json!(id);
    tracing::info!(
        subscription = %id,
        resources = ?body["monitoredResourceUris"],
        "subscription data subscription created"
    );
    live(&udr).insert(id.clone(), body.clone());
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
        live(&udr)
            .values()
            .filter(|s| s["ueId"].as_str() == Some(ue_id))
            .cloned()
            .collect(),
    ))
}

async fn read(State(udr): State<Arc<Udr>>, Path(id): Path<String>) -> Result<Json<Value>, SbiError> {
    live(&udr).get(&id).cloned().map(Json).ok_or_else(|| not_found(&id))
}

/// `ModifysubscriptionDataSubscription`: a JSON Patch.
async fn modify(
    State(udr): State<Arc<Udr>>,
    Path(id): Path<String>,
    Json(ops): Json<Vec<PatchItem>>,
) -> Result<StatusCode, SbiError> {
    let mut subscriptions = live(&udr);
    let current = subscriptions.get_mut(&id).ok_or_else(|| not_found(&id))?;
    let mut patched: Value = apply_patch(current, &ops)?;
    check(&patched)?;
    patched["subscriptionId"] = json!(id);
    *current = patched;
    tracing::info!(subscription = %id, "subscription data subscription modified");
    Ok(StatusCode::NO_CONTENT)
}

/// `RemoveMultipleSubscriptionDataSubscriptions` (`?ue-id=`): the UE's
/// subscriptions; with `nf-instance-id`, only the SDM subscriptions of
/// that NF, and with `implicit-unsubscribe-indication`, only those to end
/// with its registration (`implicitUnsubscribe`).
async fn remove_multiple(
    State(udr): State<Arc<Udr>>,
    Query(params): Query<HashMap<String, String>>,
) -> Result<StatusCode, SbiError> {
    let ue_id = params.get("ue-id").ok_or_else(|| {
        SbiError::new(Cause::MandatoryQueryParamMissing, "ue-id is missing").with_invalid_param("ue-id", "missing")
    })?;
    let set = |name: &str| params.get(name).is_some_and(|v| v == "true");
    let nf = params.get("nf-instance-id").filter(|_| !set("delete-all-nfs"));
    let implicit = set("implicit-unsubscribe-indication");
    live(&udr).retain(|id, s| {
        let sdm = &s["sdmSubscription"];
        let remove = s["ueId"].as_str() == Some(ue_id)
            && nf.is_none_or(|nf| {
                sdm["nfInstanceId"]
                    .as_str()
                    .is_some_and(|of| of.eq_ignore_ascii_case(nf))
            })
            && (!implicit || sdm["implicitUnsubscribe"] == true);
        if remove {
            tracing::info!(subscription = %id, "subscription data subscription deleted");
        }
        !remove
    });
    Ok(StatusCode::NO_CONTENT)
}

/// `RemovesubscriptionDataSubscriptions`.
async fn remove(State(udr): State<Arc<Udr>>, Path(id): Path<String>) -> Result<StatusCode, SbiError> {
    match live(&udr).remove(&id) {
        Some(_) => {
            tracing::info!(subscription = %id, "subscription data subscription deleted");
            Ok(StatusCode::NO_CONTENT)
        }
        None => Err(not_found(&id)),
    }
}

/// Whether `resource` is data a subscription may monitor: provisioned
/// data, shared data, parameters AFs provisioned, or an AMF, SMF or SMSF
/// registration.
fn monitorable(resource: &str) -> bool {
    [
        AM_DATA,
        SMF_SELECTION_DATA,
        SM_DATA,
        SMS_DATA,
        SMS_MNG_DATA,
        TRACE_DATA,
        SHARED_DATA,
        PP_DATA,
        PP_DATA_STORE,
        CONTEXT_AMF_3GPP_ACCESS,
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
/// registration of the PDU session, and likewise an AF's parameters
/// (`…/subscription-data/{ueId}/pp-data-store`); shared data
/// (`…/subscription-data/shared-data/{sharedDataId}`), itself.
fn covering(subscription: &Value, key: &Key) -> Option<String> {
    if key.resource == SHARED_DATA {
        let shared = format!("/subscription-data/shared-data/{}", corus_sbi::nrf::percent(&key.key));
        return subscription["monitoredResourceUris"]
            .as_array()?
            .iter()
            .filter_map(Value::as_str)
            .find(|u| u.ends_with(&shared))
            .map(str::to_string);
    }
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
            } else if resource == CONTEXT_AMF_3GPP_ACCESS {
                u.ends_with("/context-data/amf-3gpp-access").then(|| u.to_string())
            } else if resource == CONTEXT_SMSF_3GPP_ACCESS {
                u.ends_with("/context-data/smsf-3gpp-access").then(|| u.to_string())
            } else if resource == PP_DATA {
                u.ends_with("/pp-data").then(|| u.to_string())
            } else if resource == PP_DATA_STORE {
                u.ends_with("/pp-data-store")
                    .then(|| format!("{u}/{}", corus_sbi::nrf::percent(&key.key)))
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
    let targets: Vec<(String, Value, String)> = live(udr)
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
            "notifyItems": [{ "resourceId": uri, "changes": [change] }],
            "subscriptionDataSubscriptions": [subscription],
        });
        // Shared data is no UE's, but a UE's subscription may monitor it.
        if key.resource != SHARED_DATA {
            notification["ueId"] = json!(key.ue_id);
        } else if let Some(ue) = subscription.get("ueId") {
            notification["ueId"] = ue.clone();
        }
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
        let store = "http://udr/nudr-dr/v2/subscription-data/imsi-5/pp-data-store";
        let s = json!({ "monitoredResourceUris": [store] });
        assert_eq!(
            covering(&s, &Key::new("imsi-5", PP_DATA_STORE).with_key("af@1")),
            Some(format!("{store}/af%401"))
        );
        assert_eq!(covering(&s, &Key::new("imsi-5", PP_DATA)), None);
        let shared = "http://udr/nudr-dr/v2/subscription-data/shared-data/00101-gold";
        let s = json!({ "monitoredResourceUris": [shared] });
        assert_eq!(covering(&s, &Key::shared_data("00101-gold")).as_deref(), Some(shared));
        assert_eq!(covering(&s, &Key::shared_data("00101-g")), None);
        assert!(!monitorable(corus_subscriber_store::resource::POLICY_SM_DATA));
    }
}
