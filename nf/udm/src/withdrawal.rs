//! Subscription withdrawal (TS 23.502 §4.2.2.3.3, TS 29.503 §5.3.2.3.2):
//! when the UE's access and mobility subscription data is removed from the
//! UDR (by the provisioning system, alone or with the whole subscriber),
//! the AMF registered for the UE is sent a `DeregistrationData` with
//! `SUBSCRIPTION_WITHDRAWN` at its `deregCallbackUri`, and its
//! registration is purged.
//!
//! The UDM keeps no state for it: each AMF registration has a UDR
//! subscription (TS 29.505 `subs-to-notify`) to the UE's `am-data`, with
//! the AMF's `deregCallbackUri` as its `originalCallbackReference`, so that
//! the change notification carries it back even when the registration was
//! deleted with the subscriber. A new registration replaces the UE's
//! subscription, and a purge drops it; the UDM finds its own among the
//! UE's by their callback ([`CALLBACK_PATH`]). The callback also names
//! the AMF and its AMF Set, so that the notice reaches another AMF of the
//! set should that one be gone (ADR 0024), with the registration deleted
//! or not.

use std::sync::Arc;

use axum::Router;
use axum::extract::{Path, State};
use axum::routing::post;
use corus_sbi::{Json, SbiError};
use http::StatusCode;
use serde_json::{Value, json};

use crate::Udm;

/// Where the UDR notifies this UDM of a change of a registered UE's
/// `am-data`.
pub const CALLBACK_PATH: &str = "/nudm-uecm-callback/v1/am-data-change";

pub fn router(udm: Arc<Udm>) -> Router {
    Router::new()
        .route(CALLBACK_PATH, post(am_data_changed))
        .route(&format!("{CALLBACK_PATH}/{{nf}}/{{set}}"), post(am_data_changed_bound))
        .with_state(udm)
}

/// Watch the UE's `am-data` for the AMF registration `registration` (an
/// `Amf3GppAccessRegistration`), in place of any earlier registration's.
/// `origin` is this UDM's, as the AMF reached it.
pub async fn watch(udm: &Udm, supi: &str, origin: &str, registration: &Value) -> Result<(), SbiError> {
    let Some(callback) = registration["deregCallbackUri"].as_str() else {
        return Ok(());
    };
    let plmn = crate::sdm::serving_plmn(registration["guami"].get("plmnId"), supi);
    let am_data = udm.udr.uri(&format!("{supi}/{plmn}/provisioned-data/am-data")).await?;
    let subscription = json!({
        "ueId": supi,
        "callbackReference": format!("{origin}{CALLBACK_PATH}"),
        "originalCallbackReference": callback,
        "monitoredResourceUris": [am_data],
    });
    let mut subscription = subscription;
    if let (Some(nf), Some(set)) = (
        registration["amfInstanceId"].as_str(),
        crate::sdm_subscriptions::guami_set(&registration["guami"]),
    ) {
        subscription["callbackReference"] = json!(format!("{origin}{CALLBACK_PATH}/{nf}/{set}"));
    }
    let id = udm.udr.create("subs-to-notify", &subscription).await?;
    unwatch_except(udm, supi, Some(&id)).await
}

/// Stop watching the UE's `am-data` (its AMF purged the UE's context).
pub async fn unwatch(udm: &Udm, supi: &str) -> Result<(), SbiError> {
    unwatch_except(udm, supi, None).await
}

/// Remove this UDM's subscriptions for the UE's AMF registrations but `keep`.
async fn unwatch_except(udm: &Udm, supi: &str, keep: Option<&str>) -> Result<(), SbiError> {
    let ours = udm
        .udr
        .get(&format!("subs-to-notify?ue-id={supi}"))
        .await?
        .and_then(|l| l.as_array().cloned())
        .unwrap_or_default();
    for s in ours {
        let Some(id) = s["subscriptionId"].as_str() else {
            continue;
        };
        let mine = s["callbackReference"]
            .as_str()
            .is_some_and(|c| c.contains(CALLBACK_PATH));
        if mine && Some(id) != keep {
            udm.udr.delete(&format!("subs-to-notify/{id}")).await?;
        }
    }
    Ok(())
}

/// The UDR's `DataChangeNotify` for a registered UE's `am-data`: if it was
/// removed, the subscription is withdrawn.
async fn am_data_changed(State(udm): State<Arc<Udm>>, Json(body): Json<Value>) -> StatusCode {
    changed(udm, body, None)
}

/// The same, for an AMF of a known AMF Set.
async fn am_data_changed_bound(
    State(udm): State<Arc<Udm>>,
    Path((nf, set)): Path<(String, String)>,
    Json(body): Json<Value>,
) -> StatusCode {
    changed(udm, body, Some((nf, set)))
}

fn changed(udm: Arc<Udm>, body: Value, bound: Option<(String, String)>) -> StatusCode {
    let removed = body["notifyItems"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|item| item["changes"].as_array().into_iter().flatten())
        .any(|c| c["op"] == "REMOVE" && c["path"].as_str().unwrap_or_default().is_empty());
    let subscription = &body["subscriptionDataSubscriptions"][0];
    let (Some(supi), Some(callback), Some(id)) = (
        body["ueId"].as_str().map(str::to_string),
        subscription["originalCallbackReference"].as_str().map(str::to_string),
        subscription["subscriptionId"].as_str().map(str::to_string),
    ) else {
        tracing::warn!("am-data change notification without the UE, its AMF or the subscription");
        return StatusCode::NO_CONTENT;
    };
    if !removed {
        return StatusCode::NO_CONTENT;
    }
    tokio::spawn(async move {
        if let Err(e) = withdraw(&udm, &supi, &callback, &id, bound).await {
            tracing::warn!(%supi, error = %e, "subscription withdrawal failed");
        }
    });
    StatusCode::NO_CONTENT
}

/// Tell the AMF at `callback` that the UE's subscription is withdrawn, and
/// purge the registration if it is still that AMF's. Once per UDR
/// subscription `id`, whose removal claims it: the UDR may notify one
/// removal more than once.
async fn withdraw(
    udm: &Udm,
    supi: &str,
    callback: &str,
    id: &str,
    bound: Option<(String, String)>,
) -> Result<(), SbiError> {
    if !udm.udr.delete(&format!("subs-to-notify/{id}")).await? {
        return Ok(());
    }
    match notify_deregistration(udm, callback, bound, "SUBSCRIPTION_WITHDRAWN").await {
        Ok(()) => tracing::info!(%supi, %callback, "subscription withdrawn: AMF notified"),
        Err(e) => tracing::warn!(%supi, %callback, error = %e, "subscription withdrawal notification failed"),
    }
    purge(udm, supi, callback).await
}

/// Send the AMF at `callback` (its `deregCallbackUri`) a
/// `DeregistrationData` for 3GPP access with `reason` (TS 29.503
/// §5.3.2.3.2): to another AMF of its set, should it be gone, when `bound`
/// names the AMF and its set.
pub(crate) async fn notify_deregistration(
    udm: &Udm,
    callback: &str,
    bound: Option<(String, String)>,
    reason: &str,
) -> Result<(), corus_sbi::client::ClientError> {
    let notification = json!({ "deregReason": reason, "accessType": "3GPP_ACCESS" });
    let bound = bound.as_ref().map(|(nf, set)| (nf.as_str(), set.as_str()));
    send_deregistration(udm, callback, bound, &notification).await
}

/// Send a `DeregistrationData` to an NF's callback; where the NF, `bound`
/// to its NF set, is not reachable, to another of the set.
pub(crate) async fn send_deregistration(
    udm: &Udm,
    callback: &str,
    bound: Option<(&str, &str)>,
    notification: &Value,
) -> Result<(), corus_sbi::client::ClientError> {
    let client = &udm.client.callback("Nudm_UECM_DeregistrationNotification", 1);
    let send = |uri: String| async move { client.post::<_, Value>(&uri, notification).await };
    match &udm.nrf {
        Some(nrf) if bound.is_some() => nrf.send_callback(callback, bound, "UDM", send).await,
        _ => send(callback.to_string()).await,
    }
    .map(drop)
}

/// Purge the UE's AMF registration if it is still that of the AMF at
/// `callback`, and stop watching its subscription.
pub(crate) async fn purge(udm: &Udm, supi: &str, callback: &str) -> Result<(), SbiError> {
    let _guard = udm.ue_lock(supi).lock().await;
    let path = format!("{supi}/context-data/amf-3gpp-access");
    if let Some(mut registration) = udm.udr.get(&path).await?
        && registration["deregCallbackUri"] == callback
        && registration["purgeFlag"] != true
    {
        registration["purgeFlag"] = json!(true);
        udm.udr.put(&path, &registration).await?;
        unwatch(udm, supi).await?;
        if let Some(amf) = registration["amfInstanceId"].as_str() {
            crate::sdm_subscriptions::end_implicit(udm, supi, amf).await;
        }
    }
    Ok(())
}
