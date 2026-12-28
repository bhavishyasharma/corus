//! Subscriptions to changes of subscription data (`Nudm_SDM` Subscribe,
//! Modify and Unsubscribe, TS 29.503 §5.2.2.3–5.2.2.5), such as an SMF's to
//! the session management data of a PDU session's slice and DNN, or an
//! AMF's to the UE context in SMF or SMSF data (the UE's SMF
//! registrations, its SMSF's).
//!
//! The UDM subscribes in turn at the UDR (TS 29.505
//! `subscription-data/subs-to-notify`), with the SDM subscription in it:
//! the UDR's subscription ID is the SDM subscription's, and its change
//! notification carries the SDM subscription back. The UDM turns it into
//! a `ModificationNotification` for the subscriber, holding no state of its
//! own.
//!
//! A subscription ends when the subscriber unsubscribes; at the `expires`
//! it asked for, which the UDR sees to; when the subscriber makes another
//! with `uniqueSubscription`; or, with `implicitUnsubscribe`, when the
//! subscriber is no longer registered for the UE ([`end_implicit`]).

use std::sync::Arc;

use axum::Router;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, post};
use chrono::Utc;
use corus_sbi::{Cause, Json, SbiError};
use corus_sbi_models::{NudmSdmSdmSubscription, SdmSubsModification, SubscriptionDataSets};
use http::{HeaderMap, StatusCode, Uri, header};
use serde_json::{Value, json};

use crate::Udm;
use crate::sdm::{BASE_PATH, Selection, data_set, filter_sm_data, provisioned, serving_plmn, typed};
use crate::ue_update::{self, Purpose};
use crate::uecm::{origin, parse};

/// The SDM resource of the UE context in AMF data, made of the UE's AMF
/// registration at the UDR (`context-data/amf-3gpp-access`).
const AMF_CONTEXT: &str = "ue-context-in-amf-data";

/// That of the UE context in SMF data, made of its SMF registrations
/// (`context-data/smf-registrations`).
const SMF_CONTEXT: &str = "ue-context-in-smf-data";

/// That of the UE context in SMSF data, made of its SMSF's registration
/// (`context-data/smsf-3gpp-access`).
const SMSF_CONTEXT: &str = "ue-context-in-smsf-data";

/// That of the subscribed NSSAI, part of the access and mobility data.
const NSSAI: &str = "nssai";

/// Where the UDR notifies this UDM of data changes.
const DATA_CHANGE_PATH: &str = "/nudm-sdm-callback/v2/data-change";

pub fn router(udm: Arc<Udm>) -> Router {
    Router::new()
        .route(&format!("{BASE_PATH}/{{supi}}/sdm-subscriptions"), post(subscribe))
        .route(
            &format!("{BASE_PATH}/{{supi}}/sdm-subscriptions/{{subscriptionId}}"),
            delete(unsubscribe).patch(modify),
        )
        .route(DATA_CHANGE_PATH, post(data_changed))
        .with_state(udm)
}

/// The UDR's name for the provisioned data an SDM resource serves; `None`
/// for those whose changes are not notified.
fn udr_resource(sdm: &str) -> Option<&'static str> {
    Some(match sdm {
        "am-data" | NSSAI => "am-data",
        "smf-select-data" => "smf-selection-subscription-data",
        "sm-data" => "sm-data",
        "sms-data" => "sms-data",
        "sms-mng-data" => "sms-mng-data",
        _ => return None,
    })
}

/// The SDM resource that serves a UDR resource.
fn sdm_resource(udr: &str) -> Option<&'static str> {
    ["am-data", "smf-select-data", "sm-data", "sms-data", "sms-mng-data"]
        .into_iter()
        .find(|sdm| udr_resource(sdm) == Some(udr))
}

/// The SDM resource a monitored URI names: its last segment.
fn resource_name(uri: &str) -> &str {
    uri.trim_end_matches('/').rsplit('/').next().unwrap_or_default()
}

/// The names of the SDM resources a subscription monitors.
fn monitored_names(sdm: &Value) -> impl Iterator<Item = &str> {
    sdm["monitoredResourceUris"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(resource_name)
}

/// The UDR resources to monitor for an SDM subscription, once each.
async fn at_udr(udm: &Udm, supi: &str, sdm: &Value) -> Result<Vec<String>, SbiError> {
    let plmn = serving_plmn(sdm.get("plmnId"), supi);
    let mut monitored = Vec::new();
    for (i, name) in monitored_names(sdm).enumerate() {
        let resource = match name {
            AMF_CONTEXT => format!("{supi}/context-data/amf-3gpp-access"),
            SMF_CONTEXT => format!("{supi}/context-data/smf-registrations"),
            SMSF_CONTEXT => crate::smsf_registration::resource(supi),
            _ => match udr_resource(name) {
                Some(data) => format!("{supi}/{plmn}/provisioned-data/{data}"),
                None => {
                    return Err(
                        SbiError::new(Cause::MandatoryIeIncorrect, format!("{name} cannot be monitored"))
                            .with_invalid_param(format!("/monitoredResourceUris/{i}"), "not supported"),
                    );
                }
            },
        };
        let uri = udm.udr.uri(&resource).await?;
        if !monitored.contains(&uri) {
            monitored.push(uri);
        }
    }
    if monitored.is_empty() {
        return Err(
            SbiError::new(Cause::MandatoryIeIncorrect, "monitoredResourceUris is empty")
                .with_invalid_param("/monitoredResourceUris", "empty"),
        );
    }
    Ok(monitored)
}

/// 400 unless `expires`, if given, is still to come.
fn check_expires(subscription: &NudmSdmSdmSubscription) -> Result<(), SbiError> {
    if subscription.expires.is_some_and(|t| t <= Utc::now()) {
        return Err(SbiError::new(
            Cause::Other(StatusCode::BAD_REQUEST, "OPTIONAL_IE_INCORRECT".into()),
            "expires is in the past",
        )
        .with_invalid_param("/expires", "in the past"));
    }
    Ok(())
}

/// `Subscribe`: 201 with the subscription, its ID and, for
/// `immediateReport`, the data as it is now. `expires` is as asked.
async fn subscribe(
    State(udm): State<Arc<Udm>>,
    Path(ue_id): Path<String>,
    headers: HeaderMap,
    uri: Uri,
    Json(mut body): Json<Value>,
) -> Result<Response, SbiError> {
    let subscription: NudmSdmSdmSubscription = parse(&body, "SdmSubscription")?;
    check_expires(&subscription)?;
    // The UDM's to give.
    if let Some(body) = body.as_object_mut() {
        body.remove("subscriptionId");
        body.remove("report");
    }
    let supi = crate::ee::supi_of(&udm, &ue_id).await?;
    let mut at_udr = json!({
        "ueId": supi,
        "callbackReference": format!("{}{DATA_CHANGE_PATH}", origin(&headers, &uri)),
        "originalCallbackReference": body["callbackReference"],
        "monitoredResourceUris": at_udr(&udm, &supi, &body).await?,
        "sdmSubscription": body,
    });
    if let Some(expires) = body.get("expires").filter(|e| !e.is_null()) {
        at_udr["expiry"] = expires.clone();
    }
    let id = if body["uniqueSubscription"] == true {
        // One at a time: two would remove each other.
        let _guard = udm.ue_lock(&supi).lock().await;
        let id = udm.udr.create("subs-to-notify", &at_udr).await?;
        for (other, _) in of_subscriber(&udm, &supi, &subscription.nf_instance_id.to_string()).await? {
            if other != id {
                udm.udr.delete(&format!("subs-to-notify/{other}")).await?;
                tracing::info!(%supi, subscription = %other, "SDM subscription replaced");
            }
        }
        id
    } else {
        udm.udr.create("subs-to-notify", &at_udr).await?
    };
    // Read once subscribed, so that no change is missed in between.
    if body["immediateReport"] == true {
        match report(&udm, &supi, &body).await {
            Ok(report) => body["report"] = report,
            Err(e) => tracing::warn!(%supi, error = %e, "SDM subscription without its immediate report"),
        }
    }
    body["subscriptionId"] = json!(id);
    tracing::info!(%supi, subscription = %id, resources = ?body["monitoredResourceUris"], "SDM subscription created");
    let location = format!("{}{BASE_PATH}/{ue_id}/sdm-subscriptions/{id}", origin(&headers, &uri));
    Ok((StatusCode::CREATED, [(header::LOCATION, location)], Json(body)).into_response())
}

/// The immediate report of an SDM subscription (`SubscriptionDataSets`):
/// the data it monitors, as it is now. Of a monitored `nssai` alone, access
/// and mobility data with nothing but the NSSAI.
async fn report(udm: &Udm, supi: &str, sdm: &Value) -> Result<Value, SbiError> {
    let given = |field: &str| sdm.get(field).filter(|v| !v.is_null()).cloned();
    let selection = Selection {
        plmn: given("plmnId"),
        slice: given("singleNssai"),
        dnn: sdm["dnn"].as_str().map(str::to_string),
        smf_context_filter: given("ueConSmfDataSubFilter"),
    };
    let mut sets = serde_json::Map::new();
    for name in monitored_names(sdm) {
        let set = match name {
            "am-data" => "AM",
            "smf-select-data" => "SMF_SEL",
            "sm-data" => "SM",
            "sms-data" => "SMS_SUB",
            "sms-mng-data" => "SMS_MNG",
            AMF_CONTEXT => "UEC_AMF",
            SMF_CONTEXT => "UEC_SMF",
            SMSF_CONTEXT => "UEC_SMSF",
            NSSAI => {
                if !sets.contains_key("amData")
                    && let Some(am) = provisioned(udm, supi, selection.plmn.as_ref(), "am-data").await?
                    && !am["nssai"].is_null()
                {
                    sets.insert("amData".into(), json!({ "nssai": am["nssai"] }));
                }
                continue;
            }
            _ => continue,
        };
        if let Some((attribute, doc)) = data_set(udm, supi, &selection, set).await? {
            sets.insert(attribute.into(), doc);
        }
    }
    let sets = Value::Object(sets);
    typed::<SubscriptionDataSets>(sets.clone())?;
    Ok(sets)
}

/// The SDM subscriptions of the NF instance `nf` for the UE: their IDs,
/// and the subscriptions.
async fn of_subscriber(udm: &Udm, supi: &str, nf: &str) -> Result<Vec<(String, Value)>, SbiError> {
    let all = udm.udr.get(&format!("subs-to-notify?ue-id={supi}")).await?;
    Ok(all
        .as_ref()
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|s| {
            s["sdmSubscription"]["nfInstanceId"]
                .as_str()
                .is_some_and(|of| of.eq_ignore_ascii_case(nf))
        })
        .filter_map(|s| Some((s["subscriptionId"].as_str()?.to_string(), s["sdmSubscription"].clone())))
        .collect())
}

/// The NF instance `nf` is no longer registered for the UE: end its SDM
/// subscriptions with `implicitUnsubscribe`. A failure is logged.
pub(crate) async fn end_implicit(udm: &Udm, supi: &str, nf: &str) {
    let path = format!("subs-to-notify?ue-id={supi}&nf-instance-id={nf}&implicit-unsubscribe-indication=true");
    if let Err(e) = udm.udr.delete(&path).await {
        tracing::warn!(%supi, %nf, error = %e, "ending the implicit SDM subscriptions failed");
    }
}

/// The NF instance `new` has taken the UE's registration of `old`: the
/// implicit SDM subscriptions of `old` end, unless both are of one NF Set.
/// `new` then has the UE's context with them, and they are its own, to end
/// with its registration.
pub(crate) async fn registration_moved(udm: &Udm, supi: &str, old: &str, new: &str, same_set: bool) {
    if old.eq_ignore_ascii_case(new) {
        return;
    }
    if !same_set {
        return end_implicit(udm, supi, old).await;
    }
    let moved = async {
        for (id, sdm) in of_subscriber(udm, supi, old).await? {
            if sdm["implicitUnsubscribe"] == true {
                let ops = json!([{ "op": "replace", "path": "/sdmSubscription/nfInstanceId", "value": new }]);
                udm.udr.patch(&format!("subs-to-notify/{id}"), &ops).await?;
            }
        }
        Ok::<_, SbiError>(())
    };
    if let Err(e) = moved.await {
        tracing::warn!(%supi, %old, %new, error = %e, "moving the implicit SDM subscriptions failed");
    }
}

fn subscription_not_found(id: &str) -> SbiError {
    SbiError::new(
        Cause::Other(StatusCode::NOT_FOUND, "SUBSCRIPTION_NOT_FOUND".into()),
        format!("no SDM subscription {id}"),
    )
}

/// The UE's SDM subscription `id`, as the UDR keeps it, and the UE's SUPI.
/// Other subscriptions of the UDM's at the UDR are not SDM ones. A SUPI is
/// not looked up: a subscription can outlive the subscriber.
async fn find(udm: &Udm, ue_id: &str, id: &str) -> Result<(String, Value), SbiError> {
    let supi = if ue_id.starts_with("imsi-") || ue_id.starts_with("nai-") {
        ue_id.to_string()
    } else {
        crate::ee::supi_of(udm, ue_id).await?
    };
    udm.udr
        .get(&format!("subs-to-notify/{id}"))
        .await?
        .filter(|s| s["ueId"] == supi.as_str() && s["sdmSubscription"].is_object())
        .map(|s| (supi, s))
        .ok_or_else(|| subscription_not_found(id))
}

/// `Modify`: a merge patch of what `SdmSubsModification` has, such as a
/// later `expires`; 200 with the subscription as it is now.
async fn modify(
    State(udm): State<Arc<Udm>>,
    Path((ue_id, id)): Path<(String, String)>,
    Json(patch): Json<Value>,
) -> Result<Json<Value>, SbiError> {
    let _: SdmSubsModification = parse(&patch, "SdmSubsModification")?;
    let patch: Value = patch
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(field, _)| {
            [
                "expires",
                "monitoredResourceUris",
                "singleNssai",
                "dnn",
                "plmnId",
                "nfChangeFilter",
                "ueConSmfDataSubFilter",
                "expectedUeBehaviourThresholds",
            ]
            .contains(&field.as_str())
        })
        .map(|(field, value)| (field.clone(), value.clone()))
        .collect::<serde_json::Map<_, _>>()
        .into();
    let (supi, current) = find(&udm, &ue_id, &id).await?;
    let mut sdm: Value = corus_sbi::apply_merge_patch(&current["sdmSubscription"], &patch)?;
    let subscription: NudmSdmSdmSubscription = parse(&sdm, "SdmSubscription")?;
    if patch.get("expires").is_some() {
        check_expires(&subscription)?;
    }
    let mut ops = vec![
        json!({ "op": "replace", "path": "/sdmSubscription", "value": sdm }),
        json!({ "op": "replace", "path": "/monitoredResourceUris", "value": at_udr(&udm, &supi, &sdm).await? }),
    ];
    match sdm.get("expires").filter(|e| !e.is_null()) {
        Some(expires) => ops.push(json!({ "op": "add", "path": "/expiry", "value": expires })),
        None if current.get("expiry").is_some() => ops.push(json!({ "op": "remove", "path": "/expiry" })),
        None => {}
    }
    if !udm.udr.patch(&format!("subs-to-notify/{id}"), &json!(ops)).await? {
        return Err(subscription_not_found(&id));
    }
    tracing::info!(%supi, subscription = %id, expires = ?sdm.get("expires"), "SDM subscription modified");
    sdm["subscriptionId"] = json!(id);
    Ok(Json(sdm))
}

/// `Unsubscribe`.
async fn unsubscribe(
    State(udm): State<Arc<Udm>>,
    Path((ue_id, id)): Path<(String, String)>,
) -> Result<StatusCode, SbiError> {
    let (supi, _) = find(&udm, &ue_id, &id).await?;
    if !udm.udr.delete(&format!("subs-to-notify/{id}")).await? {
        return Err(subscription_not_found(&id));
    }
    tracing::info!(%supi, subscription = %id, "SDM subscription deleted");
    Ok(StatusCode::NO_CONTENT)
}

/// A change notification from the UDR (`DataChangeNotify`), for the SDM
/// subscription it carries: a `ModificationNotification` to the
/// subscriber's callback, with the changed data as the subscriber sees it
/// (session management data only for its slice and DNN).
async fn data_changed(State(udm): State<Arc<Udm>>, Json(body): Json<Value>) -> StatusCode {
    let sdm = &body["sdmSubscription"];
    let Some(callback) = sdm["callbackReference"].as_str().map(str::to_string) else {
        tracing::warn!("data change notification without an SDM subscription");
        return StatusCode::NO_CONTENT;
    };
    let supi = body["ueId"].as_str().unwrap_or_default();
    let mut items = Vec::new();
    for item in body["notifyItems"].as_array().into_iter().flatten() {
        let resource_id = item["resourceId"].as_str().unwrap_or_default();
        let name = if resource_id.ends_with("/context-data/amf-3gpp-access") {
            AMF_CONTEXT
        } else if resource_id.contains("/context-data/smf-registrations/") {
            SMF_CONTEXT
        } else if resource_id.ends_with("/context-data/smsf-3gpp-access") {
            SMSF_CONTEXT
        } else if let Some(name) = resource_id.rsplit('/').next().and_then(sdm_resource) {
            name
        } else {
            continue;
        };
        // As the subscriber named it.
        let monitored = |name: &str| {
            sdm["monitoredResourceUris"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .find(|u| resource_name(u) == name)
                .map(str::to_string)
        };
        if name == "am-data" {
            if let Some(resource) = monitored(NSSAI) {
                let changes: Vec<Value> = item["changes"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|change| match &change["newValue"]["nssai"] {
                        Value::Null => json!({ "op": "REMOVE", "path": change["path"] }),
                        nssai => json!({ "op": change["op"], "path": change["path"], "newValue": nssai }),
                    })
                    .collect();
                items.push(json!({ "resourceId": resource, "changes": changes }));
            }
            if monitored(name).is_none() {
                continue;
            }
        }
        let resource = monitored(name).unwrap_or_else(|| format!("{BASE_PATH}/{supi}/{name}"));
        let mut changes = Vec::new();
        if [AMF_CONTEXT, SMF_CONTEXT, SMSF_CONTEXT].contains(&name) {
            // A registration changed: the UE context as a whole, as it is
            // now.
            let doc = match name {
                AMF_CONTEXT => crate::sdm::amf_context(&udm, supi).await,
                SMF_CONTEXT => crate::sdm::smf_context(&udm, supi, sdm.get("ueConSmfDataSubFilter")).await,
                _ => crate::smsf_registration::smsf_context(&udm, supi).await,
            };
            match doc {
                Ok(doc) => items.push(json!({
                    "resourceId": resource,
                    "changes": [{ "op": "REPLACE", "path": "", "newValue": doc }],
                })),
                Err(e) => tracing::warn!(%supi, error = %e, resource = name, "reading the UE context failed"),
            }
            continue;
        }
        for change in item["changes"].as_array().into_iter().flatten() {
            if change["newValue"].is_null() {
                changes.push(change.clone());
                continue;
            }
            changes.push(match name {
                "sm-data" => {
                    let entries = filter_sm_data(&change["newValue"], sdm.get("singleNssai"), sdm["dnn"].as_str());
                    if entries.is_empty() {
                        json!({ "op": "REMOVE", "path": change["path"] })
                    } else {
                        json!({ "op": change["op"], "path": change["path"], "newValue": entries })
                    }
                }
                // Steering of roaming information and a UE parameters
                // update, protected, when they are new.
                "am-data" => {
                    let doc = ue_update::am_data(
                        &udm,
                        supi,
                        sdm.get("plmnId"),
                        change["newValue"].clone(),
                        Purpose::Notify,
                    )
                    .await;
                    json!({ "op": change["op"], "path": change["path"], "newValue": doc })
                }
                _ => change.clone(),
            });
        }
        if !changes.is_empty() {
            items.push(json!({ "resourceId": resource, "changes": changes }));
        }
    }
    if items.is_empty() {
        return StatusCode::NO_CONTENT;
    }
    let mut notification = json!({ "notifyItems": items });
    if let Some(id) = body["subscriptionDataSubscriptions"][0]["subscriptionId"].as_str() {
        notification["subscriptionId"] = json!(id);
    }
    let supi = supi.to_string();
    let subscriber = sdm["nfInstanceId"].as_str().map(str::to_string);
    tokio::spawn(async move {
        // To another AMF of the subscriber's set, should it be gone (ADR
        // 0024): its set from the GUAMI it registered with.
        let bound = match (&udm.nrf, subscriber) {
            (Some(_), Some(nf)) => amf_set(&udm, &supi, &nf).await.map(|set| (nf, set)),
            _ => None,
        };
        let binding = bound
            .as_ref()
            .and_then(|(nf, set)| corus_sbi::binding::bound(nf, Some(set)));
        let client = udm.client.routed(binding.as_ref());
        let send = |uri: String| {
            let (client, notification) = (&client, &notification);
            async move { client.post::<_, Value>(&uri, notification).await }
        };
        let sent = match (&udm.nrf, &bound) {
            (Some(nrf), Some((nf, set))) => nrf.send_callback(&callback, Some((nf, set)), "UDM", send).await,
            _ => send(callback.clone()).await,
        };
        match sent {
            Ok(_) => tracing::info!(%supi, %callback, "subscription data change notified"),
            Err(e) => tracing::warn!(%supi, %callback, error = %e, "subscription data change notification failed"),
        }
    });
    StatusCode::NO_CONTENT
}

/// The AMF Set (an NF Set ID) of the AMF `nf` the UE is registered with,
/// from the GUAMI of its registration (TS 23.003 §2.10.1, §28.12).
async fn amf_set(udm: &Udm, supi: &str, nf: &str) -> Option<String> {
    let registration = udm
        .udr
        .get(&format!("{supi}/context-data/amf-3gpp-access"))
        .await
        .ok()??;
    if registration["amfInstanceId"].as_str() != Some(nf) {
        return None;
    }
    guami_set(&registration["guami"])
}

/// The NF Set ID of a GUAMI's AMF Set: its AMF ID (6 hex digits) is the
/// AMF Region ID (8 bits), AMF Set ID (10 bits) and AMF Pointer (6 bits).
pub(crate) fn guami_set(guami: &Value) -> Option<String> {
    let amf_id = u32::from_str_radix(guami["amfId"].as_str()?, 16).ok()?;
    let plmn = &guami["plmnId"];
    Some(corus_sbi::sets::amf_set_id(
        (amf_id >> 16) as u8,
        ((amf_id >> 6) & 0x3ff) as u16,
        plmn["mcc"].as_str()?,
        plmn["mnc"].as_str()?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_amf_set_of_a_guami() {
        let guami = json!({ "plmnId": { "mcc": "001", "mnc": "01" }, "amfId": "010041" });
        assert_eq!(
            guami_set(&guami).as_deref(),
            Some("set001-region01.amfset.5gc.mnc001.mcc001")
        );
        assert_eq!(guami_set(&json!({ "amfId": "zz" })), None);
    }

    #[test]
    fn resource_names() {
        assert_eq!(udr_resource("smf-select-data"), Some("smf-selection-subscription-data"));
        assert_eq!(sdm_resource("smf-selection-subscription-data"), Some("smf-select-data"));
        assert_eq!(sdm_resource("sm-data"), Some("sm-data"));
        assert_eq!(udr_resource("nssai"), Some("am-data"));
        assert_eq!(sdm_resource("am-data"), Some("am-data"));
        assert_eq!(udr_resource("lcs-privacy-data"), None);
    }
}
