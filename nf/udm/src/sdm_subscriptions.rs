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
//! A subscriber that does not support shared data ([`crate::shared`]) gets
//! it as part of the UE's, so its subscription monitors the shared data the
//! UE's refers to as well. Shared data has subscriptions of its own
//! (`/shared-data-subscriptions`), of no UE.
//!
//! A subscription ends when the subscriber unsubscribes; at the `expires`
//! it asked for, which the UDR sees to; when the subscriber makes another
//! with `uniqueSubscription`; or, with `implicitUnsubscribe`, when the
//! subscriber is no longer registered for the UE ([`end_implicit`]).

use std::collections::HashMap;
use std::sync::Arc;

use axum::Router;
use axum::extract::{Path, Query, State};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, post};
use chrono::Utc;
use corus_sbi::features::Features;
use corus_sbi::{Cause, Json, SbiError};
use corus_sbi_models::{NudmSdmSdmSubscription, SdmSubsModification, SubscriptionDataSets};
use http::{HeaderMap, StatusCode, Uri, header};
use serde_json::{Value, json};

use crate::Udm;
use crate::features::{sdm as feature, withhold_shared};
use crate::pp;
use crate::sdm::{
    BASE_PATH, Selection, data_set, features, filter_sm_data, nssai_of, served, serving_plmn, typed, whole,
};
use crate::shared;
use crate::ue_update::{self, Purpose};
use crate::uecm::{modifiable, origin, parse};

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
        .route(
            &format!("{BASE_PATH}/shared-data-subscriptions"),
            post(subscribe_to_shared),
        )
        .route(
            &format!("{BASE_PATH}/shared-data-subscriptions/{{subscriptionId}}"),
            delete(unsubscribe_from_shared).patch(modify_shared),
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
        "trace-data" => "trace-data",
        _ => return None,
    })
}

/// The SDM resource that serves a UDR resource.
fn sdm_resource(udr: &str) -> Option<&'static str> {
    [
        "am-data",
        "smf-select-data",
        "sm-data",
        "sms-data",
        "sms-mng-data",
        "trace-data",
    ]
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

/// The features in use for a subscription.
fn used(sdm: &Value) -> Features {
    Features::of_resource(sdm, feature::SUPPORTED).unwrap_or_default()
}

/// Whether the subscriber gets the SDM resource `name` with references to
/// shared data, rather than combined with it, whatever it refers to.
fn always_by_reference(sdm: &Value, name: &str) -> bool {
    name != NSSAI && udr_resource(name).is_some_and(|data| shared::always_by_reference(used(sdm), data))
}

/// The UDR resources to monitor for an SDM subscription, once each: with
/// the shared data that is combined with them as it is now.
async fn at_udr(udm: &Udm, supi: &str, sdm: &Value) -> Result<Vec<String>, SbiError> {
    let plmn = serving_plmn(sdm.get("plmnId"), supi);
    let mut monitored = Vec::new();
    let mut combined: Vec<&str> = Vec::new();
    for (i, name) in monitored_names(sdm).enumerate() {
        let resource = match name {
            AMF_CONTEXT => format!("{supi}/context-data/amf-3gpp-access"),
            SMF_CONTEXT => format!("{supi}/context-data/smf-registrations"),
            SMSF_CONTEXT => crate::smsf_registration::resource(supi),
            _ => match udr_resource(name) {
                Some(data) => {
                    if !always_by_reference(sdm, name) && !combined.contains(&data) {
                        combined.push(data);
                    }
                    format!("{supi}/{plmn}/provisioned-data/{data}")
                }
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
        if name != NSSAI && udr_resource(name).is_some_and(pp::part_of) {
            for resource in pp::resources(supi) {
                let uri = udm.udr.uri(&resource).await?;
                if !monitored.contains(&uri) {
                    monitored.push(uri);
                }
            }
        }
    }
    if monitored.is_empty() {
        return Err(
            SbiError::new(Cause::MandatoryIeIncorrect, "monitoredResourceUris is empty")
                .with_invalid_param("/monitoredResourceUris", "empty"),
        );
    }
    for data in combined {
        let Some(doc) = udm.udr.provisioned(supi, &plmn, data).await? else {
            continue;
        };
        let nssai = data == "am-data" && monitored_names(sdm).any(|name| name == NSSAI);
        if !nssai && shared::by_reference(used(sdm), data, &doc) {
            continue;
        }
        for id in shared::resolve(udm, data, doc).await?.ids {
            let uri = udm.udr.uri(&shared::resource(&id)).await?;
            if !monitored.contains(&uri) {
                monitored.push(uri);
            }
        }
    }
    Ok(monitored)
}

/// The shared data a subscription to it monitors: `/shared-data/{id}`, or
/// `/shared-data?shared-data-ids=`.
fn shared_ids(sdm: &Value) -> Result<Vec<String>, SbiError> {
    let uris = sdm["monitoredResourceUris"].as_array().map_or(&[][..], Vec::as_slice);
    let mut ids = Vec::new();
    for (i, uri) in uris.iter().filter_map(Value::as_str).enumerate() {
        let of_uri = match uri.split_once("/shared-data?") {
            Some((_, query)) => query
                .split('&')
                .find_map(|p| p.strip_prefix("shared-data-ids="))
                .and_then(shared::percent_decoded)
                .map(|list| shared::id_list(&list)),
            None => shared::id_in(uri).map(|id| vec![id]),
        };
        match of_uri {
            Some(of_uri) if !of_uri.is_empty() => {
                for id in of_uri {
                    if !ids.contains(&id) {
                        ids.push(id);
                    }
                }
            }
            _ => {
                return Err(
                    SbiError::new(Cause::MandatoryIeIncorrect, format!("{uri} is not shared data"))
                        .with_invalid_param(format!("/monitoredResourceUris/{i}"), "not shared data"),
                );
            }
        }
    }
    if ids.is_empty() {
        return Err(
            SbiError::new(Cause::MandatoryIeIncorrect, "monitoredResourceUris is empty")
                .with_invalid_param("/monitoredResourceUris", "empty"),
        );
    }
    Ok(ids)
}

/// The UDR resources to monitor for a subscription to shared data; 404
/// `DATA_NOT_FOUND` for shared data there is none of.
async fn shared_at_udr(udm: &Udm, sdm: &Value) -> Result<Vec<String>, SbiError> {
    let mut missing = shared_ids(sdm)?;
    let mut monitored = Vec::new();
    for id in &missing {
        monitored.push(udm.udr.uri(&shared::resource(id)).await?);
    }
    let found = shared::read(udm, &missing).await?;
    missing.retain(|id| !found.contains_key(id));
    if !missing.is_empty() {
        return Err(shared::not_found(&missing));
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
    Features::negotiate(&mut body, feature::SUPPORTED);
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

/// `SubscribeToSharedData`: 201 with the subscription, its ID and, for
/// `immediateReport`, the shared data as it is now.
async fn subscribe_to_shared(
    State(udm): State<Arc<Udm>>,
    headers: HeaderMap,
    uri: Uri,
    Json(mut body): Json<Value>,
) -> Result<Response, SbiError> {
    let subscription: NudmSdmSdmSubscription = parse(&body, "SdmSubscription")?;
    check_expires(&subscription)?;
    if let Some(body) = body.as_object_mut() {
        body.remove("subscriptionId");
        body.remove("report");
    }
    let used = Features::negotiate(&mut body, feature::SUPPORTED);
    let mut at_udr = json!({
        "callbackReference": format!("{}{DATA_CHANGE_PATH}", origin(&headers, &uri)),
        "originalCallbackReference": body["callbackReference"],
        "monitoredResourceUris": shared_at_udr(&udm, &body).await?,
        "sdmSubscription": body,
    });
    if let Some(expires) = body.get("expires").filter(|e| !e.is_null()) {
        at_udr["expiry"] = expires.clone();
    }
    let id = udm.udr.create("subs-to-notify", &at_udr).await?;
    // Read once subscribed, so that no change is missed in between.
    if body["immediateReport"] == true {
        match shared::read_for(&udm, &shared_ids(&body)?, used).await {
            Ok(found) => body["report"] = found.into(),
            Err(e) => tracing::warn!(error = %e, "shared data subscription without its immediate report"),
        }
    }
    body["subscriptionId"] = json!(id);
    tracing::info!(subscription = %id, resources = ?body["monitoredResourceUris"], "shared data subscription created");
    let location = format!("{}{BASE_PATH}/shared-data-subscriptions/{id}", origin(&headers, &uri));
    Ok((StatusCode::CREATED, [(header::LOCATION, location)], Json(body)).into_response())
}

/// The subscription to shared data `id`, as the UDR keeps it.
async fn find_shared(udm: &Udm, id: &str) -> Result<Value, SbiError> {
    udm.udr
        .get(&format!("subs-to-notify/{id}"))
        .await?
        .filter(|s| s["ueId"].is_null() && s["sdmSubscription"].is_object())
        .ok_or_else(|| subscription_not_found(id))
}

/// `ModifySharedDataSubs`.
async fn modify_shared(
    State(udm): State<Arc<Udm>>,
    Path(id): Path<String>,
    Query(q): Query<HashMap<String, String>>,
    Json(patch): Json<Value>,
) -> Result<Json<Value>, SbiError> {
    let current = find_shared(&udm, &id).await?;
    modified(&udm, None, &id, &current, &patch, features(&q))
        .await
        .map(Json)
}

/// `UnsubscribeForSharedData`.
async fn unsubscribe_from_shared(State(udm): State<Arc<Udm>>, Path(id): Path<String>) -> Result<StatusCode, SbiError> {
    find_shared(&udm, &id).await?;
    if !udm.udr.delete(&format!("subs-to-notify/{id}")).await? {
        return Err(subscription_not_found(&id));
    }
    tracing::info!(subscription = %id, "shared data subscription deleted");
    Ok(StatusCode::NO_CONTENT)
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
        features: Features::of_resource(sdm, feature::SUPPORTED),
        held: None,
    };
    let mut sets = serde_json::Map::new();
    for name in monitored_names(sdm) {
        let set = match name {
            "am-data" => "AM",
            "smf-select-data" => "SMF_SEL",
            "sm-data" => "SM",
            "sms-data" => "SMS_SUB",
            "sms-mng-data" => "SMS_MNG",
            "trace-data" => "TRACE",
            AMF_CONTEXT => "UEC_AMF",
            SMF_CONTEXT => "UEC_SMF",
            SMSF_CONTEXT => "UEC_SMSF",
            NSSAI => {
                if !sets.contains_key("amData")
                    && let Some(am) = whole(udm, supi, selection.plmn.as_ref(), "am-data").await?
                    && let Some(nssai) = nssai_of(am, used(sdm))
                {
                    sets.insert("amData".into(), json!({ "nssai": nssai }));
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
    Query(q): Query<HashMap<String, String>>,
    Json(patch): Json<Value>,
) -> Result<Json<Value>, SbiError> {
    let (supi, current) = find(&udm, &ue_id, &id).await?;
    modified(&udm, Some(&supi), &id, &current, &patch, features(&q))
        .await
        .map(Json)
}

/// Change the SDM subscription `id`, `current` at the UDR, by a merge
/// patch: the subscription as it is then, or to a consumer that supports
/// `PatchReport`, what of the patch was discarded (`PatchResult`). One of no
/// UE is to shared data.
async fn modified(
    udm: &Udm,
    supi: Option<&str>,
    id: &str,
    current: &Value,
    patch: &Value,
    features: Option<Features>,
) -> Result<Value, SbiError> {
    let _: SdmSubsModification = parse(patch, "SdmSubsModification")?;
    let (patch, discarded) = modifiable(
        patch,
        &[
            "expires",
            "monitoredResourceUris",
            "singleNssai",
            "dnn",
            "plmnId",
            "nfChangeFilter",
            "ueConSmfDataSubFilter",
            "expectedUeBehaviourThresholds",
        ],
    );
    let mut sdm: Value = corus_sbi::apply_merge_patch(&current["sdmSubscription"], &patch)?;
    let subscription: NudmSdmSdmSubscription = parse(&sdm, "SdmSubscription")?;
    if patch.get("expires").is_some() {
        check_expires(&subscription)?;
    }
    let monitored = match supi {
        Some(supi) => at_udr(udm, supi, &sdm).await?,
        None => shared_at_udr(udm, &sdm).await?,
    };
    let mut ops = vec![
        json!({ "op": "replace", "path": "/sdmSubscription", "value": sdm }),
        json!({ "op": "replace", "path": "/monitoredResourceUris", "value": monitored }),
    ];
    match sdm.get("expires").filter(|e| !e.is_null()) {
        Some(expires) => ops.push(json!({ "op": "add", "path": "/expiry", "value": expires })),
        None if current.get("expiry").is_some() => ops.push(json!({ "op": "remove", "path": "/expiry" })),
        None => {}
    }
    if !udm.udr.patch(&format!("subs-to-notify/{id}"), &json!(ops)).await? {
        return Err(subscription_not_found(id));
    }
    tracing::info!(?supi, subscription = %id, expires = ?sdm.get("expires"), "SDM subscription modified");
    if features.is_some_and(|f| f.has(feature::PATCH_REPORT))
        && let Some(result) = discarded
    {
        return Ok(result);
    }
    sdm["subscriptionId"] = json!(id);
    Ok(sdm)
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

/// The network a subscription is for. Its `plmnId` has no NID (TS 29.503
/// `SdmSubscription`): that is the one of the AMF that serves the UE, if
/// their PLMN IDs are the same.
async fn network_of(udm: &Udm, supi: &str, sdm: &Value) -> Result<Option<Value>, SbiError> {
    let Some(plmn) = sdm.get("plmnId").filter(|p| !p.is_null()) else {
        return Ok(None);
    };
    let amf = udm.udr.get(&format!("{supi}/context-data/amf-3gpp-access")).await?;
    let serving = amf.as_ref().map(|amf| &amf["guami"]["plmnId"]);
    let same = serving.filter(|s| s["mcc"] == plmn["mcc"] && s["mnc"] == plmn["mnc"]);
    Ok(Some(same.unwrap_or(plmn).clone()))
}

/// Provisioned data `raw` of the UDR as the subscriber sees the SDM
/// resource `name`, `None` if it has nothing for it; and the shared data
/// combined with it.
async fn as_subscribed(
    udm: &Udm,
    supi: &str,
    sdm: &Value,
    name: &str,
    raw: Value,
) -> Result<(Option<Value>, Vec<String>), SbiError> {
    if name == NSSAI {
        let resolved = shared::resolve(udm, "am-data", raw).await?;
        return Ok((nssai_of(resolved.doc, used(sdm)), resolved.ids));
    }
    let resource = udr_resource(name).unwrap_or_default();
    let plmn = match resource {
        "am-data" | "trace-data" => network_of(udm, supi, sdm).await?,
        _ => sdm.get("plmnId").filter(|p| !p.is_null()).cloned(),
    };
    let plmn = plmn.as_ref();
    let (doc, ids) = served(udm, supi, plmn, resource, raw, used(sdm)).await?;
    let Some(doc) = doc else {
        return Ok((None, ids));
    };
    let seen = match name {
        // Only for its slice and DNN.
        "sm-data" => {
            let entries = filter_sm_data(&doc, sdm.get("singleNssai"), sdm["dnn"].as_str());
            (!entries.is_empty()).then_some(Value::Array(entries))
        }
        // Steering of roaming information and a UE parameters update,
        // protected, when they are new.
        "am-data" => Some(ue_update::am_data(udm, supi, plmn, doc, Purpose::Notify).await),
        _ => Some(doc),
    };
    Ok((seen, ids))
}

/// A `ChangeItem` for data that is now `value`.
fn change_to(op: &Value, path: &Value, value: Option<Value>) -> Value {
    match value {
        Some(value) => json!({ "op": op, "path": path, "newValue": value }),
        None => json!({ "op": "REMOVE", "path": path }),
    }
}

/// The items to notify a UE's subscriber of when the parameters AFs
/// provisioned for the UE have changed: the data they are part of, as a
/// whole.
async fn parameters_changed(udm: &Udm, supi: &str, sdm: &Value) -> Result<Vec<Value>, SbiError> {
    let plmn = serving_plmn(sdm.get("plmnId"), supi);
    let mut items = Vec::new();
    for uri in sdm["monitoredResourceUris"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
    {
        let name = resource_name(uri);
        let Some(resource) = udr_resource(name).filter(|r| name != NSSAI && pp::part_of(r)) else {
            continue;
        };
        if let Some(raw) = udm.udr.provisioned(supi, &plmn, resource).await? {
            let (seen, _) = as_subscribed(udm, supi, sdm, name, raw).await?;
            let change = change_to(&json!("REPLACE"), &json!(""), seen);
            items.push(json!({ "resourceId": uri, "changes": [change] }));
        }
    }
    Ok(items)
}

/// The items to notify a UE's subscriber of when the shared data `id` has
/// changed: the UE's data that it is combined with, as a whole.
async fn shared_changed(udm: &Udm, supi: &str, sdm: &Value, id: &str) -> Result<Vec<Value>, SbiError> {
    let plmn = serving_plmn(sdm.get("plmnId"), supi);
    let mut items = Vec::new();
    for uri in sdm["monitoredResourceUris"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
    {
        let name = resource_name(uri);
        let Some(resource) = udr_resource(name).filter(|_| !always_by_reference(sdm, name)) else {
            continue;
        };
        let Some(raw) = udm.udr.provisioned(supi, &plmn, resource).await? else {
            continue;
        };
        let (seen, ids) = as_subscribed(udm, supi, sdm, name, raw).await?;
        if ids.iter().any(|i| i == id) {
            let change = change_to(&json!("REPLACE"), &json!(""), seen);
            items.push(json!({ "resourceId": uri, "changes": [change] }));
        }
    }
    Ok(items)
}

/// Have the UDR subscription monitor the shared data that the UE's data
/// refers to now. A failure is logged.
async fn follow_references(udm: &Udm, supi: &str, sdm: &Value, at: &Value) {
    let Some(id) = at["subscriptionId"].as_str() else {
        return;
    };
    let followed = async {
        let monitored = json!(at_udr(udm, supi, sdm).await?);
        if monitored != at["monitoredResourceUris"] {
            let ops = json!([{ "op": "replace", "path": "/monitoredResourceUris", "value": monitored }]);
            udm.udr.patch(&format!("subs-to-notify/{id}"), &ops).await?;
        }
        Ok::<_, SbiError>(())
    };
    if let Err(e) = followed.await {
        tracing::warn!(%supi, subscription = %id, error = %e, "following references to shared data failed");
    }
}

/// A change notification from the UDR (`DataChangeNotify`), for the SDM
/// subscription it carries: a `ModificationNotification` to the
/// subscriber's callback, with the changed data as the subscriber sees it.
async fn data_changed(State(udm): State<Arc<Udm>>, Json(body): Json<Value>) -> StatusCode {
    let sdm = &body["sdmSubscription"];
    let Some(callback) = sdm["callbackReference"].as_str().map(str::to_string) else {
        tracing::warn!("data change notification without an SDM subscription");
        return StatusCode::NO_CONTENT;
    };
    // Of a subscription to shared data, none.
    let supi = body["ueId"].as_str().unwrap_or_default();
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
    let mut items = Vec::new();
    let mut references_changed = false;
    for item in body["notifyItems"].as_array().into_iter().flatten() {
        let resource_id = item["resourceId"].as_str().unwrap_or_default();
        if let Some(id) = shared::id_in(resource_id) {
            if supi.is_empty() {
                let resource = sdm["monitoredResourceUris"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .find(|u| shared::id_in(u).as_ref() == Some(&id))
                    .map_or_else(|| format!("{BASE_PATH}/{}", shared::resource(&id)), str::to_string);
                let mut changes = item["changes"].clone();
                for change in changes.as_array_mut().into_iter().flatten() {
                    if let Some(value) = change.get_mut("newValue") {
                        withhold_shared(value, used(sdm));
                    }
                }
                items.push(json!({ "resourceId": resource, "changes": changes }));
                continue;
            }
            references_changed = true;
            match shared_changed(&udm, supi, sdm, &id).await {
                Ok(changed) => items.extend(changed),
                Err(e) => tracing::warn!(%supi, error = %e, shared = %id, "reading data with shared data failed"),
            }
            continue;
        }
        if pp::is_resource(resource_id) {
            match parameters_changed(&udm, supi, sdm).await {
                Ok(changed) => items.extend(changed),
                Err(e) => tracing::warn!(%supi, error = %e, "reading data with provisioned parameters failed"),
            }
            continue;
        }
        let context = if resource_id.ends_with("/context-data/amf-3gpp-access") {
            Some(AMF_CONTEXT)
        } else if resource_id.contains("/context-data/smf-registrations/") {
            Some(SMF_CONTEXT)
        } else if resource_id.ends_with("/context-data/smsf-3gpp-access") {
            Some(SMSF_CONTEXT)
        } else {
            None
        };
        if let Some(name) = context {
            // A registration changed: the UE context as a whole, as it is
            // now.
            let doc = match name {
                AMF_CONTEXT => crate::sdm::amf_context(&udm, supi).await,
                SMF_CONTEXT => crate::sdm::smf_context(&udm, supi, sdm.get("ueConSmfDataSubFilter")).await,
                _ => crate::smsf_registration::smsf_context(&udm, supi).await,
            };
            let resource = monitored(name).unwrap_or_else(|| format!("{BASE_PATH}/{supi}/{name}"));
            match doc {
                Ok(doc) => items.push(json!({
                    "resourceId": resource,
                    "changes": [{ "op": "REPLACE", "path": "", "newValue": doc }],
                })),
                Err(e) => tracing::warn!(%supi, error = %e, resource = name, "reading the UE context failed"),
            }
            continue;
        }
        let Some(changed) = resource_id.rsplit('/').next().and_then(sdm_resource) else {
            continue;
        };
        // Access and mobility data has the NSSAI too.
        let names: &[&str] = if changed == "am-data" {
            &[NSSAI, "am-data"]
        } else {
            std::slice::from_ref(&changed)
        };
        for &name in names {
            let Some(resource) = monitored(name) else {
                continue;
            };
            references_changed |= !always_by_reference(sdm, name);
            let mut changes = Vec::new();
            for change in item["changes"].as_array().into_iter().flatten() {
                if change["newValue"].is_null() {
                    changes.push(change_to(&change["op"], &change["path"], None));
                    continue;
                }
                match as_subscribed(&udm, supi, sdm, name, change["newValue"].clone()).await {
                    Ok((seen, _)) => changes.push(change_to(&change["op"], &change["path"], seen)),
                    Err(e) => tracing::warn!(%supi, error = %e, resource = name, "reading shared data failed"),
                }
            }
            if !changes.is_empty() {
                items.push(json!({ "resourceId": resource, "changes": changes }));
            }
        }
    }
    if references_changed {
        follow_references(&udm, supi, sdm, &body["subscriptionDataSubscriptions"][0]).await;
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
    let guami = sdm["guami"].clone();
    tokio::spawn(async move {
        // To another AMF of the subscriber's set, should it be gone (ADR
        // 0024): its set from the GUAMI it registered with, or for shared
        // data the one it subscribed with.
        let bound = match (&udm.nrf, subscriber) {
            (Some(_), Some(nf)) if supi.is_empty() => guami_set(&guami).map(|set| (nf, set)),
            (Some(_), Some(nf)) => amf_set(&udm, &supi, &nf).await.map(|set| (nf, set)),
            _ => None,
        };
        let binding = bound
            .as_ref()
            .and_then(|(nf, set)| corus_sbi::binding::bound(nf, Some(set)));
        let client = udm.client.routed(binding.as_ref()).callback("Nudm_SDM_Notification", 2);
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
