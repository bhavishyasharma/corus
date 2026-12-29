//! Identity data and context data (TS 29.505): what the UDM keeps about a
//! UE while it is served, rather than what is provisioned.
//!
//! - `identity-data`: the SUPI of a GPSI (and the GPSIs of a SUPI), from
//!   the GPSIs of the access and mobility subscription data; and for a
//!   SUPI, what is provisioned of AFs: which may have it translated, and
//!   the GPSIs of particular ones.
//! - `context-data/amf-3gpp-access`: the AMF that registered for the UE
//!   over 3GPP access (Nudm_UECM).
//! - `context-data/smsf-3gpp-access`: the SMSF that registered for the UE
//!   over 3GPP access (Nudm_UECM).
//! - `context-data/smf-registrations/{pduSessionId}`: the SMF that
//!   registered for each PDU session of the UE (Nudm_UECM).
//! - `context-data/ee-subscriptions`: the UE's event exposure subscriptions
//!   (Nudm_EE), each with the subscriptions made for it at AMFs
//!   (`…/{subsId}/amf-subscriptions`); and the same of a group of UEs, or
//!   of any UE (`group-data/{ueGroupId}/ee-subscriptions`).
//! - `context-data/pei-info`: the UE's PEI and when it changed, read with
//!   other sets by `context-data`.
//! - `ue-update-confirmation-data/sor-data` and `…/upu-data`: the state of
//!   the latest steering of roaming information and UE parameters update
//!   sent to the UE, with the MAC the UDM expects in its acknowledgement.

use std::collections::HashMap;

use axum::Router;
use axum::extract::{Path, Query, State};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, put};
use corus_sbi::{Cause, Json, SbiError};
use corus_sbi_models::{
    AmfSubscriptionInfo, SorData, SubscriptionDataAmf3GppAccessRegistration, SubscriptionDataEeSubscription,
    SubscriptionDataPeiUpdateInfo, SubscriptionDataSmfRegistration, SubscriptionDataSmsfRegistration,
    SubscriptionDataUpuData,
};
use corus_subscriber_store::resource::{
    AM_DATA, CONTEXT_AMF_3GPP_ACCESS, CONTEXT_EE_AMF_SUBSCRIPTIONS, CONTEXT_EE_SUBSCRIPTION, CONTEXT_PEI_INFO,
    CONTEXT_SMF_REGISTRATION, CONTEXT_SMSF_3GPP_ACCESS, IDENTITY_DATA, UE_UPDATE_SOR_DATA, UE_UPDATE_UPU_DATA,
};
use corus_subscriber_store::{Key, SubscriberStore};
use http::{HeaderMap, StatusCode, Uri, header};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use crate::api::BASE_PATH;

pub fn router(store: SubscriberStore, max_age: std::time::Duration) -> Router {
    let ue = format!("{BASE_PATH}/subscription-data/{{ueId}}");
    // The same of a group of UEs, or any UE, kept as if it were a UE.
    let group = format!("{BASE_PATH}/subscription-data/group-data/{{ueGroupId}}");
    let identity = Router::new()
        .route(&format!("{ue}/identity-data"), get(identity_data))
        .with_state(store.clone());
    Router::new()
        .route(&format!("{ue}/context-data"), get(context_data))
        .route(&format!("{ue}/context-data/pei-info"), put(put_pei_info))
        .route(
            &format!("{ue}/context-data/amf-3gpp-access"),
            get(get_amf_3gpp).put(put_amf_3gpp),
        )
        .route(
            &format!("{ue}/context-data/smsf-3gpp-access"),
            get(get_smsf).put(put_smsf).delete(delete_smsf),
        )
        .route(&format!("{ue}/context-data/smf-registrations"), get(list_smf))
        .route(
            &format!("{ue}/context-data/smf-registrations/{{pduSessionId}}"),
            get(get_smf).put(put_smf).delete(delete_smf),
        )
        .route(
            &format!("{ue}/context-data/ee-subscriptions"),
            get(list_ee).post(create_ee),
        )
        .route(
            &format!("{ue}/context-data/ee-subscriptions/{{subsId}}"),
            get(get_ee).put(put_ee).delete(delete_ee),
        )
        .route(
            &format!("{ue}/context-data/ee-subscriptions/{{subsId}}/amf-subscriptions"),
            get(get_amf_subscriptions)
                .put(put_amf_subscriptions)
                .delete(delete_amf_subscriptions),
        )
        .route(&format!("{group}/ee-subscriptions"), get(list_ee).post(create_ee))
        .route(
            &format!("{group}/ee-subscriptions/{{subsId}}"),
            get(get_ee).put(put_ee).delete(delete_ee),
        )
        .route(
            &format!("{group}/ee-subscriptions/{{subsId}}/amf-subscriptions"),
            get(get_amf_subscriptions)
                .put(put_amf_subscriptions)
                .delete(delete_amf_subscriptions),
        )
        .route(
            &format!("{ue}/ue-update-confirmation-data/sor-data"),
            get(get_sor_data).put(put_sor_data),
        )
        .route(
            &format!("{ue}/ue-update-confirmation-data/upu-data"),
            get(get_upu_data).put(put_upu_data),
        )
        .with_state(store)
        .merge(corus_sbi::conditional::cacheable(identity, max_age))
}

/// Check a body against its model.
pub(crate) fn check<T: DeserializeOwned>(name: &str, body: &Value) -> Result<(), SbiError> {
    serde_json::from_value::<T>(body.clone()).map(drop).map_err(|e| {
        let cause = if e.to_string().starts_with("missing field") {
            Cause::MandatoryIeMissing
        } else {
            Cause::MandatoryIeIncorrect
        };
        SbiError::new(cause, format!("{name}: {e}"))
    })
}

pub(crate) fn not_found(what: &str, ue_id: &str) -> SbiError {
    SbiError::new(
        Cause::Other(StatusCode::NOT_FOUND, "DATA_NOT_FOUND".into()),
        format!("no {what} for {ue_id}"),
    )
}

/// `http://{authority}` of the request, for Location.
pub(crate) fn origin(headers: &HeaderMap, uri: &Uri) -> String {
    let authority = uri
        .authority()
        .map(ToString::to_string)
        .or_else(|| headers.get(header::HOST)?.to_str().ok().map(str::to_string))
        .unwrap_or_default();
    format!("{}://{authority}", corus_sbi::tls::scheme())
}

/// `GetIdentityData`: for a GPSI, the SUPI whose subscription lists it; for
/// a SUPI, its GPSIs, and what of its identity is provisioned for AFs. (All
/// of it, also with `app-port-id`.)
async fn identity_data(
    State(store): State<SubscriberStore>,
    Path(ue_id): Path<String>,
) -> Result<Json<Value>, SbiError> {
    if ue_id.starts_with("msisdn-") || ue_id.starts_with("extid-") {
        let supis = store.ue_ids_with_gpsi(&ue_id).await?;
        if supis.is_empty() {
            return Err(not_found("identity data", &ue_id));
        }
        return Ok(Json(json!({ "supiList": supis, "gpsiList": [ue_id] })));
    }
    let am = store
        .get(&Key::new(&ue_id, AM_DATA))
        .await?
        .ok_or_else(|| not_found("identity data", &ue_id))?;
    let gpsis = am["gpsis"].as_array().cloned().unwrap_or_default();
    let mut identity = store
        .get(&Key::new(&ue_id, IDENTITY_DATA))
        .await?
        .filter(Value::is_object)
        .unwrap_or_else(|| json!({}));
    identity["supiList"] = json!([ue_id]);
    identity["gpsiList"] = gpsis.into();
    Ok(Json(identity))
}

/// `QueryContextData`: the UE's context data sets named, two or more, of
/// those the UDR keeps by UE.
async fn context_data(
    State(store): State<SubscriberStore>,
    Path(ue_id): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> Result<Json<Value>, SbiError> {
    let names: Vec<&str> = q
        .get("context-dataset-names")
        .ok_or_else(|| SbiError::new(Cause::MandatoryQueryParamMissing, "context-dataset-names is missing"))?
        .split(',')
        .collect();
    if names.len() < 2 {
        return Err(SbiError::new(
            Cause::InvalidQueryParam,
            "context-dataset-names needs two or more names",
        )
        .with_invalid_param("context-dataset-names", "fewer than two"));
    }
    let all = store.all(&ue_id).await?;
    let mut sets = serde_json::Map::new();
    for name in names {
        let (attribute, resource, list) = match name {
            "AMF_3GPP" => ("amf3Gpp", CONTEXT_AMF_3GPP_ACCESS, false),
            "SMSF_3GPP" => ("smsf3GppAccess", CONTEXT_SMSF_3GPP_ACCESS, false),
            "PEI_INFO" => ("peiInfo", CONTEXT_PEI_INFO, false),
            "SMF_REG" => ("smfRegistrations", CONTEXT_SMF_REGISTRATION, true),
            "EE_SUBSCRIPTIONS" => ("eeSubscriptions", CONTEXT_EE_SUBSCRIPTION, true),
            _ => continue,
        };
        let docs: Vec<Value> = all
            .iter()
            .filter(|(k, _)| k.resource == resource)
            .map(|(_, v)| v.clone())
            .collect();
        match docs.first() {
            None => continue,
            Some(one) if !list => sets.insert(attribute.into(), one.clone()),
            Some(_) => sets.insert(attribute.into(), Value::Array(docs)),
        };
    }
    if sets.is_empty() {
        return Err(not_found("context data", &ue_id));
    }
    Ok(Json(Value::Object(sets)))
}

/// `CreateOrUpdatePeiInformation`: 201 with it if there was none, else 204.
async fn put_pei_info(
    State(store): State<SubscriberStore>,
    Path(ue_id): Path<String>,
    headers: HeaderMap,
    uri: Uri,
    Json(body): Json<Value>,
) -> Result<Response, SbiError> {
    check::<SubscriptionDataPeiUpdateInfo>("PeiUpdateInfo", &body)?;
    if store.put(&Key::new(&ue_id, CONTEXT_PEI_INFO), body.clone()).await? {
        let location = format!(
            "{}{BASE_PATH}/subscription-data/{ue_id}/context-data/pei-info",
            origin(&headers, &uri)
        );
        Ok((StatusCode::CREATED, [(header::LOCATION, location)], Json(body)).into_response())
    } else {
        Ok(StatusCode::NO_CONTENT.into_response())
    }
}

/// `QueryAmfContext3gpp`.
async fn get_amf_3gpp(
    State(store): State<SubscriberStore>,
    Path(ue_id): Path<String>,
) -> Result<Json<Value>, SbiError> {
    store
        .get(&Key::new(&ue_id, CONTEXT_AMF_3GPP_ACCESS))
        .await?
        .map(Json)
        .ok_or_else(|| not_found("AMF registration", &ue_id))
}

/// `CreateAmfContext3gpp`: 201 with the registration if there was none,
/// 204 if it replaced one.
async fn put_amf_3gpp(
    State(store): State<SubscriberStore>,
    Path(ue_id): Path<String>,
    headers: HeaderMap,
    uri: Uri,
    Json(body): Json<Value>,
) -> Result<Response, SbiError> {
    check::<SubscriptionDataAmf3GppAccessRegistration>("Amf3GppAccessRegistration", &body)?;
    if store
        .put(&Key::new(&ue_id, CONTEXT_AMF_3GPP_ACCESS), body.clone())
        .await?
    {
        let location = format!(
            "{}{BASE_PATH}/subscription-data/{ue_id}/context-data/amf-3gpp-access",
            origin(&headers, &uri)
        );
        Ok((StatusCode::CREATED, [(header::LOCATION, location)], Json(body)).into_response())
    } else {
        Ok(StatusCode::NO_CONTENT.into_response())
    }
}

/// `QuerySmsfContext3gpp`.
async fn get_smsf(State(store): State<SubscriberStore>, Path(ue_id): Path<String>) -> Result<Json<Value>, SbiError> {
    store
        .get(&Key::new(&ue_id, CONTEXT_SMSF_3GPP_ACCESS))
        .await?
        .map(Json)
        .ok_or_else(|| not_found("SMSF registration", &ue_id))
}

/// `CreateSmsfContext3gpp`: 201 with the registration if there was none,
/// 204 if it replaced one.
async fn put_smsf(
    State(store): State<SubscriberStore>,
    Path(ue_id): Path<String>,
    headers: HeaderMap,
    uri: Uri,
    Json(body): Json<Value>,
) -> Result<Response, SbiError> {
    check::<SubscriptionDataSmsfRegistration>("SmsfRegistration", &body)?;
    if store
        .put(&Key::new(&ue_id, CONTEXT_SMSF_3GPP_ACCESS), body.clone())
        .await?
    {
        let location = format!(
            "{}{BASE_PATH}/subscription-data/{ue_id}/context-data/smsf-3gpp-access",
            origin(&headers, &uri)
        );
        Ok((StatusCode::CREATED, [(header::LOCATION, location)], Json(body)).into_response())
    } else {
        Ok(StatusCode::NO_CONTENT.into_response())
    }
}

/// `DeleteSmsfContext3gpp`: 204 whether or not there was one.
async fn delete_smsf(State(store): State<SubscriberStore>, Path(ue_id): Path<String>) -> Result<StatusCode, SbiError> {
    store.delete(&Key::new(&ue_id, CONTEXT_SMSF_3GPP_ACCESS)).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `QuerySmfRegList`: the UE's SMF registrations; an empty list if none.
async fn list_smf(State(store): State<SubscriberStore>, Path(ue_id): Path<String>) -> Result<Json<Value>, SbiError> {
    let list: Vec<Value> = store
        .all(&ue_id)
        .await?
        .into_iter()
        .filter(|(k, _)| k.resource == CONTEXT_SMF_REGISTRATION)
        .map(|(_, v)| v)
        .collect();
    Ok(Json(Value::Array(list)))
}

/// `QuerySmfRegistration`.
async fn get_smf(
    State(store): State<SubscriberStore>,
    Path((ue_id, psi)): Path<(String, String)>,
) -> Result<Json<Value>, SbiError> {
    store
        .get(&Key::new(&ue_id, CONTEXT_SMF_REGISTRATION).with_key(&psi))
        .await?
        .map(Json)
        .ok_or_else(|| not_found("SMF registration", &ue_id))
}

/// `CreateOrUpdateSmfRegistration`: 201 with the registration if there was
/// none, 204 if it replaced one.
async fn put_smf(
    State(store): State<SubscriberStore>,
    Path((ue_id, psi)): Path<(String, String)>,
    headers: HeaderMap,
    uri: Uri,
    Json(body): Json<Value>,
) -> Result<Response, SbiError> {
    check::<SubscriptionDataSmfRegistration>("SmfRegistration", &body)?;
    if store
        .put(&Key::new(&ue_id, CONTEXT_SMF_REGISTRATION).with_key(&psi), body.clone())
        .await?
    {
        let location = format!(
            "{}{BASE_PATH}/subscription-data/{ue_id}/context-data/smf-registrations/{psi}",
            origin(&headers, &uri)
        );
        Ok((StatusCode::CREATED, [(header::LOCATION, location)], Json(body)).into_response())
    } else {
        Ok(StatusCode::NO_CONTENT.into_response())
    }
}

/// `DeleteSmfRegistration`: 204 whether or not there was one.
async fn delete_smf(
    State(store): State<SubscriberStore>,
    Path((ue_id, psi)): Path<(String, String)>,
) -> Result<StatusCode, SbiError> {
    store
        .delete(&Key::new(&ue_id, CONTEXT_SMF_REGISTRATION).with_key(&psi))
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// The path of the EE subscriptions of a UE, of a group or of any UE.
fn ee_subscriptions(ue_id: &str) -> String {
    let of = match crate::group_data::is_group(ue_id) {
        true => format!("group-data/{}", corus_sbi::nrf::percent(ue_id)),
        false => format!("{ue_id}/context-data"),
    };
    format!("{BASE_PATH}/subscription-data/{of}/ee-subscriptions")
}

/// `Queryeesubscriptions`: the UE's subscriptions, each with its AMF
/// subscriptions (`EeSubscriptionExt`).
async fn list_ee(State(store): State<SubscriberStore>, Path(ue_id): Path<String>) -> Result<Json<Value>, SbiError> {
    let all = store.all(&ue_id).await?;
    let amf = |id: &str| {
        all.iter()
            .find(|(k, _)| k.resource == CONTEXT_EE_AMF_SUBSCRIPTIONS && k.key == id)
            .map(|(_, v)| v.clone())
    };
    let list: Vec<Value> = all
        .iter()
        .filter(|(k, _)| k.resource == CONTEXT_EE_SUBSCRIPTION)
        .map(|(k, v)| {
            let mut ext = v.clone();
            if let Some(infos) = amf(&k.key) {
                ext["amfSubscriptionInfoList"] = infos;
            }
            ext
        })
        .collect();
    if list.is_empty() {
        return Err(not_found("EE subscriptions", &ue_id));
    }
    Ok(Json(Value::Array(list)))
}

/// `CreateEeSubscriptions`: stored under an ID the UDR assigns, which it
/// also sets as the subscription's `subscriptionId`.
async fn create_ee(
    State(store): State<SubscriberStore>,
    Path(ue_id): Path<String>,
    headers: HeaderMap,
    uri: Uri,
    Json(mut body): Json<Value>,
) -> Result<Response, SbiError> {
    check::<SubscriptionDataEeSubscription>("EeSubscription", &body)?;
    let id = uuid::Uuid::new_v4().to_string();
    // The subscription carries its ID, for whoever lists it.
    body["subscriptionId"] = json!(id);
    store
        .put(&Key::new(&ue_id, CONTEXT_EE_SUBSCRIPTION).with_key(&id), body.clone())
        .await?;
    let location = format!("{}{}/{id}", origin(&headers, &uri), ee_subscriptions(&ue_id));
    Ok((StatusCode::CREATED, [(header::LOCATION, location)], Json(body)).into_response())
}

/// `QueryeeSubscription`.
async fn get_ee(
    State(store): State<SubscriberStore>,
    Path((ue_id, id)): Path<(String, String)>,
) -> Result<Json<Value>, SbiError> {
    store
        .get(&Key::new(&ue_id, CONTEXT_EE_SUBSCRIPTION).with_key(&id))
        .await?
        .map(Json)
        .ok_or_else(|| not_found("EE subscription", &ue_id))
}

/// `UpdateEesubscriptions`: replaces a subscription that exists.
async fn put_ee(
    State(store): State<SubscriberStore>,
    Path((ue_id, id)): Path<(String, String)>,
    Json(body): Json<Value>,
) -> Result<StatusCode, SbiError> {
    check::<SubscriptionDataEeSubscription>("EeSubscription", &body)?;
    let key = Key::new(&ue_id, CONTEXT_EE_SUBSCRIPTION).with_key(&id);
    match store.update(&key, |_| Ok(body)).await? {
        Some(_) => Ok(StatusCode::NO_CONTENT),
        None => Err(not_found("EE subscription", &ue_id)),
    }
}

/// `RemoveeeSubscriptions`, with its AMF subscriptions.
async fn delete_ee(
    State(store): State<SubscriberStore>,
    Path((ue_id, id)): Path<(String, String)>,
) -> Result<StatusCode, SbiError> {
    store
        .delete(&Key::new(&ue_id, CONTEXT_EE_AMF_SUBSCRIPTIONS).with_key(&id))
        .await?;
    if store
        .delete(&Key::new(&ue_id, CONTEXT_EE_SUBSCRIPTION).with_key(&id))
        .await?
    {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(not_found("EE subscription", &ue_id))
    }
}

/// `GetAmfSubscriptionInfo`.
async fn get_amf_subscriptions(
    State(store): State<SubscriberStore>,
    Path((ue_id, id)): Path<(String, String)>,
) -> Result<Json<Value>, SbiError> {
    store
        .get(&Key::new(&ue_id, CONTEXT_EE_AMF_SUBSCRIPTIONS).with_key(&id))
        .await?
        .map(Json)
        .ok_or_else(|| not_found("AMF subscriptions", &ue_id))
}

/// `CreateAMFSubscriptions`: 201 with them if there were none, else 204.
/// The EE subscription must exist.
async fn put_amf_subscriptions(
    State(store): State<SubscriberStore>,
    Path((ue_id, id)): Path<(String, String)>,
    headers: HeaderMap,
    uri: Uri,
    Json(body): Json<Value>,
) -> Result<Response, SbiError> {
    check::<Vec<AmfSubscriptionInfo>>("AmfSubscriptionInfo", &body)?;
    if store
        .get(&Key::new(&ue_id, CONTEXT_EE_SUBSCRIPTION).with_key(&id))
        .await?
        .is_none()
    {
        return Err(not_found("EE subscription", &ue_id));
    }
    let key = Key::new(&ue_id, CONTEXT_EE_AMF_SUBSCRIPTIONS).with_key(&id);
    if store.put(&key, body.clone()).await? {
        let location = format!(
            "{}{}/{id}/amf-subscriptions",
            origin(&headers, &uri),
            ee_subscriptions(&ue_id)
        );
        Ok((StatusCode::CREATED, [(header::LOCATION, location)], Json(body)).into_response())
    } else {
        Ok(StatusCode::NO_CONTENT.into_response())
    }
}

/// `RemoveAmfSubscriptionsInfo`.
async fn delete_amf_subscriptions(
    State(store): State<SubscriberStore>,
    Path((ue_id, id)): Path<(String, String)>,
) -> Result<StatusCode, SbiError> {
    if store
        .delete(&Key::new(&ue_id, CONTEXT_EE_AMF_SUBSCRIPTIONS).with_key(&id))
        .await?
    {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(not_found("AMF subscriptions", &ue_id))
    }
}

/// `QueryAuthSoR`.
async fn get_sor_data(
    State(store): State<SubscriberStore>,
    Path(ue_id): Path<String>,
) -> Result<Json<Value>, SbiError> {
    store
        .get(&Key::new(&ue_id, UE_UPDATE_SOR_DATA))
        .await?
        .map(Json)
        .ok_or_else(|| not_found("SoR data", &ue_id))
}

/// `CreateAuthenticationSoR`: 204, the data stored or replaced.
async fn put_sor_data(
    State(store): State<SubscriberStore>,
    Path(ue_id): Path<String>,
    Json(body): Json<Value>,
) -> Result<StatusCode, SbiError> {
    check::<SorData>("SorData", &body)?;
    store.put(&Key::new(&ue_id, UE_UPDATE_SOR_DATA), body).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `QueryAuthUPU`.
async fn get_upu_data(
    State(store): State<SubscriberStore>,
    Path(ue_id): Path<String>,
) -> Result<Json<Value>, SbiError> {
    store
        .get(&Key::new(&ue_id, UE_UPDATE_UPU_DATA))
        .await?
        .map(Json)
        .ok_or_else(|| not_found("UPU data", &ue_id))
}

/// `CreateAuthenticationUPU`: 204, the data stored or replaced.
async fn put_upu_data(
    State(store): State<SubscriberStore>,
    Path(ue_id): Path<String>,
    Json(body): Json<Value>,
) -> Result<StatusCode, SbiError> {
    check::<SubscriptionDataUpuData>("UpuData", &body)?;
    store.put(&Key::new(&ue_id, UE_UPDATE_UPU_DATA), body).await?;
    Ok(StatusCode::NO_CONTENT)
}
