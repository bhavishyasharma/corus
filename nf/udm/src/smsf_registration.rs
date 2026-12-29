//! The SMSF's registration for 3GPP access (`Nudm_UECM`, TS 29.503
//! §5.3.2.2.5; TS 23.502 §4.13.3): the SMSF serving a UE registers itself
//! when SMS is activated and deregisters when it is deactivated. The UDM
//! keeps the registration in the UDR (`context-data/smsf-3gpp-access`).
//!
//! A registration's `ETag` is made of its content, with the
//! `registrationTime` the UDM gives it: an SMSF that deregisters with
//! `If-Match` cannot remove the registration of one that has replaced it.

use std::collections::HashMap;
use std::sync::Arc;

use axum::Router;
use axum::extract::{Path, Query, State};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use corus_sbi::features::Features;
use corus_sbi::{Cause, Json, SbiError};
use corus_sbi_models::{NudmUecmSmsfRegistration, SmsfRegistrationModification};
use http::{HeaderMap, StatusCode, Uri, header};
use serde_json::{Value, json};

use crate::Udm;
use crate::ee_events::Happened;
use crate::sdm_subscriptions::{end_implicit, registration_moved};
use crate::uecm::{
    BASE_PATH, context_not_found, modifiable, origin, parse, patched, read_with, report, user_not_found,
};

pub fn router(udm: Arc<Udm>) -> Router {
    Router::new()
        .route(
            &format!("{BASE_PATH}/{{ueId}}/registrations/smsf-3gpp-access"),
            get(read).put(register).patch(update).delete(deregister),
        )
        .with_state(udm)
}

/// The UDR resource of the UE's SMSF registration.
pub(crate) fn resource(supi: &str) -> String {
    format!("{supi}/context-data/smsf-3gpp-access")
}

/// The strong validator of a registration (RFC 9110 §8.8.3).
fn etag(registration: &Value) -> String {
    corus_sbi::conditional::entity_tag(registration.to_string().as_bytes())
}

/// Whether the request's `If-Match`, if any, is met by `registration`.
fn matches(headers: &HeaderMap, registration: &Value) -> bool {
    let etag = etag(registration);
    let mut wanted = headers.get_all(header::IF_MATCH).iter().peekable();
    wanted.peek().is_none()
        || wanted
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(','))
            .any(|tag| tag.trim() == "*" || tag.trim() == etag)
}

fn none_registered(ue_id: &str) -> SbiError {
    context_not_found(format!("no SMSF registration for {ue_id}"))
}

fn unprocessable(detail: &str) -> SbiError {
    SbiError::new(
        Cause::Other(StatusCode::UNPROCESSABLE_ENTITY, "UNPROCESSABLE_REQUEST".into()),
        detail,
    )
}

/// `3GppSmsfRegistration`: 201 for a new registration, 200 when it
/// replaces one.
async fn register(
    State(udm): State<Arc<Udm>>,
    Path(supi): Path<String>,
    headers: HeaderMap,
    uri: Uri,
    Json(mut body): Json<Value>,
) -> Result<Response, SbiError> {
    let registration: NudmUecmSmsfRegistration = parse(&body, "SmsfRegistration")?;
    if udm.udr.get(&format!("{supi}/identity-data")).await?.is_none() {
        return Err(user_not_found(&supi));
    }
    Features::negotiate(&mut body, crate::features::uecm::SUPPORTED);
    body["registrationTime"] = json!(chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Nanos, true));
    let created = {
        let _guard = udm.ue_lock(&supi).lock().await;
        let replaced = udm.udr.get(&resource(&supi)).await?;
        let created = udm.udr.put(&resource(&supi), &body).await?;
        if let Some(replaced) = &replaced
            && let Some(old) = replaced["smsfInstanceId"].as_str()
        {
            let same_set = !body["smsfSetId"].is_null() && body["smsfSetId"] == replaced["smsfSetId"];
            let new = registration.smsf_instance_id.to_string();
            registration_moved(&udm, &supi, old, &new, same_set).await;
        }
        created
    };
    tracing::info!(%supi, smsf = %registration.smsf_instance_id, "SMSF registered for 3GPP access");
    // Events (TS 29.503 §6.4.6.3.3) of the UE that is reachable for SMS.
    let memory = body["ueMemoryAvailableInd"] == true;
    let happened = [Happened::ReachableForSms, Happened::MemoryAvailable];
    report(&udm, &supi, happened.into_iter().take(if memory { 2 } else { 1 }));
    let etag = [(header::ETAG, etag(&body))];
    Ok(if created {
        let location = format!(
            "{}{BASE_PATH}/{supi}/registrations/smsf-3gpp-access",
            origin(&headers, &uri)
        );
        (StatusCode::CREATED, etag, [(header::LOCATION, location)], Json(body)).into_response()
    } else {
        (StatusCode::OK, etag, Json(body)).into_response()
    })
}

/// `Get3GppSmsfRegistration`, by GPSI or SUPI.
async fn read(
    State(udm): State<Arc<Udm>>,
    Path(ue_id): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> Result<Json<Value>, SbiError> {
    let supi = crate::ee::supi_of(&udm, &ue_id).await?;
    udm.udr
        .get(&resource(&supi))
        .await?
        .map(|r| read_with(&q, r))
        .ok_or_else(|| none_registered(&ue_id))
}

/// `UpdateSmsf3GppRegistration`: by the registered SMSF, or another of its
/// set, which takes the registration over (422 otherwise).
/// `ueMemoryAvailableInd` is an event, not kept.
async fn update(
    State(udm): State<Arc<Udm>>,
    Path(supi): Path<String>,
    Query(q): Query<HashMap<String, String>>,
    Json(patch): Json<Value>,
) -> Result<Response, SbiError> {
    let _: SmsfRegistrationModification = parse(&patch, "SmsfRegistrationModification")?;
    let _guard = udm.ue_lock(&supi).lock().await;
    let mut registration = udm
        .udr
        .get(&resource(&supi))
        .await?
        .ok_or_else(|| none_registered(&supi))?;
    let same_set = !patch["smsfSetId"].is_null() && patch["smsfSetId"] == registration["smsfSetId"];
    if patch["smsfInstanceId"] != registration["smsfInstanceId"] && !same_set {
        return Err(unprocessable("another SMSF is registered"));
    }
    let old = registration["smsfInstanceId"].as_str().map(str::to_string);
    for field in ["smsfInstanceId", "smsfSetId"] {
        if !patch[field].is_null() {
            registration[field] = patch[field].clone();
        }
    }
    udm.udr.put(&resource(&supi), &registration).await?;
    if let (Some(old), Some(new)) = (old, registration["smsfInstanceId"].as_str()) {
        // Another SMSF than the registered one is of its set, as above.
        registration_moved(&udm, &supi, &old, new, true).await;
    }
    if patch["ueMemoryAvailableInd"] == true {
        report(&udm, &supi, [Happened::MemoryAvailable]);
    }
    let (_, discarded) = modifiable(&patch, &["smsfInstanceId", "smsfSetId", "ueMemoryAvailableInd"]);
    Ok(patched(&q, discarded))
}

/// `3GppSmsfDeregistration`: 412 if `If-Match` names an earlier
/// registration, 422 if `smsf-set-id` is not the registered SMSF's.
async fn deregister(
    State(udm): State<Arc<Udm>>,
    Path(supi): Path<String>,
    Query(q): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> Result<StatusCode, SbiError> {
    let _guard = udm.ue_lock(&supi).lock().await;
    let registration = udm
        .udr
        .get(&resource(&supi))
        .await?
        .ok_or_else(|| none_registered(&supi))?;
    if !matches(&headers, &registration) {
        return Err(SbiError::new(
            Cause::Other(StatusCode::PRECONDITION_FAILED, "PRECONDITION_FAILED".into()),
            "the SMSF registration has changed",
        ));
    }
    if q.get("smsf-set-id")
        .is_some_and(|set| registration["smsfSetId"].as_str() != Some(set))
    {
        return Err(unprocessable("an SMSF of another set is registered"));
    }
    udm.udr.delete(&resource(&supi)).await?;
    if let Some(smsf) = registration["smsfInstanceId"].as_str() {
        end_implicit(&udm, &supi, smsf).await;
    }
    tracing::info!(%supi, "SMSF deregistered for 3GPP access");
    Ok(StatusCode::NO_CONTENT)
}

/// `UeContextInSmsfData` (TS 29.503 §6.1.6.2) from the SMSF's
/// registration, if any.
pub(crate) async fn smsf_context(udm: &Udm, supi: &str) -> Result<Value, SbiError> {
    let Some(registration) = udm.udr.get(&resource(supi)).await? else {
        return Ok(json!({}));
    };
    let info: serde_json::Map<String, Value> = ["smsfInstanceId", "plmnId", "smsfSetId"]
        .into_iter()
        .filter(|f| !registration[*f].is_null())
        .map(|f| (f.to_string(), registration[f].clone()))
        .collect();
    Ok(json!({ "smsfInfo3GppAccess": info }))
}
