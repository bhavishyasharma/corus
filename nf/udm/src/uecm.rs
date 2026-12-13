//! The `Nudm_UEContextManagement` service (TS 29.503 §5.3): the AMF that
//! serves the UE over 3GPP access registers itself (§5.3.2.2.2), as does
//! the SMF of each PDU session, and the UDM keeps the
//! registrations in the UDR. A new AMF registration takes the UE's event
//! exposure subscriptions to that AMF ([`crate::ee`]).

use std::sync::Arc;

use axum::Router;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use corus_sbi::{Cause, Json, SbiError};
use corus_sbi_models::{NudmUecmAmf3GppAccessRegistration, NudmUecmSmfRegistration};
use http::{HeaderMap, StatusCode, Uri, header};
use serde_json::Value;

use crate::Udm;

pub const BASE_PATH: &str = "/nudm-uecm/v1";

pub fn router(udm: Arc<Udm>) -> Router {
    Router::new()
        .route(
            &format!("{BASE_PATH}/{{ueId}}/registrations/amf-3gpp-access"),
            get(get_registration).put(register),
        )
        .route(
            &format!("{BASE_PATH}/{{ueId}}/registrations/smf-registrations"),
            get(get_smf_registrations),
        )
        .route(
            &format!("{BASE_PATH}/{{ueId}}/registrations/smf-registrations/{{pduSessionId}}"),
            get(get_smf_registration).put(register_smf).delete(deregister_smf),
        )
        .with_state(udm)
}

fn user_not_found(ue_id: &str) -> SbiError {
    SbiError::new(
        Cause::Other(StatusCode::NOT_FOUND, "USER_NOT_FOUND".into()),
        format!("no subscription for {ue_id}"),
    )
}

fn context_not_found(what: String) -> SbiError {
    SbiError::new(Cause::Other(StatusCode::NOT_FOUND, "CONTEXT_NOT_FOUND".into()), what)
}

/// `http(s)://{authority}` of a request, for Location.
fn origin(headers: &HeaderMap, uri: &Uri) -> String {
    let authority = uri
        .authority()
        .map(ToString::to_string)
        .or_else(|| headers.get(header::HOST)?.to_str().ok().map(str::to_string))
        .unwrap_or_default();
    format!("{}://{authority}", corus_sbi::tls::scheme())
}

/// `Registration` of an SMF for a PDU session: 201 for a new
/// registration, 200 when it replaces one.
async fn register_smf(
    State(udm): State<Arc<Udm>>,
    Path((supi, psi)): Path<(String, String)>,
    headers: HeaderMap,
    uri: Uri,
    Json(body): Json<Value>,
) -> Result<Response, SbiError> {
    let registration: NudmUecmSmfRegistration = serde_json::from_value(body.clone()).map_err(|e| {
        let cause = if e.to_string().starts_with("missing field") {
            Cause::MandatoryIeMissing
        } else {
            Cause::MandatoryIeIncorrect
        };
        SbiError::new(cause, format!("SmfRegistration: {e}"))
    })?;
    if registration.pdu_session_id.to_string() != psi {
        return Err(SbiError::new(
            Cause::MandatoryIeIncorrect,
            "pduSessionId differs from the one in the URI",
        )
        .with_invalid_param("/pduSessionId", "differs from the URI"));
    }
    if udm.udr.get(&format!("{supi}/identity-data")).await?.is_none() {
        return Err(user_not_found(&supi));
    }
    let created = udm
        .udr
        .put(&format!("{supi}/context-data/smf-registrations/{psi}"), &body)
        .await?;
    tracing::info!(%supi, psi, smf = %registration.smf_instance_id, "SMF registered for a PDU session");
    if created {
        let location = format!(
            "{}{BASE_PATH}/{supi}/registrations/smf-registrations/{psi}",
            origin(&headers, &uri)
        );
        Ok((StatusCode::CREATED, [(header::LOCATION, location)], Json(body)).into_response())
    } else {
        Ok((StatusCode::OK, Json(body)).into_response())
    }
}

/// `SmfDeregistration`.
async fn deregister_smf(
    State(udm): State<Arc<Udm>>,
    Path((supi, psi)): Path<(String, String)>,
) -> Result<StatusCode, SbiError> {
    udm.udr
        .delete(&format!("{supi}/context-data/smf-registrations/{psi}"))
        .await?;
    tracing::info!(%supi, psi, "SMF deregistered for a PDU session");
    Ok(StatusCode::NO_CONTENT)
}

/// `RetrieveSmfRegistration`.
async fn get_smf_registration(
    State(udm): State<Arc<Udm>>,
    Path((supi, psi)): Path<(String, String)>,
) -> Result<Json<Value>, SbiError> {
    udm.udr
        .get(&format!("{supi}/context-data/smf-registrations/{psi}"))
        .await?
        .map(Json)
        .ok_or_else(|| context_not_found(format!("no SMF registration for {supi} PDU session {psi}")))
}

/// `GetSmfRegistration`: all the UE's SMF registrations
/// (`SmfRegistrationInfo`).
async fn get_smf_registrations(State(udm): State<Arc<Udm>>, Path(supi): Path<String>) -> Result<Json<Value>, SbiError> {
    let list = udm
        .udr
        .get(&format!("{supi}/context-data/smf-registrations"))
        .await?
        .and_then(|l| l.as_array().cloned())
        .unwrap_or_default();
    if list.is_empty() {
        return Err(context_not_found(format!("no SMF registration for {supi}")));
    }
    Ok(Json(serde_json::json!({ "smfRegistrationList": list })))
}

/// `3GppRegistration` (§5.3.2.2.2): 201 for a new registration, 200 when
/// it replaces one.
async fn register(
    State(udm): State<Arc<Udm>>,
    Path(supi): Path<String>,
    headers: HeaderMap,
    uri: Uri,
    Json(body): Json<Value>,
) -> Result<Response, SbiError> {
    let registration: NudmUecmAmf3GppAccessRegistration = serde_json::from_value(body.clone()).map_err(|e| {
        let cause = if e.to_string().starts_with("missing field") {
            Cause::MandatoryIeMissing
        } else {
            Cause::MandatoryIeIncorrect
        };
        SbiError::new(cause, format!("Amf3GppAccessRegistration: {e}"))
    })?;
    if udm.udr.get(&format!("{supi}/identity-data")).await?.is_none() {
        return Err(user_not_found(&supi));
    }
    let created = udm
        .udr
        .put(&format!("{supi}/context-data/amf-3gpp-access"), &body)
        .await?;
    let amf = registration.amf_instance_id.to_string();
    tracing::info!(%supi, %amf, "AMF registered for 3GPP access");
    tokio::spawn(crate::ee::follow_ue(udm.clone(), supi.clone(), amf));
    if created {
        let authority = uri
            .authority()
            .map(ToString::to_string)
            .or_else(|| headers.get(header::HOST)?.to_str().ok().map(str::to_string))
            .unwrap_or_default();
        let location = format!(
            "{}://{authority}{BASE_PATH}/{supi}/registrations/amf-3gpp-access",
            corus_sbi::tls::scheme()
        );
        Ok((StatusCode::CREATED, [(header::LOCATION, location)], Json(body)).into_response())
    } else {
        Ok((StatusCode::OK, Json(body)).into_response())
    }
}

/// `Get3GppRegistration` (§5.3.2.5.2).
async fn get_registration(State(udm): State<Arc<Udm>>, Path(supi): Path<String>) -> Result<Json<Value>, SbiError> {
    udm.udr
        .get(&format!("{supi}/context-data/amf-3gpp-access"))
        .await?
        .map(Json)
        .ok_or_else(|| {
            SbiError::new(
                Cause::Other(StatusCode::NOT_FOUND, "CONTEXT_NOT_FOUND".into()),
                format!("no AMF registration for {supi}"),
            )
        })
}
