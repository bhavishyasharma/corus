//! The `Nudm_UEContextManagement` service (TS 29.503 §5.3): the AMF that
//! serves the UE over 3GPP access registers itself (§5.3.2.2.2), as does
//! the SMF of each PDU session, and the UDM keeps the
//! registrations in the UDR. A new AMF registration takes the UE's event
//! exposure subscriptions to that AMF ([`crate::ee`]); the AMF purges the
//! UE's context by setting `purgeFlag` in it (§5.3.2.4.2), after which the
//! UDM no longer counts that AMF as serving the UE. While an AMF is
//! registered, the UDM watches for the subscription's withdrawal
//! ([`crate::withdrawal`]).
//!
//! P-CSCF restoration (§5.3.2.7, §5.3.2.8; TS 23.380 §5.8.4): the HSS
//! asks (`restore-pcscf`), and the UDM notifies the NFs registered for the
//! UE with a `pcscfRestorationCallbackUri`: the SMFs of its IMS sessions,
//! or else its AMF.

use std::sync::Arc;

use axum::Router;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use corus_sbi::{Cause, Json, SbiError};
use corus_sbi_models::{
    Amf3GppAccessRegistrationModification, NudmUecmAmf3GppAccessRegistration, NudmUecmSmfRegistration, TriggerRequest,
};
use http::{HeaderMap, StatusCode, Uri, header};
use serde_json::Value;

use crate::Udm;

pub const BASE_PATH: &str = "/nudm-uecm/v1";

pub fn router(udm: Arc<Udm>) -> Router {
    Router::new()
        .route(
            &format!("{BASE_PATH}/{{ueId}}/registrations/amf-3gpp-access"),
            get(get_registration).put(register).patch(update_registration),
        )
        .route(
            &format!("{BASE_PATH}/{{ueId}}/registrations/smf-registrations"),
            get(get_smf_registrations),
        )
        .route(
            &format!("{BASE_PATH}/{{ueId}}/registrations/smf-registrations/{{pduSessionId}}"),
            get(get_smf_registration).put(register_smf).delete(deregister_smf),
        )
        .route(&format!("{BASE_PATH}/restore-pcscf"), post(restore_pcscf))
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

/// `P-CSCF-RestorationTrigger` (`POST /restore-pcscf`, §5.3.2.8): each
/// SMF registered for the UE with a `pcscfRestorationCallbackUri` is sent
/// a `PcscfRestorationNotification` (§5.3.2.7); with none, the AMF, if
/// it gave one. 204 once one of them has taken it; 404
/// `CONTEXT_NOT_FOUND` if none could.
async fn restore_pcscf(State(udm): State<Arc<Udm>>, Json(body): Json<Value>) -> Result<StatusCode, SbiError> {
    let request: TriggerRequest = serde_json::from_value(body.clone()).map_err(|e| {
        let cause = if e.to_string().starts_with("missing field") {
            Cause::MandatoryIeMissing
        } else {
            Cause::MandatoryIeIncorrect
        };
        SbiError::new(cause, format!("TriggerRequest: {e}"))
    })?;
    let supi = request.supi.to_string();
    let callback = |r: &Value| r["pcscfRestorationCallbackUri"].as_str().map(str::to_string);
    let mut targets: Vec<String> = udm
        .udr
        .get(&format!("{supi}/context-data/smf-registrations"))
        .await?
        .and_then(|l| l.as_array().cloned())
        .unwrap_or_default()
        .iter()
        .filter_map(callback)
        .collect();
    if targets.is_empty()
        && let Some(amf) = udm.udr.get(&format!("{supi}/context-data/amf-3gpp-access")).await?
        && amf["purgeFlag"] != Value::Bool(true)
    {
        targets.extend(callback(&amf));
    }
    let mut notification = serde_json::json!({ "supi": supi });
    if !body["failedPcscf"].is_null() {
        notification["failedPcscf"] = body["failedPcscf"].clone();
    }
    let mut taken = false;
    for target in &targets {
        match udm.client.post::<_, Value>(target, &notification).await {
            Ok(_) => taken = true,
            Err(e) => tracing::warn!(%supi, %target, error = %e, "P-CSCF restoration notification failed"),
        }
    }
    if !taken {
        return Err(context_not_found(format!(
            "no NF registered for {supi} takes P-CSCF restoration"
        )));
    }
    tracing::info!(%supi, notified = targets.len(), "P-CSCF restoration");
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
    admit(&udm, &supi, &body).await?;
    let origin = origin(&headers, &uri);
    let created = {
        let _guard = udm.ue_lock(&supi).lock().await;
        let created = udm
            .udr
            .put(&format!("{supi}/context-data/amf-3gpp-access"), &body)
            .await?;
        if let Err(e) = crate::withdrawal::watch(&udm, &supi, &origin, &body).await {
            tracing::warn!(%supi, error = %e, "watching the subscription for withdrawal failed");
        }
        created
    };
    let amf = registration.amf_instance_id.to_string();
    tracing::info!(%supi, %amf, "AMF registered for 3GPP access");
    tokio::spawn(crate::ee::follow_ue(udm.clone(), supi.clone(), amf));
    if created {
        let location = format!("{origin}{BASE_PATH}/{supi}/registrations/amf-3gpp-access");
        Ok((StatusCode::CREATED, [(header::LOCATION, location)], Json(body)).into_response())
    } else {
        Ok((StatusCode::OK, Json(body)).into_response())
    }
}

/// Whether the subscription lets the UE register with this AMF (TS 29.503
/// §5.3.2.2.2 step 2c): 404 `USER_NOT_FOUND` for no subscriber, else
/// 403: `UNKNOWN_5GS_SUBSCRIPTION` without access and mobility data; `ROAMING_NOT_ALLOWED` in a visited PLMN that
/// is not a roaming partner (if the operator names them);
/// `ACCESS_NOT_ALLOWED` for a subscription restricted from the 5GC;
/// `RAT_NOT_ALLOWED` for a restricted `ratType`; and, if the operator
/// requires it, `REAUTHENTICATION_REQUIRED` unless the latest
/// authentication, for this serving network, succeeded.
async fn admit(udm: &Udm, supi: &str, registration: &Value) -> Result<(), SbiError> {
    let forbidden =
        |cause: &str, detail: String| SbiError::new(Cause::Other(StatusCode::FORBIDDEN, cause.into()), detail);
    let plmn = &registration["guami"]["plmnId"];
    let (mcc, mnc) = (
        plmn["mcc"].as_str().unwrap_or_default(),
        plmn["mnc"].as_str().unwrap_or_default(),
    );
    let serving = crate::sdm::serving_plmn(Some(plmn), supi);
    let Some(am) = udm.udr.provisioned(supi, &serving, "am-data").await? else {
        // A subscriber, but not to 5GS.
        if udm.udr.authentication_subscription(supi).await?.is_none() {
            return Err(user_not_found(supi));
        }
        return Err(forbidden(
            "UNKNOWN_5GS_SUBSCRIPTION",
            format!("no access and mobility subscription data for {supi}"),
        ));
    };
    if let Some(partners) = &udm.config.uecm.roaming_partners {
        let home = supi
            .strip_prefix("imsi-")
            .is_some_and(|imsi| imsi.starts_with(&format!("{mcc}{mnc}")));
        if !home && !partners.iter().any(|p| p.mcc == mcc && p.mnc == mnc) {
            return Err(forbidden(
                "ROAMING_NOT_ALLOWED",
                format!("{supi} may not roam in PLMN {mcc}-{mnc}"),
            ));
        }
    }
    let listed = |field: &str, value: &str| {
        am[field]
            .as_array()
            .into_iter()
            .flatten()
            .any(|v| v.as_str() == Some(value))
    };
    if listed("coreNetworkTypeRestrictions", "5GC") {
        return Err(forbidden("ACCESS_NOT_ALLOWED", format!("{supi} may not use the 5GC")));
    }
    if let Some(rat) = registration["ratType"].as_str()
        && listed("ratRestrictions", rat)
    {
        return Err(forbidden("RAT_NOT_ALLOWED", format!("{supi} may not use {rat}")));
    }
    if udm.config.uecm.require_authentication {
        let network = format!("5G:mnc{mnc:0>3}.mcc{mcc}.3gppnetwork.org");
        let authenticated = udm
            .udr
            .authentication_status(supi)
            .await?
            .is_some_and(|s| *s.success && s.serving_network_name.eq_ignore_ascii_case(&network));
        if !authenticated {
            return Err(forbidden(
                "REAUTHENTICATION_REQUIRED",
                format!("no successful authentication of {supi} for {network}"),
            ));
        }
    }
    Ok(())
}

/// Whether two `Guami`s name the same AMF.
fn same_guami(a: &Value, b: &Value) -> bool {
    let text = |v: &Value, at: &str| v.pointer(at).and_then(Value::as_str).map(str::to_ascii_lowercase);
    ["/plmnId/mcc", "/plmnId/mnc", "/amfId"]
        .iter()
        .all(|at| text(a, at).is_some() && text(a, at) == text(b, at))
}

/// `Update3GppRegistration` (§5.3.2.4.2): a merge patch of the AMF's
/// registration (`Amf3GppAccessRegistrationModification`), only by the AMF
/// whose GUAMI is registered (403 `INVALID_GUAMI` otherwise). With
/// `purgeFlag` the AMF has purged the UE's context (TS 23.502 §4.5.3).
async fn update_registration(
    State(udm): State<Arc<Udm>>,
    Path(supi): Path<String>,
    Json(patch): Json<Value>,
) -> Result<StatusCode, SbiError> {
    let modification: Amf3GppAccessRegistrationModification = serde_json::from_value(patch.clone()).map_err(|e| {
        let cause = if e.to_string().starts_with("missing field") {
            Cause::MandatoryIeMissing
        } else {
            Cause::MandatoryIeIncorrect
        };
        SbiError::new(cause, format!("Amf3GppAccessRegistrationModification: {e}"))
    })?;
    let _guard = udm.ue_lock(&supi).lock().await;
    let path = format!("{supi}/context-data/amf-3gpp-access");
    let Some(registration) = udm.udr.get(&path).await? else {
        return Err(context_not_found(format!("no AMF registration for {supi}")));
    };
    if !same_guami(&registration["guami"], &patch["guami"]) {
        return Err(SbiError::new(
            Cause::Other(StatusCode::FORBIDDEN, "INVALID_GUAMI".into()),
            "the GUAMI is not the registered AMF's",
        ));
    }
    let registration: Value = corus_sbi::apply_merge_patch(&registration, &patch)?;
    udm.udr.put(&path, &registration).await?;
    if modification.purge_flag.is_some_and(|f| *f) {
        tracing::info!(%supi, amf = %registration["amfInstanceId"], "AMF purged the UE's context");
        if let Err(e) = crate::withdrawal::unwatch(&udm, &supi).await {
            tracing::warn!(%supi, error = %e, "no longer watching the subscription failed");
        }
    }
    Ok(StatusCode::NO_CONTENT)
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
