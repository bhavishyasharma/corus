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
//! The AMF updates the UE's PEI (`pei-update`, §5.3.2.4.x); the HSS has
//! the UDM deregister the AMF (`dereg-amf`, §5.3.2.3.x), which the UDM
//! does by sending it a deregistration notification; and any consumer may
//! read all of a UE's registrations at once (`GetRegistrations`,
//! §5.3.2.5.x), by SUPI or GPSI.
//!
//! When an AMF registers for a UE that another AMF is registered for, that
//! one, of the same AMF Set or not, is sent a deregistration notification
//! (§5.3.2.3.2), and drops the UE.
//!
//! When an SMF registers for a PDU session that another SMF, not of its NF
//! Set, is registered for, that one is sent a deregistration notification
//! (§5.3.2.3.2) and releases the session.
//!
//! P-CSCF restoration (§5.3.2.7, §5.3.2.8; TS 23.380 §5.8.4): the HSS
//! asks (`restore-pcscf`), and the UDM notifies the NFs registered for the
//! UE with a `pcscfRestorationCallbackUri`: the SMFs of its IMS sessions,
//! or else its AMF.

use std::collections::HashMap;
use std::sync::Arc;

use axum::Router;
use axum::extract::{Path, Query, State};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use corus_sbi::features::Features;
use corus_sbi::interconnect::PlmnDomain;
use corus_sbi::{Cause, Json, SbiError};
use corus_sbi_models::{
    Amf3GppAccessRegistrationModification, AmfDeregInfo, NudmUecmAmf3GppAccessRegistration, NudmUecmPeiUpdateInfo,
    NudmUecmSmfRegistration, SmfRegistrationModification, TriggerRequest,
};
use http::{HeaderMap, StatusCode, Uri, header};
use serde_json::{Value, json};

use crate::Udm;
use crate::ee_events::{self, Happened};
use crate::features::uecm as feature;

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
            get(get_smf_registration)
                .put(register_smf)
                .patch(update_smf_registration)
                .delete(deregister_smf),
        )
        .route(
            &format!("{BASE_PATH}/{{ueId}}/registrations/amf-3gpp-access/pei-update"),
            post(pei_update),
        )
        .route(
            &format!("{BASE_PATH}/{{ueId}}/registrations/amf-3gpp-access/dereg-amf"),
            post(dereg_amf),
        )
        .route(&format!("{BASE_PATH}/{{ueId}}/registrations"), get(get_registrations))
        .route(&format!("{BASE_PATH}/restore-pcscf"), post(restore_pcscf))
        .with_state(udm)
}

pub(crate) fn user_not_found(ue_id: &str) -> SbiError {
    SbiError::new(
        Cause::Other(StatusCode::NOT_FOUND, "USER_NOT_FOUND".into()),
        format!("no subscription for {ue_id}"),
    )
}

pub(crate) fn context_not_found(what: String) -> SbiError {
    SbiError::new(Cause::Other(StatusCode::NOT_FOUND, "CONTEXT_NOT_FOUND".into()), what)
}

/// `http(s)://{authority}` of a request, for Location.
pub(crate) fn origin(headers: &HeaderMap, uri: &Uri) -> String {
    let authority = uri
        .authority()
        .map(ToString::to_string)
        .or_else(|| headers.get(header::HOST)?.to_str().ok().map(str::to_string))
        .unwrap_or_default();
    format!("{}://{authority}", corus_sbi::tls::scheme())
}

/// `Registration` of an SMF for a PDU session (§5.3.2.2.4): 201 for a new
/// registration, 200 when it replaces one. Another SMF whose registration
/// it replaces is told ([`tell_old_smf`]).
async fn register_smf(
    State(udm): State<Arc<Udm>>,
    Path((supi, psi)): Path<(String, String)>,
    headers: HeaderMap,
    uri: Uri,
    Json(mut body): Json<Value>,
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
    from_its_plmn(&headers, &body["plmnId"])?;
    Features::negotiate(&mut body, feature::SUPPORTED);
    if udm.udr.get(&format!("{supi}/identity-data")).await?.is_none() {
        return Err(user_not_found(&supi));
    }
    let created = {
        let _guard = udm.ue_lock(&supi).lock().await;
        let path = format!("{supi}/context-data/smf-registrations/{psi}");
        let replaced = udm.udr.get(&path).await?;
        let created = udm.udr.put(&path, &body).await?;
        if let Some(old) = replaced {
            smf_changed(&udm, &supi, &old, &body).await?;
            // Not awaited: the old SMF may be slow or gone, and the new one
            // is registered.
            tokio::spawn(tell_old_smf(udm.clone(), supi.clone(), old, body.clone()));
        }
        created
    };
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

/// Whether two IDs, of NF instances or NF sets, are there and the same.
fn same_id(a: &Value, b: &Value) -> bool {
    matches!((a.as_str(), b.as_str()), (Some(a), Some(b)) if a.eq_ignore_ascii_case(b))
}

/// The SMF registered for a PDU session is told that another one, not of
/// its SMF Set, now is (TS 29.503 §5.3.2.2.4 step 2b, §5.3.2.3.2): with
/// `SMF_CONTEXT_TRANSFERRED` if the new one says that it took over the SM
/// context, else as a duplicate PDU session. It is reached through another
/// SMF of its set if it does not answer.
async fn tell_old_smf(udm: Arc<Udm>, supi: String, old: Value, new: Value) {
    if same_id(&old["smfInstanceId"], &new["smfInstanceId"]) || same_id(&old["smfSetId"], &new["smfSetId"]) {
        return;
    }
    let Some(callback) = old["deregCallbackUri"].as_str() else {
        tracing::info!(%supi, smf = %old["smfInstanceId"], "the old SMF of a PDU session takes no deregistration");
        return;
    };
    let reason = if new["registrationReason"] == "SMF_CONTEXT_TRANSFERRED" {
        "SMF_CONTEXT_TRANSFERRED"
    } else if new["epdgInd"] == true {
        "DUPLICATE_PDU_SESSION_EPDG"
    } else {
        "DUPLICATE_PDU_SESSION"
    };
    let notification = json!({
        "deregReason": reason,
        "pduSessionId": new["pduSessionId"],
        "newSmfInstanceId": new["smfInstanceId"],
    });
    let bound = old["smfInstanceId"].as_str().zip(old["smfSetId"].as_str());
    match crate::withdrawal::send_deregistration(&udm, callback, bound, &notification).await {
        Ok(()) => tracing::info!(%supi, psi = %new["pduSessionId"], %callback, reason, "old SMF deregistered"),
        Err(e) => tracing::warn!(%supi, %callback, error = %e, "SMF deregistration notification failed"),
    }
}

/// `UpdateSmfRegistration` (§5.3.2.6.5): a merge patch of the SMF's
/// registration (`SmfRegistrationModification`), only by the SMF that is
/// registered, or one of its SMF Set, which then is; 422
/// `UNPROCESSABLE_REQUEST` otherwise. What cannot be modified is discarded
/// ([`patched`]).
async fn update_smf_registration(
    State(udm): State<Arc<Udm>>,
    Path((supi, psi)): Path<(String, String)>,
    Query(q): Query<HashMap<String, String>>,
    Json(patch): Json<Value>,
) -> Result<Response, SbiError> {
    parse::<SmfRegistrationModification>(&patch, "SmfRegistrationModification")?;
    let _guard = udm.ue_lock(&supi).lock().await;
    let path = format!("{supi}/context-data/smf-registrations/{psi}");
    let old = udm
        .udr
        .get(&path)
        .await?
        .ok_or_else(|| context_not_found(format!("no SMF registration for {supi} PDU session {psi}")))?;
    of_registered_smf(&old, &patch["smfInstanceId"], &patch["smfSetId"])?;
    let (patch, discarded) = modifiable(&patch, &["smfInstanceId", "smfSetId", "pgwFqdn"]);
    let registration: Value = corus_sbi::apply_merge_patch(&old, &patch)?;
    udm.udr.put(&path, &registration).await?;
    smf_changed(&udm, &supi, &old, &registration).await?;
    tracing::info!(%supi, psi, "SMF registration updated");
    Ok(patched(&q, discarded))
}

/// That a request about `registration` comes from the SMF registered: by
/// its NF Set if the request names one, else by its instance (TS 29.503
/// Tables 6.2.3.5.2.2-1 and 6.2.6.2.23-1).
fn of_registered_smf(registration: &Value, instance: &Value, set: &Value) -> Result<(), SbiError> {
    let registered = if set.is_null() {
        same_id(&registration["smfInstanceId"], instance)
    } else {
        same_id(&registration["smfSetId"], set)
    };
    if registered {
        return Ok(());
    }
    Err(SbiError::new(
        Cause::Other(StatusCode::UNPROCESSABLE_ENTITY, "UNPROCESSABLE_REQUEST".into()),
        "another SMF is registered for the PDU session",
    ))
}

/// `SmfDeregistration` (§5.3.2.4.4). An SMF that names itself, or its set,
/// does not delete the registration that another has made since (422).
async fn deregister_smf(
    State(udm): State<Arc<Udm>>,
    Path((supi, psi)): Path<(String, String)>,
    Query(q): Query<HashMap<String, String>>,
) -> Result<StatusCode, SbiError> {
    let _guard = udm.ue_lock(&supi).lock().await;
    let path = format!("{supi}/context-data/smf-registrations/{psi}");
    let registration = udm.udr.get(&path).await?;
    let (instance, set) = (json!(q.get("smf-instance-id")), json!(q.get("smf-set-id")));
    if let Some(registration) = &registration
        && !(instance.is_null() && set.is_null())
    {
        of_registered_smf(registration, &instance, &set)?;
    }
    udm.udr.delete(&path).await?;
    tracing::info!(%supi, psi, "SMF deregistered for a PDU session");
    if let Some(smf) = registration.as_ref().and_then(|r| r["smfInstanceId"].as_str())
        && !has_sessions(&udm, &supi, smf).await?
    {
        crate::sdm_subscriptions::end_implicit(&udm, &supi, smf).await;
    }
    Ok(StatusCode::NO_CONTENT)
}

/// The registration `new` took the place of `old`. If that was the last
/// one of another SMF, its implicit SDM subscriptions end, or are the new
/// SMF's if both are of one SMF Set.
async fn smf_changed(udm: &Udm, supi: &str, old: &Value, new: &Value) -> Result<(), SbiError> {
    let (Some(left), Some(now)) = (old["smfInstanceId"].as_str(), new["smfInstanceId"].as_str()) else {
        return Ok(());
    };
    if !left.eq_ignore_ascii_case(now) && !has_sessions(udm, supi, left).await? {
        let same_set = same_id(&old["smfSetId"], &new["smfSetId"]);
        crate::sdm_subscriptions::registration_moved(udm, supi, left, now, same_set).await;
    }
    Ok(())
}

/// Whether the SMF is registered for any of the UE's PDU sessions.
async fn has_sessions(udm: &Udm, supi: &str, smf: &str) -> Result<bool, SbiError> {
    let left = udm.udr.get(&format!("{supi}/context-data/smf-registrations")).await?;
    Ok(left
        .as_ref()
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .any(|r| r["smfInstanceId"].as_str().is_some_and(|s| s.eq_ignore_ascii_case(smf))))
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
    let client = udm.client.callback("Nudm_UECM_PCSCFRestorationNotification", 1);
    for target in &targets {
        match client.post::<_, Value>(target, &notification).await {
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
/// it replaces one. Another AMF whose registration it replaces is told
/// ([`tell_old_amf`]).
async fn register(
    State(udm): State<Arc<Udm>>,
    Path(supi): Path<String>,
    headers: HeaderMap,
    uri: Uri,
    Json(mut body): Json<Value>,
) -> Result<Response, SbiError> {
    let registration: NudmUecmAmf3GppAccessRegistration = serde_json::from_value(body.clone()).map_err(|e| {
        let cause = if e.to_string().starts_with("missing field") {
            Cause::MandatoryIeMissing
        } else {
            Cause::MandatoryIeIncorrect
        };
        SbiError::new(cause, format!("Amf3GppAccessRegistration: {e}"))
    })?;
    from_its_plmn(&headers, &body["guami"]["plmnId"])?;
    let used = Features::negotiate(&mut body, feature::SUPPORTED);
    admit(&udm, &supi, &body, used).await?;
    let origin = origin(&headers, &uri);
    let (created, happened) = {
        let _guard = udm.ue_lock(&supi).lock().await;
        let path = format!("{supi}/context-data/amf-3gpp-access");
        let replaced = udm.udr.get(&path).await?;
        let mut happened = ee_events::of_registration(replaced.as_ref(), &body);
        let old_pei = replaced.as_ref().and_then(|r| r["pei"].as_str());
        happened.extend(pei_changed(&udm, &supi, old_pei, body["pei"].as_str()).await);
        let created = udm.udr.put(&path, &body).await?;
        if let Some(replaced) = &replaced
            && let Some(old) = replaced["amfInstanceId"].as_str()
        {
            let set = |r: &Value| crate::sdm_subscriptions::guami_set(&r["guami"]);
            let same_set = set(replaced).is_some() && set(replaced) == set(&body);
            let new = registration.amf_instance_id.to_string();
            crate::sdm_subscriptions::registration_moved(&udm, &supi, old, &new, same_set).await;
        }
        if let Err(e) = crate::withdrawal::watch(&udm, &supi, &origin, &body).await {
            tracing::warn!(%supi, error = %e, "watching the subscription for withdrawal failed");
        }
        if let Some(old) = replaced {
            // Not awaited: the old AMF may be gone. It asks the UDM which
            // AMF is registered, so only now that the new one is stored.
            tokio::spawn(tell_old_amf(udm.clone(), supi.clone(), old, body.clone()));
        }
        (created, happened)
    };
    let amf = registration.amf_instance_id.to_string();
    tracing::info!(%supi, %amf, "AMF registered for 3GPP access");
    // The UE's event exposure subscriptions go to the AMF only if it has
    // none: an AMF that took over the UE's context from another got them
    // with it (TS 29.503 §6.2.6.2.2 `noEeSubscriptionInd`).
    let none = body["noEeSubscriptionInd"] == true;
    let reachable = body["ueReachableInd"].as_str() != Some("NOT_REACHABLE");
    {
        let (udm, supi, origin) = (udm.clone(), supi.clone(), origin.clone());
        tokio::spawn(async move {
            ee_events::happened(udm.clone(), supi.clone(), happened, None).await;
            crate::ee::follow_ue(udm, supi, amf, none.then_some(reachable), origin).await;
        });
    }
    if created {
        let location = format!("{origin}{BASE_PATH}/{supi}/registrations/amf-3gpp-access");
        Ok((StatusCode::CREATED, [(header::LOCATION, location)], Json(body)).into_response())
    } else {
        Ok((StatusCode::OK, Json(body)).into_response())
    }
}

/// The AMF registered for the UE is told that another one now is (TS 29.503
/// §5.3.2.2.2 step 2a, §5.3.2.3.2; TS 23.502 §4.2.2.2.2 step 14d), also one
/// of its AMF Set: `UE_INITIAL_REGISTRATION` if the UE registered afresh,
/// else `UE_REGISTRATION_AREA_CHANGE`. Not an AMF that purged the UE, which
/// has nothing left of it.
async fn tell_old_amf(udm: Arc<Udm>, supi: String, old: Value, new: Value) {
    if same_id(&old["amfInstanceId"], &new["amfInstanceId"]) || old["purgeFlag"] == true {
        return;
    }
    let Some(callback) = old["deregCallbackUri"].as_str() else {
        return;
    };
    let reason = if new["initialRegistrationInd"] == true {
        "UE_INITIAL_REGISTRATION"
    } else {
        "UE_REGISTRATION_AREA_CHANGE"
    };
    match crate::withdrawal::notify_deregistration(&udm, callback, amf_binding(&old), reason).await {
        Ok(()) => tracing::info!(%supi, %callback, reason, "old AMF deregistered"),
        Err(e) => tracing::warn!(%supi, %callback, error = %e, "AMF deregistration notification failed"),
    }
}

/// The AMF of a registration and its AMF Set, by which another of the set
/// is found if it does not answer.
fn amf_binding(registration: &Value) -> Option<(String, String)> {
    let amf = registration["amfInstanceId"].as_str()?;
    Some((
        amf.to_string(),
        crate::sdm_subscriptions::guami_set(&registration["guami"])?,
    ))
}

/// A request that comes from another PLMN (`3gpp-Sbi-Originating-Network-Id`,
/// which the SEPPs verify) registers an NF of that PLMN, `plmn`, not of a
/// third.
fn from_its_plmn(headers: &HeaderMap, plmn: &Value) -> Result<(), SbiError> {
    if corus_sbi::interconnect::speaks_for(headers, PlmnDomain::of_json(plmn).as_ref()) {
        return Ok(());
    }
    Err(SbiError::without_cause(
        StatusCode::FORBIDDEN,
        format!("the request does not come from the network {plmn}"),
    ))
}

/// Whether the subscription lets the UE register with this AMF (TS 29.503
/// §5.3.2.2.2 step 2c): 404 `USER_NOT_FOUND` for no subscriber, else
/// 403: `UNKNOWN_5GS_SUBSCRIPTION` without access and mobility data; `ROAMING_NOT_ALLOWED` in a visited PLMN that
/// is not a roaming partner (if the operator names them);
/// `ACCESS_NOT_ALLOWED` for a subscription restricted from the 5GC, or to
/// CAG cells when the AMF does not support them (by the features `used`);
/// `RAT_NOT_ALLOWED` for a restricted `ratType`; and, if the operator
/// requires it, `REAUTHENTICATION_REQUIRED` unless the latest
/// authentication, for this serving network, succeeded.
async fn admit(udm: &Udm, supi: &str, registration: &Value, used: Features) -> Result<(), SbiError> {
    let forbidden =
        |cause: &str, detail: String| SbiError::new(Cause::Other(StatusCode::FORBIDDEN, cause.into()), detail);
    let plmn = &registration["guami"]["plmnId"];
    let (mcc, mnc) = (
        plmn["mcc"].as_str().unwrap_or_default(),
        plmn["mnc"].as_str().unwrap_or_default(),
    );
    let nid = plmn["nid"].as_str();
    let Some(am) = crate::sdm::whole(udm, supi, Some(plmn), "am-data").await? else {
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
        // Of an NAI, the PLMN that its realm names, if it does (TS 23.003
        // §28.2); one with another realm has the home PLMN among the
        // partners.
        // An SNPN and the PLMN with its PLMN ID are others.
        let same_nid = |own: Option<&str>| match (own, nid) {
            (Some(own), Some(nid)) => own.eq_ignore_ascii_case(nid),
            (own, nid) => own.is_none() && nid.is_none(),
        };
        let home = same_nid(udm.config.nid.as_deref())
            && match supi.split_once('-') {
                Some(("nai", nai)) => nai.rsplit_once('@').is_some_and(|(_, realm)| {
                    format!(".{realm}").ends_with(&format!(".mnc{mnc:0>3}.mcc{mcc}.3gppnetwork.org"))
                }),
                Some(("imsi", imsi)) => imsi.starts_with(&format!("{mcc}{mnc}")),
                _ => false,
            };
        if !home
            && !partners
                .iter()
                .any(|p| p.mcc == mcc && p.mnc == mnc && same_nid(p.nid.as_deref()))
        {
            return Err(forbidden(
                "ROAMING_NOT_ALLOWED",
                format!("{supi} may not be served by {plmn}"),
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
    if am["cagData"]["cagInfos"][format!("{mcc}-{mnc}")]["cagOnlyIndicator"] == true && !used.has(feature::CAG) {
        return Err(forbidden(
            "ACCESS_NOT_ALLOWED",
            format!("{supi} may only use CAG cells, which the AMF does not support"),
        ));
    }
    if let Some(rat) = registration["ratType"].as_str()
        && listed("ratRestrictions", rat)
    {
        return Err(forbidden("RAT_NOT_ALLOWED", format!("{supi} may not use {rat}")));
    }
    if udm.config.uecm.require_authentication {
        let network = corus_crypto::kdf::serving_network_name(mcc, mnc, nid);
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

/// The AMF gave the UE's PEI `new`, and had given `old`: what happened, for
/// the event exposure subscribers. A failure is logged.
async fn pei_changed(udm: &Udm, supi: &str, old: Option<&str>, new: Option<&str>) -> Option<Happened> {
    ee_events::pei_is(udm, supi, old, new).await.unwrap_or_else(|e| {
        tracing::warn!(%supi, error = %e, "keeping the PEI's change failed");
        None
    })
}

/// Report to the event exposure subscribers, if anything happened.
pub(crate) fn report(udm: &Arc<Udm>, supi: &str, happened: impl IntoIterator<Item = Happened>) {
    let happened: Vec<Happened> = happened.into_iter().collect();
    if !happened.is_empty() {
        tokio::spawn(ee_events::happened(udm.clone(), supi.to_string(), happened, None));
    }
}

/// Whether two `Guami`s name the same AMF.
fn same_guami(a: &Value, b: &Value) -> bool {
    let text = |v: &Value, at: &str| v.pointer(at).and_then(Value::as_str).map(str::to_ascii_lowercase);
    ["/plmnId/mcc", "/plmnId/mnc", "/amfId"]
        .iter()
        .all(|at| text(a, at).is_some() && text(a, at) == text(b, at))
        && text(a, "/plmnId/nid") == text(b, "/plmnId/nid")
}

/// `Update3GppRegistration` (§5.3.2.4.2): a merge patch of the AMF's
/// registration (`Amf3GppAccessRegistrationModification`), only by the AMF
/// whose GUAMI is registered (403 `INVALID_GUAMI` otherwise). With
/// `purgeFlag` the AMF has purged the UE's context (TS 23.502 §4.5.3).
/// What cannot be modified is discarded ([`patched`]).
async fn update_registration(
    State(udm): State<Arc<Udm>>,
    Path(supi): Path<String>,
    Query(q): Query<HashMap<String, String>>,
    Json(patch): Json<Value>,
) -> Result<Response, SbiError> {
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
    let (patch, discarded) = modifiable(
        &patch,
        &[
            "guami",
            "purgeFlag",
            "pei",
            "imsVoPs",
            "backupAmfInfo",
            "epsInterworkingInfo",
            "ueSrvccCapability",
            "ueMINTCapability",
            "ueMintEpsCapability",
        ],
    );
    let old_pei = registration["pei"].as_str().map(str::to_string);
    let registration: Value = corus_sbi::apply_merge_patch(&registration, &patch)?;
    udm.udr.put(&path, &registration).await?;
    let changed = pei_changed(&udm, &supi, old_pei.as_deref(), registration["pei"].as_str()).await;
    report(&udm, &supi, changed);
    if modification.purge_flag.is_some_and(|f| *f) {
        tracing::info!(%supi, amf = %registration["amfInstanceId"], "AMF purged the UE's context");
        if let Err(e) = crate::withdrawal::unwatch(&udm, &supi).await {
            tracing::warn!(%supi, error = %e, "no longer watching the subscription failed");
        }
        if let Some(amf) = registration["amfInstanceId"].as_str() {
            crate::sdm_subscriptions::end_implicit(&udm, &supi, amf).await;
        }
    }
    Ok(patched(&q, discarded))
}

/// The modifications in a merge patch of the attributes that can be
/// modified; and if there are others, which are discarded, the
/// `PatchResult` that says so.
pub(crate) fn modifiable(patch: &Value, attributes: &[&str]) -> (Value, Option<Value>) {
    let (kept, others): (serde_json::Map<_, _>, serde_json::Map<_, _>) = patch
        .as_object()
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .partition(|(attribute, _)| attributes.contains(&attribute.as_str()));
    let report: Vec<Value> = others
        .keys()
        .map(|attribute| {
            let path = attribute.replace('~', "~0").replace('/', "~1");
            json!({ "path": format!("/{path}"), "reason": "cannot be modified" })
        })
        .collect();
    (kept.into(), (!report.is_empty()).then(|| json!({ "report": report })))
}

/// The answer to a PATCH of a registration: 200 with what was discarded,
/// for a consumer that supports `PatchReport` (TS 29.500 §5.2.7.2), else 204.
pub(crate) fn patched(q: &HashMap<String, String>, discarded: Option<Value>) -> Response {
    let reports = Features::of_query(q, feature::SUPPORTED).is_some_and(|f| f.has(feature::PATCH_REPORT));
    match discarded.filter(|_| reports) {
        Some(result) => Json(result).into_response(),
        None => StatusCode::NO_CONTENT.into_response(),
    }
}

/// A registration for a consumer that names the features it supports: with
/// those in use between it and this UDM, in place of the registered NF's.
pub(crate) fn read_with(q: &HashMap<String, String>, mut registration: Value) -> Json<Value> {
    if let Some(used) = Features::of_query(q, feature::SUPPORTED) {
        registration["supportedFeatures"] = json!(used);
    }
    Json(registration)
}

/// `Get3GppRegistration` (§5.3.2.5.2).
async fn get_registration(
    State(udm): State<Arc<Udm>>,
    Path(supi): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> Result<Json<Value>, SbiError> {
    udm.udr
        .get(&format!("{supi}/context-data/amf-3gpp-access"))
        .await?
        .map(|r| read_with(&q, r))
        .ok_or_else(|| {
            SbiError::new(
                Cause::Other(StatusCode::NOT_FOUND, "CONTEXT_NOT_FOUND".into()),
                format!("no AMF registration for {supi}"),
            )
        })
}

/// A request body as `T`, else 400 with the IE in question.
pub(crate) fn parse<T: serde::de::DeserializeOwned>(body: &Value, name: &str) -> Result<T, SbiError> {
    serde_json::from_value(body.clone()).map_err(|e| {
        let cause = if e.to_string().starts_with("missing field") {
            Cause::MandatoryIeMissing
        } else {
            Cause::MandatoryIeIncorrect
        };
        SbiError::new(cause, format!("{name}: {e}"))
    })
}

/// `PeiUpdate` (`POST …/amf-3gpp-access/pei-update`): the PEI of the AMF's
/// registration (404 `CONTEXT_NOT_FOUND` without one).
async fn pei_update(
    State(udm): State<Arc<Udm>>,
    Path(supi): Path<String>,
    Json(body): Json<Value>,
) -> Result<StatusCode, SbiError> {
    let update: NudmUecmPeiUpdateInfo = parse(&body, "PeiUpdateInfo")?;
    let _guard = udm.ue_lock(&supi).lock().await;
    let path = format!("{supi}/context-data/amf-3gpp-access");
    let Some(mut registration) = udm.udr.get(&path).await? else {
        return Err(context_not_found(format!("no AMF registration for {supi}")));
    };
    let old_pei = registration["pei"].as_str().map(str::to_string);
    registration["pei"] = serde_json::json!(update.pei);
    udm.udr.put(&path, &registration).await?;
    let changed = pei_changed(&udm, &supi, old_pei.as_deref(), registration["pei"].as_str()).await;
    report(&udm, &supi, changed);
    tracing::info!(%supi, "PEI updated");
    Ok(StatusCode::NO_CONTENT)
}

/// `DeregAMF` (`POST …/amf-3gpp-access/dereg-amf`, as from the HSS when the
/// UE moved to the EPC): the registered AMF is sent a deregistration
/// notification with the given reason, within its AMF Set, and its
/// registration is purged. 404 `CONTEXT_NOT_FOUND` for no registered AMF.
async fn dereg_amf(
    State(udm): State<Arc<Udm>>,
    Path(supi): Path<String>,
    Json(body): Json<Value>,
) -> Result<StatusCode, SbiError> {
    let info: AmfDeregInfo = parse(&body, "AmfDeregInfo")?;
    let reason = info.dereg_reason.to_string();
    let registration = udm
        .udr
        .get(&format!("{supi}/context-data/amf-3gpp-access"))
        .await?
        .filter(|r| r["purgeFlag"] != true)
        .ok_or_else(|| context_not_found(format!("no AMF registered for {supi}")))?;
    let Some(callback) = registration["deregCallbackUri"].as_str() else {
        return Err(context_not_found(format!("the AMF of {supi} takes no deregistration")));
    };
    match crate::withdrawal::notify_deregistration(&udm, callback, amf_binding(&registration), &reason).await {
        Ok(()) => tracing::info!(%supi, %callback, %reason, "AMF deregistered"),
        Err(e) => tracing::warn!(%supi, %callback, error = %e, "AMF deregistration notification failed"),
    }
    crate::withdrawal::purge(&udm, &supi, callback).await?;
    if reason.starts_with("5GS_TO_EPS_MOBILITY") {
        report(
            &udm,
            &supi,
            [Happened::CoreNetwork {
                old: Some("SINGLE_5G"),
                new: "SINGLE_4G",
            }],
        );
    }
    Ok(StatusCode::NO_CONTENT)
}

/// `GetRegistrations` (`GET /{ueId}/registrations`): the UE's registration
/// data sets named by `registration-dataset-names` (two or more), by SUPI
/// or GPSI. Of them the UDM keeps `AMF_3GPP`, `SMSF_3GPP` and
/// `SMF_PDU_SESSIONS`, the last for the `single-nssai` and `dnn` given; 404 `CONTEXT_NOT_FOUND`
/// if none of those asked for is there.
async fn get_registrations(
    State(udm): State<Arc<Udm>>,
    Path(ue_id): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> Result<Json<Value>, SbiError> {
    let Some(names) = q.get("registration-dataset-names") else {
        return Err(SbiError::new(
            Cause::MandatoryQueryParamMissing,
            "registration-dataset-names is missing",
        )
        .with_invalid_param("registration-dataset-names", "missing"));
    };
    let names: Vec<&str> = names.split(',').map(str::trim).filter(|n| !n.is_empty()).collect();
    let unique: std::collections::HashSet<_> = names.iter().collect();
    if names.len() < 2 || unique.len() != names.len() {
        return Err(SbiError::new(
            Cause::InvalidQueryParam,
            "registration-dataset-names needs two or more distinct names",
        )
        .with_invalid_param("registration-dataset-names", "fewer than two, or repeated"));
    }
    let nssai: Option<Value> = match q.get("single-nssai") {
        Some(raw) => Some(serde_json::from_str(raw).map_err(|e| {
            SbiError::new(Cause::InvalidQueryParam, format!("single-nssai: {e}"))
                .with_invalid_param("single-nssai", "not a JSON S-NSSAI")
        })?),
        None => None,
    };
    let supi = crate::ee::supi_of(&udm, &ue_id).await?;
    let mut sets = serde_json::Map::new();
    if names.contains(&"AMF_3GPP")
        && let Some(amf) = udm.udr.get(&format!("{supi}/context-data/amf-3gpp-access")).await?
    {
        sets.insert("amf3Gpp".into(), amf);
    }
    if names.contains(&"SMSF_3GPP")
        && let Some(smsf) = udm.udr.get(&crate::smsf_registration::resource(&supi)).await?
    {
        sets.insert("smsf3Gpp".into(), smsf);
    }
    if names.contains(&"SMF_PDU_SESSIONS") {
        let list: Vec<Value> = udm
            .udr
            .get(&format!("{supi}/context-data/smf-registrations"))
            .await?
            .and_then(|l| l.as_array().cloned())
            .unwrap_or_default()
            .into_iter()
            .filter(|r| {
                nssai
                    .as_ref()
                    .is_none_or(|n| crate::sdm::same_snssai(&r["singleNssai"], n))
            })
            .filter(|r| {
                q.get("dnn")
                    .is_none_or(|d| r["dnn"].as_str().is_some_and(|r| r.eq_ignore_ascii_case(d)))
            })
            .collect();
        if !list.is_empty() {
            sets.insert(
                "smfRegistration".into(),
                serde_json::json!({ "smfRegistrationList": list }),
            );
        }
    }
    if sets.is_empty() {
        return Err(context_not_found(format!("no registration of {ue_id} asked for")));
    }
    Ok(Json(Value::Object(sets)))
}
