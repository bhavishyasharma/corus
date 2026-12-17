//! Notifications to the AMF from other NFs, at the URIs it gave them:
//! AM policy updates from the PCF (`PolicyUpdateNotification`, TS 29.507
//! §4.2.4.2, `{notificationUri}/update`), and deregistration notifications
//! from the UDM (`DeregistrationData`, TS 29.503 §5.3.2.3.2, at the
//! `deregCallbackUri` of the UECM registration), for which the AMF
//! deregisters the UE ([`crate::ue::Deregistration`]); changes of the UE's
//! subscription data from the UDM (`ModificationNotification`, TS 29.503
//! §5.2.2.4), which its task applies; and the UDSF's
//! notice that a kept UE context expired (`RecordNotification` of the
//! Record's `callbackReference`, TS 29.598 §5.2.2.2.8), which implicitly
//! deregisters the UE ([`crate::ue::context`]); and the SMF's notice that
//! it released an SM context (TS 29.502 §5.2.2.5); and the NSSAAF's
//! re-authentication and revocation notifications for an S-NSSAI (TS
//! 29.526 §5.2.2.3, §5.2.2.4).

use std::sync::Arc;

use axum::Router;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use corus_sbi::{Cause, Json, SbiError};
use http::StatusCode;
use serde_json::Value;

use crate::Amf;
use crate::udsf::ForSbi;
use crate::ue::{AmPolicyUpdate, Deregistration, UeEvent};

pub fn router(amf: Arc<Amf>) -> Router {
    Router::new()
        .route("/namf-callback/v1/am-policy/{supi}/update", post(am_policy_update))
        .route("/namf-callback/v1/{supi}/dereg-notify", post(dereg_notify))
        .route("/namf-callback/v1/{supi}/sdm-change", post(sdm_change))
        .route("/namf-callback/v1/ue-contexts/{supi}/expiry", post(ue_context_expired))
        .route("/namf-callback/v1/n2-notify/{supi}", post(n2_notify))
        .route("/namf-callback/v1/nssaa/{supi}/{kind}", post(nssaa_notify))
        .route(
            "/namf-callback/v1/sm-context-status/{supi}/{psi}",
            post(sm_context_status),
        )
        .with_state(amf)
}

/// `SliceAuthReauthNotification` or `SliceAuthRevocNotification` from the
/// NSSAAF (TS 29.526 §5.2.2.3, §5.2.2.4), at the `reauthNotifUri` or
/// `revocNotifUri` the AMF gave: the UE's task authenticates the S-NSSAI
/// again, or no longer allows it.
async fn nssaa_notify(
    State(amf): State<Arc<Amf>>,
    Path((supi, kind)): Path<(String, String)>,
    uri: http::Uri,
    Json(notification): Json<Value>,
) -> Result<Response, SbiError> {
    let (expected, revoked) = match kind.as_str() {
        "reauth" => ("SLICE_RE_AUTH", false),
        "revocation" => ("SLICE_REVOCATION", true),
        _ => return Err(SbiError::new(Cause::ResourceUriStructureNotFound, "no such callback")),
    };
    if notification["notifType"] != expected {
        return Err(
            SbiError::new(Cause::MandatoryIeIncorrect, format!("notifType is not {expected}"))
                .with_invalid_param("/notifType", "unexpected"),
        );
    }
    let Some(s_nssai) = crate::ue::context::snssai(&notification["snssai"]) else {
        return Err(SbiError::new(Cause::MandatoryIeIncorrect, "no valid snssai")
            .with_invalid_param("/snssai", "missing or invalid"));
    };
    let not_found = || {
        SbiError::new(
            Cause::Other(StatusCode::NOT_FOUND, "CONTEXT_NOT_FOUND".into()),
            format!("no UE context {supi}"),
        )
    };
    let ue = match amf.ue_for_sbi(&supi, &uri).await.ok_or_else(not_found)? {
        ForSbi::Ue(ue) => ue,
        ForSbi::Redirect(redirect) => return Ok(redirect),
    };
    ue.send(UeEvent::Nssaa { s_nssai, revoked })
        .await
        .map_err(|_| not_found())?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// `SmContextStatusNotification` from the SMF (TS 29.502 §5.2.2.5, at the
/// `smContextStatusUri`): a released SM context; the UE's task forgets the
/// PDU session.
async fn sm_context_status(
    State(amf): State<Arc<Amf>>,
    Path((supi, psi)): Path<(String, u8)>,
    uri: http::Uri,
    Json(notification): Json<Value>,
) -> Result<Response, SbiError> {
    let Some(status) = notification["statusInfo"]["resourceStatus"].as_str() else {
        return Err(
            SbiError::new(Cause::MandatoryIeMissing, "SmContextStatusNotification: no statusInfo")
                .with_invalid_param("/statusInfo/resourceStatus", "missing"),
        );
    };
    if status != "RELEASED" {
        return Ok(StatusCode::NO_CONTENT.into_response());
    }
    let not_found = || {
        SbiError::new(
            Cause::Other(StatusCode::NOT_FOUND, "CONTEXT_NOT_FOUND".into()),
            format!("no UE context {supi}"),
        )
    };
    let ue = match amf.ue_for_sbi(&supi, &uri).await.ok_or_else(not_found)? {
        ForSbi::Ue(ue) => ue,
        ForSbi::Redirect(redirect) => return Ok(redirect),
    };
    ue.send(UeEvent::SmContextReleased(psi))
        .await
        .map_err(|_| not_found())?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

fn bitrate(rate: &Value) -> Option<u64> {
    corus_sbi::bitrate::parse(rate.as_str()?)
}

/// A `PolicyUpdate` for the UE: its new RFSP index and UE-AMBR, where they
/// changed. The UE's task applies them (TS 23.502 §4.16.2.2).
async fn am_policy_update(
    State(amf): State<Arc<Amf>>,
    Path(supi): Path<String>,
    uri: http::Uri,
    Json(update): Json<Value>,
) -> Result<Response, SbiError> {
    if update["resourceUri"].as_str().is_none() {
        return Err(SbiError::new(Cause::MandatoryIeMissing, "PolicyUpdate: no resourceUri")
            .with_invalid_param("/resourceUri", "missing"));
    }
    let not_found = || {
        SbiError::new(
            Cause::Other(StatusCode::NOT_FOUND, "CONTEXT_NOT_FOUND".into()),
            format!("no UE context {supi}"),
        )
    };
    let ue = match amf.ue_for_sbi(&supi, &uri).await.ok_or_else(not_found)? {
        ForSbi::Ue(ue) => ue,
        ForSbi::Redirect(redirect) => return Ok(redirect),
    };
    let update = AmPolicyUpdate {
        rfsp: update["rfsp"].as_u64().and_then(|r| u16::try_from(r).ok()),
        ue_ambr: bitrate(&update["ueAmbr"]["uplink"]).zip(bitrate(&update["ueAmbr"]["downlink"])),
    };
    ue.send(UeEvent::AmPolicyUpdate(update))
        .await
        .map_err(|_| not_found())?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// The UDSF's notice that a kept UE context expired: the Record, as
/// `multipart/mixed` (its meta, then its Blocks).
async fn ue_context_expired(
    State(amf): State<Arc<Amf>>,
    Path(supi): Path<String>,
    headers: http::HeaderMap,
    body: bytes::Bytes,
) -> Result<StatusCode, SbiError> {
    let content_type = headers
        .get(http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let parts = corus_sbi::multipart::decode_mixed(content_type, &body)?;
    let kept = crate::ue::context::Kept::from_parts(&parts, "")
        .filter(|k| k.supi() == Some(supi.as_str()))
        .ok_or_else(|| {
            SbiError::new(
                Cause::MandatoryIeIncorrect,
                format!("not the UE context Record of {supi}"),
            )
        })?;
    let amf = amf.clone();
    tokio::spawn(async move { amf.kept_ue_expired(kept).await });
    Ok(StatusCode::NO_CONTENT)
}

/// A `ModificationNotification` from the UDM (Nudm_SDM_Notification, TS
/// 29.503 §5.2.2.4): the UE's task fetches its subscription again
/// ([`crate::ue`] `sdm`).
async fn sdm_change(
    State(amf): State<Arc<Amf>>,
    Path(supi): Path<String>,
    uri: http::Uri,
    Json(notification): Json<Value>,
) -> Result<Response, SbiError> {
    if !notification["notifyItems"].is_array() {
        return Err(
            SbiError::new(Cause::MandatoryIeMissing, "ModificationNotification: no notifyItems")
                .with_invalid_param("/notifyItems", "missing"),
        );
    }
    match amf.ue_for_sbi(&supi, &uri).await {
        Some(ForSbi::Ue(ue)) => {
            let _ = ue.send(UeEvent::SubscriptionChanged).await;
        }
        Some(ForSbi::Redirect(redirect)) => return Ok(redirect),
        None => {}
    }
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// A `DeregistrationData` from the UDM: the UE's task deregisters it
/// ([`crate::ue::Deregistration`]). A UE the AMF no longer has is
/// deregistered already.
/// `N2InformationNotification` from the target AMF of a handover to
/// another AMF's gNB (TS 29.518 §5.2.2.3.6, at `n2NotifyUri`):
/// `HANDOVER_COMPLETED`, the UE arrived there.
async fn n2_notify(
    State(amf): State<Arc<Amf>>,
    Path(supi): Path<String>,
    uri: http::Uri,
    Json(data): Json<Value>,
) -> Result<Response, SbiError> {
    if data["notifyReason"] != "HANDOVER_COMPLETED" {
        return Ok(StatusCode::NO_CONTENT.into_response());
    }
    match amf.ue_for_sbi(&supi, &uri).await {
        Some(ForSbi::Ue(ue)) => {
            let _ = ue.send(UeEvent::HandedOver).await;
        }
        Some(ForSbi::Redirect(redirect)) => return Ok(redirect),
        None => {}
    }
    Ok(StatusCode::NO_CONTENT.into_response())
}

async fn dereg_notify(
    State(amf): State<Arc<Amf>>,
    Path(supi): Path<String>,
    uri: http::Uri,
    Json(data): Json<Value>,
) -> Result<Response, SbiError> {
    let reason = data["deregReason"].as_str().ok_or_else(|| {
        SbiError::new(Cause::MandatoryIeMissing, "DeregistrationData: no deregReason")
            .with_invalid_param("/deregReason", "missing")
    })?;
    let access = data["accessType"].as_str().ok_or_else(|| {
        SbiError::new(Cause::MandatoryIeMissing, "DeregistrationData: no accessType")
            .with_invalid_param("/accessType", "missing")
    })?;
    tracing::info!(%supi, %reason, %access, "deregistration notified by the UDM");
    // The AMF serves 3GPP access only.
    let Some(deregistration) = Deregistration::for_reason(reason).filter(|_| access == "3GPP_ACCESS") else {
        return Ok(StatusCode::NO_CONTENT.into_response());
    };
    match amf.ue_for_sbi(&supi, &uri).await {
        Some(ForSbi::Ue(ue)) => {
            let _ = ue.send(UeEvent::Deregister(deregistration)).await;
        }
        Some(ForSbi::Redirect(redirect)) => return Ok(redirect),
        None => {}
    }
    Ok(StatusCode::NO_CONTENT.into_response())
}
