//! The `Namf_Communication` service (TS 29.518): N1N2 message transfer
//! (§5.2.2.3.1), which the SMF uses to reach the UE and the gNB, the PCF
//! to send the UE its UE policy (N1 message class UPDP), the SMSF its
//! SMS (class SMS), and the LMF its LPP and NRPPa ([`crate::positioning`]);
//! and N1N2
//! message subscriptions (§5.2.2.3.3), through which the PCF gets the UE's
//! UE policy messages back; and, for a new AMF the UE registers with, UE
//! context transfer (§5.2.2.2.1) and registration status update
//! (§5.2.2.2.2) ([`crate::ue`]'s `transfer`).

use std::sync::Arc;

use axum::Router;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, post, put};
use corus_nas::types::SNssai;
use corus_sbi::multipart::Multipart;
use corus_sbi::{Cause, Json, SbiError};
use corus_sbi_models::{
    N1n2MessageTransferReqData, UeContextCreateData, UeContextTransferReqData, UeN1n2InfoSubscriptionCreateData,
    UeRegStatusUpdateReqData,
};
use http::{HeaderMap, StatusCode, Uri, header};
use serde_json::{Value, json};

use crate::udsf::{ForSbi, Located};
use crate::ue::{N1N2, Reached, UeEvent};
use crate::{Amf, positioning};

pub const BASE_PATH: &str = "/namf-comm/v1";

pub fn router(amf: Arc<Amf>) -> Router {
    Router::new()
        .route(
            &format!("{BASE_PATH}/ue-contexts/{{ueContextId}}/n1-n2-messages"),
            post(n1n2_message_transfer),
        )
        .route(
            &format!("{BASE_PATH}/ue-contexts/{{ueContextId}}/n1-n2-messages/subscriptions"),
            post(subscribe),
        )
        .route(
            &format!("{BASE_PATH}/ue-contexts/{{ueContextId}}/n1-n2-messages/subscriptions/{{subscriptionId}}"),
            delete(unsubscribe),
        )
        .route(
            &format!("{BASE_PATH}/non-ue-n2-messages/transfer"),
            post(positioning::non_ue_n2_message_transfer),
        )
        .route(
            &format!("{BASE_PATH}/non-ue-n2-messages/subscriptions"),
            post(positioning::non_ue_n2_subscribe),
        )
        .route(
            &format!("{BASE_PATH}/non-ue-n2-messages/subscriptions/{{n2NotifySubscriptionId}}"),
            delete(positioning::non_ue_n2_unsubscribe),
        )
        .route(
            &format!("{BASE_PATH}/ue-contexts/{{ueContextId}}"),
            put(create_ue_context),
        )
        .route(
            &format!("{BASE_PATH}/ue-contexts/{{ueContextId}}/cancel-relocate"),
            post(cancel_relocate),
        )
        .route(
            &format!("{BASE_PATH}/ue-contexts/{{ueContextId}}/transfer"),
            post(ue_context_transfer),
        )
        .route(
            &format!("{BASE_PATH}/ue-contexts/{{ueContextId}}/transfer-update"),
            post(registration_status_update),
        )
        .with_state(amf)
}

fn context_not_found(ue_context_id: &str) -> SbiError {
    SbiError::new(
        Cause::Other(StatusCode::NOT_FOUND, "CONTEXT_NOT_FOUND".into()),
        format!("no UE context {ue_context_id}"),
    )
}

/// The UE a UE context ID names (TS 29.518 §6.1.3.2.2): by a 5G-GUTI of
/// this AMF's (`5g-guti-{MCC}{MNC}{AMF ID}{5G-TMSI}`), or by its SUPI.
pub(crate) async fn ue_by_context_id(amf: &Arc<Amf>, ue_context_id: &str, uri: &Uri) -> Result<ForSbi, SbiError> {
    let Some(guti) = ue_context_id.strip_prefix("5g-guti-") else {
        return amf
            .ue_for_sbi(ue_context_id, uri)
            .await
            .ok_or_else(|| context_not_found(ue_context_id));
    };
    let g = &amf.config.guami;
    let ours = format!(
        "{}{}{:02x}{:04x}",
        g.mcc,
        g.mnc,
        g.region_id,
        (g.set_id << 6) | u16::from(g.pointer)
    );
    let tmsi = guti
        .len()
        .checked_sub(8)
        .filter(|&at| guti.is_char_boundary(at) && guti[..at].eq_ignore_ascii_case(&ours))
        .and_then(|at| u32::from_str_radix(&guti[at..], 16).ok())
        .ok_or_else(|| context_not_found(ue_context_id))?;
    match amf.ue_by_tmsi_or_kept(tmsi, false).await {
        Located::Here(ue) => Ok(ForSbi::Ue(ue)),
        Located::Elsewhere(slot) => match amf.redirect(slot, uri) {
            Some(redirect) => Ok(ForSbi::Redirect(redirect)),
            None => amf
                .ue_by_tmsi_or_kept(tmsi, true)
                .await
                .here()
                .map(ForSbi::Ue)
                .ok_or_else(|| context_not_found(ue_context_id)),
        },
        Located::Nowhere => Err(context_not_found(ue_context_id)),
    }
}

/// `PUT /ue-contexts/{ueContextId}` (TS 29.518 §5.2.2.2.3): an N2
/// handover from another AMF to a gNB of this one. 201 with the target's
/// answer (`UeContextCreatedData`), or 403 `HANDOVER_FAILURE`.
async fn create_ue_context(
    State(amf): State<Arc<Amf>>,
    Path(ue_context_id): Path<String>,
    Multipart { json: data, parts }: Multipart<Value>,
) -> Result<Response, SbiError> {
    serde_json::from_value::<UeContextCreateData>(data.clone())
        .map_err(|e| SbiError::new(Cause::InvalidMsgFormat, format!("UeContextCreateData: {e}")))?;
    if data["ueContext"]["supi"].as_str() != Some(ue_context_id.as_str()) {
        return Err(SbiError::new(Cause::InvalidMsgFormat, "ueContext names another UE")
            .with_invalid_param("/ueContext/supi", "not the ueContextId"));
    }
    match crate::ue::relocation::create_ue_context(amf, &data, &parts).await {
        Ok((created, parts)) => Ok((StatusCode::CREATED, Multipart { json: created, parts }).into_response()),
        Err(why) => Err(SbiError::new(
            Cause::Other(StatusCode::FORBIDDEN, "HANDOVER_FAILURE".into()),
            why,
        )),
    }
}

/// `POST /ue-contexts/{ueContextId}/cancel-relocate` (TS 29.518
/// §5.2.2.2.4): the source AMF cancels the handover; 204.
async fn cancel_relocate(
    State(amf): State<Arc<Amf>>,
    Path(ue_context_id): Path<String>,
    uri: Uri,
) -> Result<Response, SbiError> {
    match ue_by_context_id(&amf, &ue_context_id, &uri).await? {
        ForSbi::Ue(ue) => {
            let _ = ue.send(UeEvent::RelocationCancelled).await;
            Ok(StatusCode::NO_CONTENT.into_response())
        }
        ForSbi::Redirect(redirect) => Ok(redirect),
    }
}

/// `POST /ue-contexts/{ueContextId}/transfer` (TS 29.518 §5.2.2.2.1): the
/// UE's context for the new AMF it registers with, if the REGISTRATION
/// REQUEST it sent there (`regRequest`) verifies with its NAS security
/// context; else 403 `INTEGRITY_CHECK_FAIL`.
async fn ue_context_transfer(
    State(amf): State<Arc<Amf>>,
    Path(ue_context_id): Path<String>,
    uri: Uri,
    Multipart { json: data, parts }: Multipart<Value>,
) -> Result<Response, SbiError> {
    serde_json::from_value::<UeContextTransferReqData>(data.clone())
        .map_err(|e| SbiError::new(Cause::InvalidMsgFormat, format!("UeContextTransferReqData: {e}")))?;
    let integrity_check_fail = || {
        SbiError::new(
            Cause::Other(StatusCode::FORBIDDEN, "INTEGRITY_CHECK_FAIL".into()),
            "the registration request does not verify",
        )
    };
    // Only a request this AMF can check: the UE's word for it, not the new
    // AMF's (MOBI_REG_UE_VALIDATED).
    let request = data["regRequest"]["n1MessageContent"]["contentId"]
        .as_str()
        .and_then(|id| parts.iter().find(|p| p.content_id == id))
        .map(|p| p.body.clone())
        .ok_or_else(integrity_check_fail)?;
    let ue = match ue_by_context_id(&amf, &ue_context_id, &uri).await? {
        ForSbi::Ue(ue) => ue,
        ForSbi::Redirect(redirect) => return Ok(redirect),
    };
    let (reply, context) = tokio::sync::oneshot::channel();
    ue.send(UeEvent::ContextTransfer { request, reply })
        .await
        .map_err(|_| context_not_found(&ue_context_id))?;
    let context = tokio::time::timeout(std::time::Duration::from_secs(5), context)
        .await
        .ok()
        .and_then(Result::ok)
        .flatten()
        .ok_or_else(integrity_check_fail)?;
    Ok(Json(json!({ "ueContext": context })).into_response())
}

/// `POST /ue-contexts/{ueContextId}/transfer-update` (TS 29.518
/// §5.2.2.2.2): whether the new AMF took the UE whose context it was
/// given. `regStatusTransferComplete`: this AMF had it given and, if
/// `TRANSFERRED`, drops it.
async fn registration_status_update(
    State(amf): State<Arc<Amf>>,
    Path(ue_context_id): Path<String>,
    uri: Uri,
    Json(data): Json<Value>,
) -> Result<Response, SbiError> {
    serde_json::from_value::<UeRegStatusUpdateReqData>(data.clone())
        .map_err(|e| SbiError::new(Cause::InvalidMsgFormat, format!("UeRegStatusUpdateReqData: {e}")))?;
    let transferred = data["transferStatus"] == "TRANSFERRED";
    let ue = match ue_by_context_id(&amf, &ue_context_id, &uri).await? {
        ForSbi::Ue(ue) => ue,
        ForSbi::Redirect(redirect) => return Ok(redirect),
    };
    let (reply, done) = tokio::sync::oneshot::channel();
    ue.send(UeEvent::TransferStatus { transferred, reply })
        .await
        .map_err(|_| context_not_found(&ue_context_id))?;
    let complete = tokio::time::timeout(std::time::Duration::from_secs(5), done)
        .await
        .ok()
        .and_then(Result::ok)
        .unwrap_or(false);
    Ok(Json(json!({ "regStatusTransferComplete": complete })).into_response())
}

/// `POST /ue-contexts/{ueContextId}/n1-n2-messages`: hand the N1 and N2
/// messages to the UE's task, which sends them (TS 29.518 §5.2.2.3.1):
/// 200 `N1_N2_TRANSFER_INITIATED`, or for a UE in CM-IDLE, which the AMF
/// pages, 202 `ATTEMPTING_TO_REACH_UE` with the transfer's URI. If
/// paging gets no answer, `n1n2FailureTxfNotifURI` is told
/// (`UE_NOT_RESPONDING`).
async fn n1n2_message_transfer(
    State(amf): State<Arc<Amf>>,
    Path(ue_context_id): Path<String>,
    uri: Uri,
    Multipart { json: data, parts }: Multipart<Value>,
) -> Result<Response, SbiError> {
    // Check the body against its model.
    serde_json::from_value::<N1n2MessageTransferReqData>(data.clone())
        .map_err(|e| SbiError::new(Cause::InvalidMsgFormat, format!("N1N2MessageTransferReqData: {e}")))?;
    let part = |content_id: &Value| {
        content_id
            .as_str()
            .and_then(|id| parts.iter().find(|p| p.content_id == id))
            .map(|p| p.body.clone())
    };
    let n1 = part(&data["n1MessageContainer"]["n1MessageContent"]["contentId"]);
    // N1 messages for no PDU session: UE policy, SMS and LPP, in DL NAS
    // TRANSPORT with their payload container type.
    let n1_class = data["n1MessageContainer"]["n1MessageClass"].as_str();
    let container = match n1_class {
        Some("UPDP") => Some(corus_nas::gmm::payload_container_type::UE_POLICY),
        Some("SMS") => Some(corus_nas::gmm::payload_container_type::SMS),
        Some("LPP") => Some(corus_nas::gmm::payload_container_type::LPP),
        _ => None,
    };
    if container.is_some() && n1.is_none() {
        return Err(SbiError::new(Cause::MandatoryIeMissing, "no N1 message content")
            .with_invalid_param("/n1MessageContainer/n1MessageContent", "missing"));
    }
    // LPP and NRPPa name their LMF, to which the UE's and the gNB's
    // answers go back (TS 23.273 §6.11).
    let lpp_routing = match n1_class {
        Some("LPP") => Some(positioning::routing_from(
            &data["n1MessageContainer"]["nfId"],
            "/n1MessageContainer/nfId",
        )?),
        _ => None,
    };
    let nrppa = match data["n2InfoContainer"]["n2InformationClass"].as_str() {
        Some("NRPPa") => {
            let info = &data["n2InfoContainer"]["nrppaInfo"];
            let routing = positioning::routing_from(&info["nfId"], "/n2InfoContainer/nrppaInfo/nfId")?;
            let pdu = part(&info["nrppaPdu"]["ngapData"]["contentId"]).ok_or_else(|| {
                SbiError::new(Cause::MandatoryIeMissing, "no NRPPa PDU")
                    .with_invalid_param("/n2InfoContainer/nrppaInfo/nrppaPdu", "missing")
            })?;
            Some((routing, pdu))
        }
        _ => None,
    };
    let sm = &data["n2InfoContainer"]["smInfo"];
    let n2 = part(&sm["n2InfoContent"]["ngapData"]["contentId"]).map(|octets| {
        let kind = sm["n2InfoContent"]["ngapIeType"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        (kind, octets)
    });
    // UE policy, SMS and positioning are for no PDU session.
    let pdu_session_id = match container.is_some() || nrppa.is_some() {
        true => 0,
        false => data["pduSessionId"]
            .as_u64()
            .or_else(|| sm["pduSessionId"].as_u64())
            .and_then(|p| u8::try_from(p).ok())
            .ok_or_else(|| {
                SbiError::new(Cause::MandatoryIeMissing, "no pduSessionId")
                    .with_invalid_param("/pduSessionId", "missing")
            })?,
    };
    let s_nssai = sm["sNssai"]["sst"].as_u64().map(|sst| {
        let sd = sm["sNssai"]["sd"]
            .as_str()
            .and_then(|sd| hex::decode(sd).ok())
            .and_then(|v| <[u8; 3]>::try_from(v).ok());
        SNssai::new(sst as u8, sd)
    });

    let ue = match amf.ue_for_sbi(&ue_context_id, &uri).await {
        Some(ForSbi::Ue(ue)) => ue,
        Some(ForSbi::Redirect(redirect)) => return Ok(redirect),
        None => {
            return Err(SbiError::new(
                Cause::Other(StatusCode::NOT_FOUND, "CONTEXT_NOT_FOUND".into()),
                format!("no UE context {ue_context_id}"),
            ));
        }
    };
    let (reply, reached) = tokio::sync::oneshot::channel();
    // The transfer's URI, for the Location of a 202 and a failure
    // notification (TS 29.518).
    let transfer_uri = format!(
        "{}/namf-comm/v1/ue-contexts/{ue_context_id}/n1-n2-messages/{}",
        amf.sbi_api_root(),
        uuid::Uuid::new_v4()
    );
    let failure = data["n1n2FailureTxfNotifURI"]
        .as_str()
        .map(|uri| (uri.to_string(), transfer_uri.clone()));
    let transfer = N1N2 {
        pdu_session_id,
        n1,
        n2,
        s_nssai,
        container,
        lpp_routing,
        nrppa,
        lcs_correlation: data["lcsCorrelationId"].as_str().map(str::to_string),
        skip_ind: data["skipInd"].as_bool().unwrap_or(false),
        reply: Some(reply),
        arp: data["arp"]["priorityLevel"].as_u64().and_then(|l| u8::try_from(l).ok()),
        failure,
    };
    ue.send(UeEvent::N1N2(transfer)).await.map_err(|_| {
        SbiError::new(
            Cause::Other(StatusCode::NOT_FOUND, "CONTEXT_NOT_FOUND".into()),
            format!("UE context {ue_context_id} is gone"),
        )
    })?;
    let reached = tokio::time::timeout(std::time::Duration::from_secs(5), reached)
        .await
        .ok()
        .and_then(Result::ok)
        .unwrap_or(Reached::Now);
    Ok(match reached {
        Reached::Now => Json(json!({ "cause": "N1_N2_TRANSFER_INITIATED" })).into_response(),
        Reached::Paging => (
            StatusCode::ACCEPTED,
            [(http::header::LOCATION, transfer_uri)],
            Json(json!({ "cause": "ATTEMPTING_TO_REACH_UE" })),
        )
            .into_response(),
        Reached::NotTransferred => Json(json!({ "cause": "N1_MSG_NOT_TRANSFERRED" })).into_response(),
    })
}

/// `POST /ue-contexts/{ueContextId}/n1-n2-messages/subscriptions` (TS
/// 29.518 §5.2.2.3.3): subscribe to the UE's N1 messages or N2
/// information of a class. Offered: UE policy (UPDP) and LPP N1
/// messages, and NRPPa N2 information.
async fn subscribe(
    State(amf): State<Arc<Amf>>,
    Path(ue_context_id): Path<String>,
    headers: HeaderMap,
    uri: Uri,
    Json(data): Json<Value>,
) -> Result<Response, SbiError> {
    serde_json::from_value::<UeN1n2InfoSubscriptionCreateData>(data.clone()).map_err(|e| {
        SbiError::new(
            Cause::InvalidMsgFormat,
            format!("UeN1N2InfoSubscriptionCreateData: {e}"),
        )
    })?;
    let n1 = data["n1MessageClass"]
        .as_str()
        .filter(|c| matches!(*c, "UPDP" | "LPP"))
        .zip(data["n1NotifyCallbackUri"].as_str());
    let n2 = data["n2InformationClass"]
        .as_str()
        .filter(|c| *c == "NRPPa")
        .zip(data["n2NotifyCallbackUri"].as_str());
    let classes: Vec<_> = n1.into_iter().chain(n2).collect();
    if classes.is_empty() {
        return Err(SbiError::new(
            Cause::MandatoryIeIncorrect,
            "only n1MessageClass UPDP or LPP, or n2InformationClass NRPPa, with its callback URI is supported",
        ));
    }
    let id = amf.subscribe_n1(&ue_context_id, &classes, data["nfId"].as_str());
    tracing::info!(%ue_context_id, subscription = %id, ?classes, "N1N2 messages subscribed");
    let authority = uri
        .authority()
        .map(ToString::to_string)
        .or_else(|| headers.get(header::HOST)?.to_str().ok().map(str::to_string))
        .unwrap_or_default();
    let location = format!(
        "{}://{authority}{BASE_PATH}/ue-contexts/{ue_context_id}/n1-n2-messages/subscriptions/{id}",
        corus_sbi::tls::scheme()
    );
    Ok((
        StatusCode::CREATED,
        [(header::LOCATION, location)],
        Json(json!({ "n1n2NotifySubscriptionId": id })),
    )
        .into_response())
}

/// `DELETE .../n1-n2-messages/subscriptions/{subscriptionId}`.
async fn unsubscribe(
    State(amf): State<Arc<Amf>>,
    Path((ue_context_id, id)): Path<(String, String)>,
) -> Result<StatusCode, SbiError> {
    if amf.unsubscribe_n1(&ue_context_id, &id) {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(SbiError::new(
            Cause::Other(StatusCode::NOT_FOUND, "SUBSCRIPTION_NOT_FOUND".into()),
            format!("no subscription {id}"),
        ))
    }
}
