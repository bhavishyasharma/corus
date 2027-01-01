//! Transport for positioning (TS 23.273 §6.11): an LMF's LPP messages to
//! and from the UE, in NAS TRANSPORT with payload container type LPP (TS
//! 24.501 §5.4.5), and its NRPPa to and from gNBs (TS 38.413 §8.13), UE
//! associated or not. The LMF sends them with Namf_Communication
//! N1N2MessageTransfer and NonUeN2MessageTransfer (TS 29.518 §5.2.2.3.1,
//! §5.2.2.4.1), and gets the answers with N1MessageNotify and N2InfoNotify
//! (§5.2.2.3.5, §5.2.2.4.3): to its subscription, or else to the default
//! notification subscription in its NF profile (TS 29.510 §6.1.6.2.4).
//!
//! The routing information the AMF gives the UE (NAS Additional
//! information) and the gNB (NGAP Routing ID), which they send back with
//! the answer, is the LMF's NF instance ID: its 16 octets.

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use corus_sbi::multipart::{Multipart, NGAP, Part};
use corus_sbi::{Cause, Json, SbiError};
use corus_sbi_models::{N2InformationTransferReqData, NonUeN2InfoSubscriptionCreateData};
use http::{StatusCode, header};
use serde_json::{Value, json};

use crate::comm::BASE_PATH;
use crate::{Amf, N1n2Subscription, N2Out, ngap};

/// What an LMF is notified of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Lcs {
    /// An LPP message from the UE (N1MessageNotify).
    Lpp,
    /// An NRPPa PDU from a gNB (N2InfoNotify).
    Nrppa,
}

impl Lcs {
    /// Its N1 message class or N2 information class.
    fn class(self) -> &'static str {
        match self {
            Lcs::Lpp => "LPP",
            Lcs::Nrppa => "NRPPa",
        }
    }
}

/// The routing information for the LMF an `nfId` names; at `at`, an
/// error if it names none.
pub(crate) fn routing_from(nf_id: &Value, at: &str) -> Result<Vec<u8>, SbiError> {
    let Some(nf_id) = nf_id.as_str() else {
        return Err(SbiError::new(Cause::MandatoryIeMissing, "no LMF instance ID").with_invalid_param(at, "missing"));
    };
    uuid::Uuid::parse_str(nf_id)
        .map(|id| id.as_bytes().to_vec())
        .map_err(|_| SbiError::new(Cause::MandatoryIeIncorrect, "not an NF instance ID").with_invalid_param(at, nf_id))
}

/// The NF instance ID of the LMF routing information names.
pub(crate) fn lmf_of(routing: &[u8]) -> Option<String> {
    uuid::Uuid::from_slice(routing).ok().map(|id| id.to_string())
}

impl Amf {
    /// Where to notify the LMF `nf_id` of LPP or NRPPa: the UE's
    /// subscription to the class (for `ue_context_id`), or a non-UE
    /// NRPPa subscription (for none), if it is the LMF's or names no NF;
    /// else the LMF's default notification subscription. The subscription
    /// ID to give (for a default one, the LMF's instance ID) and the URI.
    pub(crate) async fn lmf_target(
        &self,
        nf_id: &str,
        lcs: Lcs,
        ue_context_id: Option<&str>,
    ) -> Option<(String, String)> {
        let ours = |s: &N1n2Subscription| s.nf_id.as_deref().is_none_or(|id| id == nf_id);
        let subscribed = match ue_context_id {
            Some(ue) => self.n1_subscription(ue, lcs.class()).filter(ours),
            None => self
                .non_ue_n2_subscriptions
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .values()
                .find(|s| s.class == lcs.class() && ours(s))
                .cloned(),
        };
        if let Some(s) = subscribed {
            return Some((s.id, s.uri));
        }
        let profile = match self.nrf.as_ref()?.instance_profile(nf_id).await {
            Ok(profile) => profile,
            Err(e) => {
                tracing::warn!(%nf_id, error = %e, "the LMF's profile is not known");
                return None;
            }
        };
        let (kind, class_key) = match lcs {
            Lcs::Lpp => ("N1_MESSAGES", "n1MessageClass"),
            Lcs::Nrppa => ("N2_INFORMATION", "n2InformationClass"),
        };
        profile["defaultNotificationSubscriptions"]
            .as_array()?
            .iter()
            .find(|d| d["notificationType"] == kind && d[class_key] == lcs.class())
            .and_then(|d| d["callbackUri"].as_str())
            .map(|uri| (nf_id.to_string(), uri.to_string()))
    }

    /// Notify an LMF (N1MessageNotify or N2InfoNotify) with `data` and the
    /// message in part `part`.
    pub(crate) async fn notify_lmf(&self, uri: &str, data: &Value, part: Part) -> bool {
        match self
            .client
            .send_multipart::<_, Value>(http::Method::POST, uri, data, &[part])
            .await
        {
            Ok(_) => true,
            Err(e) => {
                tracing::warn!(%uri, error = %e, "notifying the LMF failed");
                false
            }
        }
    }
}

/// The N2 information container of an NRPPa PDU from the LMF `nf_id`, in
/// part `n2`.
pub(crate) fn nrppa_container(nf_id: &str) -> Value {
    json!({
        "n2InformationClass": "NRPPa",
        "nrppaInfo": {
            "nfId": nf_id,
            "nrppaPdu": { "ngapIeType": "NRPPA_PDU", "ngapData": { "contentId": "n2" } },
        },
    })
}

/// UPLINK NON UE ASSOCIATED NRPPA TRANSPORT (TS 38.413 §8.13.2) from the
/// gNB at `peer`: to the LMF its Routing ID names (N2InfoNotify).
pub(crate) async fn nrppa_from_gnb(amf: Arc<Amf>, peer: String, routing: Vec<u8>, pdu: Vec<u8>) {
    let Some(nf_id) = lmf_of(&routing) else {
        tracing::warn!(%peer, "NRPPa for no LMF");
        return;
    };
    let Some((id, uri)) = amf.lmf_target(&nf_id, Lcs::Nrppa, None).await else {
        tracing::warn!(%peer, %nf_id, "NRPPa for an LMF that is not known");
        return;
    };
    let ran_node = amf
        .gnb_info(&peer)
        .and_then(|g| g.key)
        .and_then(|key| corus_ngap::decode_value::<corus_ngap::GlobalRANNodeID>(&key).ok())
        .and_then(|id| ngap::ran_node_json(&id, amf.config.guami.nid().as_deref()));
    let mut data = json!({
        "n2NotifySubscriptionId": id,
        "n2InfoContainer": nrppa_container(&nf_id),
    });
    if let Some(ran_node) = ran_node {
        data["ranNodeId"] = ran_node;
    }
    if amf.notify_lmf(&uri, &data, Part::new("n2", NGAP, pdu)).await {
        tracing::info!(%peer, %nf_id, "NRPPa from a gNB to the LMF");
    }
}

/// `POST /non-ue-n2-messages/transfer` (TS 29.518 §5.2.2.4.1): an LMF's
/// NRPPa PDU to the gNBs of `globalRanNodeList` (DOWNLINK NON UE
/// ASSOCIATED NRPPA TRANSPORT): 200 `N2_INFO_TRANSFER_INITIATED`, or
/// `PARTIAL_N2_INFO_TRANSFER` with the gNBs it could not go to; if it went
/// to none, 400 with them.
pub(crate) async fn non_ue_n2_message_transfer(
    State(amf): State<Arc<Amf>>,
    Multipart { json: data, parts }: Multipart<Value>,
) -> Result<Response, SbiError> {
    serde_json::from_value::<N2InformationTransferReqData>(data.clone())
        .map_err(|e| SbiError::new(Cause::InvalidMsgFormat, format!("N2InformationTransferReqData: {e}")))?;
    let n2 = &data["n2Information"];
    if n2["n2InformationClass"] != "NRPPa" {
        return Err(SbiError::new(
            Cause::MandatoryIeIncorrect,
            "only n2InformationClass NRPPa is supported",
        )
        .with_invalid_param("/n2Information/n2InformationClass", "not supported"));
    }
    let info = &n2["nrppaInfo"];
    let routing = routing_from(&info["nfId"], "/n2Information/nrppaInfo/nfId")?;
    let pdu = info["nrppaPdu"]["ngapData"]["contentId"]
        .as_str()
        .and_then(|id| parts.iter().find(|p| p.content_id == id))
        .map(|p| p.body.clone())
        .ok_or_else(|| {
            SbiError::new(Cause::MandatoryIeMissing, "no NRPPa PDU")
                .with_invalid_param("/n2Information/nrppaInfo/nrppaPdu", "missing")
        })?;
    let nodes = data["globalRanNodeList"].as_array().cloned().unwrap_or_default();
    if nodes.is_empty() {
        return Err(SbiError::new(Cause::MandatoryIeMissing, "no gNBs to send the NRPPa to")
            .with_invalid_param("/globalRanNodeList", "missing"));
    }
    let Some(out) = N2Out::non_ue(&ngap::downlink_non_ue_nrppa(routing, pdu)) else {
        return Err(SbiError::new(Cause::SystemFailure, "the NRPPa could not be encoded"));
    };
    let mut failed = Vec::new();
    for node in &nodes {
        let gnb = ngap::ran_node_key_from_json(node).and_then(|key| amf.gnb_by_id(&key));
        let cause = match gnb {
            None => "NG_RAN_NODE_UNKNOWN",
            Some(gnb) => match gnb.try_send(N2Out {
                stream: out.stream,
                pdu: out.pdu.clone(),
            }) {
                Ok(()) => continue,
                Err(_) => "NG_RAN_NODE_NOT_REACHABLE",
            },
        };
        failed.push(json!({ "ngranId": node, "cause": cause }));
    }
    tracing::info!(
        gnbs = nodes.len() - failed.len(),
        failed = failed.len(),
        "NRPPa to gNBs"
    );
    if failed.len() == nodes.len() {
        let problem = SbiError::new(Cause::MandatoryIeIncorrect, "none of the gNBs could be reached")
            .with_invalid_param("/globalRanNodeList", "no gNB reached");
        let body = json!({ "error": *problem.problem, "nrppaErrorInfo": failed });
        return Ok((StatusCode::BAD_REQUEST, Json(body)).into_response());
    }
    let body = match failed.is_empty() {
        true => json!({ "result": "N2_INFO_TRANSFER_INITIATED" }),
        false => json!({ "result": "PARTIAL_N2_INFO_TRANSFER", "nrppaRspPerNgranList": failed }),
    };
    Ok(Json(body).into_response())
}

/// `POST /non-ue-n2-messages/subscriptions` (TS 29.518 §5.2.2.4.2):
/// subscribe to non-UE N2 information. Offered: NRPPa.
pub(crate) async fn non_ue_n2_subscribe(
    State(amf): State<Arc<Amf>>,
    Json(data): Json<Value>,
) -> Result<Response, SbiError> {
    serde_json::from_value::<NonUeN2InfoSubscriptionCreateData>(data.clone()).map_err(|e| {
        SbiError::new(
            Cause::InvalidMsgFormat,
            format!("NonUeN2InfoSubscriptionCreateData: {e}"),
        )
    })?;
    if data["n2InformationClass"] != "NRPPa" {
        return Err(SbiError::new(
            Cause::MandatoryIeIncorrect,
            "only n2InformationClass NRPPa is supported",
        )
        .with_invalid_param("/n2InformationClass", "not supported"));
    }
    let id = uuid::Uuid::new_v4().to_string();
    let subscription = N1n2Subscription {
        id: id.clone(),
        class: "NRPPa".into(),
        nf_id: data["nfId"].as_str().map(str::to_string),
        uri: data["n2NotifyCallbackUri"].as_str().unwrap_or_default().to_string(),
    };
    amf.non_ue_n2_subscriptions
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(id.clone(), subscription);
    tracing::info!(subscription = %id, "non-UE NRPPa subscribed");
    let location = format!(
        "{}{BASE_PATH}/non-ue-n2-messages/subscriptions/{id}",
        amf.sbi_api_root()
    );
    Ok((
        StatusCode::CREATED,
        [(header::LOCATION, location)],
        Json(json!({ "n2NotifySubscriptionId": id, "n2InformationClass": "NRPPa" })),
    )
        .into_response())
}

/// `DELETE /non-ue-n2-messages/subscriptions/{n2NotifySubscriptionId}`.
pub(crate) async fn non_ue_n2_unsubscribe(
    State(amf): State<Arc<Amf>>,
    Path(id): Path<String>,
) -> Result<StatusCode, SbiError> {
    let removed = amf
        .non_ue_n2_subscriptions
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&id);
    match removed {
        Some(_) => Ok(StatusCode::NO_CONTENT),
        None => Err(SbiError::new(
            Cause::Other(StatusCode::NOT_FOUND, "SUBSCRIPTION_NOT_FOUND".into()),
            format!("no subscription {id}"),
        )),
    }
}
