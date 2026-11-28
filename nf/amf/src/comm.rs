//! The `Namf_Communication` service (TS 29.518): N1N2 message transfer
//! (§5.2.2.3.1), which the SMF uses to reach the UE and the gNB.

use std::sync::Arc;

use axum::Router;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use corus_nas::types::SNssai;
use corus_sbi::multipart::Multipart;
use corus_sbi::{Cause, Json, SbiError};
use corus_sbi_models::N1n2MessageTransferReqData;
use http::StatusCode;
use serde_json::{Value, json};

use crate::Amf;
use crate::ue::{N1N2, UeEvent};

pub const BASE_PATH: &str = "/namf-comm/v1";

pub fn router(amf: Arc<Amf>) -> Router {
    Router::new()
        .route(
            &format!("{BASE_PATH}/ue-contexts/{{ueContextId}}/n1-n2-messages"),
            post(n1n2_message_transfer),
        )
        .with_state(amf)
}

/// `POST /ue-contexts/{ueContextId}/n1-n2-messages`: hand the N1 and N2
/// messages to the UE's task, which sends them (TS 29.518 §5.2.2.3.1):
/// 200 `N1_N2_TRANSFER_INITIATED`, or for a UE in CM-IDLE, which the AMF
/// pages, 202 `ATTEMPTING_TO_REACH_UE`.
async fn n1n2_message_transfer(
    State(amf): State<Arc<Amf>>,
    Path(ue_context_id): Path<String>,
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
    let sm = &data["n2InfoContainer"]["smInfo"];
    let n2 = part(&sm["n2InfoContent"]["ngapData"]["contentId"]).map(|octets| {
        let kind = sm["n2InfoContent"]["ngapIeType"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        (kind, octets)
    });
    let pdu_session_id = data["pduSessionId"]
        .as_u64()
        .or_else(|| sm["pduSessionId"].as_u64())
        .and_then(|p| u8::try_from(p).ok())
        .ok_or_else(|| {
            SbiError::new(Cause::MandatoryIeMissing, "no pduSessionId").with_invalid_param("/pduSessionId", "missing")
        })?;
    let s_nssai = sm["sNssai"]["sst"].as_u64().map(|sst| {
        let sd = sm["sNssai"]["sd"]
            .as_str()
            .and_then(|sd| hex::decode(sd).ok())
            .and_then(|v| <[u8; 3]>::try_from(v).ok());
        SNssai::new(sst as u8, sd)
    });

    let ue = amf.ue_by_supi(&ue_context_id).ok_or_else(|| {
        SbiError::new(
            Cause::Other(StatusCode::NOT_FOUND, "CONTEXT_NOT_FOUND".into()),
            format!("no UE context {ue_context_id}"),
        )
    })?;
    let (reply, reached) = tokio::sync::oneshot::channel();
    let transfer = N1N2 {
        pdu_session_id,
        n1,
        n2,
        s_nssai,
        reply: Some(reply),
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
        .unwrap_or(true);
    Ok(if reached {
        Json(json!({ "cause": "N1_N2_TRANSFER_INITIATED" })).into_response()
    } else {
        (StatusCode::ACCEPTED, Json(json!({ "cause": "ATTEMPTING_TO_REACH_UE" }))).into_response()
    })
}
