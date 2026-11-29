//! Notifications to the AMF from other NFs, at the URIs it gave them:
//! AM policy updates from the PCF (`PolicyUpdateNotification`, TS 29.507
//! §4.2.4.2, `{notificationUri}/update`).

use std::sync::Arc;

use axum::Router;
use axum::extract::{Path, State};
use axum::routing::post;
use corus_sbi::{Cause, Json, SbiError};
use http::StatusCode;
use serde_json::Value;

use crate::Amf;
use crate::ue::{AmPolicyUpdate, UeEvent};

pub fn router(amf: Arc<Amf>) -> Router {
    Router::new()
        .route("/namf-callback/v1/am-policy/{supi}/update", post(am_policy_update))
        .with_state(amf)
}

fn bitrate(rate: &Value) -> Option<u64> {
    corus_sbi::bitrate::parse(rate.as_str()?)
}

/// A `PolicyUpdate` for the UE: its new RFSP index and UE-AMBR, where they
/// changed. The UE's task applies them (TS 23.502 §4.16.2.2).
async fn am_policy_update(
    State(amf): State<Arc<Amf>>,
    Path(supi): Path<String>,
    Json(update): Json<Value>,
) -> Result<StatusCode, SbiError> {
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
    let ue = amf.ue_by_supi(&supi).ok_or_else(not_found)?;
    let update = AmPolicyUpdate {
        rfsp: update["rfsp"].as_u64().and_then(|r| u16::try_from(r).ok()),
        ue_ambr: bitrate(&update["ueAmbr"]["uplink"]).zip(bitrate(&update["ueAmbr"]["downlink"])),
    };
    ue.send(UeEvent::AmPolicyUpdate(update))
        .await
        .map_err(|_| not_found())?;
    Ok(StatusCode::NO_CONTENT)
}
