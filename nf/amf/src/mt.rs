//! The `Namf_MT` service (TS 29.518 §5.4): EnableUEReachability
//! (§5.4.2.2), through which the SMSF, or the UDM, has a UE in CM-IDLE
//! paged before it sends the UE something (TS 23.502 §4.13.3.6); and
//! ProvideDomainSelectionInfo (§5.4.2.3), which the UDM asks for the
//! T-ADS of an IMS voice call (TS 23.502 §4.11.1.2): whether IMS voice
//! over PS is supported where the UE is, and when it was last active.

use std::collections::HashMap;
use std::sync::Arc;

use axum::Router;
use axum::extract::{Path, Query, State};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, put};
use corus_sbi::{Cause, Json, SbiError};
use corus_sbi_models::EnableUeReachabilityReqData;
use http::{StatusCode, Uri};
use serde_json::{Value, json};

use crate::Amf;
use crate::comm::ue_by_context_id;
use crate::udsf::ForSbi;
use crate::ue::reach;

pub const BASE_PATH: &str = "/namf-mt/v1";

pub fn router(amf: Arc<Amf>) -> Router {
    Router::new()
        .route(
            &format!("{BASE_PATH}/ue-contexts/{{ueContextId}}"),
            get(provide_domain_selection_info),
        )
        .route(
            &format!("{BASE_PATH}/ue-contexts/{{ueContextId}}/ue-reachind"),
            put(enable_ue_reachability),
        )
        .with_state(amf)
}

/// 504 `UE_NOT_REACHABLE` (TS 29.518 §6.4.7.3).
pub(crate) fn not_reachable() -> SbiError {
    SbiError::new(
        Cause::Other(StatusCode::GATEWAY_TIMEOUT, "UE_NOT_REACHABLE".into()),
        "the UE did not answer paging",
    )
}

/// 404 `CONTEXT_NOT_FOUND`.
pub(crate) fn context_gone(ue_context_id: &str) -> SbiError {
    SbiError::new(
        Cause::Other(StatusCode::NOT_FOUND, "CONTEXT_NOT_FOUND".into()),
        format!("no UE context {ue_context_id}"),
    )
}

/// `GET /ue-contexts/{ueContextId}` (TS 29.518 §5.4.2.3): `UeContextInfo`
/// for terminating access domain selection (`info-class` `TADS`, the only
/// class): IMS voice over PS support over 3GPP access, the access and RAT
/// type, and for a UE in CM-IDLE when it was last active.
async fn provide_domain_selection_info(
    State(amf): State<Arc<Amf>>,
    Path(ue_context_id): Path<String>,
    Query(query): Query<HashMap<String, String>>,
    uri: Uri,
) -> Result<Response, SbiError> {
    if query.get("info-class").is_some_and(|class| class != "TADS") {
        return Err(
            SbiError::new(Cause::InvalidQueryParam, "only info-class TADS is supported")
                .with_invalid_param("info-class", "not TADS"),
        );
    }
    let ue = match ue_by_context_id(&amf, &ue_context_id, &uri).await? {
        ForSbi::Ue(ue) => ue,
        ForSbi::Redirect(redirect) => return Ok(redirect),
    };
    let now = reach::reach(&ue, false, false, std::time::Duration::from_secs(5))
        .await
        .ok_or_else(|| context_gone(&ue_context_id))?;
    let mut info = json!({
        "supportVoPS": amf.config.ims_voice_over_ps,
        "accessType": "3GPP_ACCESS",
        "ratType": "NR",
    });
    if let Some(since) = now.idle_since {
        info["lastActTime"] = json!(since.to_rfc3339_opts(chrono::SecondsFormat::Secs, true));
    }
    Ok(Json(info).into_response())
}

/// `PUT /ue-contexts/{ueContextId}/ue-reachind` (TS 29.518 §5.4.2.2): a
/// UE in CM-IDLE is paged, and the answer waits until it is connected;
/// 200 `REACHABLE` then, or at once if it is connected. 504
/// `UE_NOT_REACHABLE` if paging gets no answer.
async fn enable_ue_reachability(
    State(amf): State<Arc<Amf>>,
    Path(ue_context_id): Path<String>,
    uri: Uri,
    Json(data): Json<Value>,
) -> Result<Response, SbiError> {
    serde_json::from_value::<EnableUeReachabilityReqData>(data.clone())
        .map_err(|e| SbiError::new(Cause::InvalidMsgFormat, format!("EnableUeReachabilityReqData: {e}")))?;
    let ue = match ue_by_context_id(&amf, &ue_context_id, &uri).await? {
        ForSbi::Ue(ue) => ue,
        ForSbi::Redirect(redirect) => return Ok(redirect),
    };
    let wait = reach::paging_time(amf.config.timers.t3513);
    reach::reach(&ue, true, false, wait).await.ok_or_else(not_reachable)?;
    tracing::info!(%ue_context_id, "UE reachable for MT");
    Ok(Json(json!({ "reachability": "REACHABLE" })).into_response())
}
