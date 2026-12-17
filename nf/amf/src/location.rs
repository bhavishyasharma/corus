//! The `Namf_Location` service (TS 29.518 §5.5), for the GMLC and the
//! UDM:
//!
//! - ProvideLocationInfo (§5.5.2.3, TS 23.502 §4.15.4.4 for the UDM's
//!   ProvideLocationInfo): the UE's last known location, its RAT type
//!   and time zone; with `reqCurrentLoc`, where it is now: a UE in
//!   CM-IDLE is paged, and the INITIAL UE MESSAGE of its answer says
//!   where it is; a connected UE's gNB is asked for a direct LOCATION
//!   REPORT (TS 38.413 §8.12.1). If neither comes, the last known
//!   location is given, with `currentLoc` false.
//! - ProvidePositioningInfo (§5.5.2.2, TS 23.273 §6.1.2 for the
//!   5GC-MT-LR): a UE in CM-IDLE is paged, then the AMF selects an LMF
//!   and asks it to determine the UE's location (Nlmf_Location
//!   DetermineLocation, TS 29.572 §5.2.2.2), giving the UE's serving cell,
//!   and answers with the LMF's estimate. A deferred request (periodic or
//!   triggered reporting) goes to the LMF too, which reports to the GMLC.
//! - CancelLocation (§5.5.2.4): a deferred request is cancelled at the
//!   LMF serving it.

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use corus_sbi::{Cause, Json, SbiError};
use corus_sbi_models::{CancelPosInfo, RequestLocInfo, RequestPosInfo};
use http::{StatusCode, Uri};
use serde_json::{Map, Value, json};

use crate::Amf;
use crate::comm::ue_by_context_id;
use crate::mt::{context_gone, not_reachable};
use crate::udsf::ForSbi;
use crate::ue::reach::{self, Whereabouts};

pub const BASE_PATH: &str = "/namf-loc/v1";

/// How long a connected UE's gNB has to report where the UE is.
const DIRECT_REPORT_WAIT: Duration = Duration::from_secs(5);

pub fn router(amf: Arc<Amf>) -> Router {
    Router::new()
        .route(
            &format!("{BASE_PATH}/{{ueContextId}}/provide-loc-info"),
            post(provide_location_info),
        )
        .route(
            &format!("{BASE_PATH}/{{ueContextId}}/provide-pos-info"),
            post(provide_positioning_info),
        )
        .route(
            &format!("{BASE_PATH}/{{ueContextId}}/cancel-pos-info"),
            post(cancel_location),
        )
        .with_state(amf)
}

fn positioning_failed(detail: impl Into<String>) -> SbiError {
    SbiError::new(
        Cause::Other(StatusCode::INTERNAL_SERVER_ERROR, "POSITIONING_FAILED".into()),
        detail,
    )
}

/// The UE's task, or the worker that serves it.
async fn ue(amf: &Arc<Amf>, ue_context_id: &str, uri: &Uri) -> Result<ForSbi, SbiError> {
    ue_by_context_id(amf, ue_context_id, uri).await
}

/// A TS 29.571 `UserLocation` for where the UE was found, with how long
/// ago, in minutes, and when.
fn user_location(whereabouts: &Whereabouts) -> Option<Value> {
    let mut location = crate::events::user_location(whereabouts.location.as_ref()?);
    if let Some(at) = whereabouts.located_at {
        let age = (chrono::Utc::now() - at).num_minutes().clamp(0, 32767);
        location["nrLocation"]["ageOfLocationInformation"] = json!(age);
        location["nrLocation"]["ueLocationTimestamp"] = json!(at.to_rfc3339_opts(chrono::SecondsFormat::Secs, true));
    }
    Some(location)
}

/// `POST /{ueContextId}/provide-loc-info` (TS 29.518 §5.5.2.3):
/// `ProvideLocInfo`.
async fn provide_location_info(
    State(amf): State<Arc<Amf>>,
    Path(ue_context_id): Path<String>,
    uri: Uri,
    Json(data): Json<Value>,
) -> Result<Response, SbiError> {
    let request = serde_json::from_value::<RequestLocInfo>(data)
        .map_err(|e| SbiError::new(Cause::InvalidMsgFormat, format!("RequestLocInfo: {e}")))?;
    let ue = match ue(&amf, &ue_context_id, &uri).await? {
        ForSbi::Ue(ue) => ue,
        ForSbi::Redirect(redirect) => return Ok(redirect),
    };
    let current = request.req_current_loc == Some(true);
    let wait = reach::paging_time(amf.config.timers.t3513).max(DIRECT_REPORT_WAIT);
    let (whereabouts, located_now) = match current {
        true => match reach::reach(&ue, true, true, wait).await {
            Some(now) => (now, true),
            None => (last_known(&ue, &ue_context_id).await?, false),
        },
        false => (last_known(&ue, &ue_context_id).await?, false),
    };
    let mut info = json!({});
    if current || request.req5gs_loc == Some(true) {
        if let Some(location) = user_location(&whereabouts) {
            info["location"] = location;
        }
        info["currentLoc"] = json!(located_now);
    }
    if request.req_rat_type == Some(true) {
        info["ratType"] = json!("NR");
    }
    if request.req_time_zone == Some(true)
        && let Some(zone) = &amf.config.time_zone
    {
        info["timezone"] = json!(zone);
    }
    tracing::info!(%ue_context_id, current = located_now, "location provided");
    Ok(Json(info).into_response())
}

/// Where the UE was last known to be, without paging it.
async fn last_known(
    ue: &tokio::sync::mpsc::Sender<crate::ue::UeEvent>,
    ue_context_id: &str,
) -> Result<Whereabouts, SbiError> {
    reach::reach(ue, false, false, Duration::from_secs(5))
        .await
        .ok_or_else(|| context_gone(ue_context_id))
}

/// `RequestPosInfo` members that go to the LMF in `InputData` as they are
/// (TS 29.572 §6.1.6.2.2).
const TO_LMF: &[&str] = &[
    "priority",
    "velocityRequested",
    "lcsServiceType",
    "ldrType",
    "hgmlcCallBackURI",
    "ldrReference",
    "periodicEventInfo",
    "areaEventInfo",
    "motionEventInfo",
    "reportingInd",
    "integrityRequirements",
    "scheduledLocTime",
    "reliableLocReq",
    "maxRespTime",
    "ueUnawareInd",
    "intermediateLocationInd",
    "evtRptAllowedAreas",
    "lirGmlcCallBackUri",
    "lirReference",
    "coordinateID",
    "relatedUes",
    "requestedRangingSlResult",
    "lpHapType",
    "mappedQoSEps",
    "hgmlcAddr",
    "supi",
    "gpsi",
    "pei",
];

/// `LocationData` members (TS 29.572 §6.1.6.2.3) that `ProvidePosInfo`
/// carries, under the same names (TS 29.518 §6.5.6.2.3).
const FROM_LMF: &[&str] = &[
    "acceptedPeriodicEventInfo",
    "accuracyFulfilmentIndicator",
    "achievedQos",
    "ageOfLocationEstimate",
    "altitude",
    "barometricPressure",
    "civicAddress",
    "directReportInd",
    "distanceDirection",
    "ecgi",
    "gnssPositioningDataList",
    "haGnssMetrics",
    "indoorOutdoorInd",
    "integrityResult",
    "localLocationEstimate",
    "locationEstimate",
    "losNlosMeasureInd",
    "ncgi",
    "positioningDataList",
    "relatedApplicationlayerId",
    "relativeVelocity",
    "remoteUeInd",
    "servingLMFIdentification",
    "timestampOfLocationEstimate",
    "velocityEstimate",
    "2dRelativeLocation",
    "3dRelativeLocation",
];

/// The LMF's `InputData` for a `RequestPosInfo`, with what the AMF knows of
/// the UE: its identities and serving cell.
fn input_data(amf: &Amf, request: &Map<String, Value>, ue: &Whereabouts) -> Value {
    let mut input: Map<String, Value> = TO_LMF
        .iter()
        .filter_map(|&k| Some((k.to_string(), request.get(k)?.clone())))
        .collect();
    input.insert("externalClientType".into(), request["lcsClientType"].clone());
    if let Some(qos) = request.get("lcsQoS") {
        input.insert("locationQoS".into(), qos.clone());
    }
    let shapes: Vec<Value> = request
        .get("lcsSupportedGADShapes")
        .into_iter()
        .chain(
            request
                .get("additionalLcsSuppGADShapes")
                .and_then(Value::as_array)
                .into_iter()
                .flatten(),
        )
        .cloned()
        .collect();
    if !shapes.is_empty() {
        input.insert("supportedGADShapes".into(), json!(shapes));
    }
    for (key, known) in [("supi", &ue.supi), ("gpsi", &ue.gpsi), ("pei", &ue.pei)] {
        if let Some(value) = known
            && !input.contains_key(key)
        {
            input.insert(key.into(), json!(value));
        }
    }
    if let Some(location) = user_location(ue) {
        input.insert("ncgi".into(), location["nrLocation"]["ncgi"].clone());
    }
    input.insert("correlationID".into(), json!(uuid::Uuid::new_v4().simple().to_string()));
    input.insert("amfId".into(), json!(amf.nf_instance_id));
    Value::Object(input)
}

/// `POST /{ueContextId}/provide-pos-info` (TS 29.518 §5.5.2.2): the LMF's
/// estimate as `ProvidePosInfo`, or 204 for a deferred request the LMF
/// accepted. 504 `UE_NOT_REACHABLE` if paging gets no answer (for
/// `CURRENT_OR_LAST_KNOWN_LOCATION`, the last known cell instead); 500
/// `POSITIONING_FAILED` without an LMF, or if it fails.
async fn provide_positioning_info(
    State(amf): State<Arc<Amf>>,
    Path(ue_context_id): Path<String>,
    uri: Uri,
    Json(data): Json<Value>,
) -> Result<Response, SbiError> {
    serde_json::from_value::<RequestPosInfo>(data.clone())
        .map_err(|e| SbiError::new(Cause::InvalidMsgFormat, format!("RequestPosInfo: {e}")))?;
    let request = data.as_object().cloned().unwrap_or_default();
    if request.get("ldrType").is_some_and(|t| t == "UE_AVAILABLE") {
        return Err(SbiError::new(
            Cause::Other(StatusCode::FORBIDDEN, "UNSPECIFIED".into()),
            "deferred location for UE availability is not supported",
        ));
    }
    let ue = match ue(&amf, &ue_context_id, &uri).await? {
        ForSbi::Ue(ue) => ue,
        ForSbi::Redirect(redirect) => return Ok(redirect),
    };
    let wait = reach::paging_time(amf.config.timers.t3513);
    let Some(whereabouts) = reach::reach(&ue, true, false, wait).await else {
        if request["lcsLocation"] == "CURRENT_OR_LAST_KNOWN_LOCATION" {
            let last = last_known(&ue, &ue_context_id).await?;
            let mut info = json!({});
            if let Some(location) = user_location(&last) {
                info["ncgi"] = location["nrLocation"]["ncgi"].clone();
                info["ageOfLocationEstimate"] = location["nrLocation"]["ageOfLocationInformation"].clone();
            }
            return Ok(Json(info).into_response());
        }
        return Err(not_reachable());
    };
    let Some(lmf) = amf.lmf_api_root().await else {
        return Err(positioning_failed("no LMF"));
    };
    let input = input_data(&amf, &request, &whereabouts);
    let answer = amf
        .client
        .post::<_, Value>(&format!("{lmf}/nlmf-loc/v1/determine-location"), &input)
        .await
        .map_err(|e| {
            tracing::warn!(%ue_context_id, error = %e, "the LMF did not determine the location");
            positioning_failed(format!("LMF: {e}"))
        })?;
    if let Some(reference) = request.get("ldrReference").and_then(Value::as_str) {
        amf.deferred_locations
            .lock()
            .unwrap()
            .insert(reference.to_string(), lmf.clone());
    }
    let Some(Value::Object(estimate)) = answer.body else {
        return Ok(StatusCode::NO_CONTENT.into_response());
    };
    let info: Map<String, Value> = FROM_LMF
        .iter()
        .filter_map(|&k| Some((k.to_string(), estimate.get(k)?.clone())))
        .collect();
    tracing::info!(%ue_context_id, "positioning info provided");
    Ok(Json(Value::Object(info)).into_response())
}

/// `POST /{ueContextId}/cancel-pos-info` (TS 29.518 §5.5.2.4): the
/// deferred request `ldrReference` is cancelled at its LMF (Nlmf_Location
/// CancelLocation, TS 29.572 §5.2.2.4); 204.
async fn cancel_location(
    State(amf): State<Arc<Amf>>,
    Path(ue_context_id): Path<String>,
    uri: Uri,
    Json(data): Json<Value>,
) -> Result<Response, SbiError> {
    serde_json::from_value::<CancelPosInfo>(data.clone())
        .map_err(|e| SbiError::new(Cause::InvalidMsgFormat, format!("CancelPosInfo: {e}")))?;
    if let ForSbi::Redirect(redirect) = ue(&amf, &ue_context_id, &uri).await? {
        return Ok(redirect);
    }
    let reference = data["ldrReference"].as_str().unwrap_or_default().to_string();
    let known = amf.deferred_locations.lock().unwrap().remove(&reference);
    let lmf = match known {
        Some(lmf) => lmf,
        None => amf.lmf_api_root().await.ok_or_else(|| {
            SbiError::new(
                Cause::Other(StatusCode::NOT_FOUND, "CONTEXT_NOT_FOUND".into()),
                format!("no deferred location request {reference}"),
            )
        })?,
    };
    let mut body = json!({
        "hgmlcCallBackURI": data["hgmlcCallBackURI"],
        "ldrReference": reference,
    });
    if let Some(eps) = data.get("epsLdrReference") {
        body["epsLdrReference"] = eps.clone();
    }
    amf.client
        .post::<_, Value>(&format!("{lmf}/nlmf-loc/v1/cancel-location"), &body)
        .await
        .map_err(|e| {
            SbiError::new(
                Cause::Other(StatusCode::INTERNAL_SERVER_ERROR, "UNSPECIFIED".into()),
                format!("LMF: {e}"),
            )
        })?;
    tracing::info!(%ue_context_id, ldr_reference = %reference, "deferred location cancelled");
    Ok(StatusCode::NO_CONTENT.into_response())
}
