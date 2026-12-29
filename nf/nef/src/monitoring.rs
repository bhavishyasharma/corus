//! Monitoring events for AFs (TS 23.502 §4.15.3.2.3; T8 `MonitoringEvent`,
//! TS 29.122 §5.3, `/3gpp-monitoring-event/v1/{scsAsId}/subscriptions`),
//! for one UE named by its MSISDN or external ID:
//!
//! - `LOCATION_REPORTING`: the UE's cell and tracking area, at once and
//!   then when it moves.
//! - `UE_REACHABILITY` (`reachabilityType` `DATA`): when the UE becomes
//!   reachable (enters CM-CONNECTED), and at once if it is.
//! - `LOSS_OF_CONNECTIVITY`: when the UE is deregistered, by itself or when
//!   its mobile reachable timer expires; `lossOfConnectReason` as TS 29.336
//!   §8.4.58 has it for the AMF (6 detached, 7 maximum detection time
//!   expired, 8 purged).
//!
//! The NEF subscribes at the UDM (Nudm_EE, TS 29.503 §5.5) with the UE's
//! GPSI; the UDM takes the subscription to the AMF serving the UE, which
//! reports to the NEF's callback (`AmfEventNotification`), as the UDM does
//! with the reports of an AMF the UE moves to (`MonitoringReport`s). The NEF
//! turns them into `MonitoringNotification`s to the AF's
//! `notificationDestination`, counts them against `maximumNumberOfReports`,
//! and ends the subscription at `monitorExpireTime`. With
//! `maximumNumberOfReports` 1 and a report at hand, the answer is 200 with
//! the report, and no subscription stays.
//!
//! An AF replaces its subscription with PUT, or changes it with a JSON Patch
//! (PATCH); either way the NEF subscribes at the UDM afresh, and the
//! answer is 200 with the subscription (and any immediate reports).

use std::sync::Arc;

use axum::Router;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use chrono::{DateTime, SecondsFormat, Utc};
use corus_sbi::client::ClientError;
use corus_sbi::{Cause, Json, SbiError, apply_patch};
use corus_sbi_models::{MonitoringEventSubscription, PatchItem};
use http::{StatusCode, header};
use serde_json::{Value, json};

use crate::Nef;

pub const BASE_PATH: &str = "/3gpp-monitoring-event/v1";
const CALLBACK_PATH: &str = "/nnef-callback/v1/ee";

/// A monitoring event subscription of an AF.
#[derive(Debug, Clone)]
pub(crate) struct Subscription {
    scs_as_id: String,
    /// The subscription as created, with its `self` link.
    body: Value,
    monitoring_type: String,
    /// `msisdn` or `externalId`, and its value, for the reports.
    ue: (&'static str, String),
    /// The UDM's EE subscription (its URI).
    udm: Option<String>,
    remaining: Option<i64>,
    expiry: Option<DateTime<Utc>>,
}

/// What a subscription asks for, checked.
struct Request {
    monitoring_type: String,
    /// The UDM's event type for it.
    event_type: &'static str,
    ue: (&'static str, String),
    gpsi: String,
    remaining: Option<i64>,
    expiry: Option<DateTime<Utc>>,
}

pub fn router(nef: Arc<Nef>) -> Router {
    Router::new()
        .route(
            &format!("{BASE_PATH}/{{scsAsId}}/subscriptions"),
            get(list).post(create),
        )
        .route(
            &format!("{BASE_PATH}/{{scsAsId}}/subscriptions/{{subscriptionId}}"),
            get(read).put(replace).patch(modify).delete(remove),
        )
        .route(&format!("{CALLBACK_PATH}/{{subscriptionId}}"), post(notify))
        .with_state(nef)
}

fn not_found(id: &str) -> SbiError {
    SbiError::new(
        Cause::Other(StatusCode::NOT_FOUND, "RESOURCE_NOT_FOUND".into()),
        format!("no subscription {id}"),
    )
}

fn invalid(param: &str, detail: impl Into<String>) -> SbiError {
    let detail = detail.into();
    SbiError::new(
        Cause::Other(StatusCode::BAD_REQUEST, "PARAMETER_OUT_OF_RANGE".into()),
        detail.clone(),
    )
    .with_invalid_param(param, &detail)
}

/// Check a `MonitoringEventSubscription`: what corus can monitor, for whom.
fn request(body: &Value) -> Result<Request, SbiError> {
    serde_json::from_value::<MonitoringEventSubscription>(body.clone()).map_err(|e| {
        let cause = if e.to_string().starts_with("missing field") {
            Cause::MandatoryIeMissing
        } else {
            Cause::MandatoryIeIncorrect
        };
        SbiError::new(cause, format!("MonitoringEventSubscription: {e}"))
    })?;
    let monitoring_type = body["monitoringType"].as_str().unwrap_or_default().to_string();
    let event_type = match monitoring_type.as_str() {
        "LOCATION_REPORTING" => "LOCATION_REPORTING",
        "UE_REACHABILITY" => {
            if body["reachabilityType"].as_str().is_some_and(|t| t != "DATA") {
                return Err(invalid("/reachabilityType", "only DATA reachability is supported"));
            }
            "UE_REACHABILITY_FOR_DATA"
        }
        "LOSS_OF_CONNECTIVITY" => "LOSS_OF_CONNECTIVITY",
        other => return Err(invalid("/monitoringType", format!("{other} is not supported"))),
    };
    let ue = if let Some(msisdn) = body["msisdn"].as_str() {
        ("msisdn", msisdn.to_string())
    } else if let Some(id) = body["externalId"].as_str() {
        ("externalId", id.to_string())
    } else {
        return Err(invalid(
            "/msisdn",
            "a UE's msisdn or externalId is needed (groups are not supported)",
        ));
    };
    let gpsi = match ue.0 {
        "msisdn" => format!("msisdn-{}", ue.1),
        _ => format!("extid-{}", ue.1),
    };
    let remaining = body["maximumNumberOfReports"].as_i64();
    let expiry = body["monitorExpireTime"]
        .as_str()
        .and_then(|e| DateTime::parse_from_rfc3339(e).ok())
        .map(|e| e.with_timezone(&Utc));
    if remaining.is_none() && expiry.is_none() {
        return Err(invalid(
            "/maximumNumberOfReports",
            "maximumNumberOfReports or monitorExpireTime is needed",
        ));
    }
    if remaining.is_some_and(|r| r < 1) {
        return Err(invalid("/maximumNumberOfReports", "at least 1"));
    }
    Ok(Request {
        monitoring_type,
        event_type,
        ue,
        gpsi,
        remaining,
        expiry,
    })
}

/// Subscribe at the UDM for subscription `id`: the UDM's subscription (its
/// URI) and the reports it has at once. It ends there as here, by the
/// number of reports or at the expiry, one of which it needs (TS 29.503
/// §6.4.6.2.6); the NEF also counts the reports itself.
async fn subscribe_at_udm(
    nef: &Nef,
    id: &str,
    r: &Request,
    body: &Value,
) -> Result<(Option<String>, Vec<Value>), SbiError> {
    // Loss of connectivity is an event to come, not a state to report now.
    let mut config = json!({ "eventType": r.event_type, "immediateFlag": r.event_type != "LOSS_OF_CONNECTIVITY" });
    if r.event_type == "LOCATION_REPORTING" {
        config["locationReportingConfiguration"] = json!({ "currentLocation": true });
    }
    let mut ee = json!({
        "callbackReference": format!("{}{CALLBACK_PATH}/{id}", nef.api_root),
        "monitoringConfigurations": { "1": config },
        "notifyCorrelationId": id,
        // Immediate reports in the answer (IERSR, TS 29.503 §6.4.8).
        "supportedFeatures": corus_sbi::features::Features::of(&[4]),
    });
    if let Some(e) = body["monitorExpireTime"].as_str() {
        ee["reportingOptions"]["expiry"] = json!(e);
    }
    if let Some(n) = r.remaining {
        ee["reportingOptions"]["maxNumOfReports"] = json!(n);
    }
    let root = nef.udm_api_root().await?;
    let gpsi = &r.gpsi;
    let created = match nef
        .client
        .post::<_, Value>(&format!("{root}/nudm-ee/v1/{gpsi}/ee-subscriptions"), &ee)
        .await
    {
        Ok(r) => r,
        Err(ClientError::Problem(p)) if p.status == StatusCode::NOT_FOUND => {
            return Err(SbiError::new(
                Cause::Other(StatusCode::NOT_FOUND, "UE_NOT_FOUND".into()),
                format!("no UE {gpsi}"),
            ));
        }
        Err(ClientError::Problem(p)) if p.status == StatusCode::FORBIDDEN => {
            return Err(SbiError::new(
                Cause::Other(StatusCode::FORBIDDEN, "REQUEST_NOT_AUTHORIZED".into()),
                format!("the UDM refused: {}", p.cause().unwrap_or_default()),
            ));
        }
        Err(e) => {
            tracing::warn!(error = %e, "Nudm_EE subscription failed");
            return Err(SbiError::new(Cause::SystemFailure, "the UDM request failed"));
        }
    };
    let udm = created
        .headers
        .get(header::LOCATION)
        .and_then(|l| l.to_str().ok())
        .map(str::to_string);
    let immediate = created
        .body
        .and_then(|b| b["eventReports"].as_array().cloned())
        .unwrap_or_default();
    Ok((udm, immediate))
}

/// Subscribe at the UDM and keep the subscription, unless the immediate
/// reports finish it. The answer for a new subscription is 201 (with its
/// Location), for a changed one 200; one answered at once by its only
/// report is 200 with the report.
async fn start(
    nef: &Nef,
    scs_as_id: String,
    id: String,
    body: Value,
    r: Request,
    created: bool,
) -> Result<Response, SbiError> {
    let (udm, immediate) = subscribe_at_udm(nef, &id, &r, &body).await?;
    let mut subscription = Subscription {
        scs_as_id: scs_as_id.clone(),
        body: body.clone(),
        monitoring_type: r.monitoring_type.clone(),
        ue: r.ue,
        udm,
        remaining: r.remaining,
        expiry: r.expiry,
    };
    let reports = monitoring_event_reports(&subscription, &immediate);
    tracing::info!(
        subscription = %id,
        %scs_as_id,
        monitoring_type = %r.monitoring_type,
        immediate = reports.len(),
        "monitoring event subscription {}",
        if created { "created" } else { "changed" }
    );
    if r.remaining == Some(1)
        && let Some(report) = reports.first()
    {
        end_at_udm(nef, &subscription).await;
        return Ok((StatusCode::OK, Json(report.clone())).into_response());
    }
    let mut answer = body.clone();
    if !reports.is_empty() {
        if let Some(n) = &mut subscription.remaining {
            *n -= i64::try_from(reports.len()).unwrap_or(i64::MAX);
        }
        answer["monitoringEventReports"] = json!(reports);
    }
    let link = body["self"].as_str().unwrap_or_default().to_string();
    nef.monitoring().insert(id, subscription);
    if created {
        Ok((StatusCode::CREATED, [(header::LOCATION, link)], Json(answer)).into_response())
    } else {
        Ok((StatusCode::OK, Json(answer)).into_response())
    }
}

/// `FetchAllMonitoringEventSubscriptions`.
async fn list(State(nef): State<Arc<Nef>>, Path(scs_as_id): Path<String>) -> Json<Value> {
    let list: Vec<Value> = nef
        .monitoring()
        .values()
        .filter(|s| s.scs_as_id == scs_as_id)
        .map(|s| s.body.clone())
        .collect();
    Json(Value::Array(list))
}

/// `FetchIndMonitoringEventSubscription`.
async fn read(
    State(nef): State<Arc<Nef>>,
    Path((scs_as_id, id)): Path<(String, String)>,
) -> Result<Json<Value>, SbiError> {
    nef.monitoring()
        .get(&id)
        .filter(|s| s.scs_as_id == scs_as_id)
        .map(|s| Json(s.body.clone()))
        .ok_or_else(|| not_found(&id))
}

/// Take the AF's subscription out, to replace it.
fn take(nef: &Nef, scs_as_id: &str, id: &str) -> Result<Subscription, SbiError> {
    let mut subscriptions = nef.monitoring();
    if !subscriptions.get(id).is_some_and(|s| s.scs_as_id == scs_as_id) {
        return Err(not_found(id));
    }
    subscriptions.remove(id).ok_or_else(|| not_found(id))
}

/// `DeleteIndMonitoringEventSubscription`: also at the UDM.
async fn remove(
    State(nef): State<Arc<Nef>>,
    Path((scs_as_id, id)): Path<(String, String)>,
) -> Result<StatusCode, SbiError> {
    let s = take(&nef, &scs_as_id, &id)?;
    end_at_udm(&nef, &s).await;
    tracing::info!(subscription = %id, %scs_as_id, "monitoring event subscription deleted");
    Ok(StatusCode::NO_CONTENT)
}

async fn end_at_udm(nef: &Nef, s: &Subscription) {
    if let Some(uri) = &s.udm
        && let Err(e) = nef.client.delete::<Value>(uri).await
        // Gone by itself, after its last report.
        && !matches!(&e, ClientError::Problem(p) if p.status == StatusCode::NOT_FOUND)
    {
        tracing::warn!(error = %e, "deleting the UDM's EE subscription failed");
    }
}

/// `CreateMonitoringEventSubscription` (TS 29.122 §5.3.2.1.3.4).
async fn create(
    State(nef): State<Arc<Nef>>,
    Path(scs_as_id): Path<String>,
    Json(mut body): Json<Value>,
) -> Result<Response, SbiError> {
    let r = request(&body)?;
    let id = uuid::Uuid::new_v4().to_string();
    body["self"] = json!(format!("{}{BASE_PATH}/{scs_as_id}/subscriptions/{id}", nef.api_root));
    start(&nef, scs_as_id, id, body, r, true).await
}

/// Replace a subscription with `body`: checked first, so that a bad one
/// leaves the old in place; then the UDM's subscription is made afresh.
async fn change(nef: &Nef, scs_as_id: String, id: String, mut body: Value) -> Result<Response, SbiError> {
    let r = request(&body)?;
    let old = take(nef, &scs_as_id, &id)?;
    body["self"] = old.body["self"].clone();
    end_at_udm(nef, &old).await;
    start(nef, scs_as_id, id, body, r, false).await
}

/// `UpdateIndMonitoringEventSubscription` (PUT).
async fn replace(
    State(nef): State<Arc<Nef>>,
    Path((scs_as_id, id)): Path<(String, String)>,
    Json(body): Json<Value>,
) -> Result<Response, SbiError> {
    change(&nef, scs_as_id, id, body).await
}

/// `ModifyIndMonitoringEventSubscription` (PATCH, a JSON Patch).
async fn modify(
    State(nef): State<Arc<Nef>>,
    Path((scs_as_id, id)): Path<(String, String)>,
    Json(ops): Json<Vec<PatchItem>>,
) -> Result<Response, SbiError> {
    let current = nef
        .monitoring()
        .get(&id)
        .filter(|s| s.scs_as_id == scs_as_id)
        .map(|s| s.body.clone())
        .ok_or_else(|| not_found(&id))?;
    let body: Value = apply_patch(&current, &ops)?;
    change(&nef, scs_as_id, id, body).await
}

/// Reports for a subscription from the core: an `AmfEventNotification` (from
/// the AMF) or `MonitoringReport`s (from the UDM).
async fn notify(
    State(nef): State<Arc<Nef>>,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Result<StatusCode, SbiError> {
    let reports: Vec<Value> = match &body {
        Value::Array(list) => list.clone(),
        Value::Object(_) => body["reportList"].as_array().cloned().unwrap_or_default(),
        _ => return Err(SbiError::new(Cause::InvalidMsgFormat, "not a notification")),
    };
    let expired = {
        let mut subscriptions = nef.monitoring();
        let s = subscriptions.get(&id).ok_or_else(|| not_found(&id))?;
        if s.expiry.is_some_and(|e| e <= Utc::now()) {
            subscriptions.remove(&id)
        } else {
            None
        }
    };
    if let Some(s) = expired {
        tracing::info!(subscription = %id, "monitoring event subscription expired");
        end_at_udm(&nef, &s).await;
        return Ok(StatusCode::NO_CONTENT);
    }
    let (destination, notification, ended) = {
        let mut subscriptions = nef.monitoring();
        let s = subscriptions.get_mut(&id).ok_or_else(|| not_found(&id))?;
        let mut events = monitoring_event_reports(s, &reports);
        if let Some(r) = &mut s.remaining {
            events.truncate(usize::try_from(*r).unwrap_or(0));
            *r -= i64::try_from(events.len()).unwrap_or(i64::MAX);
        }
        if events.is_empty() {
            return Ok(StatusCode::NO_CONTENT);
        }
        let done = s.remaining.is_some_and(|r| r <= 0);
        let mut notification = json!({
            "subscription": s.body["self"],
            "monitoringEventReports": events,
        });
        if done {
            notification["cancelInd"] = json!(true);
        }
        let destination = s.body["notificationDestination"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        let ended = if done { subscriptions.remove(&id) } else { None };
        (destination, notification, ended)
    };
    tracing::debug!(subscription = %id, "monitoring event reported");
    if let Err(e) = nef.notify_af(&destination, &notification).await {
        tracing::warn!(subscription = %id, error = %e, "notifying the AF failed");
    }
    if let Some(s) = ended {
        tracing::info!(subscription = %id, "monitoring event subscription done");
        end_at_udm(&nef, &s).await;
    }
    Ok(StatusCode::NO_CONTENT)
}

/// TS 29.336 §8.4.58 `Loss-Of-Connectivity-Reason` for an AMF's
/// `LossOfConnectivityReason`.
fn loss_reason(reason: &str) -> i64 {
    match reason {
        "MAX_DETECTION_TIME_EXPIRED" => 7,
        "PURGED" => 8,
        _ => 6,
    }
}

/// The `MonitoringEventReport`s for the subscription in AMF event reports or
/// UDM monitoring reports.
fn monitoring_event_reports(s: &Subscription, reports: &[Value]) -> Vec<Value> {
    reports
        .iter()
        .filter_map(|r| {
            let time = r["timeStamp"]
                .as_str()
                .map(str::to_string)
                .unwrap_or_else(|| Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true));
            let mut report = json!({ "monitoringType": s.monitoring_type, "eventTime": time });
            report[s.ue.0] = json!(s.ue.1);
            let kind = r["type"].as_str().or(r["eventType"].as_str())?;
            match (s.monitoring_type.as_str(), kind) {
                ("LOCATION_REPORTING", "LOCATION_REPORT" | "LOCATION_REPORTING") => {
                    let location = if r["location"].is_object() {
                        &r["location"]
                    } else {
                        &r["report"]["location"]
                    };
                    report["locationInfo"] = location_info(location)?;
                }
                ("UE_REACHABILITY", "REACHABILITY_REPORT" | "UE_REACHABILITY_FOR_DATA") => {
                    let reachability = r["reachability"]
                        .as_str()
                        .or(r["reachabilityReport"]["reachability"].as_str())?;
                    // Only a UE that became reachable is reported.
                    if reachability != "REACHABLE" {
                        return None;
                    }
                    report["reachabilityType"] = json!("DATA");
                }
                ("LOSS_OF_CONNECTIVITY", "LOSS_OF_CONNECTIVITY") => {
                    let reason = r["lossOfConnectReason"]
                        .as_str()
                        .or(r["report"]["lossOfConnectReason"].as_str())?;
                    report["lossOfConnectReason"] = json!(loss_reason(reason));
                }
                _ => return None,
            }
            Some(report)
        })
        .collect()
}

/// A T8 `LocationInfo` for a TS 29.571 `UserLocation`.
fn location_info(location: &Value) -> Option<Value> {
    let nr = location.get("nrLocation")?;
    let plmn = &nr["tai"]["plmnId"];
    let plmn_id = format!("{}{}", plmn["mcc"].as_str()?, plmn["mnc"].as_str()?);
    let mut info = json!({
        "plmnId": plmn_id,
        "trackingAreaId": nr["tai"]["tac"],
        "userLocation": location,
    });
    if let Some(cell) = nr["ncgi"]["nrCellId"].as_str() {
        info["cellId"] = json!(cell);
    }
    Some(info)
}
