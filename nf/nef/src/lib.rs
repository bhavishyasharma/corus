//! Network Exposure Function (TS 23.501 §6.2.5, TS 23.502 §4.15).
//!
//! Implemented so far: monitoring events for AFs (TS 23.502 §4.15.3.2.3)
//! through the T8 `MonitoringEvent` API (TS 29.122 §5.3,
//! `/3gpp-monitoring-event/v1/{scsAsId}/subscriptions`), for one UE named
//! by its MSISDN or external ID:
//!
//! - `LOCATION_REPORTING`: the UE's cell and tracking area, at once and
//!   then when it moves.
//! - `UE_REACHABILITY` (`reachabilityType` `DATA`): when the UE becomes
//!   reachable (enters CM-CONNECTED), and at once if it is.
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
//! QoS for an AF's flows with a UE: the T8 `AsSessionWithQoS` API
//! ([`as_session`]), through the PCF of the UE's PDU session.
//!
//! Subscriptions are kept in memory. Not yet: other monitoring types, groups
//! of UEs, updates (PUT, PATCH), the other T8 and Nnef APIs, and CAPIF
//! (AFs are not authenticated).

pub mod as_session;
pub mod config;

use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex};

use anyhow::Context;
use axum::Router;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use chrono::{DateTime, SecondsFormat, Utc};
use corus_sbi::client::{ClientError, SbiClient};
use corus_sbi::nrf::{NrfClient, Registration, advertised_addr, nf_profile};
use corus_sbi::{Cause, Json, SbiError};
use corus_sbi_models::MonitoringEventSubscription;
use http::{StatusCode, header};
use serde_json::{Value, json};
use tokio::net::TcpListener;

pub use config::Config;

pub const BASE_PATH: &str = "/3gpp-monitoring-event/v1";
const CALLBACK_PATH: &str = "/nnef-callback/v1/ee";

/// A monitoring event subscription of an AF.
#[derive(Debug, Clone)]
struct Subscription {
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

/// The NEF's state.
#[derive(Debug)]
pub struct Nef {
    pub config: Config,
    client: SbiClient,
    /// For notifications to AFs: T8 is not an SBI interface, so these go
    /// directly, over HTTP/1.1 or whatever the AF negotiates, not through
    /// the SCP with HTTP/2 prior knowledge.
    af_client: reqwest::Client,
    nrf: Option<NrfClient>,
    /// This NEF's apiRoot, for its callback and self links.
    api_root: String,
    subscriptions: Mutex<HashMap<String, Subscription>>,
    as_sessions: Mutex<HashMap<String, as_session::Session>>,
}

impl Nef {
    /// The number of monitoring event subscriptions.
    pub fn subscription_count(&self) -> usize {
        self.lock().len()
    }

    /// The number of AS session with QoS subscriptions.
    pub fn as_session_count(&self) -> usize {
        self.as_sessions().len()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Subscription>> {
        self.subscriptions.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn as_sessions(&self) -> std::sync::MutexGuard<'_, HashMap<String, as_session::Session>> {
        self.as_sessions.lock().unwrap_or_else(|e| e.into_inner())
    }

    async fn udm_api_root(&self) -> Result<String, SbiError> {
        if let Some(root) = &self.config.udm.api_root {
            return Ok(root.trim_end_matches('/').to_string());
        }
        let nrf = self
            .nrf
            .as_ref()
            .ok_or_else(|| SbiError::new(Cause::SystemFailure, "no UDM configured and no NRF"))?;
        nrf.discover_api_root("UDM", "NEF", "nudm-ee")
            .await
            .map_err(|e| {
                tracing::warn!(error = %e, "UDM discovery failed");
                SbiError::new(Cause::SystemFailure, "UDM discovery failed")
            })?
            .ok_or_else(|| SbiError::new(Cause::SystemFailure, "no UDM found through the NRF"))
    }
}

pub fn router(nef: Arc<Nef>) -> Router {
    Router::new()
        .route(
            &format!("{BASE_PATH}/{{scsAsId}}/subscriptions"),
            get(list).post(create),
        )
        .route(
            &format!("{BASE_PATH}/{{scsAsId}}/subscriptions/{{subscriptionId}}"),
            get(read).delete(remove),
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

/// `FetchAllMonitoringEventSubscriptions`.
async fn list(State(nef): State<Arc<Nef>>, Path(scs_as_id): Path<String>) -> Json<Value> {
    let list: Vec<Value> = nef
        .lock()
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
    nef.lock()
        .get(&id)
        .filter(|s| s.scs_as_id == scs_as_id)
        .map(|s| Json(s.body.clone()))
        .ok_or_else(|| not_found(&id))
}

/// `DeleteIndMonitoringEventSubscription`: also at the UDM.
async fn remove(
    State(nef): State<Arc<Nef>>,
    Path((scs_as_id, id)): Path<(String, String)>,
) -> Result<StatusCode, SbiError> {
    let subscription = {
        let mut subscriptions = nef.lock();
        if !subscriptions.get(&id).is_some_and(|s| s.scs_as_id == scs_as_id) {
            return Err(not_found(&id));
        }
        subscriptions.remove(&id)
    };
    if let Some(s) = subscription {
        end_at_udm(&nef, &s).await;
    }
    tracing::info!(subscription = %id, %scs_as_id, "monitoring event subscription deleted");
    Ok(StatusCode::NO_CONTENT)
}

async fn end_at_udm(nef: &Nef, s: &Subscription) {
    if let Some(uri) = &s.udm
        && let Err(e) = nef.client.delete::<Value>(uri).await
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

    let id = uuid::Uuid::new_v4().to_string();
    let self_link = format!("{}{BASE_PATH}/{scs_as_id}/subscriptions/{id}", nef.api_root);
    body["self"] = json!(self_link);

    // Subscribe at the UDM. The NEF counts the reports, so the UDM's
    // subscription is continuous, to the expiry.
    let mut config = json!({ "eventType": event_type, "immediateFlag": true });
    if event_type == "LOCATION_REPORTING" {
        config["locationReportingConfiguration"] = json!({ "currentLocation": true });
    }
    let mut ee = json!({
        "callbackReference": format!("{}{CALLBACK_PATH}/{id}", nef.api_root),
        "monitoringConfigurations": { "1": config },
        "notifyCorrelationId": id,
    });
    if let Some(e) = body["monitorExpireTime"].as_str() {
        ee["reportingOptions"] = json!({ "expiry": e });
    }
    let root = nef.udm_api_root().await?;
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

    let mut subscription = Subscription {
        scs_as_id: scs_as_id.clone(),
        body: body.clone(),
        monitoring_type: monitoring_type.clone(),
        ue,
        udm,
        remaining,
        expiry,
    };
    let reports = monitoring_event_reports(&subscription, &immediate);
    tracing::info!(subscription = %id, %scs_as_id, %monitoring_type, immediate = reports.len(), "monitoring event subscription created");

    // A one-time request answered at once: 200 with the report.
    if remaining == Some(1)
        && let Some(report) = reports.first()
    {
        end_at_udm(&nef, &subscription).await;
        return Ok((StatusCode::OK, Json(report.clone())).into_response());
    }
    if !reports.is_empty() {
        if let Some(r) = &mut subscription.remaining {
            *r -= i64::try_from(reports.len()).unwrap_or(i64::MAX);
        }
        let mut with_reports = body.clone();
        with_reports["monitoringEventReports"] = json!(reports);
        nef.lock().insert(id, subscription);
        return Ok((StatusCode::CREATED, [(header::LOCATION, self_link)], Json(with_reports)).into_response());
    }
    nef.lock().insert(id, subscription);
    Ok((StatusCode::CREATED, [(header::LOCATION, self_link)], Json(body)).into_response())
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
        let mut subscriptions = nef.lock();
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
        let mut subscriptions = nef.lock();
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
    let sent = nef
        .af_client
        .post(&destination)
        .json(&notification)
        .send()
        .await
        .and_then(reqwest::Response::error_for_status);
    if let Err(e) = sent {
        tracing::warn!(subscription = %id, error = %e, "notifying the AF failed");
    }
    if let Some(s) = ended {
        tracing::info!(subscription = %id, "monitoring event subscription done");
        end_at_udm(&nef, &s).await;
    }
    Ok(StatusCode::NO_CONTENT)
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

/// Bind the configured address and serve until `shutdown` completes.
pub async fn run<F>(config: Config, shutdown: F) -> anyhow::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let listener = TcpListener::bind(config.sbi.bind)
        .await
        .with_context(|| format!("binding {}", config.sbi.bind))?;
    serve(listener, config, shutdown).await
}

/// Serve on an already bound listener until `shutdown` completes,
/// registering with the NRF (if configured) meanwhile.
pub async fn serve<F>(listener: TcpListener, config: Config, shutdown: F) -> anyhow::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    serve_with(listener, config, shutdown, |_| {}).await
}

/// [`serve`], handing the NEF's state to `started` first.
pub async fn serve_with<F>(
    listener: TcpListener,
    config: Config,
    shutdown: F,
    started: impl FnOnce(Arc<Nef>),
) -> anyhow::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let local = listener.local_addr()?;
    let client = SbiClient::for_nf(config.nrf.as_ref())?;
    let nrf = config.nrf.as_ref().map(|n| NrfClient::new(client.clone(), &n.api_root));
    let registration = config.nrf.as_ref().zip(nrf.clone()).map(|(nrf_config, nrf)| {
        let id = nrf_config.nf_instance_id.unwrap_or_else(uuid::Uuid::new_v4);
        Registration::start(nrf, nf_profile(id, "NEF", advertised_addr(nrf_config, local), &[]))
    });
    let api_root = format!(
        "http://{}",
        config.nrf.as_ref().map_or(local, |n| advertised_addr(n, local))
    );
    let nef = Arc::new(Nef {
        config,
        client,
        af_client: reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(10))
            .build()?,
        nrf,
        api_root,
        subscriptions: Mutex::default(),
        as_sessions: Mutex::default(),
    });
    started(nef.clone());
    tracing::info!(addr = %local, "NEF serving T8 and SBI");
    let routes = router(nef.clone()).merge(as_session::router(nef));
    let result = corus_sbi::server::serve(listener, routes, shutdown).await;
    if let Some(registration) = registration {
        registration.stop().await;
    }
    result.context("serving")
}
