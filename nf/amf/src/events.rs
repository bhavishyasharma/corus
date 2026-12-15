//! The `Namf_EventExposure` service (TS 29.518 §5.3; TS 23.502 §4.15.4.2):
//! NFs (the UDM on behalf of the NEF, and others) subscribe to events of a
//! UE this AMF serves, and the AMF reports them to the subscription's
//! `eventNotifyUri` as they happen.
//!
//! Events of one UE (by SUPI) or of any UE:
//!
//! - `LOCATION_REPORT`: the UE's TAI and NR cell, when they change.
//! - `REACHABILITY_REPORT`: `REACHABLE` when the UE enters CM-CONNECTED,
//!   `UNREACHABLE` when it leaves it or deregisters.
//! - `CONNECTIVITY_STATE_REPORT`: CM-IDLE or CM-CONNECTED, when it changes.
//! - `REGISTRATION_STATE_REPORT`: registered or deregistered.
//! - `LOSS_OF_CONNECTIVITY`: the UE is deregistered: `DEREGISTERED`, or
//!   `MAX_DETECTION_TIME_EXPIRED` when its mobile reachable timer expired.
//! - `PRESENCE_IN_AOI_REPORT`: the UE enters or leaves an area of interest
//!   given as an LADN (`ladnInfo`), whose service area this AMF holds: the
//!   SMF's view of an LADN session (TS 23.501 §5.6.5).
//!
//! An event with `immediateFlag` (or any, for a `ONE_TIME` subscription) is
//! reported at once, in the response, where the AMF has a status for the UE.
//! `maxReports` and `expiry` end a subscription. Notifications go out in the
//! order the events happened.
//!
//! Subscriptions are kept in the AMF's memory.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, post};
use chrono::{DateTime, SecondsFormat, Utc};
use corus_sbi::{Cause, Json, SbiError};
use corus_sbi_models::AmfCreateEventSubscription;
use http::{HeaderMap, StatusCode, Uri, header};
use serde_json::{Value, json};
use tokio::sync::mpsc;

use crate::Amf;
use crate::config::LadnConfig;
use crate::ue::Location;

pub const BASE_PATH: &str = "/namf-evts/v1";

const LOCATION: &str = "LOCATION_REPORT";
const REACHABILITY: &str = "REACHABILITY_REPORT";
const CONNECTIVITY: &str = "CONNECTIVITY_STATE_REPORT";
const REGISTRATION: &str = "REGISTRATION_STATE_REPORT";
const LOSS: &str = "LOSS_OF_CONNECTIVITY";
const AOI: &str = "PRESENCE_IN_AOI_REPORT";

/// The event types this AMF reports (`amfEvents` in its NF profile).
pub(crate) const EVENTS: &[&str] = &[LOCATION, REACHABILITY, CONNECTIVITY, REGISTRATION, LOSS, AOI];
const SUPPORTED: &[&str] = &[LOCATION, REACHABILITY, CONNECTIVITY, REGISTRATION, LOSS, AOI];

/// What the AMF reports of a registered UE.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct UeStatus {
    pub connected: bool,
    pub location: Option<Location>,
    /// `msisdn-…`, for the reports.
    pub gpsi: Option<String>,
}

#[derive(Debug)]
struct Subscription {
    /// `None` for any UE.
    supi: Option<String>,
    events: Vec<String>,
    /// The LADNs whose service areas are areas of interest.
    ladns: Vec<String>,
    notify_uri: String,
    correlation_id: String,
    remaining: Option<i64>,
    expiry: Option<DateTime<Utc>>,
}

impl Subscription {
    fn expired(&self) -> bool {
        self.remaining.is_some_and(|r| r <= 0) || self.expiry.is_some_and(|e| e <= Utc::now())
    }

    /// Count `n` reports; the reports left, if there is a limit.
    fn count(&mut self, n: usize) -> Option<i64> {
        if let Some(r) = &mut self.remaining {
            *r -= i64::try_from(n).unwrap_or(i64::MAX);
        }
        self.remaining
    }
}

/// The subscriptions, the status of each registered UE, and the queue of
/// notifications.
#[derive(Debug)]
pub(crate) struct Events {
    subscriptions: Mutex<HashMap<String, Subscription>>,
    status: Mutex<HashMap<String, UeStatus>>,
    ladns: Vec<LadnConfig>,
    queue: mpsc::UnboundedSender<(String, Value)>,
    queued: Mutex<Option<mpsc::UnboundedReceiver<(String, Value)>>>,
}

impl Events {
    pub fn new(ladns: Vec<LadnConfig>) -> Self {
        let (queue, rx) = mpsc::unbounded_channel();
        Events {
            subscriptions: Mutex::default(),
            status: Mutex::default(),
            ladns,
            queue,
            queued: Mutex::new(Some(rx)),
        }
    }

    /// Send queued notifications, one after another, until the AMF goes.
    pub fn start(amf: &Arc<Amf>) {
        let Some(mut rx) = amf.events.queued.lock().unwrap_or_else(|e| e.into_inner()).take() else {
            return;
        };
        let client = amf.client.clone();
        tokio::spawn(async move {
            while let Some((uri, notification)) = rx.recv().await {
                if let Err(e) = client.post::<_, Value>(&uri, &notification).await {
                    tracing::warn!(%uri, error = %e, "event notification failed");
                }
            }
        });
    }

    /// The UE's presence in the LADN's service area where it is; `None` if
    /// the LADN is unknown or the UE's location is.
    fn presence(&self, ladn: &str, location: Option<&Location>) -> Option<&'static str> {
        let area = self.ladns.iter().find(|l| l.dnn.eq_ignore_ascii_case(ladn))?;
        location.map(|l| area.presence(Some(l.tai.1)))
    }

    /// The UE's new status, or `None` once it is deregistered: report what
    /// changed to the subscriptions that want it.
    pub fn update(&self, amf_id: &str, supi: &str, new: UeStatus) {
        self.change(amf_id, supi, Some(new), None);
    }

    /// The UE is deregistered, for `reason` (a `LossOfConnectivityReason`).
    pub fn deregistered(&self, amf_id: &str, supi: &str, reason: &'static str) {
        self.change(amf_id, supi, None, Some(reason));
    }

    fn change(&self, amf_id: &str, supi: &str, new: Option<UeStatus>, loss: Option<&'static str>) {
        let old = {
            let mut status = self.status.lock().unwrap_or_else(|e| e.into_inner());
            match &new {
                Some(s) => status.insert(supi.to_string(), s.clone()),
                None => status.remove(supi),
            }
        };
        if old == new {
            return;
        }
        let mut changed = Vec::new();
        if old.is_some() != new.is_some() {
            changed.push(REGISTRATION);
            if new.is_none() {
                changed.push(LOSS);
            }
        }
        let connected = |s: &Option<UeStatus>| s.as_ref().is_some_and(|s| s.connected);
        if connected(&old) != connected(&new) {
            changed.extend([CONNECTIVITY, REACHABILITY]);
        }
        let location = |s: &Option<UeStatus>| s.as_ref().and_then(|s| s.location.clone());
        if location(&new).is_some() && location(&old) != location(&new) {
            changed.push(LOCATION);
        }
        let shown = new.as_ref().or(old.as_ref()).cloned().unwrap_or_default();
        let registered = new.is_some();

        let mut subscriptions = self.subscriptions.lock().unwrap_or_else(|e| e.into_inner());
        for (id, s) in subscriptions.iter_mut() {
            if s.supi.as_deref().is_some_and(|x| x != supi) || s.expired() {
                continue;
            }
            let wanted: Vec<&str> = changed
                .iter()
                .copied()
                .filter(|kind| s.events.iter().any(|e| e == kind))
                .collect();
            // The areas of interest the UE entered or left.
            let moved: Vec<(String, &str)> = s
                .ladns
                .iter()
                .filter_map(|ladn| {
                    let before = self.presence(ladn, location(&old).as_ref());
                    let after = self.presence(ladn, location(&new).as_ref())?;
                    (before != Some(after)).then_some((ladn.clone(), after))
                })
                .collect();
            if wanted.is_empty() && moved.is_empty() {
                continue;
            }
            let remaining = s.count(wanted.len() + moved.len());
            let mut reports: Vec<Value> = wanted
                .iter()
                .filter_map(|kind| report(kind, supi, &shown, registered, loss, remaining))
                .collect();
            reports.extend(
                moved
                    .iter()
                    .map(|(ladn, presence)| aoi_report(supi, &shown, ladn, presence, remaining)),
            );
            tracing::debug!(subscription = %id, %supi, events = ?wanted, "reporting AMF events");
            let notification = json!({
                "notifyCorrelationId": s.correlation_id,
                "amfId": amf_id,
                "reportList": reports,
            });
            let _ = self.queue.send((s.notify_uri.clone(), notification));
        }
        subscriptions.retain(|_, s| !s.expired());
    }
}

/// A `PRESENCE_IN_AOI_REPORT`: the UE's presence in an LADN's service area.
fn aoi_report(supi: &str, status: &UeStatus, ladn: &str, presence: &str, remaining: Option<i64>) -> Value {
    let mut report = report(AOI, supi, status, true, None, remaining).unwrap_or_default();
    report["areaList"] = json!([{ "ladnInfo": { "ladn": ladn, "presence": presence } }]);
    report
}

/// The `AmfEventReport` of one event type for a UE's status.
fn report(
    kind: &str,
    supi: &str,
    status: &UeStatus,
    registered: bool,
    loss: Option<&str>,
    remaining: Option<i64>,
) -> Option<Value> {
    let access = "3GPP_ACCESS";
    let mut state = json!({ "active": remaining.is_none_or(|r| r > 0) });
    if let Some(r) = remaining {
        state["remainReports"] = json!(r.max(0));
    }
    let mut report = json!({
        "type": kind,
        "state": state,
        "timeStamp": Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
        "supi": supi,
    });
    if let Some(gpsi) = &status.gpsi {
        report["gpsi"] = json!(gpsi);
    }
    match kind {
        LOCATION => report["location"] = user_location(status.location.as_ref()?),
        REACHABILITY => {
            report["reachability"] = json!(if registered && status.connected {
                "REACHABLE"
            } else {
                "UNREACHABLE"
            });
        }
        CONNECTIVITY => {
            let cm = if registered && status.connected {
                "CONNECTED"
            } else {
                "IDLE"
            };
            report["cmInfoList"] = json!([{ "cmState": cm, "accessType": access }]);
        }
        // Only a deregistered UE has lost connectivity.
        LOSS if !registered => report["lossOfConnectReason"] = json!(loss.unwrap_or("DEREGISTERED")),
        AOI => {}
        REGISTRATION => {
            let rm = if registered { "REGISTERED" } else { "DEREGISTERED" };
            report["rmInfoList"] = json!([{ "rmState": rm, "accessType": access }]);
        }
        _ => return None,
    }
    Some(report)
}

/// A TS 29.571 `UserLocation` with an `NrLocation`.
pub(crate) fn user_location(l: &Location) -> Value {
    let plmn = |p: &corus_nas::types::PlmnId| json!({ "mcc": p.mcc, "mnc": p.mnc });
    json!({
        "nrLocation": {
            "tai": { "plmnId": plmn(&l.tai.0), "tac": format!("{:06x}", l.tai.1) },
            "ncgi": { "plmnId": plmn(&l.ncgi.0), "nrCellId": format!("{:09x}", l.ncgi.1) },
        }
    })
}

pub fn router(amf: Arc<Amf>) -> Router {
    Router::new()
        .route(&format!("{BASE_PATH}/subscriptions"), post(subscribe))
        .route(
            &format!("{BASE_PATH}/subscriptions/{{subscriptionId}}"),
            delete(unsubscribe),
        )
        .with_state(amf)
}

/// `CreateSubscription` (§5.3.2.2.2): 201 `AmfCreatedEventSubscription`,
/// with the immediate reports.
async fn subscribe(
    State(amf): State<Arc<Amf>>,
    headers: HeaderMap,
    uri: Uri,
    Json(body): Json<Value>,
) -> Result<Response, SbiError> {
    serde_json::from_value::<AmfCreateEventSubscription>(body.clone()).map_err(|e| {
        let cause = if e.to_string().starts_with("missing field") {
            Cause::MandatoryIeMissing
        } else {
            Cause::MandatoryIeIncorrect
        };
        SbiError::new(cause, format!("AmfCreateEventSubscription: {e}"))
    })?;
    let request = &body["subscription"];
    let supi = request["supi"].as_str().map(str::to_string);
    if supi.is_none() && request["anyUE"] != true {
        return Err(SbiError::new(Cause::MandatoryIeMissing, "neither supi nor anyUE")
            .with_invalid_param("/subscription/supi", "missing"));
    }
    let events = request["eventList"].as_array().cloned().unwrap_or_default();
    let mut ladns = Vec::new();
    for (i, event) in events.iter().enumerate() {
        let kind = event["type"].as_str().unwrap_or_default();
        if !SUPPORTED.contains(&kind) {
            return Err(SbiError::new(
                Cause::MandatoryIeIncorrect,
                format!("event type {kind} is not supported"),
            )
            .with_invalid_param(format!("/subscription/eventList/{i}/type"), "not supported"));
        }
        // Areas of interest: LADNs this AMF knows.
        if kind == AOI {
            let areas = event["areaList"].as_array().cloned().unwrap_or_default();
            let named: Vec<String> = areas
                .iter()
                .filter_map(|a| a["ladnInfo"]["ladn"].as_str().map(str::to_string))
                .collect();
            let known = |l: &String| amf.events.ladns.iter().any(|c| c.dnn.eq_ignore_ascii_case(l));
            if named.is_empty() || named.len() != areas.len() || !named.iter().all(known) {
                return Err(SbiError::new(
                    Cause::MandatoryIeIncorrect,
                    "areas of interest other than this AMF's LADNs are not supported",
                )
                .with_invalid_param(format!("/subscription/eventList/{i}/areaList"), "not supported"));
            }
            ladns.extend(named);
        }
    }
    let options = &request["options"];
    let one_time = options["trigger"] == "ONE_TIME";
    let mut subscription = Subscription {
        supi: supi.clone(),
        events: events
            .iter()
            .filter_map(|e| e["type"].as_str().map(str::to_string))
            .collect(),
        ladns,
        notify_uri: request["eventNotifyUri"].as_str().unwrap_or_default().to_string(),
        correlation_id: request["notifyCorrelationId"].as_str().unwrap_or_default().to_string(),
        remaining: options["maxReports"].as_i64().or(one_time.then_some(1)),
        expiry: options["expiry"]
            .as_str()
            .and_then(|e| DateTime::parse_from_rfc3339(e).ok())
            .map(|e| e.with_timezone(&Utc)),
    };

    // Immediate reports, for the UE's current status.
    let status = supi.as_deref().and_then(|s| {
        amf.events
            .status
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(s)
            .cloned()
    });
    let mut reports = Vec::new();
    if let (Some(supi), Some(status)) = (&supi, &status) {
        let immediate: Vec<&str> = events
            .iter()
            .filter(|e| one_time || e["immediateFlag"] == true)
            .filter_map(|e| e["type"].as_str())
            .collect();
        let areas: Vec<(String, &str)> = if immediate.contains(&AOI) {
            subscription
                .ladns
                .iter()
                .filter_map(|l| Some((l.clone(), amf.events.presence(l, status.location.as_ref())?)))
                .collect()
        } else {
            Vec::new()
        };
        let immediate: Vec<&str> = immediate.into_iter().filter(|k| *k != AOI).collect();
        if !immediate.is_empty() || !areas.is_empty() {
            let remaining = subscription.count(immediate.len() + areas.len());
            reports = immediate
                .iter()
                .filter_map(|kind| report(kind, supi, status, true, None, remaining))
                .collect();
            reports.extend(
                areas
                    .iter()
                    .map(|(ladn, presence)| aoi_report(supi, status, ladn, presence, remaining)),
            );
        }
    }

    let id = uuid::Uuid::new_v4().to_string();
    tracing::info!(subscription = %id, supi = ?subscription.supi, events = ?subscription.events, immediate = reports.len(), "AMF event subscription created");
    if !subscription.expired() {
        amf.events
            .subscriptions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id.clone(), subscription);
    }
    let authority = uri
        .authority()
        .map(ToString::to_string)
        .or_else(|| headers.get(header::HOST)?.to_str().ok().map(str::to_string))
        .unwrap_or_default();
    let location = format!(
        "{}://{authority}{BASE_PATH}/subscriptions/{id}",
        corus_sbi::tls::scheme()
    );
    let mut created = json!({ "subscription": request, "subscriptionId": location });
    if !reports.is_empty() {
        created["reportList"] = Value::Array(reports);
    }
    Ok((StatusCode::CREATED, [(header::LOCATION, location)], Json(created)).into_response())
}

/// `DeleteSubscription` (§5.3.2.3.2).
async fn unsubscribe(State(amf): State<Arc<Amf>>, Path(id): Path<String>) -> Result<StatusCode, SbiError> {
    match amf
        .events
        .subscriptions
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&id)
    {
        Some(_) => {
            tracing::info!(subscription = %id, "AMF event subscription deleted");
            Ok(StatusCode::NO_CONTENT)
        }
        None => Err(SbiError::new(
            Cause::Other(StatusCode::NOT_FOUND, "SUBSCRIPTION_NOT_FOUND".into()),
            format!("no subscription {id}"),
        )),
    }
}
