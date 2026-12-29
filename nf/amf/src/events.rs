//! The `Namf_EventExposure` service (TS 29.518 §5.3; TS 23.502 §4.15.4.2):
//! NFs (the UDM on behalf of the NEF, and others) subscribe to events of a
//! UE this AMF serves, and the AMF reports them to the subscription's
//! `eventNotifyUri` as they happen.
//!
//! Events of one UE (by SUPI), of a group of UEs (by its internal group ID,
//! which the members' subscription data has; without those excluded, and
//! with those included), or of any UE:
//!
//! - `LOCATION_REPORT`: the UE's TAI and NR cell, when they change.
//! - `REACHABILITY_REPORT`: `REACHABLE` when the UE enters CM-CONNECTED,
//!   `UNREACHABLE` when it leaves it or deregisters.
//! - `CONNECTIVITY_STATE_REPORT`: CM-IDLE or CM-CONNECTED, when it changes.
//! - `REGISTRATION_STATE_REPORT`: registered or deregistered.
//! - `5GS_USER_STATE_REPORT`: whether the UE is registered; one that is can
//!   be paged (there is no MICO mode here).
//! - `LOSS_OF_CONNECTIVITY`: the UE is deregistered: `DEREGISTERED`, or
//!   `MAX_DETECTION_TIME_EXPIRED` when its mobile reachable timer expired.
//! - `PRESENCE_IN_AOI_REPORT`: the UE enters or leaves an area of interest:
//!   an LADN (`ladnInfo`), whose service area this AMF holds, the SMF's
//!   view of an LADN session (TS 23.501 §5.6.5); or tracking areas and NR
//!   cells (`presenceInfo` with `trackingAreaList` and `ncgiList`).
//!
//! While a UE has a subscription for its location or areas of interest,
//! the AMF has the gNB report each change of its serving cell (Location
//! Reporting Control, TS 38.413 §8.12; TS 23.502 §4.10), so that both
//! follow the UE in CM-CONNECTED, not only at handovers.
//!
//! An event with `immediateFlag` (or any, for a `ONE_TIME` subscription) is
//! reported at once, in the response, where the AMF has a status for the UE.
//! A report has the `refId` of the event it answers, if that has one.
//! Reachability with the filter `UE_REACHABLE_DL_TRAFFIC` is reported only
//! when the UE is reachable. `maxReports` and `expiry` end a subscription;
//! of a group or any UE, `maxReports` is of each UE, and nothing is reported
//! at once. Notifications go out in the order the events happened.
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
const USER_STATE: &str = "5GS_USER_STATE_REPORT";
const LOSS: &str = "LOSS_OF_CONNECTIVITY";
const AOI: &str = "PRESENCE_IN_AOI_REPORT";

/// The event types this AMF reports (`amfEvents` in its NF profile).
pub(crate) const EVENTS: &[&str] = &[
    LOCATION,
    REACHABILITY,
    CONNECTIVITY,
    REGISTRATION,
    USER_STATE,
    LOSS,
    AOI,
];

/// What the AMF reports of a registered UE.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct UeStatus {
    pub connected: bool,
    pub location: Option<Location>,
    pub identities: Identities,
}

/// What a UE is known by, other than its SUPI.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Identities {
    /// `msisdn-…`, for the reports.
    pub gpsi: Option<String>,
    /// The internal group IDs of the groups it is in.
    pub groups: Vec<String>,
}

/// The UEs a subscription is for.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Of {
    Ue(String),
    /// The members of a group, but for `without`, and `with`: SUPIs and
    /// GPSIs.
    Group {
        id: String,
        without: Vec<String>,
        with: Vec<String>,
    },
    Any,
}

impl Of {
    /// From an `AmfEventSubscription`; `None` if it names no UEs.
    fn from_json(v: &Value) -> Option<Of> {
        if let Some(supi) = v["supi"].as_str() {
            return Some(Of::Ue(supi.into()));
        }
        if let Some(id) = v["groupId"].as_str() {
            let ids = |lists: [&str; 2]| {
                let lists = lists.iter().filter_map(|l| v[*l].as_array()).flatten();
                lists.filter_map(|i| i.as_str().map(str::to_string)).collect()
            };
            return Some(Of::Group {
                id: id.into(),
                without: ids(["excludeSupiList", "excludeGpsiList"]),
                with: ids(["includeSupiList", "includeGpsiList"]),
            });
        }
        (v["anyUE"] == true).then_some(Of::Any)
    }

    fn includes(&self, supi: &str, identities: &Identities) -> bool {
        match self {
            Of::Ue(of) => of == supi,
            Of::Group { id, without, with } => {
                let listed = |list: &[String]| {
                    list.iter()
                        .any(|i| i == supi || Some(i.as_str()) == identities.gpsi.as_deref())
                };
                !listed(without) && (listed(with) || identities.groups.iter().any(|g| g.eq_ignore_ascii_case(id)))
            }
            Of::Any => true,
        }
    }
}

/// An event subscribed to (`AmfEvent`).
#[derive(Debug, Clone)]
struct Event {
    kind: String,
    /// The subscriber's reference, for the reports.
    ref_id: Option<Value>,
    /// Only that the UE is reachable is of interest
    /// (`UE_REACHABLE_DL_TRAFFIC`), not that it no longer is.
    reachable_only: bool,
}

impl Event {
    fn from_json(v: &Value) -> Option<Event> {
        Some(Event {
            kind: v["type"].as_str()?.to_string(),
            ref_id: v.get("refId").filter(|r| !r.is_null()).cloned(),
            reachable_only: v["reachabilityFilter"] == "UE_REACHABLE_DL_TRAFFIC",
        })
    }

    /// The report of this event for a UE's status, if there is anything to
    /// report.
    fn report(
        &self,
        supi: &str,
        status: &UeStatus,
        registered: bool,
        loss: Option<&str>,
        remaining: Option<i64>,
    ) -> Option<Value> {
        if self.kind == REACHABILITY && self.reachable_only && !(registered && status.connected) {
            return None;
        }
        let mut report = report(&self.kind, supi, status, registered, loss, remaining)?;
        if let Some(id) = &self.ref_id {
            report["refId"] = id.clone();
        }
        Some(report)
    }
}

#[derive(Debug)]
struct Subscription {
    of: Of,
    events: Vec<Event>,
    /// The areas of interest.
    areas: Vec<Area>,
    notify_uri: String,
    correlation_id: String,
    /// The most reports there may be, of each UE.
    max: Option<i64>,
    /// The reports so far, by SUPI, if there is a limit.
    reported: HashMap<String, i64>,
    expiry: Option<DateTime<Utc>>,
}

/// An area of interest (`AmfEventArea`, TS 29.518 §6.2.6.2.16).
#[derive(Debug, Clone)]
enum Area {
    /// An LADN of this AMF, by DNN.
    Ladn(String),
    /// Tracking areas and NR cells: the `PresenceInfo` as given, and its
    /// TAIs and NCGIs (PLMN, TAC or NR cell identity).
    Presence {
        info: Value,
        tais: Vec<(String, String, u32)>,
        cells: Vec<(String, String, u64)>,
    },
}

impl Area {
    /// From an `AmfEventArea`; `None` if it is neither an LADN this AMF
    /// knows nor tracking areas or NR cells.
    fn from_json(v: &Value, ladns: &[LadnConfig]) -> Option<Area> {
        if let Some(ladn) = v["ladnInfo"]["ladn"].as_str() {
            return ladns
                .iter()
                .any(|c| c.dnn.eq_ignore_ascii_case(ladn))
                .then(|| Area::Ladn(ladn.to_string()));
        }
        let info = v.get("presenceInfo")?;
        let plmn = |p: &Value| Some((p["mcc"].as_str()?.to_string(), p["mnc"].as_str()?.to_string()));
        let list = |name: &str| info[name].as_array().cloned().unwrap_or_default();
        let tais = list("trackingAreaList")
            .iter()
            .map(|t| {
                let (mcc, mnc) = plmn(&t["plmnId"])?;
                Some((mcc, mnc, u32::from_str_radix(t["tac"].as_str()?, 16).ok()?))
            })
            .collect::<Option<Vec<_>>>()?;
        let cells = list("ncgiList")
            .iter()
            .map(|c| {
                let (mcc, mnc) = plmn(&c["plmnId"])?;
                Some((mcc, mnc, u64::from_str_radix(c["nrCellId"].as_str()?, 16).ok()?))
            })
            .collect::<Option<Vec<_>>>()?;
        if tais.is_empty() && cells.is_empty() {
            return None;
        }
        let mut info = info.clone();
        if let Some(o) = info.as_object_mut() {
            o.remove("presenceState");
        }
        Some(Area::Presence { info, tais, cells })
    }

    /// The UE's presence in the area where it is; `None` where that is
    /// not known.
    fn presence(&self, ladns: &[LadnConfig], location: Option<&Location>) -> Option<&'static str> {
        match self {
            Area::Ladn(ladn) => {
                let area = ladns.iter().find(|l| l.dnn.eq_ignore_ascii_case(ladn))?;
                location.map(|l| area.presence(Some(l.tai.1)))
            }
            Area::Presence { tais, cells, .. } => {
                let l = location?;
                let same = |mcc: &str, mnc: &str, p: &corus_nas::types::PlmnId| p.mcc == mcc && p.mnc == mnc;
                let in_tai = tais
                    .iter()
                    .any(|(mcc, mnc, tac)| same(mcc, mnc, &l.tai.0) && *tac == l.tai.1);
                let in_cell = cells
                    .iter()
                    .any(|(mcc, mnc, cell)| same(mcc, mnc, &l.ncgi.0) && *cell == l.ncgi.1);
                Some(if in_tai || in_cell { "IN_AREA" } else { "OUT_OF_AREA" })
            }
        }
    }

    /// The area in a report, with the UE's presence in it.
    fn reported(&self, presence: &str) -> Value {
        match self {
            Area::Ladn(ladn) => json!({ "ladnInfo": { "ladn": ladn, "presence": presence } }),
            Area::Presence { info, .. } => {
                let mut info = info.clone();
                info["presenceState"] = json!(presence);
                json!({ "presenceInfo": info })
            }
        }
    }
}

impl Subscription {
    fn expired(&self) -> bool {
        let done = matches!(&self.of, Of::Ue(supi) if self.done_with(supi));
        done || self.expiry.is_some_and(|e| e <= Utc::now())
    }

    /// The reports left of a UE, if there is a limit.
    fn remaining(&self, supi: &str) -> Option<i64> {
        Some(self.max? - self.reported.get(supi).copied().unwrap_or(0))
    }

    /// The UE has had its last report.
    fn done_with(&self, supi: &str) -> bool {
        self.remaining(supi).is_some_and(|r| r <= 0)
    }

    /// Count `n` reports of a UE; the reports left, if there is a limit.
    fn count(&mut self, supi: &str, n: usize) -> Option<i64> {
        self.max?;
        *self.reported.entry(supi.to_string()).or_default() += i64::try_from(n).unwrap_or(i64::MAX);
        self.remaining(supi)
    }

    /// Whether it follows where UEs are.
    fn follows_location(&self) -> bool {
        self.events.iter().any(|e| e.kind == LOCATION || e.kind == AOI)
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

    /// The UE's presence in an area of interest where it is.
    fn presence(&self, area: &Area, location: Option<&Location>) -> Option<&'static str> {
        area.presence(&self.ladns, location)
    }

    /// Whether a subscription follows the UE's location or its presence in
    /// areas of interest: the gNB is then to report each change of its
    /// serving cell.
    pub fn wants_location(&self, supi: &str, identities: &Identities) -> bool {
        self.subscriptions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .any(|s| !s.expired() && s.of.includes(supi, identities) && !s.done_with(supi) && s.follows_location())
    }

    /// The registered UEs that a subscription is for.
    fn ues(&self, of: &Of) -> Vec<String> {
        if let Of::Ue(supi) = of {
            return vec![supi.clone()];
        }
        let status = self.status.lock().unwrap_or_else(|e| e.into_inner());
        status
            .iter()
            .filter(|(supi, status)| of.includes(supi, &status.identities))
            .map(|(supi, _)| supi.clone())
            .collect()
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

    /// Another AMF serves the UE now, still registered: nothing is reported.
    pub fn moved(&self, supi: &str) {
        self.status.lock().unwrap_or_else(|e| e.into_inner()).remove(supi);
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
            changed.extend([REGISTRATION, USER_STATE]);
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
            if !s.of.includes(supi, &shown.identities) || s.done_with(supi) || s.expired() {
                continue;
            }
            let wanted: Vec<Event> = s
                .events
                .iter()
                .filter(|e| changed.contains(&e.kind.as_str()))
                .filter(|e| e.report(supi, &shown, registered, loss, None).is_some())
                .cloned()
                .collect();
            // The areas of interest the UE entered or left.
            let moved: Vec<(Area, &str)> = s
                .areas
                .iter()
                .filter_map(|area| {
                    let before = self.presence(area, location(&old).as_ref());
                    let after = self.presence(area, location(&new).as_ref())?;
                    (before != Some(after)).then_some((area.clone(), after))
                })
                .collect();
            if wanted.is_empty() && moved.is_empty() {
                continue;
            }
            let remaining = s.count(supi, wanted.len() + moved.len());
            let mut reports: Vec<Value> = wanted
                .iter()
                .filter_map(|event| event.report(supi, &shown, registered, loss, remaining))
                .collect();
            reports.extend(
                moved
                    .iter()
                    .map(|(area, presence)| aoi_report(&s.events, supi, &shown, area, presence, remaining)),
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

/// A `PRESENCE_IN_AOI_REPORT`: the UE's presence in an area of interest.
fn aoi_report(
    events: &[Event],
    supi: &str,
    status: &UeStatus,
    area: &Area,
    presence: &str,
    remaining: Option<i64>,
) -> Value {
    let mut report = events
        .iter()
        .find(|e| e.kind == AOI)
        .and_then(|e| e.report(supi, status, true, None, remaining))
        .unwrap_or_default();
    report["areaList"] = json!([area.reported(presence)]);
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
    if let Some(gpsi) = &status.identities.gpsi {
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
        USER_STATE => {
            let state = if registered {
                "CONNECTED_REACHABLE_FOR_PAGING"
            } else {
                "DEREGISTERED"
            };
            report["5gsUserStateList"] = json!([{ "5gsUserState": state, "accessType": access }]);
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
    let Some(of) = Of::from_json(request) else {
        return Err(
            SbiError::new(Cause::MandatoryIeMissing, "neither supi, groupId nor anyUE")
                .with_invalid_param("/subscription/supi", "missing"),
        );
    };
    let supi = match &of {
        Of::Ue(supi) => Some(supi.clone()),
        _ => None,
    };
    let events = request["eventList"].as_array().cloned().unwrap_or_default();
    let mut areas = Vec::new();
    for (i, event) in events.iter().enumerate() {
        let kind = event["type"].as_str().unwrap_or_default();
        if !EVENTS.contains(&kind) {
            return Err(SbiError::new(
                Cause::MandatoryIeIncorrect,
                format!("event type {kind} is not supported"),
            )
            .with_invalid_param(format!("/subscription/eventList/{i}/type"), "not supported"));
        }
        // Areas of interest: LADNs this AMF knows, tracking areas and NR
        // cells.
        if kind == AOI {
            let given = event["areaList"].as_array().cloned().unwrap_or_default();
            let parsed: Option<Vec<Area>> = given.iter().map(|a| Area::from_json(a, &amf.events.ladns)).collect();
            match parsed {
                Some(parsed) if !parsed.is_empty() => areas.extend(parsed),
                _ => {
                    return Err(SbiError::new(
                        Cause::MandatoryIeIncorrect,
                        "areas of interest are this AMF's LADNs, or tracking areas and NR cells",
                    )
                    .with_invalid_param(format!("/subscription/eventList/{i}/areaList"), "not supported"));
                }
            }
        }
    }
    let options = &request["options"];
    let one_time = options["trigger"] == "ONE_TIME";
    let mut subscription = Subscription {
        of: of.clone(),
        events: events.iter().filter_map(Event::from_json).collect(),
        areas,
        notify_uri: request["eventNotifyUri"].as_str().unwrap_or_default().to_string(),
        correlation_id: request["notifyCorrelationId"].as_str().unwrap_or_default().to_string(),
        max: options["maxReports"].as_i64().or(one_time.then_some(1)),
        reported: HashMap::new(),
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
        let immediate: Vec<Event> = events
            .iter()
            .filter(|e| one_time || e["immediateFlag"] == true)
            .filter_map(Event::from_json)
            .collect();
        let areas: Vec<(Area, &str)> = if immediate.iter().any(|e| e.kind == AOI) {
            subscription
                .areas
                .iter()
                .filter_map(|a| Some((a.clone(), amf.events.presence(a, status.location.as_ref())?)))
                .collect()
        } else {
            Vec::new()
        };
        // Of the others, those with a status to report: no loss of
        // connectivity while the UE is registered, which does not count.
        let immediate: Vec<Event> = immediate
            .into_iter()
            .filter(|e| e.kind != AOI && e.report(supi, status, true, None, None).is_some())
            .collect();
        if !immediate.is_empty() || !areas.is_empty() {
            let remaining = subscription.count(supi, immediate.len() + areas.len());
            reports = immediate
                .iter()
                .filter_map(|event| event.report(supi, status, true, None, remaining))
                .collect();
            reports.extend(
                areas
                    .iter()
                    .map(|(area, presence)| aoi_report(&subscription.events, supi, status, area, presence, remaining)),
            );
        }
    }

    let id = uuid::Uuid::new_v4().to_string();
    tracing::info!(subscription = %id, of = ?subscription.of, events = ?subscription.events, immediate = reports.len(), "AMF event subscription created");
    let follows = subscription.follows_location();
    if !subscription.expired() {
        amf.events
            .subscriptions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id.clone(), subscription);
    }
    // The UEs' tasks have the gNBs report their cell changes now.
    if follows {
        for supi in amf.events.ues(&of) {
            amf.location_wanted(&supi);
        }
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
    let removed = amf
        .events
        .subscriptions
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&id);
    match removed {
        Some(s) => {
            tracing::info!(subscription = %id, "AMF event subscription deleted");
            if s.follows_location() {
                for supi in amf.events.ues(&s.of) {
                    amf.location_wanted(&supi);
                }
            }
            Ok(StatusCode::NO_CONTENT)
        }
        None => Err(SbiError::new(
            Cause::Other(StatusCode::NOT_FOUND, "SUBSCRIPTION_NOT_FOUND".into()),
            format!("no subscription {id}"),
        )),
    }
}
