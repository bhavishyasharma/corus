//! Nscp_EventExposure (TS 29.570): the SCP's signalling statistics for
//! analytics (TS 23.502 §5.2.29; TS 23.288 table 6.22.2-8), to NWDAFs and
//! DCCFs (§5.2.1.1).
//!
//! - **Subscriptions** (`POST {apiRoot}/nscp-ee/v1/subscriptions`, `PATCH`
//!   and `DELETE` of one): to the one event,
//!   `SERVICE_SIGNALLING_CHARACTERISTICS`, with filters (`filterConfigs`:
//!   NF type, NF instances, service names and service instances; reporting
//!   thresholds). The expiry is the consumer's, at most a day ahead, which
//!   the SCP returns if it cut it. The workers keep them in their store
//!   ([`corus_mns::Peers`]), so any worker answers for any of them. A
//!   time window and a target NF set are not supported (400).
//! - **What is counted**, per producer (its NF instance and service, as the
//!   SCP picked or found it) and per consumer with an NF instance ID in its
//!   certificate: requests received from it and sent to it; the answers,
//!   successful (1xx–3xx) or failed (client errors, server errors, and a
//!   producer's 504 as a time-out); the requests that did not reach it
//!   (the SCP's failures: time-out, else other) and the reselections they
//!   caused; whether the last request reached it; the average response
//!   time.
//! - **Reports**: periodic (the SCP's `event-report-period`, a minute by
//!   default). Each worker counts its own requests; one, the lowest slot,
//!   adds up the period's counts of all and notifies each subscriber of
//!   the producers and consumers its filters select that had traffic. With
//!   a threshold, only those over it: transactions above
//!   `reportingThreshold`, further than `devFromAveTh` from the average of
//!   the periods before, or failing above `failureTh` percent. A period
//!   with nothing to report is not notified.

use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime};

use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use corus_sbi::server::ClientIdentity;
use corus_sbi::{Cause, Json, SbiError};
use corus_sbi_models::PatchItem;
use http::{StatusCode, header};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::Scp;

/// The service (TS 29.510 `ServiceName`).
pub const SERVICE: &str = "nscp-ee";
/// Its API (TS 29.570 §6.1.1): version 1.0.2.
pub const API_VERSION: &str = "1.0.2";
/// The subscriptions collection, under the SCP's apiRoot.
pub const SUBSCRIPTIONS: &str = "/nscp-ee/v1/subscriptions";
/// The one event (TS 29.570 §6.1.6.3.4).
pub const EVENT: &str = "SERVICE_SIGNALLING_CHARACTERISTICS";

/// The longest a subscription lasts before it is renewed.
pub const MAX_EXPIRY: Duration = Duration::from_secs(24 * 3600);
/// How often reports are sent without `event-report-period`.
pub const DEFAULT_PERIOD: Duration = Duration::from_secs(60);

/// The workers' records: subscriptions; each worker's counts (by slot);
/// and those reported, from which the next period starts (one record).
const SUBSCRIPTION: &str = "nscp-ee-subscription";
const COUNTS: &str = "nscp-ee-counts";
const REPORTED: &str = "nscp-ee-reported";
/// The weight of a period in the average `devFromAveTh` compares with.
const AVERAGE_WEIGHT: f64 = 0.25;

/// What statistics are kept of: an NF (service) instance, as far as known.
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Target {
    pub nf_instance_id: Option<String>,
    pub service_instance_id: Option<String>,
    pub service_name: Option<String>,
    pub nf_type: Option<String>,
}

/// A request sent to a producer, and what came of it.
#[derive(Debug, Clone, Copy)]
pub enum Outcome {
    Answered { status: StatusCode, took: Duration },
    Unreachable { timeout: bool },
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
struct Counts {
    received: u64,
    sent: u64,
    succeeded: u64,
    /// The producer's failed answers, by `FailureCause`.
    failed: BTreeMap<String, u64>,
    /// The SCP's failures to reach it, by `FailureCause`.
    scp_failed: BTreeMap<String, u64>,
    /// By `ReselectionReason`.
    reselected: BTreeMap<String, u64>,
    response_ms: u64,
    responses: u64,
    /// Whether the last request reached it.
    active: Option<bool>,
}

fn add_map(to: &mut BTreeMap<String, u64>, from: &BTreeMap<String, u64>) {
    for (k, v) in from {
        *to.entry(k.clone()).or_default() += v;
    }
}

fn minus_map(now: &BTreeMap<String, u64>, before: &BTreeMap<String, u64>) -> BTreeMap<String, u64> {
    now.iter()
        .map(|(k, v)| (k.clone(), v.saturating_sub(before.get(k).copied().unwrap_or(0))))
        .filter(|(_, v)| *v > 0)
        .collect()
}

impl Counts {
    /// What was counted since `before` (cumulative counts of one worker).
    fn since(&self, before: &Counts) -> Counts {
        Counts {
            received: self.received.saturating_sub(before.received),
            sent: self.sent.saturating_sub(before.sent),
            succeeded: self.succeeded.saturating_sub(before.succeeded),
            failed: minus_map(&self.failed, &before.failed),
            scp_failed: minus_map(&self.scp_failed, &before.scp_failed),
            reselected: minus_map(&self.reselected, &before.reselected),
            response_ms: self.response_ms.saturating_sub(before.response_ms),
            responses: self.responses.saturating_sub(before.responses),
            active: self.active,
        }
    }

    /// Another worker's counts of the same target.
    fn add(&mut self, other: &Counts) {
        self.received += other.received;
        self.sent += other.sent;
        self.succeeded += other.succeeded;
        add_map(&mut self.failed, &other.failed);
        add_map(&mut self.scp_failed, &other.scp_failed);
        add_map(&mut self.reselected, &other.reselected);
        self.response_ms += other.response_ms;
        self.responses += other.responses;
        // Reached by any worker, it is active.
        self.active = match (self.active, other.active) {
            (Some(true), _) | (_, Some(true)) => Some(true),
            (a, b) => a.or(b),
        };
    }

    fn transactions(&self) -> u64 {
        self.sent + self.received
    }

    fn failures(&self) -> u64 {
        self.failed.values().sum::<u64>() + self.scp_failed.values().sum::<u64>()
    }

    fn is_quiet(&self) -> bool {
        self.transactions() == 0 && self.reselected.is_empty()
    }

    /// `ScpSignallingInfo` (TS 29.570 §6.1.6.2.8).
    fn info(&self, target: &Target) -> Value {
        let mut info = json!({});
        let mut set = |k: &str, v: Value| {
            info[k] = v;
        };
        for (k, v) in [
            ("nfInstanceId", &target.nf_instance_id),
            ("serviceInstanceId", &target.service_instance_id),
            ("serviceName", &target.service_name),
            ("nfType", &target.nf_type),
        ] {
            if let Some(v) = v {
                set(k, json!(v));
            }
        }
        let occurrences = |m: &BTreeMap<String, u64>, key: &str| -> Value {
            m.iter()
                .map(|(k, v)| {
                    let mut o = serde_json::Map::new();
                    o.insert(key.into(), json!(k));
                    o.insert("count".into(), json!(v));
                    Value::Object(o)
                })
                .collect()
        };
        if self.received > 0 {
            set("rcvRequestCount", json!(self.received));
        }
        if self.sent > 0 {
            set("sentRequestCount", json!(self.sent));
            set("successfulResponseCount", json!(self.succeeded));
            set("failureResponseCount", json!(self.failed.values().sum::<u64>()));
            set("scpFailureCount", json!(self.scp_failed.values().sum::<u64>()));
        }
        if !self.failed.is_empty() {
            set("failureCauseStats", occurrences(&self.failed, "cause"));
        }
        if !self.scp_failed.is_empty() {
            set("scpFailureCauseStats", occurrences(&self.scp_failed, "cause"));
        }
        if !self.reselected.is_empty() {
            set("reselectionCount", json!(self.reselected.values().sum::<u64>()));
            set(
                "reselectionStatList",
                occurrences(&self.reselected, "reselectionReason"),
            );
        }
        if let Some(active) = self.active {
            set("connectionStatus", json!(if active { "ACTIVE" } else { "INACTIVE" }));
        }
        if let Some(average) = self.response_ms.checked_div(self.responses) {
            set("avgResponseTimeToNF", json!(average));
        }
        info
    }
}

type Table = BTreeMap<Target, Counts>;

fn table_to_json(t: &Table) -> Value {
    t.iter().map(|(k, v)| json!([k, v])).collect()
}

fn table_of(v: &Value) -> Table {
    serde_json::from_value::<Vec<(Target, Counts)>>(v.clone())
        .unwrap_or_default()
        .into_iter()
        .collect()
}

/// A worker's statistics (counted since it started), and, while it
/// reports, the averages of the periods.
pub struct Events {
    counts: Mutex<Table>,
    /// This worker's run, telling its counts from those of a worker before
    /// it in its slot.
    incarnation: String,
    /// The average transactions per period, by subscription and target.
    averages: Mutex<HashMap<(String, Target), f64>>,
}

impl std::fmt::Debug for Events {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Events")
            .field("incarnation", &self.incarnation)
            .finish_non_exhaustive()
    }
}

impl Default for Events {
    fn default() -> Self {
        Events {
            counts: Mutex::default(),
            incarnation: uuid::Uuid::new_v4().to_string(),
            averages: Mutex::default(),
        }
    }
}

impl Events {
    fn counts(&self) -> std::sync::MutexGuard<'_, Table> {
        self.counts.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// A request received from a consumer.
    pub fn received(&self, consumer: Target) {
        self.counts().entry(consumer).or_default().received += 1;
    }

    /// A request sent to a producer.
    pub fn sent(&self, producer: Target, outcome: Outcome) {
        let mut counts = self.counts();
        let c = counts.entry(producer).or_default();
        c.sent += 1;
        match outcome {
            Outcome::Answered { status, took } => {
                c.active = Some(true);
                c.responses += 1;
                c.response_ms += u64::try_from(took.as_millis()).unwrap_or(u64::MAX);
                let cause = match status.as_u16() {
                    100..=399 => None,
                    504 => Some("TIME_OUT"),
                    400..=499 => Some("CLIENT_ERROR"),
                    500..=599 => Some("SERVER_ERROR"),
                    _ => Some("OTHER_FAILURE_REASONS"),
                };
                match cause {
                    None => c.succeeded += 1,
                    Some(cause) => *c.failed.entry(cause.into()).or_default() += 1,
                }
            }
            Outcome::Unreachable { timeout } => {
                c.active = Some(false);
                let cause = if timeout { "TIME_OUT" } else { "OTHER_FAILURE_REASONS" };
                *c.scp_failed.entry(cause.into()).or_default() += 1;
            }
        }
    }

    /// Another producer picked instead of `producer`, which could not be
    /// reached.
    pub fn reselected(&self, producer: Target) {
        *self
            .counts()
            .entry(producer)
            .or_default()
            .reselected
            .entry("TARGET_NF_UNREACHABLE".into())
            .or_default() += 1;
    }
}

fn rfc3339(t: SystemTime) -> String {
    chrono::DateTime::<chrono::Utc>::from(t).to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

fn parse_time(v: &Value) -> Option<SystemTime> {
    let t = chrono::DateTime::parse_from_rfc3339(v.as_str()?).ok()?;
    Some(t.with_timezone(&chrono::Utc).into())
}

fn unix(t: SystemTime) -> u64 {
    t.duration_since(SystemTime::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn missing(what: &str) -> SbiError {
    SbiError::new(Cause::MandatoryIeMissing, format!("{what} is missing"))
}

fn incorrect(detail: String) -> SbiError {
    SbiError::new(Cause::MandatoryIeIncorrect, detail)
}

fn unsupported(detail: String) -> SbiError {
    SbiError::new(
        Cause::Other(StatusCode::BAD_REQUEST, "OPTIONAL_IE_INCORRECT".into()),
        detail,
    )
}

/// An `ScpEventExposureSubscription` this SCP can serve.
fn check(s: &Value) -> Result<(), SbiError> {
    if !s.is_object() {
        return Err(SbiError::new(
            Cause::InvalidMsgFormat,
            "not an ScpEventExposureSubscription",
        ));
    }
    let events = s["eventList"].as_array().ok_or_else(|| missing("eventList"))?;
    if events.is_empty() {
        return Err(incorrect("eventList is empty".into()));
    }
    for e in events {
        match e["eventType"].as_str() {
            Some(EVENT) => {}
            Some(other) => return Err(incorrect(format!("eventType {other} is not supported"))),
            None => return Err(missing("eventType")),
        }
        if !e["timeWindow"].is_null() {
            return Err(unsupported("timeWindow is not supported".into()));
        }
        let Some(configs) = e.get("filterConfigs") else {
            continue;
        };
        let configs = configs
            .as_array()
            .filter(|c| !c.is_empty())
            .ok_or_else(|| unsupported("filterConfigs must be a list of filters".into()))?;
        for c in configs {
            if !c.is_object() {
                return Err(unsupported("a filterConfigs entry is not an object".into()));
            }
            if !c["targetNfSetId"].is_null() {
                return Err(unsupported("targetNfSetId is not supported".into()));
            }
            for list in ["targetNfIdList", "serviceNameList", "serviceInstanceIdList"] {
                if !c[list].is_null() && !c[list].as_array().is_some_and(|l| l.iter().all(Value::is_string)) {
                    return Err(unsupported(format!("{list} must be a list of strings")));
                }
            }
            if !c["nfType"].is_null() && !c["nfType"].is_string() {
                return Err(unsupported("nfType must be a string".into()));
            }
            for th in ["reportingThreshold", "devFromAveTh", "failureTh"] {
                if !c[th].is_null() && !c[th].is_u64() {
                    return Err(unsupported(format!("{th} must be an unsigned integer")));
                }
            }
        }
    }
    let uri = s["eventNotifyUri"].as_str().ok_or_else(|| missing("eventNotifyUri"))?;
    match uri.parse::<http::Uri>() {
        Ok(u) if matches!(u.scheme_str(), Some("http" | "https")) && u.authority().is_some() => {}
        _ => return Err(incorrect(format!("eventNotifyUri {uri:?} is not an http(s) URI"))),
    }
    if !s["notifyCorrelationId"].is_string() {
        return Err(missing("notifyCorrelationId"));
    }
    Ok(())
}

/// The expiry the SCP grants for `requested`: at most [`MAX_EXPIRY`] ahead.
fn grant(requested: &Value) -> Result<(SystemTime, bool), SbiError> {
    let latest = SystemTime::now() + MAX_EXPIRY;
    if requested.is_null() {
        return Ok((latest, false));
    }
    let t = parse_time(requested).ok_or_else(|| unsupported("expiry is not a date-time".into()))?;
    if t <= SystemTime::now() {
        return Err(unsupported("expiry is in the past".into()));
    }
    // Whole seconds, as returned.
    let t = SystemTime::UNIX_EPOCH + Duration::from_secs(unix(t));
    Ok(if t > latest { (latest, false) } else { (t, true) })
}

fn store_error(e: anyhow::Error) -> SbiError {
    SbiError::new(Cause::SystemFailure, format!("the SCP's store: {e}"))
}

/// The owner a request's client is: its certificate's NF instance.
fn owner_of(client: &ClientIdentity) -> Option<String> {
    match client {
        ClientIdentity::Certificate(identity) if !identity.is_scp() => identity.nf_instance_id.map(|i| i.to_string()),
        _ => None,
    }
}

async fn subscription(scp: &Scp, id: &str, client: &ClientIdentity) -> Result<Value, SbiError> {
    let peers = scp.peers();
    let record = peers
        .get(SUBSCRIPTION, id)
        .await
        .map_err(store_error)?
        .filter(|r| parse_time(&r["subscription"]["expiry"]).is_none_or(|t| t > SystemTime::now()))
        .ok_or_else(|| SbiError::without_cause(StatusCode::NOT_FOUND, format!("no subscription {id}")))?;
    if let (Some(owner), Some(client)) = (record["owner"].as_str(), owner_of(client))
        && owner != client
    {
        return Err(SbiError::without_cause(
            StatusCode::FORBIDDEN,
            "the subscription is another NF's",
        ));
    }
    Ok(record)
}

/// Subscribe (TS 29.570 §5.2.2.2.2).
pub async fn create(
    State(scp): State<std::sync::Arc<Scp>>,
    client: ClientIdentity,
    Json(mut s): Json<Value>,
) -> Result<Response, SbiError> {
    check(&s)?;
    let (expiry, _) = grant(&s["expiry"])?;
    s["expiry"] = json!(rfc3339(expiry));
    let id = uuid::Uuid::new_v4().to_string();
    scp.peers()
        .put(
            SUBSCRIPTION,
            &id,
            &json!({ "subscription": s, "owner": owner_of(&client) }),
        )
        .await
        .map_err(store_error)?;
    let location = format!("{}{SUBSCRIPTIONS}/{id}", scp.api_root);
    tracing::info!(subscription = %id, notify = %s["eventNotifyUri"], "SCP event exposure subscribed");
    Ok((
        StatusCode::CREATED,
        [(header::LOCATION, location)],
        axum::Json(json!({ "expiryTime": rfc3339(expiry) })),
    )
        .into_response())
}

/// Modify (§5.2.2.2.3): 204 with the expiry asked for, else 200 with the
/// one granted.
pub async fn modify(
    State(scp): State<std::sync::Arc<Scp>>,
    client: ClientIdentity,
    Path(id): Path<String>,
    Json(ops): Json<Vec<PatchItem>>,
) -> Result<Response, SbiError> {
    let mut record = subscription(&scp, &id, &client).await?;
    let before = record["subscription"].clone();
    let mut s: Value = corus_sbi::apply_patch(&before, &ops)?;
    check(&s)?;
    let asked = s["expiry"] != before["expiry"];
    let (expiry, as_asked) = if asked {
        grant(&s["expiry"])?
    } else {
        (
            parse_time(&before["expiry"]).unwrap_or_else(|| SystemTime::now() + MAX_EXPIRY),
            true,
        )
    };
    s["expiry"] = json!(rfc3339(expiry));
    record["subscription"] = s;
    scp.peers().put(SUBSCRIPTION, &id, &record).await.map_err(store_error)?;
    Ok(if as_asked {
        StatusCode::NO_CONTENT.into_response()
    } else {
        (StatusCode::OK, axum::Json(json!({ "expiryTime": rfc3339(expiry) }))).into_response()
    })
}

/// Unsubscribe (§5.2.2.3).
pub async fn delete(
    State(scp): State<std::sync::Arc<Scp>>,
    client: ClientIdentity,
    Path(id): Path<String>,
) -> Result<Response, SbiError> {
    subscription(&scp, &id, &client).await?;
    scp.peers().remove(SUBSCRIPTION, &id).await.map_err(store_error)?;
    tracing::info!(subscription = %id, "SCP event exposure unsubscribed");
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// Whether `target` is one `config` (an `ScpEventFilterConfig`) selects.
fn selects(config: &Value, target: &Target) -> bool {
    let is = |field: &str, value: &Option<String>| match &config[field] {
        Value::Null => true,
        Value::String(want) => value.as_deref() == Some(want.as_str()),
        _ => false,
    };
    let among = |list: &str, value: &Option<String>| match config[list].as_array() {
        None => true,
        Some(l) => value.as_deref().is_some_and(|v| l.iter().any(|x| x == v)),
    };
    is("nfType", &target.nf_type)
        && among("targetNfIdList", &target.nf_instance_id)
        && among("serviceNameList", &target.service_name)
        && among("serviceInstanceIdList", &target.service_instance_id)
}

/// Whether `counts` pass `config`'s thresholds (any of those it has), with
/// `average` the transactions of the periods before.
fn over_threshold(config: &Value, counts: &Counts, average: Option<f64>) -> bool {
    let reporting = config["reportingThreshold"].as_u64();
    let deviation = config["devFromAveTh"].as_u64();
    let failure = config["failureTh"].as_u64();
    if reporting.is_none() && deviation.is_none() && failure.is_none() {
        return true;
    }
    let transactions = counts.transactions();
    reporting.is_some_and(|th| transactions > th)
        || deviation
            .zip(average)
            .is_some_and(|(th, avg)| (transactions as f64 - avg).abs() > th as f64)
        || failure.is_some_and(|th| counts.sent > 0 && counts.failures() * 100 > th * counts.sent)
}

/// The `ScpEventExposureNotification` of a period's `counts` for the
/// subscription `s`, if it has anything to report.
fn notification(
    id: &str,
    s: &Value,
    counts: &Table,
    averages: &mut HashMap<(String, Target), f64>,
    now: SystemTime,
) -> Option<Value> {
    let mut reports = Vec::new();
    for filter in s["eventList"].as_array().into_iter().flatten() {
        let configs: Vec<Value> = match filter["filterConfigs"].as_array() {
            Some(c) => c.clone(),
            None => vec![json!({})],
        };
        let mut infos = Vec::new();
        for (target, c) in counts {
            let key = (id.to_string(), target.clone());
            let average = averages.get(&key).copied();
            if configs
                .iter()
                .any(|config| selects(config, target) && over_threshold(config, c, average))
            {
                infos.push(c.info(target));
            }
        }
        if !infos.is_empty() {
            reports.push(json!({
                "eventType": EVENT,
                "timeStamp": rfc3339(now),
                "scpSignallingInfoList": infos,
            }));
        }
    }
    // The averages, with this period.
    for (target, c) in counts {
        let t = c.transactions() as f64;
        averages
            .entry((id.to_string(), target.clone()))
            .and_modify(|a| *a += AVERAGE_WEIGHT * (t - *a))
            .or_insert(t);
    }
    (!reports.is_empty()).then(|| {
        json!({
            "notifyCorrelationId": s["notifyCorrelationId"],
            "reportList": reports,
        })
    })
}

/// Every period: publish this worker's counts; and, if it is the one that
/// reports, add up the workers' and notify the subscribers.
pub async fn report(scp: std::sync::Arc<Scp>) {
    let period = scp.config.event_report_period();
    let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tick.tick().await;
        if let Err(e) = report_once(&scp).await {
            tracing::warn!(error = %e, "SCP event reports: the store");
        }
    }
}

async fn report_once(scp: &std::sync::Arc<Scp>) -> anyhow::Result<()> {
    let events = &scp.events;
    let peers = scp.peers();
    let slot = peers.slot();
    let mine = table_to_json(&events.counts());
    peers
        .put(
            COUNTS,
            &slot.to_string(),
            &json!({ "incarnation": events.incarnation, "counts": mine }),
        )
        .await?;
    let members = peers.members().borrow().clone();
    if members.keys().next() != Some(&slot) {
        // Another reports; the averages start again if this one does.
        events.averages.lock().unwrap_or_else(|e| e.into_inner()).clear();
        return Ok(());
    }
    let now = SystemTime::now();
    let subscriptions = peers.list(SUBSCRIPTION).await?;
    let all_counts = peers.list(COUNTS).await?;

    // The period's counts: each live worker's since it was last
    // reported (all of a worker's that was not, such as a new one's).
    let mut reported = peers.get(REPORTED, "all").await?.unwrap_or_else(|| json!({}));
    let mut period = Table::new();
    for (worker, record) in &all_counts {
        if !worker.parse::<u16>().is_ok_and(|w| members.contains_key(&w)) {
            continue;
        }
        let incarnation = &record["incarnation"];
        let previous = Some(&reported[worker])
            .filter(|r| r["incarnation"] == *incarnation)
            .map(|r| table_of(&r["counts"]))
            .unwrap_or_default();
        for (target, c) in table_of(&record["counts"]) {
            let c = match previous.get(&target) {
                Some(before) => c.since(before),
                None => c,
            };
            if !c.is_quiet() {
                period.entry(target).or_default().add(&c);
            }
        }
        reported[worker] = record.clone();
    }
    peers.put(REPORTED, "all", &reported).await?;

    for (id, record) in subscriptions {
        let s = &record["subscription"];
        if parse_time(&s["expiry"]).is_some_and(|t| t <= now) {
            peers.remove(SUBSCRIPTION, &id).await?;
            tracing::info!(subscription = %id, "SCP event exposure subscription expired");
            continue;
        }
        let n = notification(
            &id,
            s,
            &period,
            &mut events.averages.lock().unwrap_or_else(|e| e.into_inner()),
            now,
        );
        let Some(n) = n else { continue };
        let uri = s["eventNotifyUri"].as_str().unwrap_or_default().to_string();
        let targets = n["reportList"][0]["scpSignallingInfoList"]
            .as_array()
            .map_or(0, Vec::len);
        let client = scp.client.clone();
        let id = id.clone();
        tokio::spawn(async move {
            let started = Instant::now();
            match client.post::<_, Value>(&uri, &n).await {
                Ok(_) => {
                    tracing::info!(subscription = %id, %uri, targets, took = ?started.elapsed(), "SCP event report sent")
                }
                Err(e) => tracing::warn!(subscription = %id, %uri, error = %e, "SCP event report not delivered"),
            }
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target(id: &str, service: &str) -> Target {
        Target {
            nf_instance_id: Some(id.into()),
            service_instance_id: None,
            service_name: Some(service.into()),
            nf_type: Some("UDM".into()),
        }
    }

    #[test]
    fn counts_and_reports() {
        let events = Events::default();
        let a = target("a", "nudm-sdm");
        let took = Duration::from_millis(10);
        events.sent(
            a.clone(),
            Outcome::Answered {
                status: StatusCode::OK,
                took,
            },
        );
        events.sent(
            a.clone(),
            Outcome::Answered {
                status: StatusCode::INTERNAL_SERVER_ERROR,
                took: took * 3,
            },
        );
        events.sent(a.clone(), Outcome::Unreachable { timeout: true });
        events.reselected(a.clone());
        events.received(target("b", "nudm-uecm"));
        let counts = events.counts().clone();
        let info = counts[&a].info(&a);
        assert_eq!(info["sentRequestCount"], 3);
        assert_eq!(info["successfulResponseCount"], 1);
        assert_eq!(info["failureResponseCount"], 1);
        assert_eq!(
            info["failureCauseStats"],
            json!([{ "cause": "SERVER_ERROR", "count": 1 }])
        );
        assert_eq!(
            info["scpFailureCauseStats"],
            json!([{ "cause": "TIME_OUT", "count": 1 }])
        );
        assert_eq!(
            info["reselectionStatList"][0]["reselectionReason"],
            "TARGET_NF_UNREACHABLE"
        );
        assert_eq!(info["connectionStatus"], "INACTIVE");
        assert_eq!(info["avgResponseTimeToNF"], 20);

        // Since a previous snapshot, and across workers.
        let mut later = counts[&a].clone();
        later.sent += 2;
        later.succeeded += 2;
        let d = later.since(&counts[&a]);
        assert_eq!((d.sent, d.succeeded, d.failures()), (2, 2, 0));
        let mut sum = d.clone();
        sum.add(&counts[&a]);
        assert_eq!(sum.sent, 5);

        // Filters and thresholds.
        let s = json!({
            "notifyCorrelationId": "c1",
            "eventList": [{ "eventType": EVENT, "filterConfigs": [{ "serviceNameList": ["nudm-sdm"], "failureTh": 50 }] }],
        });
        let mut averages = HashMap::new();
        let n = notification("s", &s, &counts, &mut averages, SystemTime::now()).unwrap();
        let infos = n["reportList"][0]["scpSignallingInfoList"].as_array().unwrap();
        assert_eq!(infos.len(), 1);
        assert_eq!(infos[0]["nfInstanceId"], "a");
        let s = json!({
            "notifyCorrelationId": "c1",
            "eventList": [{ "eventType": EVENT, "filterConfigs": [{ "reportingThreshold": 5 }] }],
        });
        assert!(notification("t", &s, &counts, &mut averages, SystemTime::now()).is_none());
    }

    #[test]
    fn subscriptions_are_checked() {
        let good = json!({
            "eventList": [{ "eventType": EVENT, "filterConfigs": [{ "nfType": "UDM" }] }],
            "eventNotifyUri": "https://nwdaf.example/notify",
            "notifyCorrelationId": "1",
        });
        assert!(check(&good).is_ok());
        let mutations: [fn(&mut Value); 6] = [
            |s| s["eventList"] = json!([]),
            |s| s["eventList"][0]["eventType"] = json!("OTHER"),
            |s| s["eventList"][0]["timeWindow"] = json!({ "startTime": "2026-01-01T00:00:00Z" }),
            |s| s["eventList"][0]["filterConfigs"][0]["targetNfSetId"] = json!("set1"),
            |s| s["eventNotifyUri"] = json!("not a uri"),
            |s| s["notifyCorrelationId"] = json!(3),
        ];
        for (i, mutate) in mutations.iter().enumerate() {
            let mut bad = good.clone();
            mutate(&mut bad);
            assert_eq!(check(&bad).unwrap_err().status, StatusCode::BAD_REQUEST, "{i}: {bad}");
        }
        assert!(grant(&json!("2001-01-01T00:00:00Z")).is_err());
        let (t, as_asked) = grant(&json!("2999-01-01T00:00:00Z")).unwrap();
        assert!(!as_asked && t <= SystemTime::now() + MAX_EXPIRY);
        let soon = rfc3339(SystemTime::now() + Duration::from_secs(600));
        assert!(grant(&json!(soon)).unwrap().1);
    }
}
