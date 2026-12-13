//! The `Nsmf_EventExposure` service (TS 29.508; TS 23.502 §4.15.4.5): NFs
//! (the NEF, the NWDAF and others) subscribe to events of the PDU sessions
//! this SMF serves, and the SMF reports them to the subscription's
//! `notifUri` as they happen.
//!
//! The sessions of one UE (by SUPI or GPSI) or of any UE, narrowed by PDU
//! session ID, DNN and S-NSSAI. The events:
//!
//! - `PDU_SES_EST`: a PDU session is established, with its DNN, S-NSSAI,
//!   type, SSC mode and address.
//! - `PDU_SES_REL`: a PDU session is released.
//! - `UE_IP_CH`: the UE's address is added (`adIpv4Addr`) when a session is
//!   established, and removed (`reIpv4Addr`) when it is released.
//!
//! With `immeRep`, the sessions there are already are reported in the
//! response. `maxReportNbr`, a `ONE_TIME` `notifMethod` (one notification)
//! and `expiry` end a subscription. Notifications go out in the order the
//! events happened.
//!
//! Subscriptions are kept in the SMF's memory. Group subscriptions
//! (`groupId`) are not supported.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use chrono::{DateTime, SecondsFormat, Utc};
use corus_nas::types::SNssai;
use corus_sbi::{Cause, Json, SbiError};
use corus_sbi_models::NsmfEventExposure;
use http::{HeaderMap, StatusCode, Uri, header};
use serde_json::{Value, json};
use tokio::sync::mpsc;

use crate::Smf;
use crate::session::SmContext;

pub const BASE_PATH: &str = "/nsmf-event-exposure/v1";

const ESTABLISHED: &str = "PDU_SES_EST";
const RELEASED: &str = "PDU_SES_REL";
const ADDRESS: &str = "UE_IP_CH";
const SUPPORTED: &[&str] = &[ESTABLISHED, RELEASED, ADDRESS];

/// What the events tell of a PDU session.
#[derive(Debug, Clone)]
pub(crate) struct Session {
    supi: String,
    gpsi: Option<String>,
    pdu_session_id: u8,
    dnn: String,
    s_nssai: SNssai,
    ue_ipv4: Ipv4Addr,
}

impl From<&SmContext> for Session {
    fn from(c: &SmContext) -> Self {
        Session {
            supi: c.supi.clone(),
            gpsi: c.gpsi.clone(),
            pdu_session_id: c.pdu_session_id,
            dnn: c.dnn.clone(),
            s_nssai: c.s_nssai,
            ue_ipv4: c.ue_ipv4,
        }
    }
}

#[derive(Debug)]
struct Subscription {
    /// The subscription as created (with its `subId`), for GET.
    request: Value,
    supi: Option<String>,
    gpsi: Option<String>,
    pdu_session_id: Option<u8>,
    dnn: Option<String>,
    s_nssai: Option<SNssai>,
    events: Vec<String>,
    notif_uri: String,
    notif_id: String,
    /// The notifications left, if there is a limit.
    remaining: Option<i64>,
    expiry: Option<DateTime<Utc>>,
}

impl Subscription {
    /// The subscription in `body`, or why it cannot be had.
    fn parse(body: &Value) -> Result<Self, SbiError> {
        serde_json::from_value::<NsmfEventExposure>(body.clone()).map_err(|e| {
            let cause = if e.to_string().starts_with("missing field") {
                Cause::MandatoryIeMissing
            } else {
                Cause::MandatoryIeIncorrect
            };
            SbiError::new(cause, format!("NsmfEventExposure: {e}"))
        })?;
        if body.get("groupId").is_some() {
            return Err(SbiError::new(
                Cause::Other(StatusCode::BAD_REQUEST, "OPTIONAL_IE_INCORRECT".into()),
                "group subscriptions are not supported",
            )
            .with_invalid_param("/groupId", "not supported"));
        }
        let text = |k: &str| body[k].as_str().map(str::to_string);
        let (supi, gpsi) = (text("supi"), text("gpsi"));
        if supi.is_none() && gpsi.is_none() && body["anyUeInd"] != true {
            return Err(
                SbiError::new(Cause::MandatoryIeMissing, "neither supi, gpsi nor anyUeInd")
                    .with_invalid_param("/supi", "missing"),
            );
        }
        let subs = body["eventSubs"].as_array().cloned().unwrap_or_default();
        if subs.is_empty() {
            return Err(
                SbiError::new(Cause::MandatoryIeIncorrect, "no events").with_invalid_param("/eventSubs", "empty")
            );
        }
        let mut events = Vec::new();
        for (i, s) in subs.iter().enumerate() {
            let event = s["event"].as_str().unwrap_or_default();
            if !SUPPORTED.contains(&event) {
                return Err(
                    SbiError::new(Cause::MandatoryIeIncorrect, format!("event {event} is not supported"))
                        .with_invalid_param(format!("/eventSubs/{i}/event"), "not supported"),
                );
            }
            events.push(event.to_string());
        }
        let s_nssai = match body.get("snssai") {
            Some(v) => Some(crate::pdu_session::snssai_from(v).ok_or_else(|| {
                SbiError::new(Cause::MandatoryIeIncorrect, "snssai").with_invalid_param("/snssai", "incorrect")
            })?),
            None => None,
        };
        let one_time = body["notifMethod"] == "ONE_TIME";
        Ok(Subscription {
            request: body.clone(),
            supi,
            gpsi,
            pdu_session_id: body["pduSeId"].as_u64().and_then(|p| u8::try_from(p).ok()),
            dnn: text("dnn"),
            s_nssai,
            events,
            notif_uri: text("notifUri").unwrap_or_default(),
            notif_id: text("notifId").unwrap_or_default(),
            remaining: body["maxReportNbr"].as_i64().or(one_time.then_some(1)),
            expiry: text("expiry")
                .and_then(|e| DateTime::parse_from_rfc3339(&e).ok())
                .map(|e| e.with_timezone(&Utc)),
        })
    }

    fn expired(&self) -> bool {
        self.remaining.is_some_and(|r| r <= 0) || self.expiry.is_some_and(|e| e <= Utc::now())
    }

    /// Whether the subscription is to `session`.
    fn covers(&self, session: &Session) -> bool {
        self.supi.as_ref().is_none_or(|s| *s == session.supi)
            && self.gpsi.as_ref().is_none_or(|g| session.gpsi.as_ref() == Some(g))
            && self.pdu_session_id.is_none_or(|p| p == session.pdu_session_id)
            && self.dnn.as_ref().is_none_or(|d| d.eq_ignore_ascii_case(&session.dnn))
            && self.s_nssai.is_none_or(|s| s == session.s_nssai)
    }

    /// The reports of `happened` the subscription wants, for `session`.
    fn reports(&self, session: &Session, happened: &[(&str, bool)]) -> Vec<Value> {
        happened
            .iter()
            .filter(|(event, _)| self.events.iter().any(|e| e == event))
            .map(|(event, up)| report(event, session, *up))
            .collect()
    }
}

/// The subscriptions and the queue of notifications.
#[derive(Debug)]
pub(crate) struct Events {
    subscriptions: Mutex<HashMap<String, Subscription>>,
    queue: mpsc::UnboundedSender<(String, Value)>,
    queued: Mutex<Option<mpsc::UnboundedReceiver<(String, Value)>>>,
}

impl Default for Events {
    fn default() -> Self {
        let (queue, rx) = mpsc::unbounded_channel();
        Events {
            subscriptions: Mutex::default(),
            queue,
            queued: Mutex::new(Some(rx)),
        }
    }
}

impl Events {
    /// Send queued notifications, one after another, until the SMF goes.
    pub fn start(smf: &Arc<Smf>) {
        let Some(mut rx) = smf.events.queued.lock().unwrap_or_else(|e| e.into_inner()).take() else {
            return;
        };
        let client = smf.client.clone();
        tokio::spawn(async move {
            while let Some((uri, notification)) = rx.recv().await {
                if let Err(e) = client.post::<_, Value>(&uri, &notification).await {
                    tracing::warn!(%uri, error = %e, "event notification failed");
                }
            }
        });
    }

    /// The session is established.
    pub fn established(&self, session: &Session) {
        self.happened(session, &[(ESTABLISHED, true), (ADDRESS, true)]);
    }

    /// The session is released.
    pub fn released(&self, session: &Session) {
        self.happened(session, &[(RELEASED, false), (ADDRESS, false)]);
    }

    /// Report the events to the subscriptions that want them: each event
    /// with whether the session is up.
    fn happened(&self, session: &Session, happened: &[(&str, bool)]) {
        let mut subscriptions = self.subscriptions.lock().unwrap_or_else(|e| e.into_inner());
        subscriptions.retain(|_, s| !s.expired());
        for (id, s) in subscriptions.iter_mut() {
            if !s.covers(session) {
                continue;
            }
            let reports = s.reports(session, happened);
            if reports.is_empty() {
                continue;
            }
            if let Some(r) = &mut s.remaining {
                *r -= 1;
            }
            tracing::debug!(subscription = %id, supi = %session.supi, psi = session.pdu_session_id, "reporting SMF events");
            let notification = json!({ "notifId": s.notif_id, "eventNotifs": reports });
            let _ = self.queue.send((s.notif_uri.clone(), notification));
        }
        subscriptions.retain(|_, s| !s.expired());
    }

    /// The number of subscriptions.
    pub fn count(&self) -> usize {
        self.subscriptions.lock().unwrap_or_else(|e| e.into_inner()).len()
    }
}

/// The `EventNotification` of `event` for `session`; `up` tells whether
/// the session is established (for the address change).
fn report(event: &str, session: &Session, up: bool) -> Value {
    let mut r = json!({
        "event": event,
        "timeStamp": Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
        "supi": session.supi,
        "pduSeId": session.pdu_session_id,
    });
    if let Some(gpsi) = &session.gpsi {
        r["gpsi"] = json!(gpsi);
    }
    match event {
        ESTABLISHED => {
            r["dnn"] = json!(session.dnn);
            r["snssai"] = crate::pdu_session::snssai_json(&session.s_nssai);
            r["pduSessType"] = json!("IPV4");
            r["sscMode"] = json!("SSC_MODE_1");
            r["ipv4Addr"] = json!(session.ue_ipv4.to_string());
        }
        ADDRESS if up => r["adIpv4Addr"] = json!(session.ue_ipv4.to_string()),
        ADDRESS => r["reIpv4Addr"] = json!(session.ue_ipv4.to_string()),
        _ => {}
    }
    r
}

pub fn router(smf: Arc<Smf>) -> Router {
    Router::new()
        .route(&format!("{BASE_PATH}/subscriptions"), post(subscribe))
        .route(
            &format!("{BASE_PATH}/subscriptions/{{subId}}"),
            axum::routing::get(get_subscription).put(replace).delete(unsubscribe),
        )
        .with_state(smf)
}

fn not_found(id: &str) -> SbiError {
    SbiError::new(
        Cause::Other(StatusCode::NOT_FOUND, "SUBSCRIPTION_NOT_FOUND".into()),
        format!("no subscription {id}"),
    )
}

/// The immediate reports for a new subscription: the sessions there are.
fn immediate(smf: &Smf, s: &mut Subscription) -> Vec<Value> {
    if s.request["immeRep"] != true {
        return Vec::new();
    }
    let sessions: Vec<Session> = smf
        .contexts
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .values()
        .map(Session::from)
        .collect();
    let reports: Vec<Value> = sessions
        .iter()
        .filter(|session| s.covers(session))
        .flat_map(|session| s.reports(session, &[(ESTABLISHED, true), (ADDRESS, true)]))
        .collect();
    if !reports.is_empty()
        && let Some(r) = &mut s.remaining
    {
        *r -= 1;
    }
    reports
}

/// `CreateIndividualSubcription` (TS 29.508 §5.2.2.2.2): 201 with the
/// subscription, its ID and the immediate reports.
async fn subscribe(
    State(smf): State<Arc<Smf>>,
    headers: HeaderMap,
    uri: Uri,
    Json(body): Json<Value>,
) -> Result<Response, SbiError> {
    let mut subscription = Subscription::parse(&body)?;
    let id = uuid::Uuid::new_v4().to_string();
    subscription.request["subId"] = json!(id);
    let reports = immediate(&smf, &mut subscription);
    let mut created = subscription.request.clone();
    if !reports.is_empty() {
        created["eventNotifs"] = Value::Array(reports);
    }
    tracing::info!(subscription = %id, supi = ?subscription.supi, events = ?subscription.events, "SMF event subscription created");
    if !subscription.expired() {
        smf.events
            .subscriptions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id.clone(), subscription);
    }
    let location = format!(
        "{}{BASE_PATH}/subscriptions/{id}",
        crate::pdu_session::api_root(&headers, &uri)
    );
    Ok((StatusCode::CREATED, [(header::LOCATION, location)], Json(created)).into_response())
}

/// `GetIndividualSubcription`.
async fn get_subscription(State(smf): State<Arc<Smf>>, Path(id): Path<String>) -> Result<Json<Value>, SbiError> {
    let subscriptions = smf.events.subscriptions.lock().unwrap_or_else(|e| e.into_inner());
    match subscriptions.get(&id).filter(|s| !s.expired()) {
        Some(s) => Ok(Json(s.request.clone())),
        None => Err(not_found(&id)),
    }
}

/// `ReplaceIndividualSubcription`: 200 with the subscription as it is now.
async fn replace(
    State(smf): State<Arc<Smf>>,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Result<Json<Value>, SbiError> {
    let mut subscription = Subscription::parse(&body)?;
    subscription.request["subId"] = json!(id);
    let mut subscriptions = smf.events.subscriptions.lock().unwrap_or_else(|e| e.into_inner());
    let Some(old) = subscriptions.get_mut(&id).filter(|s| !s.expired()) else {
        return Err(not_found(&id));
    };
    tracing::info!(subscription = %id, events = ?subscription.events, "SMF event subscription replaced");
    *old = subscription;
    Ok(Json(old.request.clone()))
}

/// `DeleteIndividualSubcription`: 204.
async fn unsubscribe(State(smf): State<Arc<Smf>>, Path(id): Path<String>) -> Result<StatusCode, SbiError> {
    match smf
        .events
        .subscriptions
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&id)
    {
        Some(_) => {
            tracing::info!(subscription = %id, "SMF event subscription deleted");
            Ok(StatusCode::NO_CONTENT)
        }
        None => Err(not_found(&id)),
    }
}
