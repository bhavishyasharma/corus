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
//! - `PLMN_CH`, `AC_TY_CH`, `RAT_TY_CH`: the serving PLMN, access type or
//!   RAT type the AMF gives for the session changes.
//! - `QFI_ALLOC`, `QFI_DEALLOCATION`: a QoS flow of the session is set up
//!   or goes (its `qfi`), the default QoS flow included.
//! - `DDDS`: downlink data for a UE in CM-IDLE is buffered (`BUFFERED`),
//!   goes to the UE once its user plane is back (`TRANSMITTED`), or is
//!   discarded when the UE cannot be reached or the session goes
//!   (`DISCARDED`); with the QoS flow it came for (`qfi`) and, for a PCC
//!   rule's flow, the remote address and port of its downlink filter
//!   (`dddTraDescriptor`). `dddStati` and `dddTraDescriptors` narrow which.
//! - `COMM_FAIL`: the access network released the session's user plane,
//!   or could not set it up, with an NGAP cause (`commFailure`).
//! - `UP_STATUS_INFO`: the session's user plane is activated or
//!   deactivated (`pduSessInfos`).
//! - `UPF_INFO`: the UPF serving the session (`upfInfo`): at
//!   establishment, and when it changes.
//! - `QOS_MON`: the UPF measured a QoS flow of the session (ADR 0008):
//!   the `qfi`, and the packet delays (`dlDelays`, `ulDelays`,
//!   `rtDelays`, `pdmf`), data rates (`dlDataRate`, `ulDataRate`) and
//!   congestion (`dlCongInfo`, `ulCongInfo`) that the PCF's QoS
//!   monitoring data asked for. The UPF measures only what a PCC rule's
//!   QoS monitoring data (`refQosMon`) asks; the same measurements go to
//!   the data's `notifyUri` if it has one, else to the PCF
//!   (`QOS_MONITORING`).
//! - `UP_PATH_CH`: the session's local breakout moves to another DNAI, or
//!   starts or ends (ADR 0016), with the source and target DNAIs: before
//!   the change (`EARLY`, not at establishment), after it (`LATE`), or
//!   both, as the subscription's `dnaiChgType` asks (`LATE` if it does
//!   not say). A PCC rule's traffic control data can ask the same for an
//!   AF (`upPathChgEvent`): the SMF notifies its `notificationUri` with
//!   its `notifCorreId` and, with `afAckInd`, an `ackUri` on the early
//!   notification. The change waits for the AF's `AckOfNotify` (up to
//!   `up-path-ack-wait`); answered other than `SUCCESS`, the path stays
//!   and the PCF hears the rules are not routed (`DNAI_STEERING_ERROR`).
//! - `QOS_FLOW_CHANGE`: a PCC rule's traffic goes on another QoS flow (a
//!   new rule's off the default one, a removed rule's back to it), with
//!   the new `qfi`, the rule's `appId` and its IP `flowDescs`;
//!   `appIds` and `flowDescs` narrow a subscription.
//! - `DISPERSION`: what each PDU session did in each reporting period
//!   (`notifMethod` `PERIODIC`, `repPeriod`, both required): the traffic
//!   the UPFs reported (`dataVolInfoData`: uplink and downlink octets in
//!   the period, and the UPFs, `upfIds`) and, with `transacDispInd`, its
//!   session management transactions (`transacInfos`: establishment,
//!   DN-AAA authentication, modification, release; `transacMetrics`
//!   narrow which). A session released in the period is still reported.
//! - `SIGNALLING_INFO`: a 5GSM message came from the UE for the session
//!   (`smNasFromUe`: its TS 24.501 name, such as `PDU SESSION
//!   MODIFICATION REQUEST`, and when it came), with the session's DNN and
//!   S-NSSAI (`dnns`, `snssais`). The PDU SESSION ESTABLISHMENT REQUEST
//!   is reported once the session is established; what comes before
//!   there is a session (a rejected request, the DN-AAA authentication)
//!   is not.
//! - `SIM_CONN_FAIL`: an SSC mode 3 session told to move to another
//!   anchor (ADR 0018) goes with no new session in its place, so the UE
//!   never had both: when its address lifetime ends, or when it is
//!   released before. With its DNN, S-NSSAI and address
//!   (`sourceUeIpv4Addr`, `sourceUeIpv6Prefix`). Also to the AF a PCC
//!   rule's traffic control data names (`simConnFailEvent`).
//! - `TRAFF_ROUTE_REQ_OUTCOME`: whether the traffic routing of the
//!   session's PCC rules (`routeToLocs`) was installed: the IP flows
//!   routed (`succTrafficFlows`) and those not (`failedTrafficFlows`),
//!   when that changes. Also to the AF a rule's traffic control data
//!   names (`outcomeEvent`), with its `notifCorreId`, for its rules.
//!
//! With `immeRep`, the sessions there are already are reported in the
//! response (`PDU_SES_EST`, `UE_IP_CH`, `PLMN_CH`, `AC_TY_CH`,
//! `RAT_TY_CH`, `UP_STATUS_INFO`, `UPF_INFO`). `maxReportNbr`, a `ONE_TIME` `notifMethod` (one notification)
//! and `expiry` end a subscription. Notifications go out in the order the
//! events happened.
//!
//! A subscription is to one UE (`supi`, `gpsi`), a group of UEs
//! (`groupId`: the internal group IDs of the UE's session management
//! subscription data), or any UE (`anyUeInd`).
//!
//! Subscriptions are kept in the SMF's memory. The other events are not
//! supported (SMF compliance F8d, F8e).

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
const PLMN: &str = "PLMN_CH";
const ACCESS_TYPE: &str = "AC_TY_CH";
const RAT_TYPE: &str = "RAT_TY_CH";
const QFI_ALLOC: &str = "QFI_ALLOC";
const QFI_DEALLOC: &str = "QFI_DEALLOCATION";
const DELIVERY: &str = "DDDS";
const UP_PATH: &str = "UP_PATH_CH";
const COMM_FAIL: &str = "COMM_FAIL";
const UP_STATUS: &str = "UP_STATUS_INFO";
const UPF_INFO: &str = "UPF_INFO";
const QOS_MON: &str = "QOS_MON";
const ROUTE_OUTCOME: &str = "TRAFF_ROUTE_REQ_OUTCOME";
const QOS_FLOW_CHANGE: &str = "QOS_FLOW_CHANGE";
const SIM_CONN_FAIL: &str = "SIM_CONN_FAIL";
const SIGNALLING: &str = "SIGNALLING_INFO";
const DISPERSION: &str = "DISPERSION";
const SUPPORTED: &[&str] = &[
    DISPERSION,
    SIGNALLING,
    SIM_CONN_FAIL,
    QOS_FLOW_CHANGE,
    ROUTE_OUTCOME,
    QOS_MON,
    UP_PATH,
    COMM_FAIL,
    UP_STATUS,
    UPF_INFO,
    ESTABLISHED,
    RELEASED,
    ADDRESS,
    PLMN,
    ACCESS_TYPE,
    RAT_TYPE,
    QFI_ALLOC,
    QFI_DEALLOC,
    DELIVERY,
];

/// Where the UE has the session, as the AMF last told: its access type
/// (TS 29.571 `AccessType`), RAT type (`RatType`) and serving network
/// (`PlmnIdNid`).
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Access {
    pub an_type: Option<Value>,
    pub rat_type: Option<Value>,
    pub plmn: Option<Value>,
}

/// What happened to a session, as reported.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum Happened {
    Established,
    Released,
    AddressAdded,
    AddressRemoved,
    Plmn,
    AccessType,
    RatType,
    QfiAllocated(u8),
    QfiDeallocated(u8),
    /// Downlink data delivery status: `BUFFERED` or `TRANSMITTED`.
    Delivery(&'static str),
    /// The user plane path changed: the session's
    /// [`Session::with_dnai_change`].
    UpPath,
    /// The user plane path is about to change (early notification).
    UpPathEarly,
    /// Traffic routing was installed, or could not be: the session's
    /// [`Session::with_route_outcome`].
    RouteOutcome,
    /// A PCC rule's traffic went to another QoS flow: the session's
    /// `flow_change`.
    QosFlowChange,
    /// The session was released in an SSC mode 3 anchor change before a
    /// new session took its place.
    SimConnFailure,
    /// A 5GSM message came from the UE: the session's
    /// [`Session::with_sm_nas_from_ue`].
    Signalling,
    /// The access network failed the session: the session's
    /// [`Session::with_comm_failure`].
    CommFailure,
    /// The user plane was activated or deactivated.
    UpStatus,
    /// The UPF serving the session, at establishment or after a change.
    UpfInfo,
    /// The UPF measured a QoS flow of the session: the session's
    /// [`Session::with_qos_measurement`].
    QosMon,
}

/// Downlink data that came for a UE in CM-IDLE: the QoS flow, and the
/// traffic descriptor (`DddTrafficDescriptor`) of the PCC rule it matched.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Downlink {
    pub qfi: u8,
    pub descriptor: Option<Value>,
}

impl Happened {
    fn event(self) -> &'static str {
        match self {
            Happened::Established => ESTABLISHED,
            Happened::Released => RELEASED,
            Happened::AddressAdded | Happened::AddressRemoved => ADDRESS,
            Happened::Plmn => PLMN,
            Happened::AccessType => ACCESS_TYPE,
            Happened::RatType => RAT_TYPE,
            Happened::QfiAllocated(_) => QFI_ALLOC,
            Happened::QfiDeallocated(_) => QFI_DEALLOC,
            Happened::Delivery(_) => DELIVERY,
            Happened::UpPath | Happened::UpPathEarly => UP_PATH,
            Happened::CommFailure => COMM_FAIL,
            Happened::UpStatus => UP_STATUS,
            Happened::UpfInfo => UPF_INFO,
            Happened::QosMon => QOS_MON,
            Happened::RouteOutcome => ROUTE_OUTCOME,
            Happened::QosFlowChange => QOS_FLOW_CHANGE,
            Happened::SimConnFailure => SIM_CONN_FAIL,
            Happened::Signalling => SIGNALLING,
        }
    }
}

/// What is reported of a session at once (`immeRep`).
const STANDING: &[Happened] = &[
    Happened::Established,
    Happened::AddressAdded,
    Happened::Plmn,
    Happened::AccessType,
    Happened::RatType,
    Happened::UpStatus,
    Happened::UpfInfo,
];

/// What the events tell of a PDU session.
#[derive(Debug, Clone)]
pub(crate) struct Session {
    supi: String,
    gpsi: Option<String>,
    pdu_session_id: u8,
    dnn: String,
    s_nssai: SNssai,
    pdu_session_type: u8,
    ssc_mode: u8,
    ue_ipv4: Option<Ipv4Addr>,
    /// The UE's IPv6 /64 prefix.
    ue_ipv6: Option<std::net::Ipv6Addr>,
    access: Access,
    qfis: Vec<u8>,
    /// The DNAIs the session's local breakout moved from and to.
    dnai_change: Option<(Option<String>, Option<String>)>,
    /// The internal group IDs of the UE.
    group_ids: Vec<String>,
    /// The `CommunicationFailure` the access network gave.
    comm_failure: Option<Value>,
    /// The downlink data buffered for the UE.
    downlink: Option<Downlink>,
    /// Whether its user plane is up, and its N4 session (the SMF's SEID).
    up_active: bool,
    local_seid: u64,
    /// The UPF serving it, by index.
    upf: usize,
    /// A QoS flow measured, and what was (`QosMonitoringReport` fields).
    qos_measurement: Option<(u8, serde_json::Map<String, Value>)>,
    /// A `TraffRouteReqOutcome`.
    route_outcome: Option<Value>,
    /// Its PCC rules' traffic and their QoS flows.
    traffic: Vec<crate::qos::Traffic>,
    /// Traffic that went to another QoS flow.
    flow_change: Option<crate::qos::Traffic>,
    /// A 5GSM message from the UE: its name and when it came.
    sm_nas: Option<(&'static str, DateTime<Utc>)>,
    /// Whether the DN-AAA authenticated it (a PDU_SES_AUTH transaction).
    authenticated: bool,
}

impl Session {
    /// With its local breakout moved from DNAI `source` to `target`.
    pub fn with_dnai_change(mut self, source: Option<String>, target: Option<String>) -> Self {
        self.dnai_change = Some((source, target));
        self
    }

    /// With the access network's NGAP cause (group, value).
    pub fn with_comm_failure(mut self, (group, value): (u8, u8)) -> Self {
        self.comm_failure = Some(json!({ "ranReleaseCode": { "group": group, "value": value } }));
        self
    }

    /// With QoS flow `qfi`'s measurement (`dlDelays`, `ulDataRate`, ...).
    pub fn with_qos_measurement(mut self, qfi: u8, measured: serde_json::Map<String, Value>) -> Self {
        self.qos_measurement = Some((qfi, measured));
        self
    }

    /// With the 5GSM message `name` that came from the UE at `at`.
    pub fn with_sm_nas_from_ue(mut self, name: &'static str, at: DateTime<Utc>) -> Self {
        self.sm_nas = Some((name, at));
        self
    }

    /// With the outcome of installing traffic routing (`TraffRouteReqOutcome`).
    pub fn with_route_outcome(mut self, outcome: Value) -> Self {
        self.route_outcome = Some(outcome);
        self
    }
}

impl From<&SmContext> for Session {
    fn from(c: &SmContext) -> Self {
        Session {
            supi: c.supi.clone(),
            gpsi: c.gpsi.clone(),
            pdu_session_id: c.pdu_session_id,
            dnn: c.dnn.clone(),
            s_nssai: c.s_nssai,
            pdu_session_type: c.pdu_session_type,
            ssc_mode: c.ssc_mode,
            ue_ipv4: c.ue_ipv4,
            // An Unstructured session's prefix is the SMF's own (its N6
            // tunnel), not the UE's.
            ue_ipv6: c
                .ue_ipv6
                .filter(|_| c.pdu_session_type != crate::gsm::PDU_SESSION_TYPE_UNSTRUCTURED),
            access: c.access.clone(),
            qfis: std::iter::once(crate::gsm::DEFAULT_QFI)
                .chain(c.qos.flows().iter().map(|f| f.qfi))
                .collect(),
            dnai_change: None,
            group_ids: c.internal_group_ids.clone(),
            comm_failure: None,
            downlink: c.downlink_buffered.clone(),
            up_active: c.gnb_n3.is_some(),
            local_seid: c.local_seid,
            upf: c.upf,
            qos_measurement: None,
            route_outcome: None,
            traffic: c.qos.traffic(),
            flow_change: None,
            sm_nas: None,
            authenticated: c.dn_aaa.is_some(),
        }
    }
}

#[derive(Debug)]
struct Subscription {
    /// The subscription as created (with its `subId`), for GET.
    request: Value,
    supi: Option<String>,
    gpsi: Option<String>,
    group_id: Option<String>,
    pdu_session_id: Option<u8>,
    dnn: Option<String>,
    s_nssai: Option<SNssai>,
    events: Vec<String>,
    /// The delivery statuses `DDDS` reports, if not all.
    ddd_stati: Option<Vec<String>>,
    /// The traffic descriptors `DDDS` reports, if not all.
    ddd_descriptors: Vec<Value>,
    /// The applications and IP flows (as the SMF writes them)
    /// `QOS_FLOW_CHANGE` reports, if not all.
    app_ids: Vec<String>,
    flow_descs: Vec<String>,
    /// Whether `UP_PATH_CH` is reported before the change (early) and
    /// after it (late).
    up_path: (bool, bool),
    /// For `DISPERSION`: what is collected, and so far in this period.
    dispersion: Option<Dispersion>,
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
        let text = |k: &str| body[k].as_str().map(str::to_string);
        let (supi, gpsi, group_id) = (text("supi"), text("gpsi"), text("groupId"));
        if supi.is_none() && gpsi.is_none() && group_id.is_none() && body["anyUeInd"] != true {
            return Err(
                SbiError::new(Cause::MandatoryIeMissing, "neither supi, gpsi, groupId nor anyUeInd")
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
        let mut ddd_stati = None;
        let mut ddd_descriptors = Vec::new();
        let mut up_path = (false, true);
        let (mut app_ids, mut flow_descs) = (Vec::new(), Vec::new());
        for (i, s) in subs.iter().enumerate() {
            let event = s["event"].as_str().unwrap_or_default();
            if !SUPPORTED.contains(&event) {
                return Err(
                    SbiError::new(Cause::MandatoryIeIncorrect, format!("event {event} is not supported"))
                        .with_invalid_param(format!("/eventSubs/{i}/event"), "not supported"),
                );
            }
            if event == DELIVERY
                && let Some(stati) = s["dddStati"].as_array()
            {
                ddd_stati = Some(stati.iter().filter_map(|s| s.as_str().map(str::to_string)).collect());
            }
            if event == DELIVERY
                && let Some(descriptors) = s["dddTraDescriptors"].as_array()
            {
                ddd_descriptors.extend(descriptors.iter().cloned());
            }
            if event == QOS_FLOW_CHANGE {
                let texts = |k: &str| -> Vec<String> {
                    s[k].as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(|v| v.as_str().map(str::to_string))
                        .collect()
                };
                app_ids.extend(texts("appIds"));
                // Written as the SMF writes its own, so that they compare.
                flow_descs.extend(texts("flowDescs").into_iter().map(|d| {
                    d.parse::<corus_types::flow::FlowDescription>()
                        .map_or(d, |f| f.to_string())
                }));
            }
            if event == UP_PATH {
                up_path = match s["dnaiChgType"].as_str() {
                    None | Some("LATE") => (false, true),
                    Some("EARLY") => (true, false),
                    Some("EARLY_LATE") => (true, true),
                    Some(other) => {
                        return Err(SbiError::new(
                            Cause::MandatoryIeIncorrect,
                            format!("dnaiChgType {other} is not supported"),
                        )
                        .with_invalid_param(format!("/eventSubs/{i}/dnaiChgType"), "not supported"));
                    }
                };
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
        let dispersion = match subs.iter().position(|s| s["event"] == DISPERSION) {
            None => None,
            Some(i) => {
                let period = body["repPeriod"]
                    .as_u64()
                    .filter(|p| *p > 0 && body["notifMethod"] == "PERIODIC")
                    .ok_or_else(|| {
                        SbiError::new(
                            Cause::MandatoryIeIncorrect,
                            "DISPERSION is reported periodically: notifMethod PERIODIC with a repPeriod",
                        )
                        .with_invalid_param("/repPeriod", "missing")
                    })?;
                let s = &subs[i];
                Some(Dispersion {
                    period,
                    transactions: s["transacDispInd"] == true,
                    metrics: s["transacMetrics"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(|m| m.as_str().map(str::to_string))
                        .collect(),
                    windows: HashMap::new(),
                })
            }
        };
        Ok(Subscription {
            request: body.clone(),
            supi,
            gpsi,
            group_id,
            pdu_session_id: body["pduSeId"].as_u64().and_then(|p| u8::try_from(p).ok()),
            dnn: text("dnn"),
            s_nssai,
            events,
            ddd_stati,
            ddd_descriptors,
            app_ids,
            flow_descs,
            up_path,
            dispersion,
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
            && self.group_id.as_ref().is_none_or(|g| session.group_ids.contains(g))
            && self.pdu_session_id.is_none_or(|p| p == session.pdu_session_id)
            && self.dnn.as_ref().is_none_or(|d| d.eq_ignore_ascii_case(&session.dnn))
            && self.s_nssai.is_none_or(|s| s == session.s_nssai)
    }

    /// The reports of `happened` the subscription wants, for `session`.
    fn reports(&self, session: &Session, happened: &[Happened], upfs: &[Value]) -> Vec<Value> {
        happened
            .iter()
            .filter(|h| self.wants(**h, session))
            .filter_map(|h| report(*h, session, upfs))
            .collect()
    }

    fn wants(&self, happened: Happened, session: &Session) -> bool {
        if !self.events.iter().any(|e| e == happened.event()) {
            return false;
        }
        let status = match happened {
            Happened::UpPathEarly => return self.up_path.0,
            Happened::UpPath => return self.up_path.1,
            Happened::QosFlowChange => {
                let Some(t) = &session.flow_change else { return false };
                return (self.app_ids.is_empty() && self.flow_descs.is_empty())
                    || t.app_id.as_ref().is_some_and(|a| self.app_ids.contains(a))
                    || t.flows.iter().any(|f| self.flow_descs.contains(f));
            }
            Happened::Delivery(status) => status,
            _ => return true,
        };
        let status_wanted = self
            .ddd_stati
            .as_ref()
            .is_none_or(|stati| stati.iter().any(|s| s == status));
        // Each field a descriptor has must be the data's.
        let descriptor_wanted = self.ddd_descriptors.is_empty()
            || session
                .downlink
                .as_ref()
                .and_then(|d| d.descriptor.as_ref())
                .is_some_and(|d| {
                    self.ddd_descriptors.iter().any(|wanted| {
                        wanted
                            .as_object()
                            .is_some_and(|w| !w.is_empty() && w.iter().all(|(k, v)| d.get(k) == Some(v)))
                    })
                });
        status_wanted && descriptor_wanted
    }
}

/// What a `DISPERSION` subscription collects (`transacDispInd`,
/// `transacMetrics`) and has collected this period, by SUPI and PDU
/// session ID.
#[derive(Debug)]
struct Dispersion {
    /// `repPeriod`, seconds.
    period: u64,
    transactions: bool,
    metrics: Vec<String>,
    windows: HashMap<(String, u8), Window>,
}

/// A PDU session's traffic and transactions in one period.
#[derive(Debug)]
struct Window {
    start: DateTime<Utc>,
    session: Session,
    uplink: u64,
    downlink: u64,
    /// The UPFs that carried its traffic, by index.
    upfs: Vec<usize>,
    transactions: Vec<(&'static str, u64)>,
}

/// What a session did, for `DISPERSION`.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Dispersed {
    /// Traffic a UPF (by index) reported, in octets.
    Volume { uplink: u64, downlink: u64, upf: usize },
    /// A session management transaction (`TransactionMetric`).
    Transaction(&'static str),
}

/// The subscriptions and the queue of notifications.
#[derive(Debug)]
pub(crate) struct Events {
    subscriptions: Mutex<HashMap<String, Subscription>>,
    /// Each UPF's `UpfInformation`, by index.
    upfs: Mutex<Vec<Value>>,
    queue: mpsc::UnboundedSender<(String, Value)>,
    queued: Mutex<Option<mpsc::UnboundedReceiver<(String, Value)>>>,
}

impl Default for Events {
    fn default() -> Self {
        let (queue, rx) = mpsc::unbounded_channel();
        Events {
            subscriptions: Mutex::default(),
            upfs: Mutex::default(),
            queue,
            queued: Mutex::new(Some(rx)),
        }
    }
}

impl Events {
    /// Send queued notifications, one after another, until the SMF goes.
    pub fn start(smf: &Arc<Smf>) {
        *smf.events.upfs.lock().unwrap_or_else(|e| e.into_inner()) =
            smf.upfs.iter().map(|u| upf_information(u.config.n4.ip())).collect();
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
        let mut happened = vec![Happened::Established, Happened::AddressAdded, Happened::UpfInfo];
        happened.extend(session.qfis.iter().map(|&q| Happened::QfiAllocated(q)));
        self.happened(session, &happened);
        self.dispersed(session, Dispersed::Transaction("PDU_SES_EST"));
        if session.authenticated {
            self.dispersed(session, Dispersed::Transaction("PDU_SES_AUTH"));
        }
    }

    /// The session is released.
    pub fn released(&self, session: &Session) {
        let mut happened = vec![Happened::Released, Happened::AddressRemoved];
        happened.extend(session.qfis.iter().map(|&q| Happened::QfiDeallocated(q)));
        self.happened(session, &happened);
        self.dispersed(session, Dispersed::Transaction("PDU_SES_REL"));
    }

    /// What the `DISPERSION` subscriptions covering the session collect:
    /// traffic the UPFs reported, a transaction.
    pub fn dispersed(&self, session: &Session, what: Dispersed) {
        let now = Utc::now();
        let mut subscriptions = self.subscriptions.lock().unwrap_or_else(|e| e.into_inner());
        for s in subscriptions.values_mut() {
            if !s.covers(session) {
                continue;
            }
            let Some(d) = s.dispersion.as_mut() else { continue };
            if let Dispersed::Transaction(metric) = what
                && (!d.transactions || !(d.metrics.is_empty() || d.metrics.iter().any(|m| m == metric)))
            {
                continue;
            }
            let w = d
                .windows
                .entry((session.supi.clone(), session.pdu_session_id))
                .or_insert_with(|| Window {
                    start: now,
                    session: session.clone(),
                    uplink: 0,
                    downlink: 0,
                    upfs: Vec::new(),
                    transactions: Vec::new(),
                });
            w.session = session.clone();
            match what {
                Dispersed::Volume { uplink, downlink, upf } => {
                    w.uplink += uplink;
                    w.downlink += downlink;
                    if !w.upfs.contains(&upf) {
                        w.upfs.push(upf);
                    }
                }
                Dispersed::Transaction(metric) => match w.transactions.iter_mut().find(|(m, _)| *m == metric) {
                    Some((_, n)) => *n += 1,
                    None => w.transactions.push((metric, 1)),
                },
            }
        }
    }

    /// Report what subscription `id` collected for `DISPERSION` this
    /// period, one report per PDU session, and start the next period.
    /// Whether the subscription goes on.
    fn report_dispersion(&self, id: &str) -> Option<u64> {
        let now = Utc::now();
        let upfs = self.upfs.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let mut subscriptions = self.subscriptions.lock().unwrap_or_else(|e| e.into_inner());
        let s = subscriptions.get_mut(id).filter(|s| !s.expired())?;
        let d = s.dispersion.as_mut()?;
        let period = d.period;
        let at = |t: DateTime<Utc>| t.to_rfc3339_opts(SecondsFormat::Millis, true);
        let reports: Vec<Value> = d
            .windows
            .drain()
            .map(|(_, w)| {
                let mut r = json!({
                    "event": DISPERSION,
                    "timeStamp": at(now),
                    "supi": w.session.supi,
                    "pduSeId": w.session.pdu_session_id,
                });
                if let Some(gpsi) = &w.session.gpsi {
                    r["gpsi"] = json!(gpsi);
                }
                if !w.upfs.is_empty() {
                    r["dataVolInfoData"] = json!([{
                        "dataVol": {
                            "startTimeStamp": at(w.start),
                            "endTimeStamp": at(now),
                            "uplinkVolume": w.uplink,
                            "downlinkVolume": w.downlink,
                        },
                        "upfIds": w.upfs.iter().filter_map(|u| upfs.get(*u)).collect::<Vec<_>>(),
                    }]);
                }
                if !w.transactions.is_empty() {
                    let snssai = crate::pdu_session::snssai_json(&w.session.s_nssai);
                    r["transacInfos"] = json!(
                        w.transactions
                            .iter()
                            .map(|(m, n)| json!({ "transaction": n, "snssai": snssai, "transacMetrics": [m] }))
                            .collect::<Vec<_>>()
                    );
                }
                r
            })
            .collect();
        if !reports.is_empty() {
            if let Some(r) = &mut s.remaining {
                *r -= 1;
            }
            let notification = json!({ "notifId": s.notif_id, "eventNotifs": reports });
            let _ = self.queue.send((s.notif_uri.clone(), notification));
        }
        subscriptions.retain(|_, s| !s.expired());
        Some(period)
    }

    /// Report subscription `id`'s `DISPERSION` every period, for as long
    /// as it has one.
    fn disperse_periodically(smf: &Arc<Smf>, id: String, period: u64) {
        let smf = Arc::downgrade(smf);
        tokio::spawn(async move {
            let mut period = period;
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(period)).await;
                let Some(smf) = smf.upgrade() else { return };
                match smf.events.report_dispersion(&id) {
                    Some(p) => period = p,
                    None => return,
                }
            }
        });
    }

    /// The session's QoS flows went from `before`'s to the session's: the
    /// QFIs set up and those gone; and the PCC rules' traffic that went to
    /// another QoS flow (a new rule's from the default one, a removed
    /// rule's back to it).
    pub fn flows_changed(&self, session: &Session, before: &Session) {
        let old = &before.qfis;
        let happened: Vec<Happened> = session
            .qfis
            .iter()
            .filter(|q| !old.contains(q))
            .map(|&q| Happened::QfiAllocated(q))
            .chain(
                old.iter()
                    .filter(|q| !session.qfis.contains(q))
                    .map(|&q| Happened::QfiDeallocated(q)),
            )
            .collect();
        if !happened.is_empty() {
            self.happened(session, &happened);
        }
        let qfi_of = |traffic: &[crate::qos::Traffic], rule: &str| {
            traffic
                .iter()
                .find(|t| t.rule == rule)
                .map_or(crate::gsm::DEFAULT_QFI, |t| t.qfi)
        };
        let moved = session
            .traffic
            .iter()
            .filter(|t| qfi_of(&before.traffic, &t.rule) != t.qfi)
            .cloned()
            .chain(
                before
                    .traffic
                    .iter()
                    .filter(|t| !session.traffic.iter().any(|n| n.rule == t.rule))
                    .filter(|t| t.qfi != crate::gsm::DEFAULT_QFI)
                    .map(|t| crate::qos::Traffic {
                        qfi: crate::gsm::DEFAULT_QFI,
                        ..t.clone()
                    }),
            );
        for change in moved {
            let mut s = session.clone();
            s.flow_change = Some(change);
            self.happened(&s, &[Happened::QosFlowChange]);
        }
    }

    /// Report the events to the subscriptions that want them.
    pub fn happened(&self, session: &Session, happened: &[Happened]) {
        let upfs = self.upfs.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let mut subscriptions = self.subscriptions.lock().unwrap_or_else(|e| e.into_inner());
        subscriptions.retain(|_, s| !s.expired());
        for (id, s) in subscriptions.iter_mut() {
            if !s.covers(session) {
                continue;
            }
            let reports = s.reports(session, happened, &upfs);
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

    /// Report `happened` straight to `uri` with `notif_id`, outside any
    /// subscription: QoS monitoring a PCF decision asks to go to its
    /// `notifyUri`, with its `notifyCorreId` (TS 29.512
    /// `QosMonitoringData`); and UP path changes an AF asks for through
    /// the PCF (`upPathChgEvent`), with `ack_uri` if the AF is to
    /// acknowledge.
    pub fn notify(&self, uri: &str, notif_id: &str, session: &Session, happened: Happened, ack_uri: Option<&str>) {
        let upfs = self.upfs.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let Some(r) = report(happened, session, &upfs) else {
            return;
        };
        let mut notification = json!({ "notifId": notif_id, "eventNotifs": [r] });
        if let Some(ack) = ack_uri {
            notification["ackUri"] = json!(ack);
        }
        let _ = self.queue.send((uri.to_string(), notification));
    }

    /// The number of subscriptions.
    pub fn count(&self) -> usize {
        self.subscriptions.lock().unwrap_or_else(|e| e.into_inner()).len()
    }
}

/// The `EventNotification` of `event` for `session`; `up` tells whether
/// the session is established (for the address change).
/// The report of `happened`, if there is something to tell.
/// The session's addresses as `v4` and `v6` (an IPv6 prefix, `/64`).
fn addresses(r: &mut Value, session: &Session, v4: &str, v6: &str) {
    if let Some(a) = session.ue_ipv4 {
        r[v4] = json!(a.to_string());
    }
    if let Some(p) = session.ue_ipv6 {
        r[v6] = json!(format!("{p}/64"));
    }
}

/// A UPF's `UpfInformation` (TS 29.508): its N4 address, as its ID too.
fn upf_information(address: std::net::IpAddr) -> Value {
    let ip = match address {
        std::net::IpAddr::V4(a) => json!({ "ipv4Addr": a.to_string() }),
        std::net::IpAddr::V6(a) => json!({ "ipv6Addr": a.to_string() }),
    };
    json!({ "upfId": address.to_string(), "upfAddr": { "ipAddr": ip } })
}

fn report(happened: Happened, session: &Session, upfs: &[Value]) -> Option<Value> {
    let mut r = json!({
        "event": happened.event(),
        "timeStamp": Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
        "supi": session.supi,
        "pduSeId": session.pdu_session_id,
    });
    if let Some(gpsi) = &session.gpsi {
        r["gpsi"] = json!(gpsi);
    }
    let access = &session.access;
    match happened {
        Happened::Established => {
            r["dnn"] = json!(session.dnn);
            r["snssai"] = crate::pdu_session::snssai_json(&session.s_nssai);
            r["pduSessType"] = json!(crate::policy::pdu_session_type_name(session.pdu_session_type));
            r["sscMode"] = json!(crate::gsm::ssc_mode_name(session.ssc_mode));
            addresses(&mut r, session, "ipv4Addr", "ipv6Prefix");
        }
        Happened::Released => {}
        Happened::AddressAdded => addresses(&mut r, session, "adIpv4Addr", "adIpv6Prefix"),
        Happened::AddressRemoved => addresses(&mut r, session, "reIpv4Addr", "reIpv6Prefix"),
        Happened::Plmn => r["plmnId"] = access.plmn.clone()?,
        Happened::AccessType => r["accType"] = access.an_type.clone()?,
        Happened::RatType => r["ratType"] = access.rat_type.clone()?,
        Happened::QfiAllocated(qfi) | Happened::QfiDeallocated(qfi) => r["qfi"] = json!(qfi),
        Happened::Delivery(status) => {
            r["dddStatus"] = json!(status);
            if let Some(d) = &session.downlink {
                r["qfi"] = json!(d.qfi);
                if let Some(descriptor) = &d.descriptor {
                    r["dddTraDescriptor"] = descriptor.clone();
                }
            }
        }
        Happened::CommFailure => r["commFailure"] = session.comm_failure.clone()?,
        Happened::UpStatus => {
            let status = if session.up_active { "ACTIVATED" } else { "DEACTIVATED" };
            r["pduSessInfos"] = json!([{
                "pduSessId": session.pdu_session_id,
                "sessInfo": { "n4SessId": session.local_seid.to_string(), "pduSessStatus": status },
            }]);
        }
        Happened::UpfInfo => r["upfInfo"] = upfs.get(session.upf)?.clone(),
        Happened::RouteOutcome => r["traffRouteReqOutcome"] = session.route_outcome.clone()?,
        Happened::Signalling => {
            let (name, at) = session.sm_nas?;
            r["smNasFromUe"] = json!({
                "smNasType": name,
                "timeStamp": at.to_rfc3339_opts(SecondsFormat::Millis, true),
            });
            r["dnns"] = json!([session.dnn]);
            r["snssais"] = json!([crate::pdu_session::snssai_json(&session.s_nssai)]);
        }
        Happened::SimConnFailure => {
            r["dnn"] = json!(session.dnn);
            r["snssai"] = crate::pdu_session::snssai_json(&session.s_nssai);
            addresses(&mut r, session, "sourceUeIpv4Addr", "sourceUeIpv6Prefix");
        }
        Happened::QosFlowChange => {
            let t = session.flow_change.as_ref()?;
            r["qfi"] = json!(t.qfi);
            if let Some(a) = &t.app_id {
                r["appId"] = json!(a);
            }
            if !t.flows.is_empty() {
                r["flowDescs"] = json!(t.flows);
            }
        }
        Happened::QosMon => {
            let (qfi, measured) = session.qos_measurement.as_ref()?;
            r["qfi"] = json!(qfi);
            for (k, v) in measured {
                r[k] = v.clone();
            }
        }
        Happened::UpPath | Happened::UpPathEarly => {
            let (source, target) = session.dnai_change.as_ref()?;
            if let Some(d) = source {
                r["sourceDnai"] = json!(d);
            }
            if let Some(d) = target {
                r["targetDnai"] = json!(d);
            }
            r["dnaiChgType"] = json!(if happened == Happened::UpPath { "LATE" } else { "EARLY" });
        }
    }
    Some(r)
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
    let upfs = smf.events.upfs.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let reports: Vec<Value> = sessions
        .iter()
        .filter(|session| s.covers(session))
        .flat_map(|session| s.reports(session, STANDING, &upfs))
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
    if let Some(d) = subscription.dispersion.as_ref().filter(|_| !subscription.expired()) {
        Events::disperse_periodically(&smf, id.clone(), d.period);
    }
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
    // A period already running goes on, at the new period.
    if let (None, Some(d)) = (&old.dispersion, &subscription.dispersion) {
        Events::disperse_periodically(&smf, id.clone(), d.period);
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    fn session(groups: &[&str], downlink: Option<Downlink>) -> Session {
        let context = SmContext {
            supi: "imsi-001010000000001".into(),
            pdu_session_id: 1,
            dnn: "internet".into(),
            internal_group_ids: groups.iter().map(|g| g.to_string()).collect(),
            downlink_buffered: downlink,
            ..Default::default()
        };
        Session::from(&context)
    }

    fn subscription(body: Value) -> Subscription {
        let mut body = body;
        body["notifUri"] = json!("http://nef.example/notify");
        body["notifId"] = json!("n");
        Subscription::parse(&body).unwrap()
    }

    #[test]
    fn group_subscriptions_cover_the_group() {
        let s = subscription(json!({
            "groupId": "0000000a-001-01-01",
            "eventSubs": [{ "event": "PDU_SES_EST" }],
        }));
        assert!(s.covers(&session(&["0000000a-001-01-01"], None)));
        assert!(!s.covers(&session(&["0000000b-001-01-01"], None)));
        assert!(!s.covers(&session(&[], None)));
        // Neither a UE, a group nor any UE: refused.
        let mut body = json!({ "notifUri": "http://nef.example/notify", "notifId": "n",
            "eventSubs": [{ "event": "PDU_SES_EST" }] });
        assert!(Subscription::parse(&body).is_err());
        body["anyUeInd"] = json!(true);
        assert!(Subscription::parse(&body).is_ok());
    }

    #[test]
    fn delivery_status_by_traffic_descriptor() {
        let s = subscription(json!({
            "anyUeInd": true,
            "eventSubs": [{ "event": "DDDS", "dddTraDescriptors": [{ "ipv4Addr": "198.51.100.7", "portNumber": 5060 }] }],
        }));
        let from = |descriptor: Option<Value>| session(&[], Some(Downlink { qfi: 5, descriptor }));
        let matching = from(Some(json!({ "ipv4Addr": "198.51.100.7", "portNumber": 5060 })));
        assert!(s.wants(Happened::Delivery("BUFFERED"), &matching));
        let report = report(Happened::Delivery("BUFFERED"), &matching, &[]).unwrap();
        assert_eq!(report["qfi"], 5);
        assert_eq!(report["dddTraDescriptor"]["portNumber"], 5060);
        // Another port, or data for the default flow (no descriptor).
        assert!(!s.wants(
            Happened::Delivery("BUFFERED"),
            &from(Some(json!({ "ipv4Addr": "198.51.100.7", "portNumber": 443 })))
        ));
        assert!(!s.wants(Happened::Delivery("BUFFERED"), &from(None)));
        // Without descriptors, all of it.
        let all = subscription(json!({ "anyUeInd": true, "eventSubs": [{ "event": "DDDS" }] }));
        assert!(all.wants(Happened::Delivery("DISCARDED"), &from(None)));
    }
}
