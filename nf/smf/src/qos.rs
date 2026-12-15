//! QoS flows from PCC rules (TS 23.501 §5.7, TS 23.503 §6.3, TS 29.513
//! §6.2.2): the SMF binds each PCC rule's QoS data to a QoS flow and turns
//! the rule into a QoS rule for the UE (TS 24.501 §9.11.4.13), a QoS flow
//! for the gNB (TS 38.413 §9.3.4.1) and PDRs with SDF filters and a QER for
//! the UPF (TS 29.244 §5.2.1).
//!
//! Binding is by QoS data: each PCC rule's QoS data gets its own QoS flow
//! (QFI 2 up; QFI 1 is the session's default flow). QFIs, QoS rule IDs and
//! PFCP rule IDs stay with their PCC rule and QoS data for the life of the
//! session, so a policy update changes only what changed.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};

use corus_types::flow::{FlowDescription, FlowDirection, Local};
use serde_json::Value;

/// An Ethernet flow from a PCC rule's `ethFlowDescription` (TS 29.514
/// §5.6.2.17), as the UPF matches it: the peer's MAC address, the
/// Ethertype and a VLAN ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct EthFlow {
    /// The data network side's MAC address: the source of downlink frames,
    /// the destination of uplink ones.
    pub remote_mac: Option<[u8; 6]>,
    pub ethertype: u16,
    pub c_vid: Option<u16>,
    pub s_vid: Option<u16>,
}

/// A PCC rule's packet filter: an IP flow for IP sessions, an Ethernet
/// flow for Ethernet ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Filter {
    Ip(FlowDescription),
    Ethernet(EthFlow),
}

/// A packet filter and the direction it applies to.
pub type DirectedFilter = (Filter, FlowDirection);

/// A PCC rule as the SMF applies it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PccRule {
    pub precedence: u8,
    #[serde(with = "crate::kept::filters")]
    pub filters: Vec<(Filter, FlowDirection)>,
    /// Its QoS data's ID.
    pub qos: String,
    /// Its traffic control data's ID, if it has one.
    pub tc: Option<String>,
    /// Its charging data's ID, if it has one (else the default rating
    /// group, ADR 0017).
    #[serde(default)]
    pub chg: Option<String>,
    /// Its usage monitoring data's ID, if it has one (ADR 0017).
    #[serde(default)]
    pub um: Option<String>,
    /// Its QoS monitoring data's ID, if it has one (ADR 0008).
    #[serde(default)]
    pub qm: Option<String>,
    /// The application its traffic is (`appId`), if it says.
    #[serde(default)]
    pub app_id: Option<String>,
}

/// QoS monitoring data (TS 29.512 `QosMonitoringData`, ADR 0008): what the
/// UPF measures on the QoS flows of the PCC rules that refer to it, when it
/// reports, and where the SMF sends the measurements (to `notifyUri`, or
/// else to the PCF).
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct QosMonitoring {
    /// What to measure: PFCP's Requested QoS Monitoring flags.
    pub requested: u16,
    pub event_triggered: bool,
    pub periodic: bool,
    /// Packet delay thresholds, ms: DL, UL, round trip.
    pub delay_thresholds: (Option<u32>, Option<u32>, Option<u32>),
    /// Congestion thresholds: DL, UL.
    pub congestion_thresholds: (Option<u16>, Option<u16>),
    /// Data rate thresholds, kbit/s: DL, UL.
    pub rate_thresholds: (Option<u64>, Option<u64>),
    /// The minimum wait between event triggered reports, and the
    /// reporting period, s.
    pub wait_time: Option<u32>,
    pub period: Option<u32>,
    pub notify_uri: Option<String>,
    pub notify_correlation: Option<String>,
}

impl QosMonitoring {
    /// The UPF's control for it, on the QoS flows `qfis`.
    pub fn control(&self, qfis: Vec<u8>) -> corus_pfcp::ies::QosMonitoringControl {
        corus_pfcp::ies::QosMonitoringControl {
            qfis,
            requested: self.requested,
            event_triggered: self.event_triggered,
            periodic: self.periodic,
            delay_thresholds: self.delay_thresholds,
            minimum_wait: self.wait_time,
            measurement_period: self.period,
            rate_thresholds: self.rate_thresholds,
            congestion_thresholds: self.congestion_thresholds,
        }
    }

    /// A measurement as TS 29.512 `QosMonitoringReport` (and TS 29.508
    /// `EventNotification`) give one: delays in ms, the delay measurement
    /// failure, data rates and congestion; only what was asked for.
    pub fn measured(&self, m: &corus_pfcp::ies::QosMeasurement) -> serde_json::Map<String, Value> {
        use corus_pfcp::ies::requested_qos as rq;
        let asked = |flag: u16| self.requested & flag != 0;
        let mut r = serde_json::Map::new();
        for (flag, key, delay) in [
            (rq::DLPD, "dlDelays", m.dl_delay),
            (rq::ULPD, "ulDelays", m.ul_delay),
            (rq::RPPD, "rtDelays", m.rt_delay),
        ] {
            if let Some(d) = delay.filter(|_| asked(flag)) {
                r.insert(key.into(), serde_json::json!([d]));
            }
        }
        if m.delay_failure && asked(rq::DLPD | rq::ULPD | rq::RPPD) {
            r.insert("pdmf".into(), Value::Bool(true));
        }
        for (flag, key, rate) in [(rq::DLDR, "dlDataRate", m.dl_rate), (rq::ULDR, "ulDataRate", m.ul_rate)] {
            if let Some(kbps) = rate.filter(|_| asked(flag)) {
                r.insert(
                    key.into(),
                    Value::String(corus_sbi::bitrate::format(kbps.saturating_mul(1000))),
                );
            }
        }
        for (flag, key, c) in [
            (rq::DLCI, "dlCongInfo", m.dl_congestion),
            (rq::ULCI, "ulCongInfo", m.ul_congestion),
        ] {
            if let Some(c) = c.filter(|_| asked(flag)) {
                r.insert(key.into(), serde_json::json!(c));
            }
        }
        r
    }
}

/// An AF's event subscription in traffic control data: its
/// `notificationUri` and `notifCorreId`, if it has both.
fn notified_at(v: &Value) -> Option<(String, String)> {
    Some((
        v["notificationUri"].as_str()?.to_string(),
        v["notifCorreId"].as_str()?.to_string(),
    ))
}

/// A PCC rule's IP flow descriptions, as TS 29.514 `FlowDescription`s.
fn ip_flows(rule: &PccRule) -> Vec<String> {
    rule.filters
        .iter()
        .filter_map(|(f, _)| match f {
            Filter::Ip(d) => Some(d.to_string()),
            Filter::Ethernet(_) => None,
        })
        .collect()
}

/// QoS monitoring data from a decision, or why it cannot be had.
fn qos_monitoring(v: &Value) -> Result<QosMonitoring, String> {
    use corus_pfcp::ies::requested_qos as rq;
    let mut q = QosMonitoring::default();
    for p in v["reqQosMonParams"].as_array().into_iter().flatten() {
        q.requested |= match p.as_str() {
            Some("DOWNLINK") => rq::DLPD,
            Some("UPLINK") => rq::ULPD,
            Some("ROUND_TRIP") => rq::RPPD,
            Some("DOWNLINK_DATA_RATE") => rq::DLDR,
            Some("UPLINK_DATA_RATE") => rq::ULDR,
            Some("DOWNLINK_CONGESTION") => rq::DLCI,
            Some("UPLINK_CONGESTION") => rq::ULCI,
            Some("DOWNLINK_AVAILABLE_BITRATE") => rq::DLAB,
            Some("UPLINK_AVAILABLE_BITRATE") => rq::ULAB,
            _ => {
                tracing::warn!(parameter = %p, "QoS monitoring parameter not supported");
                0
            }
        };
    }
    if q.requested == 0 {
        return Err("no reqQosMonParams the SMF supports".into());
    }
    for f in v["repFreqs"].as_array().into_iter().flatten() {
        match f.as_str() {
            Some("EVENT_TRIGGERED") => q.event_triggered = true,
            Some("PERIODIC") => q.periodic = true,
            _ => tracing::warn!(frequency = %f, "QoS monitoring reporting frequency not supported"),
        }
    }
    if !q.event_triggered && !q.periodic {
        return Err("no repFreqs the SMF supports".into());
    }
    let uint = |k: &str| v[k].as_u64().map(|d| d.min(u64::from(u32::MAX)) as u32);
    q.delay_thresholds = (uint("repThreshDl"), uint("repThreshUl"), uint("repThreshRp"));
    let congestion = |k: &str| v[k].as_u64().map(|c| c.min(u64::from(u16::MAX)) as u16);
    q.congestion_thresholds = (congestion("conThreshDl"), congestion("conThreshUl"));
    let kbps = |k: &str| bitrate(&v[k]).map(|bps| bps.div_ceil(1000));
    q.rate_thresholds = (kbps("repThreshDatRateDl"), kbps("repThreshDatRateUl"));
    q.wait_time = uint("waitTime");
    q.period = uint("repPeriod");
    if q.periodic && q.period.is_none_or(|p| p == 0) {
        return Err("periodic reporting without repPeriod".into());
    }
    q.notify_uri = v["notifyUri"].as_str().map(str::to_string);
    q.notify_correlation = v["notifyCorreId"].as_str().map(str::to_string);
    Ok(q)
}

/// A usage limit (TS 29.512 `UsageMonitoringData`): volume in total,
/// uplink or downlink, in octets, and time, in seconds (H6b); reached
/// when any is.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Limit {
    pub total: Option<u64>,
    pub uplink: Option<u64>,
    pub downlink: Option<u64>,
    #[serde(default)]
    pub time: Option<u64>,
}

impl Limit {
    pub fn is_empty(&self) -> bool {
        !self.has_volume() && self.time.is_none()
    }

    pub fn has_volume(&self) -> bool {
        self.total.is_some() || self.uplink.is_some() || self.downlink.is_some()
    }

    /// Whether `uplink` and `downlink` octets, or `seconds`, reach it.
    pub fn reached(&self, uplink: u64, downlink: u64, seconds: u64) -> bool {
        self.total.is_some_and(|t| uplink + downlink >= t)
            || self.uplink.is_some_and(|u| uplink >= u)
            || self.downlink.is_some_and(|d| downlink >= d)
            || self.time.is_some_and(|t| seconds >= t)
    }
}

/// Usage monitoring data (TS 29.512 `UsageMonitoringData`, ADR 0017): its
/// volume and time threshold; a monitoring time, after which the next
/// threshold applies; the inactivity time after which time is not counted
/// (H6b); and, for a session-level key, the PCC rules left out of it.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct UsageMonitoring {
    pub threshold: Limit,
    pub monitoring_time: Option<chrono::DateTime<chrono::Utc>>,
    pub next: Limit,
    pub excluded: Vec<String>,
    #[serde(default)]
    pub inactivity: Option<u64>,
}

impl UsageMonitoring {
    /// Whether it is monitored by time.
    pub fn timed(&self) -> bool {
        self.threshold.time.is_some() || self.next.time.is_some()
    }
}

fn usage_monitoring(v: &Value) -> UsageMonitoring {
    let limit = |total: &str, uplink: &str, downlink: &str, time: &str| Limit {
        total: v[total].as_u64(),
        uplink: v[uplink].as_u64(),
        downlink: v[downlink].as_u64(),
        time: v[time].as_u64(),
    };
    UsageMonitoring {
        threshold: limit(
            "volumeThreshold",
            "volumeThresholdUplink",
            "volumeThresholdDownlink",
            "timeThreshold",
        ),
        monitoring_time: v["monitoringTime"]
            .as_str()
            .and_then(|t| chrono::DateTime::parse_from_rfc3339(t).ok())
            .map(|t| t.with_timezone(&chrono::Utc)),
        next: limit(
            "nextVolThreshold",
            "nextVolThresholdUplink",
            "nextVolThresholdDownlink",
            "nextTimeThreshold",
        ),
        inactivity: v["inactivityTime"].as_u64().filter(|i| *i > 0),
        excluded: v["exUsagePccRuleIds"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|r| r.as_str().map(str::to_string))
            .collect(),
    }
}

/// The usage monitoring data IDs a decision provides (`umDecs`), with
/// their thresholds armed again by it (ADR 0017).
pub fn monitoring_provided(decision: &Value) -> Vec<String> {
    decision["umDecs"]
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(_, v)| !v.is_null())
        .map(|(id, _)| id.clone())
        .collect()
}

/// The usage monitoring data a decision asks a report for now
/// (`lastReqUsageData`): `None` if it does not, else the IDs, or all
/// (`allUmIds`) as an empty list.
pub fn monitoring_requested(decision: &Value) -> Option<Vec<String>> {
    let r = decision.get("lastReqUsageData").filter(|r| r.is_object())?;
    if r["allUmIds"] == true {
        return Some(Vec::new());
    }
    Some(
        r["refUmIds"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|i| i.as_str().map(str::to_string))
            .collect(),
    )
}

/// What usage is reported to the CHF under (ADR 0017): a rating group, and
/// a service when the charging data asks for reports per service.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize)]
pub struct ChargingKey {
    pub rating_group: u32,
    pub service_id: Option<u32>,
}

/// Charging data (TS 29.512 `ChargingData`): its key, and whether it is
/// charged online (with quotas) or offline.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ChargingData {
    pub key: ChargingKey,
    pub online: bool,
    pub offline: bool,
    /// Charged by time (`meteringMethod` DURATION or DURATION_VOLUME):
    /// its usage reports carry the time (H6b).
    #[serde(default)]
    pub time: bool,
}

/// The URR of the default rating group (URR 1 is the session's total).
pub const DEFAULT_CHARGING_URR: u32 = 2;

/// Charging data, or why it cannot be used.
fn charging_data(v: &Value) -> Result<ChargingData, String> {
    let rating_group = v["ratingGroup"]
        .as_u64()
        .and_then(|r| u32::try_from(r).ok())
        .ok_or("no ratingGroup")?;
    let online = v["online"].as_bool().unwrap_or(false);
    // The CHF grants quota per rating group: an online one is measured
    // whole, by one URR that its quota goes on (ADR 0017).
    let service_id = (v["reportingLevel"] == "SER_ID_LEVEL" && !online)
        .then(|| v["serviceId"].as_u64().and_then(|s| u32::try_from(s).ok()))
        .flatten();
    let time = matches!(v["meteringMethod"].as_str(), Some("DURATION" | "DURATION_VOLUME"));
    if v["meteringMethod"] == "EVENT" {
        tracing::debug!("event metering is not supported; charged by volume");
    }
    Ok(ChargingData {
        key: ChargingKey {
            rating_group,
            service_id,
        },
        online,
        offline: v["offline"].as_bool().unwrap_or(!online),
        time,
    })
}

/// Allocation and retention priority (TS 29.571 §5.5.4.1, TS 23.501
/// §5.7.2.2): the priority level, whether the flow may pre-empt others,
/// and whether others may pre-empt it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Arp {
    pub priority: u8,
    pub may_preempt: bool,
    pub preemptable: bool,
}

impl Default for Arp {
    fn default() -> Self {
        Arp {
            priority: 8,
            may_preempt: false,
            preemptable: false,
        }
    }
}

impl Arp {
    /// From an `Arp`, with `default` for what it leaves out.
    pub fn from_json(v: &Value, default: Arp) -> Arp {
        Arp {
            priority: v["priorityLevel"]
                .as_u64()
                .and_then(|p| u8::try_from(p).ok())
                .filter(|p| (1..=15).contains(p))
                .unwrap_or(default.priority),
            may_preempt: v["preemptCap"]
                .as_str()
                .map_or(default.may_preempt, |c| c == "MAY_PREEMPT"),
            preemptable: v["preemptVuln"]
                .as_str()
                .map_or(default.preemptable, |c| c == "PREEMPTABLE"),
        }
    }

    pub fn to_json(self) -> Value {
        serde_json::json!({
            "priorityLevel": self.priority,
            "preemptCap": if self.may_preempt { "MAY_PREEMPT" } else { "NOT_PREEMPT" },
            "preemptVuln": if self.preemptable { "PREEMPTABLE" } else { "NOT_PREEMPTABLE" },
        })
    }
}

/// QoS data (TS 29.512 §5.6.2.8): the QoS of a flow. Bit rates in bit/s.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct QosData {
    pub five_qi: u8,
    pub arp: Arp,
    /// Maximum and guaranteed flow bit rates (uplink, downlink), for GBR.
    pub mbr: Option<(u64, u64)>,
    pub gbr: Option<(u64, u64)>,
    /// QoS notification control (`qnc`): the gNB is to say when it can no
    /// longer guarantee the flow's bit rate, and when it can again.
    pub qnc: bool,
}

/// Which directions of a PCC rule's traffic pass (traffic control data's
/// `flowStatus`, TS 29.512): gating.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Gate {
    pub uplink: bool,
    pub downlink: bool,
}

impl Gate {
    pub const OPEN: Gate = Gate {
        uplink: true,
        downlink: true,
    };
}

/// Why a PCC rule is not enforced: its `FailureCode` (TS 29.512), and what went wrong.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    pub rule: String,
    pub code: &'static str,
    pub reason: String,
}

/// A QoS flow other than the default one.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Flow {
    pub qfi: u8,
    pub qos: QosData,
}

/// A QoS rule for a PCC rule: its ID, precedence, QFI and filters, and
/// for the UPF, its gate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    pub id: u8,
    pub precedence: u8,
    pub qfi: u8,
    pub filters: Vec<(Filter, FlowDirection)>,
    pub gate: Gate,
    /// The traffic steering policy for its uplink (TS 29.512 §5.6.2.10
    /// `trafficSteeringPolIdUl`): the UPF's Forwarding Policy.
    pub steer_uplink: Option<String>,
    /// Where its uplink is redirected (`redirectInfo`, TS 29.512
    /// §5.6.2.13), if redirection is enabled.
    pub redirect: Option<corus_pfcp::ies::RedirectInformation>,
    /// The DNAIs its traffic is to be routed to (`routeToLocs`, TS 29.512
    /// §5.6.2.10), most preferred first: local breakout at an uplink
    /// classifier (ADR 0016).
    pub dnais: Vec<String>,
    /// The URR its usage is charged under (ADR 0017).
    pub charging_urr: u32,
    /// The URRs its usage is monitored by (ADR 0017): its own key's, and
    /// the session's unless it is left out.
    pub monitoring_urrs: Vec<u32>,
}

/// Traffic control data (TS 29.512 §5.6.2.10), as far as the UPF's
/// forwarding goes: its gate, uplink steering, redirection and the DNAIs
/// its traffic is routed to.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct TrafficControl {
    gate: Gate,
    steer_uplink: Option<String>,
    redirect: Option<Redirect>,
    #[serde(default)]
    dnais: Vec<String>,
    /// Who hears of its UP path changing (`upPathChgEvent`).
    #[serde(default)]
    up_path: Option<UpPathEvent>,
    /// Who hears whether its routing was installed (`outcomeEvent`):
    /// `notificationUri` and `notifCorreId`.
    #[serde(default)]
    outcome: Option<(String, String)>,
    /// Who hears of simultaneous connectivity failing in an anchor
    /// change (`simConnFailEvent`), alike.
    #[serde(default)]
    sim_conn_fail: Option<(String, String)>,
}

/// A PCC rule's traffic and the QoS flow it goes on, as QOS_FLOW_CHANGE
/// reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Traffic {
    pub rule: String,
    pub qfi: u8,
    pub app_id: Option<String>,
    /// Its IP flow descriptions.
    pub flows: Vec<String>,
}

/// A PCC rule's traffic routing request (`routeToLocs`), as reported in
/// TRAFF_ROUTE_REQ_OUTCOME.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteRequest {
    pub rule: String,
    pub flows: Vec<String>,
    /// `notificationUri` and `notifCorreId` of its `outcomeEvent`.
    pub outcome: Option<(String, String)>,
}

/// An AF's subscription, through the PCF, to the UP path of a PCC rule's
/// traffic changing (TS 29.512 `UpPathChgEvent`): where the SMF notifies
/// it (`notificationUri`, `notifCorreId`), before the change (early),
/// after it (late) or both, and whether the AF acknowledges
/// (`afAckInd`).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct UpPathEvent {
    pub uri: String,
    pub correlation: String,
    pub early: bool,
    pub late: bool,
    pub ack: bool,
}

fn up_path_event(v: &Value) -> Result<Option<UpPathEvent>, String> {
    if v.is_null() {
        return Ok(None);
    }
    let (early, late) = match v["dnaiChgType"].as_str() {
        Some("EARLY") => (true, false),
        Some("LATE") => (false, true),
        Some("EARLY_LATE") => (true, true),
        other => return Err(format!("dnaiChgType {other:?} is not supported")),
    };
    Ok(Some(UpPathEvent {
        uri: v["notificationUri"].as_str().ok_or("no notificationUri")?.to_string(),
        correlation: v["notifCorreId"].as_str().ok_or("no notifCorreId")?.to_string(),
        early,
        late,
        ack: v["afAckInd"] == true,
    }))
}

/// Where traffic is redirected: a PFCP Redirect Address Type and address.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct Redirect {
    address_type: u8,
    address: String,
}

impl Redirect {
    fn to_pfcp(&self) -> corus_pfcp::ies::RedirectInformation {
        corus_pfcp::ies::RedirectInformation {
            address_type: self.address_type,
            address: self.address.clone(),
            other: None,
            port: None,
        }
    }
}

/// A `RedirectInformation` (TS 29.512 §5.6.2.13) that is enabled.
fn redirect_info(v: &Value) -> Option<Redirect> {
    use corus_pfcp::ies::redirect_address_type as ty;
    if v["redirectEnabled"].as_bool() != Some(true) {
        return None;
    }
    let address_type = match v["redirectAddressType"].as_str()? {
        "IPV4_ADDR" => ty::IPV4,
        "IPV6_ADDR" => ty::IPV6,
        "URL" => ty::URL,
        "SIP_URI" => ty::SIP_URI,
        _ => return None,
    };
    Some(Redirect {
        address_type,
        address: v["redirectServerAddress"].as_str()?.to_string(),
    })
}

impl Rule {
    /// The PFCP PDR IDs of its uplink and downlink SDF filters.
    pub fn pdr_ids(&self) -> (u16, u16) {
        (100 + 2 * u16::from(self.id), 101 + 2 * u16::from(self.id))
    }

    /// Whether its uplink needs a FAR of its own (steered or redirected).
    pub fn own_uplink_far(&self) -> bool {
        self.steer_uplink.is_some() || self.redirect.is_some()
    }

    /// The FAR of its uplink when it has its own; others share FAR 1.
    pub fn uplink_far_id(&self) -> u32 {
        if self.own_uplink_far() {
            100 + u32::from(self.id)
        } else {
            1
        }
    }

    pub fn directions(&self) -> (bool, bool) {
        let up = self.filters.iter().any(|(_, d)| *d != FlowDirection::Downlink);
        let down = self.filters.iter().any(|(_, d)| *d != FlowDirection::Uplink);
        (up, down)
    }
}

/// The QER ID of a QoS flow (QER 1 is the session's).
pub fn qer_id(qfi: u8) -> u32 {
    100 + u32::from(qfi)
}

/// A session's PCC rules, QoS data and traffic control data, and what the
/// SMF bound them to.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SessionQos {
    /// Whether the session is an Ethernet one, whose PCC rules have
    /// Ethernet flows, or an Unstructured one, which takes none: it has
    /// only its default QoS flow.
    ethernet: bool,
    unstructured: bool,
    rules: BTreeMap<String, PccRule>,
    qos: BTreeMap<String, QosData>,
    traffic: BTreeMap<String, TrafficControl>,
    qfis: BTreeMap<String, u8>,
    rule_ids: BTreeMap<String, u8>,
    /// Charging data, by ID (ADR 0017).
    #[serde(default)]
    charging: BTreeMap<String, ChargingData>,
    /// The charging URRs and their keys, the default rating group's
    /// ([`DEFAULT_CHARGING_URR`]) among them.
    #[serde(default)]
    charging_urrs: BTreeMap<u32, ChargingKey>,
    /// The default rating group (else 1).
    #[serde(default)]
    default_rating_group: Option<u32>,
    /// Usage monitoring data, by ID (ADR 0017).
    #[serde(default)]
    monitoring: BTreeMap<String, UsageMonitoring>,
    /// The session rule's usage monitoring data: the session-level key.
    #[serde(default)]
    session_um: Option<String>,
    /// The monitoring URRs and their keys.
    #[serde(default)]
    monitoring_urrs: BTreeMap<u32, String>,
    /// QoS monitoring data, by ID (ADR 0008).
    #[serde(default)]
    qos_monitoring: BTreeMap<String, QosMonitoring>,
}

/// What changed in a session's QoS flows and rules.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Diff {
    /// Flows created or changed.
    pub flows: Vec<Flow>,
    pub removed_flows: Vec<u8>,
    /// Rules created or changed.
    pub rules: Vec<Rule>,
    pub removed_rules: Vec<Rule>,
}

impl Diff {
    pub fn is_empty(&self) -> bool {
        self.flows.is_empty() && self.removed_flows.is_empty() && self.rules.is_empty() && self.removed_rules.is_empty()
    }
}

fn bitrate(v: &Value) -> Option<u64> {
    corus_sbi::bitrate::parse(v.as_str()?)
}

/// A `MacAddr48` (TS 29.571): six pairs of hex digits joined by `-`.
fn mac_addr48(v: &Value) -> Result<Option<[u8; 6]>, String> {
    let Some(s) = v.as_str() else { return Ok(None) };
    let octets: Vec<u8> = s
        .split('-')
        .map(|o| {
            if o.len() == 2 {
                u8::from_str_radix(o, 16).ok()
            } else {
                None
            }
        })
        .collect::<Option<_>>()
        .ok_or_else(|| format!("{s:?} is not a MAC address"))?;
    octets
        .try_into()
        .map(Some)
        .map_err(|_| format!("{s:?} is not a MAC address"))
}

/// Four hex digits, as a `u16`.
fn hex16(s: &str) -> Option<u16> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    (s.len() == 4).then(|| u16::from_str_radix(s, 16).ok()).flatten()
}

/// The filters of an `EthFlowDescription` (TS 29.514 §5.6.2.17) with
/// `direction`, as far as the UPF matches them: the peer's MAC address
/// (the source of downlink frames, the destination of uplink ones), the
/// Ethertype and one VLAN tag. A bidirectional flow with the peer's
/// address becomes a downlink and an uplink filter, so that both the UE
/// and the UPF see which address field it is. `vlanTags` are taken as
/// 802.1Q Tag Control Information, four hex digits (PCP, DEI, VID), the
/// C-TAG first and the S-TAG second.
fn eth_filters(e: &Value, direction: FlowDirection) -> Result<Vec<(Filter, FlowDirection)>, String> {
    if !e["fDesc"].is_null() {
        return Err("the UPF does not match IP flows inside Ethernet flows".into());
    }
    if !e["destMacAddrEnd"].is_null() || !e["srcMacAddrEnd"].is_null() {
        return Err("the UPF does not match MAC address ranges".into());
    }
    let ethertype = e["ethType"]
        .as_str()
        .and_then(hex16)
        .ok_or("ethType must be four hex digits")?;
    let mut vids = Vec::new();
    for tag in e["vlanTags"].as_array().into_iter().flatten() {
        let tci = tag
            .as_str()
            .and_then(hex16)
            .ok_or("a VLAN tag must be four hex digits")?;
        vids.push(tci & 0x0fff);
    }
    let (c_vid, s_vid) = match vids[..] {
        [] => (None, None),
        [c] => (Some(c), None),
        _ => return Err("the UPF matches one VLAN tag, not a C-TAG and an S-TAG".into()),
    };
    let (source, destination) = (mac_addr48(&e["sourceMacAddr"])?, mac_addr48(&e["destMacAddr"])?);
    // The UE side's address is not matched on.
    let (remote, ue_side) = match direction {
        FlowDirection::Uplink => (destination, source),
        _ => (source, destination),
    };
    if ue_side.is_some() {
        return Err("the UPF does not match the UE side's MAC address".into());
    }
    let flow = EthFlow {
        remote_mac: remote,
        ethertype,
        c_vid,
        s_vid,
    };
    Ok(match (direction, remote) {
        (FlowDirection::Bidirectional, Some(_)) => vec![
            (Filter::Ethernet(flow), FlowDirection::Downlink),
            (Filter::Ethernet(flow), FlowDirection::Uplink),
        ],
        _ => vec![(Filter::Ethernet(flow), direction)],
    })
}

/// A PCC rule, or its failure code and why.
fn pcc_rule(v: &Value, ethernet: bool) -> Result<PccRule, (&'static str, String)> {
    const FLOW: &str = "INCOR_FLOW_INFO";
    let precedence = v["precedence"]
        .as_u64()
        .and_then(|p| u8::try_from(p).ok())
        .filter(|p| (1..=254).contains(p))
        .ok_or((FLOW, "precedence must be 1 to 254".to_string()))?;
    let qos = v["refQosData"][0]
        .as_str()
        .ok_or(("NO_QOS_FLOW_BOUND", "no refQosData".to_string()))?
        .to_string();
    let infos = v["flowInfos"]
        .as_array()
        .filter(|f| !f.is_empty())
        .ok_or(("MISS_FLOW_INFO", "no flowInfos".to_string()))?;
    let mut filters = Vec::new();
    for f in infos {
        let eth = &f["ethFlowDescription"];
        let direction = match f["flowDirection"].as_str().or(eth["fDir"].as_str()) {
            Some(d) => d.parse::<FlowDirection>().map_err(|e| (FLOW, e.to_string()))?,
            None => FlowDirection::Bidirectional,
        };
        if ethernet {
            if eth.is_null() {
                return Err((FLOW, "an Ethernet session's PCC rule needs ethFlowDescription".into()));
            }
            filters.extend(eth_filters(eth, direction).map_err(|e| (FLOW, e))?);
            continue;
        }
        let description: FlowDescription = f["flowDescription"]
            .as_str()
            .ok_or(("MISS_FLOW_INFO", "no flowDescription".to_string()))?
            .parse::<FlowDescription>()
            .map_err(|e| (FLOW, e.to_string()))?;
        description.datapath_supported().map_err(|e| (FLOW, e.to_string()))?;
        filters.push((Filter::Ip(description), direction));
    }
    if filters.len() > 15 {
        return Err((FLOW, "a PCC rule has at most 15 flows".into()));
    }
    Ok(PccRule {
        precedence,
        filters,
        qos,
        tc: v["refTcData"][0].as_str().map(str::to_string),
        chg: v["refChgData"][0].as_str().map(str::to_string),
        um: v["refUmData"][0].as_str().map(str::to_string),
        qm: v["refQosMon"][0].as_str().map(str::to_string),
        app_id: v["appId"].as_str().map(str::to_string),
    })
}

/// Traffic control data, or the failure code and why it cannot be
/// applied.
fn traffic_control(v: &Value) -> Result<TrafficControl, (&'static str, String)> {
    traffic_control_unchecked(v).map_err(|e| ("RES_LIM", e)).and_then(|tc| {
        let mut dnais = Vec::new();
        // Routes to DNAIs: local breakout through the UPF's own N6, so a
        // route of its own (`routeInfo`) cannot be followed.
        for route in v["routeToLocs"].as_array().into_iter().flatten() {
            if !route["routeInfo"].is_null() {
                return Err((
                    "DNAI_STEERING_ERROR",
                    "routing information for a DNAI is not supported".into(),
                ));
            }
            match route["dnai"].as_str() {
                Some(d) => dnais.push(d.to_string()),
                None => return Err(("DNAI_STEERING_ERROR", "a route to a location without a DNAI".into())),
            }
        }
        Ok(TrafficControl { dnais, ..tc })
    })
}

fn traffic_control_unchecked(v: &Value) -> Result<TrafficControl, String> {
    if v["redirectInfo"]["redirectEnabled"].as_bool() == Some(true) && redirect_info(&v["redirectInfo"]).is_none() {
        return Err("the redirect address cannot be used".into());
    }
    if v["addRedirectInfo"].as_array().is_some_and(|r| !r.is_empty()) {
        return Err("more than one redirect address is not supported".into());
    }
    if v.get("trafficSteeringPolIdDl").is_some() {
        return Err("only uplink traffic steering is supported".into());
    }
    let gate = match v["flowStatus"].as_str() {
        Some("ENABLED-UPLINK") => Gate {
            uplink: true,
            downlink: false,
        },
        Some("ENABLED-DOWNLINK") => Gate {
            uplink: false,
            downlink: true,
        },
        Some("DISABLED" | "REMOVED") => Gate {
            uplink: false,
            downlink: false,
        },
        _ => Gate::OPEN,
    };
    Ok(TrafficControl {
        gate,
        steer_uplink: v["trafficSteeringPolIdUl"].as_str().map(str::to_string),
        redirect: redirect_info(&v["redirectInfo"]),
        dnais: Vec::new(),
        // One the SMF cannot follow is left out: the traffic is still
        // routed, without notifications.
        up_path: up_path_event(&v["upPathChgEvent"]).unwrap_or_else(|e| {
            tracing::warn!(error = %e, "upPathChgEvent not followed");
            None
        }),
        outcome: notified_at(&v["outcomeEvent"]),
        sim_conn_fail: notified_at(&v["simConnFailEvent"]),
    })
}

fn qos_data(v: &Value) -> Result<QosData, String> {
    let five_qi = v["5qi"].as_u64().and_then(|q| u8::try_from(q).ok()).ok_or("no 5qi")?;
    let both = |ul: &str, dl: &str| Some((bitrate(&v[ul])?, bitrate(&v[dl])?));
    let (mbr, gbr) = (both("maxbrUl", "maxbrDl"), both("gbrUl", "gbrDl"));
    if corus_types::qos::is_gbr(five_qi) && (mbr.is_none() || gbr.is_none()) {
        return Err(format!("5QI {five_qi} is GBR but its bit rates are missing"));
    }
    Ok(QosData {
        five_qi,
        arp: Arp::from_json(&v["arp"], Arp::default()),
        mbr,
        gbr,
        qnc: v["qnc"].as_bool().unwrap_or(false),
    })
}

/// The lowest of `range` not in `used`.
fn free(used: impl Iterator<Item = u8>, range: std::ops::RangeInclusive<u8>) -> Option<u8> {
    let used: std::collections::BTreeSet<u8> = used.collect();
    range.into_iter().find(|v| !used.contains(v))
}

impl SessionQos {
    /// An Ethernet session's: its PCC rules need Ethernet flows.
    pub fn ethernet() -> Self {
        SessionQos {
            ethernet: true,
            ..Default::default()
        }
    }

    /// An Unstructured session's: no PCC rules (TS 23.501 §5.6.10.3: a
    /// single QoS flow, nothing to filter on).
    pub fn unstructured() -> Self {
        SessionQos {
            unstructured: true,
            ..Default::default()
        }
    }

    /// Apply an `SmPolicyDecision`'s PCC rules and QoS data: all of them at
    /// creation, or the changes of an update, where `null` removes one
    /// (TS 29.512 §4.2.3.2). Returns what changed.
    pub fn apply(&mut self, decision: &Value) -> Diff {
        self.apply_reporting(decision).0
    }

    /// [`SessionQos::apply`], and the PCC rules that cannot be enforced, as
    /// the PCF is to hear (rule reports, TS 29.512 §4.2.3.2, §4.2.4):
    /// those it cannot parse, those whose QoS data is missing or bad, and
    /// those no QFI is left for. They are left out (a changed rule that
    /// fails is removed: the PCF takes it as inactive).
    pub fn apply_reporting(&mut self, decision: &Value) -> (Diff, Vec<Failure>) {
        let before = self.clone();
        let mut failed = Vec::new();
        let mut bad_qos = std::collections::BTreeMap::new();
        for (id, v) in decision["qosDecs"].as_object().into_iter().flatten() {
            if v.is_null() {
                self.qos.remove(id);
                continue;
            }
            match qos_data(v) {
                Ok(q) => {
                    self.qos.insert(id.clone(), q);
                }
                Err(e) => {
                    self.qos.remove(id);
                    bad_qos.insert(id.clone(), e);
                }
            }
        }
        let mut bad_tc = std::collections::BTreeMap::new();
        for (id, v) in decision["traffContDecs"].as_object().into_iter().flatten() {
            if v.is_null() {
                self.traffic.remove(id);
                continue;
            }
            match traffic_control(v) {
                Ok(g) => {
                    self.traffic.insert(id.clone(), g);
                }
                Err(e) => {
                    self.traffic.remove(id);
                    bad_tc.insert(id.clone(), e);
                }
            }
        }
        for (id, v) in decision["umDecs"].as_object().into_iter().flatten() {
            if v.is_null() {
                self.monitoring.remove(id);
            } else {
                self.monitoring.insert(id.clone(), usage_monitoring(v));
            }
        }
        for (id, v) in decision["qosMonDecs"].as_object().into_iter().flatten() {
            if v.is_null() {
                self.qos_monitoring.remove(id);
                continue;
            }
            match qos_monitoring(v) {
                Ok(q) => {
                    self.qos_monitoring.insert(id.clone(), q);
                }
                Err(e) => {
                    tracing::warn!(qm = %id, error = %e, "QoS monitoring data not applied");
                    self.qos_monitoring.remove(id);
                }
            }
        }
        // The session rule's key (TS 29.512 `SessionRule.refUmData`).
        for rule in decision["sessRules"].as_object().into_iter().flatten().map(|(_, r)| r) {
            match rule.get("refUmData") {
                Some(Value::Null) => self.session_um = None,
                Some(Value::String(id)) => self.session_um = Some(id.clone()),
                _ => {}
            }
        }
        let mut bad_chg = std::collections::BTreeMap::new();
        for (id, v) in decision["chgDecs"].as_object().into_iter().flatten() {
            if v.is_null() {
                self.charging.remove(id);
                continue;
            }
            match charging_data(v) {
                Ok(c) => {
                    self.charging.insert(id.clone(), c);
                }
                Err(e) => {
                    self.charging.remove(id);
                    bad_chg.insert(id.clone(), e);
                }
            }
        }
        for (id, v) in decision["pccRules"].as_object().into_iter().flatten() {
            if v.is_null() {
                self.rules.remove(id);
                continue;
            }
            if self.unstructured {
                tracing::warn!(pcc_rule = %id, "PCC rules do not apply to Unstructured sessions");
                continue;
            }
            match pcc_rule(v, self.ethernet) {
                Ok(r) => {
                    self.rules.insert(id.clone(), r);
                }
                Err((code, reason)) => {
                    self.rules.remove(id);
                    failed.push(Failure {
                        rule: id.clone(),
                        code,
                        reason,
                    });
                }
            }
        }
        // A rule without its QoS data (or traffic control data) cannot be
        // enforced.
        let (qos, traffic, charging) = (&self.qos, &self.traffic, &self.charging);
        self.rules.retain(|id, r| {
            let failure = if let Some(e) = bad_qos.get(&r.qos) {
                Some(("UNSUCC_QOS_VAL", e.clone()))
            } else if !qos.contains_key(&r.qos) {
                Some(("NO_QOS_FLOW_BOUND", format!("no QoS data {}", r.qos)))
            } else if let Some(tc) = &r.tc {
                if let Some((code, e)) = bad_tc.get(tc) {
                    Some((*code, e.clone()))
                } else if !traffic.contains_key(tc) {
                    Some(("INCOR_FLOW_INFO", format!("no traffic control data {tc}")))
                } else {
                    None
                }
            } else {
                None
            };
            let failure = failure.or_else(|| {
                let chg = r.chg.as_ref()?;
                if let Some(e) = bad_chg.get(chg) {
                    Some(("RA_GR_ERR", e.clone()))
                } else if !charging.contains_key(chg) {
                    Some(("UNKNOWN_REF_ID", format!("no charging data {chg}")))
                } else {
                    None
                }
            });
            let ok = failure.is_none();
            if let Some((code, reason)) = failure {
                failed.push(Failure {
                    rule: id.clone(),
                    code,
                    reason,
                });
            }
            ok
        });
        // Free the QFIs and rule IDs of what is gone; bind what is new.
        let used_qos: std::collections::BTreeSet<String> = self.rules.values().map(|r| r.qos.clone()).collect();
        self.qfis.retain(|q, _| used_qos.contains(q));
        for q in &used_qos {
            if !self.qfis.contains_key(q)
                && let Some(qfi) = free(self.qfis.values().copied(), 2..=63)
            {
                self.qfis.insert(q.clone(), qfi);
            }
        }
        let qfis = &self.qfis;
        self.rules.retain(|id, r| {
            let bound = qfis.contains_key(&r.qos);
            if !bound {
                failed.push(Failure {
                    rule: id.clone(),
                    code: "MAX_NR_QoS_FLOW",
                    reason: "no QFI left".into(),
                });
            }
            bound
        });
        let rules = &self.rules;
        self.rule_ids.retain(|r, _| rules.contains_key(r));
        for id in self.rules.keys() {
            if !self.rule_ids.contains_key(id)
                && let Some(r) = free(self.rule_ids.values().copied(), 2..=255)
            {
                self.rule_ids.insert(id.clone(), r);
            }
        }
        let bound = &self.rule_ids;
        for id in self.rules.keys().filter(|id| !bound.contains_key(*id)) {
            failed.push(Failure {
                rule: id.clone(),
                code: "RES_LIM",
                reason: "no QoS rule ID left".into(),
            });
        }
        self.rules.retain(|id, _| bound.contains_key(id));
        // URR IDs freed now are not given out again at once: a URR goes
        // before its ID could mean another.
        let avoid = before.urr_ids();
        self.bind_charging(&avoid);
        self.bind_monitoring(&avoid);
        for f in &failed {
            tracing::warn!(pcc_rule = %f.rule, code = f.code, reason = %f.reason, "PCC rule not enforced");
        }
        (before.diff(self), failed)
    }

    /// Set the default rating group (ADR 0017).
    pub fn set_default_rating_group(&mut self, rating_group: u32) {
        self.default_rating_group = Some(rating_group);
        self.bind_charging(&Default::default());
    }

    fn default_key(&self) -> ChargingKey {
        ChargingKey {
            rating_group: self.default_rating_group.unwrap_or(1),
            service_id: None,
        }
    }

    /// The key a PCC rule is charged under.
    fn charging_key_of(&self, rule: &PccRule) -> ChargingKey {
        rule.chg
            .as_ref()
            .and_then(|c| self.charging.get(c))
            .map_or_else(|| self.default_key(), |c| c.key)
    }

    /// Give each charging key in use a URR (the default rating group's is
    /// [`DEFAULT_CHARGING_URR`]); free those of keys no longer used.
    fn bind_charging(&mut self, avoid: &std::collections::BTreeSet<u32>) {
        let default = self.default_key();
        let used: std::collections::BTreeSet<ChargingKey> = std::iter::once(default)
            .chain(self.rules.values().map(|r| self.charging_key_of(r)))
            .collect();
        self.charging_urrs
            .retain(|id, k| used.contains(k) && (*id == DEFAULT_CHARGING_URR) == (*k == default));
        self.charging_urrs.insert(DEFAULT_CHARGING_URR, default);
        for key in used {
            if !self.charging_urrs.values().any(|k| *k == key) {
                let id = self.free_urr(avoid);
                self.charging_urrs.insert(id, key);
            }
        }
    }

    /// A URR ID neither in use nor in `avoid` (from 3: 1 is the total, 2
    /// the default rating group's).
    fn free_urr(&self, avoid: &std::collections::BTreeSet<u32>) -> u32 {
        (3..)
            .find(|i| {
                !self.charging_urrs.contains_key(i) && !self.monitoring_urrs.contains_key(i) && !avoid.contains(i)
            })
            .expect("free")
    }

    /// Give each usage monitoring key in use a URR (ADR 0017): the
    /// session's, and the PCC rules'; free those of keys no longer used.
    fn bind_monitoring(&mut self, avoid: &std::collections::BTreeSet<u32>) {
        let used: std::collections::BTreeSet<String> = self
            .session_um
            .iter()
            .chain(self.rules.values().filter_map(|r| r.um.as_ref()))
            .filter(|k| self.monitoring.contains_key(*k))
            .cloned()
            .collect();
        for k in self
            .rules
            .values()
            .filter_map(|r| r.um.as_ref())
            .chain(&self.session_um)
        {
            if !self.monitoring.contains_key(k) {
                tracing::warn!(um = %k, "no usage monitoring data; not monitored");
            }
        }
        self.monitoring_urrs.retain(|_, k| used.contains(k));
        for key in used {
            if !self.monitoring_urrs.values().any(|k| *k == key) {
                let id = self.free_urr(avoid);
                self.monitoring_urrs.insert(id, key);
            }
        }
    }

    /// The UPF's QoS monitoring (SRR 1, ADR 0008): for each QoS
    /// monitoring data in use, its control on the QoS flows of the PCC
    /// rules that refer to it.
    pub fn qos_monitoring(&self) -> Vec<corus_pfcp::ies::QosMonitoringControl> {
        let mut flows: BTreeMap<&str, Vec<u8>> = BTreeMap::new();
        for r in self.rules.values() {
            let Some(qm) = r.qm.as_deref() else { continue };
            if !self.qos_monitoring.contains_key(qm) {
                continue;
            }
            if let Some(&qfi) = self.qfis.get(&r.qos) {
                let qfis = flows.entry(qm).or_default();
                if !qfis.contains(&qfi) {
                    qfis.push(qfi);
                }
            }
        }
        flows
            .into_iter()
            .map(|(qm, mut qfis)| {
                qfis.sort_unstable();
                self.qos_monitoring[qm].control(qfis)
            })
            .collect()
    }

    /// The AFs' subscriptions to the UP path of the session's traffic
    /// changing (ADR 0016): those of its PCC rules' traffic control data,
    /// once each; routed to a DNAI or no longer.
    pub fn up_path_events(&self) -> Vec<UpPathEvent> {
        let mut events: Vec<UpPathEvent> = Vec::new();
        for tc in self.rules.values().filter_map(|r| self.traffic_control_of(r)) {
            if let Some(e) = &tc.up_path
                && !events.contains(e)
            {
                events.push(e.clone());
            }
        }
        events
    }

    /// The AFs' subscriptions to simultaneous connectivity failing
    /// (`simConnFailEvent`) in the PCC rules' traffic control data: their
    /// `notificationUri` and `notifCorreId`, once each.
    pub fn sim_conn_fail_events(&self) -> Vec<(String, String)> {
        let mut events = Vec::new();
        for tc in self.rules.values().filter_map(|r| self.traffic_control_of(r)) {
            if let Some(e) = &tc.sim_conn_fail
                && !events.contains(e)
            {
                events.push(e.clone());
            }
        }
        events
    }

    /// Each PCC rule's traffic and the QoS flow it goes on.
    pub fn traffic(&self) -> Vec<Traffic> {
        self.rules
            .iter()
            .filter_map(|(id, r)| {
                Some(Traffic {
                    rule: id.clone(),
                    qfi: *self.qfis.get(&r.qos)?,
                    app_id: r.app_id.clone(),
                    flows: ip_flows(r),
                })
            })
            .collect()
    }

    /// The PCC rules whose traffic is to be routed to DNAIs (ADR 0016):
    /// their IDs, their IP flow descriptions, and who hears the outcome
    /// (`outcomeEvent`).
    pub fn route_requests(&self) -> Vec<RouteRequest> {
        self.rules
            .iter()
            .filter_map(|(id, r)| {
                let tc = self.traffic_control_of(r).filter(|tc| !tc.dnais.is_empty())?;
                Some(RouteRequest {
                    rule: id.clone(),
                    flows: ip_flows(r),
                    outcome: tc.outcome.clone(),
                })
            })
            .collect()
    }

    /// The QoS monitoring data measuring QoS flow `qfi`, and the PCC rules
    /// on that flow that refer to each.
    pub fn qos_monitoring_on(&self, qfi: u8) -> Vec<(&QosMonitoring, Vec<String>)> {
        let mut by: BTreeMap<&str, Vec<String>> = BTreeMap::new();
        for (id, r) in &self.rules {
            if let Some(qm) = r.qm.as_deref()
                && self.qfis.get(&r.qos) == Some(&qfi)
                && self.qos_monitoring.contains_key(qm)
            {
                by.entry(qm).or_default().push(id.clone());
            }
        }
        by.into_iter()
            .map(|(qm, rules)| (&self.qos_monitoring[qm], rules))
            .collect()
    }

    /// Every URR but URR 1: the charging and monitoring ones.
    pub fn urr_ids(&self) -> std::collections::BTreeSet<u32> {
        self.charging_urrs()
            .into_keys()
            .chain(self.monitoring_urrs.keys().copied())
            .collect()
    }

    /// The monitoring URRs and their keys (ADR 0017).
    pub fn monitoring_urrs(&self) -> &BTreeMap<u32, String> {
        &self.monitoring_urrs
    }

    /// Usage monitoring data `id`.
    pub fn monitoring(&self, id: &str) -> Option<&UsageMonitoring> {
        self.monitoring.get(id)
    }

    /// The URR of monitoring key `id`, if it is in use.
    pub fn monitoring_urr(&self, id: &str) -> Option<u32> {
        self.monitoring_urrs.iter().find(|(_, k)| *k == id).map(|(u, _)| *u)
    }

    /// The URRs on the session's default PDRs, beside URR 1: the default
    /// rating group's, and the session-level monitoring key's.
    pub fn default_urrs(&self) -> Vec<u32> {
        std::iter::once(DEFAULT_CHARGING_URR)
            .chain(self.session_um.as_deref().and_then(|k| self.monitoring_urr(k)))
            .collect()
    }

    /// The monitoring URRs of PCC rule `r`, with ID `id`.
    fn monitoring_urrs_of(&self, id: &str, r: &PccRule) -> Vec<u32> {
        let own = r.um.as_deref().and_then(|k| self.monitoring_urr(k));
        let session = self.session_um.as_deref().filter(|k| {
            self.monitoring
                .get(*k)
                .is_none_or(|m| !m.excluded.iter().any(|e| e == id))
        });
        let mut urrs: Vec<u32> = own
            .into_iter()
            .chain(session.and_then(|k| self.monitoring_urr(k)))
            .collect();
        urrs.dedup();
        urrs
    }

    /// The charging URRs and their keys (ADR 0017), the default rating
    /// group's among them.
    pub fn charging_urrs(&self) -> BTreeMap<u32, ChargingKey> {
        let mut urrs = self.charging_urrs.clone();
        urrs.entry(DEFAULT_CHARGING_URR).or_insert_with(|| self.default_key());
        urrs
    }

    /// Whether `key` is charged online.
    pub fn online(&self, key: &ChargingKey) -> bool {
        self.charging.values().any(|c| c.key == *key && c.online)
    }

    /// Whether `key` is charged by time.
    pub fn time_metered(&self, key: &ChargingKey) -> bool {
        self.charging.values().any(|c| c.key == *key && c.time)
    }

    /// The default rating group.
    pub fn default_rating_group(&self) -> u32 {
        self.default_key().rating_group
    }

    /// The rating groups in use that the CHF may grant quota for (ADR
    /// 0017): the default one (the CHF decides), and those of online keys.
    pub fn online_rating_groups(&self) -> std::collections::BTreeSet<u32> {
        let default = self.default_key();
        self.charging_urrs()
            .into_values()
            .filter(|k| *k == default || (k.service_id.is_none() && self.online(k)))
            .map(|k| k.rating_group)
            .collect()
    }

    /// The URR a rating group's quota goes on: its key's without a
    /// service.
    pub fn quota_urr(&self, rating_group: u32) -> Option<u32> {
        self.charging_urrs()
            .into_iter()
            .find(|(_, k)| k.rating_group == rating_group && k.service_id.is_none())
            .map(|(id, _)| id)
    }

    /// The IDs of the PCC rules enforced.
    pub fn pcc_rule_ids(&self) -> Vec<String> {
        self.rules.keys().cloned().collect()
    }

    /// The IDs of the PCC rules bound to QoS flows `qfis`.
    pub fn pcc_rules_on(&self, qfis: &[u8]) -> Vec<String> {
        self.rules
            .iter()
            .filter(|(_, r)| self.qfis.get(&r.qos).is_some_and(|q| qfis.contains(q)))
            .map(|(id, _)| id.clone())
            .collect()
    }

    /// The IDs of the PCC rules of `self` that `other` does not enforce
    /// alike (with the same QoS and gate), or at all.
    pub fn pcc_rules_unlike(&self, other: &SessionQos) -> Vec<String> {
        self.rules
            .keys()
            .filter(|id| self.enforced(id) != other.enforced(id))
            .cloned()
            .collect()
    }

    /// A PCC rule as enforced: the rule, its QoS data and traffic control.
    fn enforced(&self, id: &str) -> Option<(&PccRule, Option<&QosData>, Option<&TrafficControl>)> {
        let r = self.rules.get(id)?;
        Some((r, self.qos.get(&r.qos), self.traffic_control_of(r)))
    }

    fn gate(&self, r: &PccRule) -> Gate {
        r.tc.as_ref()
            .and_then(|t| self.traffic.get(t))
            .map_or(Gate::OPEN, |t| t.gate)
    }

    /// `self`, the policy enforced, without the changes from `old` to
    /// `refused` that the UE or the gNB did not take: the PCC rules
    /// `refused` created or changed go back to what they were in `old`, or
    /// go if they were new. Removals stay. Only rules still as `refused`
    /// had them are touched: later changes stand. Returns the result and
    /// the PCC rules whose change was refused.
    pub fn refuse(&self, old: &SessionQos, refused: &SessionQos) -> (SessionQos, Vec<String>) {
        let mut s = self.clone();
        let mut undone = Vec::new();
        for id in refused.pcc_rules_unlike(old) {
            if self.enforced(&id) != refused.enforced(&id) {
                continue;
            }
            undone.push(id.clone());
            s.rules.remove(&id);
            s.rule_ids.remove(&id);
            let Some(r) = old.rules.get(&id) else { continue };
            let qfi = old.qfis.get(&r.qos).copied();
            let rule_id = old.rule_ids.get(&id).copied();
            let (Some(qfi), Some(rule_id), Some(q)) = (qfi, rule_id, old.qos.get(&r.qos)) else {
                continue;
            };
            // Its old QFI and rule ID, unless they are taken meanwhile.
            let qfi_free = s.qfis.get(&r.qos) == Some(&qfi) || !s.qfis.values().any(|v| *v == qfi);
            let id_free = !s.rule_ids.values().any(|v| *v == rule_id);
            if !qfi_free || !id_free {
                continue;
            }
            s.rules.insert(id.clone(), r.clone());
            s.rule_ids.insert(id.clone(), rule_id);
            s.qos.insert(r.qos.clone(), *q);
            s.qfis.insert(r.qos.clone(), qfi);
            if let Some(tc) = &r.tc
                && let Some(g) = old.traffic.get(tc)
            {
                s.traffic.insert(tc.clone(), g.clone());
            }
        }
        // What no rule uses any more goes.
        let used: std::collections::BTreeSet<&String> = s.rules.values().map(|r| &r.qos).collect();
        s.qfis.retain(|q, _| used.contains(q));
        (s, undone)
    }

    /// A PCC rule's traffic control data.
    fn traffic_control_of(&self, rule: &PccRule) -> Option<&TrafficControl> {
        self.traffic.get(rule.tc.as_ref()?)
    }

    /// The QoS flows besides the default one, by QFI.
    pub fn flows(&self) -> Vec<Flow> {
        let mut flows: Vec<Flow> = self
            .qfis
            .iter()
            .filter_map(|(q, &qfi)| {
                Some(Flow {
                    qfi,
                    qos: *self.qos.get(q)?,
                })
            })
            .collect();
        flows.sort_by_key(|f| f.qfi);
        flows
    }

    /// The PCC rule behind QoS rule `rule_id`: its ID and filters.
    pub fn pcc_rule_of(&self, rule_id: u8) -> Option<(&str, &[(Filter, FlowDirection)])> {
        let (id, _) = self.rule_ids.iter().find(|(_, r)| **r == rule_id)?;
        Some((id.as_str(), &self.rules.get(id)?.filters))
    }

    /// The PCC rules bound to QoS flow `qfi`: their IDs, filters and QoS.
    pub fn pcc_rules_with_qfi(&self, qfi: u8) -> Vec<(&str, &[DirectedFilter], Option<&QosData>)> {
        self.rules
            .iter()
            .filter(|(_, r)| self.qfis.get(&r.qos) == Some(&qfi))
            .map(|(id, r)| (id.as_str(), r.filters.as_slice(), self.qos.get(&r.qos)))
            .collect()
    }

    /// The QoS of the PCC rule behind QoS rule `rule_id`.
    pub fn qos_of_rule(&self, rule_id: u8) -> Option<&QosData> {
        let (id, _) = self.rule_ids.iter().find(|(_, r)| **r == rule_id)?;
        self.qos.get(&self.rules.get(id)?.qos)
    }

    /// The QoS rules for the PCC rules, by rule ID.
    pub fn rules(&self) -> Vec<Rule> {
        let mut rules: Vec<Rule> = self
            .rules
            .iter()
            .filter_map(|(id, r)| {
                Some(Rule {
                    id: *self.rule_ids.get(id)?,
                    precedence: r.precedence,
                    qfi: *self.qfis.get(&r.qos)?,
                    filters: r.filters.clone(),
                    gate: self.gate(r),
                    steer_uplink: self.traffic_control_of(r).and_then(|tc| tc.steer_uplink.clone()),
                    redirect: self
                        .traffic_control_of(r)
                        .and_then(|tc| tc.redirect.as_ref().map(Redirect::to_pfcp)),
                    dnais: self
                        .traffic_control_of(r)
                        .map(|tc| tc.dnais.clone())
                        .unwrap_or_default(),
                    charging_urr: {
                        let key = self.charging_key_of(r);
                        self.charging_urrs
                            .iter()
                            .find(|(_, k)| **k == key)
                            .map_or(DEFAULT_CHARGING_URR, |(id, _)| *id)
                    },
                    monitoring_urrs: self.monitoring_urrs_of(id, r),
                })
            })
            .collect();
        rules.sort_by_key(|r| r.id);
        rules
    }

    /// Without the QoS flows `qfis` and the PCC rules bound to them, as
    /// when the gNB could not set them up.
    pub fn without_flows(&self, qfis: &[u8]) -> SessionQos {
        let mut s = self.clone();
        let gone: std::collections::BTreeSet<String> = s
            .qfis
            .iter()
            .filter(|(_, q)| qfis.contains(q))
            .map(|(id, _)| id.clone())
            .collect();
        s.rules.retain(|_, r| !gone.contains(&r.qos));
        let rules = &s.rules;
        s.rule_ids.retain(|id, _| rules.contains_key(id));
        s.qos.retain(|id, _| !gone.contains(id));
        s.qfis.retain(|id, _| !gone.contains(id));
        s
    }

    /// Keep only the rules and flows that `new` has as they are here.
    pub fn retain_unchanged(&mut self, new: &SessionQos) {
        let (new_rules, new_flows) = (new.rules(), new.flows());
        let keep_rules: Vec<String> = self
            .rules
            .keys()
            .filter(|id| {
                let rule = self.rules().into_iter().find(|r| Some(&r.id) == self.rule_ids.get(*id));
                rule.is_some_and(|r| new_rules.contains(&r))
            })
            .cloned()
            .collect();
        let keep_qos: Vec<String> = self
            .qfis
            .iter()
            .filter(|(q, qfi)| {
                self.qos
                    .get(*q)
                    .is_some_and(|data| new_flows.contains(&Flow { qfi: **qfi, qos: *data }))
            })
            .map(|(q, _)| q.clone())
            .collect();
        self.rules.retain(|id, _| keep_rules.contains(id));
        self.rule_ids.retain(|id, _| keep_rules.contains(id));
        self.qfis.retain(|q, _| keep_qos.contains(q));
        self.qos.retain(|q, _| keep_qos.contains(q));
    }

    /// What changed from `self` to `new`.
    pub fn diff(&self, new: &SessionQos) -> Diff {
        let (old_flows, new_flows) = (self.flows(), new.flows());
        let (old_rules, new_rules) = (self.rules(), new.rules());
        Diff {
            flows: new_flows.iter().filter(|f| !old_flows.contains(f)).cloned().collect(),
            removed_flows: old_flows
                .iter()
                .filter(|f| !new_flows.iter().any(|n| n.qfi == f.qfi))
                .map(|f| f.qfi)
                .collect(),
            rules: new_rules.iter().filter(|r| !old_rules.contains(r)).cloned().collect(),
            removed_rules: old_rules
                .iter()
                .filter(|r| !new_rules.iter().any(|n| n.id == r.id))
                .cloned()
                .collect(),
        }
    }
}

// ---- NAS (TS 24.501 §9.11.4.12, §9.11.4.13) ----------------------------

/// QoS rule operation codes.
const CREATE: u8 = 0b001;
const DELETE: u8 = 0b010;
const REPLACE: u8 = 0b100;

/// A packet filter's contents from a flow description, from the UE's side:
/// the remote address and ports, the protocol, the UE's ports.
fn packet_filter_contents(f: &FlowDescription) -> Vec<u8> {
    let mut c = Vec::new();
    // IPv4 remote and local addresses with masks (0x10, 0x11); IPv6 ones
    // with prefix lengths (0x21, 0x23).
    match f.remote {
        Some((IpAddr::V4(addr), len)) => {
            let mask = if len == 0 { 0 } else { u32::MAX << (32 - u32::from(len)) };
            c.push(0x10);
            c.extend_from_slice(&addr.octets());
            c.extend_from_slice(&mask.to_be_bytes());
        }
        Some((IpAddr::V6(addr), len)) => {
            c.push(0x21);
            c.extend_from_slice(&addr.octets());
            c.push(len);
        }
        None => {}
    }
    match f.local {
        Local::Address(IpAddr::V4(addr)) => {
            c.push(0x11);
            c.extend_from_slice(&addr.octets());
            c.extend_from_slice(&[0xff; 4]);
        }
        Local::Address(IpAddr::V6(addr)) => {
            c.push(0x23);
            c.extend_from_slice(&addr.octets());
            c.push(128);
        }
        _ => {}
    }
    if let Some(p) = f.protocol {
        c.extend_from_slice(&[0x30, p]);
    }
    let ports = |c: &mut Vec<u8>, single: u8, range: u8, p: Option<(u16, u16)>| match p {
        Some((l, h)) if l == h => {
            c.push(single);
            c.extend_from_slice(&l.to_be_bytes());
        }
        Some((l, h)) => {
            c.push(range);
            c.extend_from_slice(&l.to_be_bytes());
            c.extend_from_slice(&h.to_be_bytes());
        }
        None => {}
    };
    ports(&mut c, 0x40, 0x41, f.local_ports);
    ports(&mut c, 0x50, 0x51, f.remote_ports);
    if c.is_empty() {
        c.push(0x01); // match-all
    }
    c
}

/// A packet filter's contents from an Ethernet flow (TS 24.501 Table
/// 9.11.4.13.1): the peer's MAC address as the destination of an uplink
/// filter or the source of a downlink one, the VLAN IDs, the Ethertype.
fn eth_packet_filter_contents(f: &EthFlow, direction: FlowDirection) -> Vec<u8> {
    let mut c = Vec::new();
    if let Some(mac) = f.remote_mac {
        c.push(if direction == FlowDirection::Uplink { 0x81 } else { 0x82 });
        c.extend_from_slice(&mac);
    }
    for (ty, vid) in [(0x83, f.c_vid), (0x84, f.s_vid)] {
        if let Some(vid) = vid {
            c.push(ty);
            c.extend_from_slice(&(vid & 0x0fff).to_be_bytes());
        }
    }
    c.push(0x87);
    c.extend_from_slice(&f.ethertype.to_be_bytes());
    c
}

fn direction_bits(d: FlowDirection) -> u8 {
    match d {
        FlowDirection::Downlink => 0b01,
        FlowDirection::Uplink => 0b10,
        FlowDirection::Bidirectional => 0b11,
    }
}

fn qos_rule(rule_id: u8, op: u8, body: &[u8]) -> Vec<u8> {
    // The operation code shares the first octet of the body.
    let mut out = vec![rule_id];
    let len = body.len().max(1);
    out.extend_from_slice(&(len as u16).to_be_bytes());
    out.push(op << 5 | body.first().copied().unwrap_or(0));
    out.extend_from_slice(body.get(1..).unwrap_or_default());
    out
}

/// A QoS rule that creates (or, with `replace`, replaces) `rule`.
fn rule_ie(rule: &Rule, replace: bool) -> Vec<u8> {
    let mut body = vec![(rule.filters.len() as u8) & 0x0f];
    for (i, (f, d)) in rule.filters.iter().enumerate() {
        let contents = match f {
            Filter::Ip(f) => packet_filter_contents(f),
            Filter::Ethernet(f) => eth_packet_filter_contents(f, *d),
        };
        body.push(direction_bits(*d) << 4 | (i as u8 + 1));
        body.push(contents.len() as u8);
        body.extend_from_slice(&contents);
    }
    body.push(rule.precedence);
    body.push(rule.qfi & 0x3f);
    qos_rule(rule.id, if replace { REPLACE } else { CREATE }, &body)
}

/// QoS rules for the UE: those of `rules` (created), or for an update,
/// created or replaced, and those removed deleted.
pub fn qos_rules(rules: &[Rule], replaced: &[u8], removed: &[Rule]) -> Vec<u8> {
    let mut out = Vec::new();
    for r in rules {
        out.extend(rule_ie(r, replaced.contains(&r.id)));
    }
    for r in removed {
        out.extend(qos_rule(r.id, DELETE, &[0]));
    }
    out
}

/// A bit rate in a QoS flow description parameter (TS 24.501
/// §9.11.4.12): unit and value, in kbit/s or Mbit/s.
fn rate_param(bps: u64) -> [u8; 3] {
    let kbps = bps / 1000;
    let (unit, value) = match u16::try_from(kbps) {
        Ok(v) => (0x01, v),
        Err(_) => (0x06, u16::try_from(kbps / 1000).unwrap_or(u16::MAX)),
    };
    let [h, l] = value.to_be_bytes();
    [unit, h, l]
}

/// QoS flow descriptions: `flows` created (or modified, if in
/// `modified`), `removed` deleted.
pub fn flow_descriptions(flows: &[Flow], modified: &[u8], removed: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for f in flows {
        let mut params = vec![vec![0x01, 1, f.qos.five_qi]];
        if let (Some(g), Some(m)) = (f.qos.gbr, f.qos.mbr) {
            for (id, bps) in [(0x02, g.0), (0x03, g.1), (0x04, m.0), (0x05, m.1)] {
                let mut p = vec![id, 3];
                p.extend_from_slice(&rate_param(bps));
                params.push(p);
            }
        }
        let op = if modified.contains(&f.qfi) { 0b011 } else { 0b001 };
        out.push(f.qfi & 0x3f);
        out.push(op << 5);
        out.push(0x40 | params.len() as u8);
        for p in params {
            out.extend(p);
        }
    }
    for qfi in removed {
        out.extend_from_slice(&[qfi & 0x3f, 0b010 << 5, 0]);
    }
    out
}

/// The address that stands for `assigned` in a flow description, for the
/// UPF: the UE's of the remote's family, or its only one if the remote is
/// any. An IPv4v6 UE's filter with any remote stays `assigned`: it is for
/// both families.
pub fn for_upf(f: &FlowDescription, ue: Option<Ipv4Addr>, ue6: Option<std::net::Ipv6Addr>) -> String {
    let mut f = *f;
    if f.local == Local::Assigned {
        let address = match (f.remote, ue, ue6) {
            (Some((IpAddr::V4(_), _)), Some(a), _) | (None, Some(a), None) => Some(IpAddr::V4(a)),
            (Some((IpAddr::V6(_), _)), _, Some(a)) | (None, None, Some(a)) => Some(IpAddr::V6(a)),
            _ => None,
        };
        if let Some(a) = address {
            f.local = Local::Address(a);
        }
    }
    f.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn decision(categories_gold: bool) -> Value {
        let mut d = json!({
            "pccRules": {
                "web": {
                    "pccRuleId": "web",
                    "flowInfos": [{ "flowDescription": "permit out 6 from any 443 to assigned", "flowDirection": "DOWNLINK" }],
                    "precedence": 20,
                    "refQosData": ["qos-web"],
                },
            },
            "qosDecs": { "qos-web": { "qosId": "qos-web", "5qi": 6, "arp": { "priorityLevel": 8 } } },
        });
        if categories_gold {
            d["pccRules"]["voice"] = json!({
                "pccRuleId": "voice",
                "flowInfos": [{ "flowDescription": "permit out 17 from 10.201.0.2 5000 to assigned", "flowDirection": "BIDIRECTIONAL" }],
                "precedence": 10,
                "refQosData": ["qos-voice"],
            });
            d["qosDecs"]["qos-voice"] = json!({
                "qosId": "qos-voice", "5qi": 1, "arp": { "priorityLevel": 2 },
                "maxbrUl": "128 Kbps", "maxbrDl": "128 Kbps", "gbrUl": "64 Kbps", "gbrDl": "64 Kbps",
            });
        }
        d
    }

    #[test]
    fn binding_and_updates() {
        let mut s = SessionQos::default();
        let d = s.apply(&decision(true));
        assert_eq!(d.flows.len(), 2);
        let flows = s.flows();
        // BTreeMap order: qos-voice before qos-web.
        assert_eq!(flows.iter().map(|f| f.qfi).collect::<Vec<_>>(), [2, 3]);
        assert_eq!(flows[0].qos.gbr, Some((64_000, 64_000)));
        let rules = s.rules();
        assert_eq!(rules.len(), 2);
        let voice = rules.iter().find(|r| r.qfi == 2).unwrap();
        assert_eq!(voice.precedence, 10);
        assert_eq!(voice.directions(), (true, true));
        let web = rules.iter().find(|r| r.qfi == 3).unwrap();
        assert_eq!(web.directions(), (false, true));

        // The voice rule goes; web keeps its QFI and rule ID.
        let d = s.apply(&json!({ "pccRules": { "voice": null }, "qosDecs": { "qos-voice": null } }));
        assert_eq!(d.removed_flows, [2]);
        assert_eq!(d.removed_rules.len(), 1);
        assert!(d.flows.is_empty() && d.rules.is_empty());
        assert_eq!(s.rules(), std::slice::from_ref(web));
        // Nothing new: no change.
        assert!(s.apply(&json!({ "sessRules": {} })).is_empty());
        // The gNB could not set up QFI 3: the web rule goes with it.
        let without = s.without_flows(&[3]);
        assert!(without.rules().is_empty() && without.flows().is_empty());
        assert_eq!(s.without_flows(&[9]), s);
        // Back: QFI 2 is free again.
        let d = s.apply(&decision(true));
        assert_eq!(d.flows.iter().map(|f| f.qfi).collect::<Vec<_>>(), [2]);
    }

    #[test]
    fn traffic_steering() {
        let mut s = SessionQos::default();
        let mut d = decision(true);
        d["pccRules"]["voice"]["refTcData"] = json!(["tc-sfc"]);
        d["traffContDecs"] = json!({ "tc-sfc": { "tcId": "tc-sfc", "trafficSteeringPolIdUl": "sfc" } });
        s.apply(&d);
        let voice = s.rules().into_iter().find(|r| r.qfi == 2).unwrap();
        assert_eq!(voice.steer_uplink.as_deref(), Some("sfc"));
        assert_eq!(voice.uplink_far_id(), 100 + u32::from(voice.id));
        let web = s.rules().into_iter().find(|r| r.qfi == 3).unwrap();
        assert_eq!((web.uplink_far_id(), web.steer_uplink), (1, None));
        // The steering goes: the rule changes, nothing else.
        let d = s.apply(&json!({ "traffContDecs": { "tc-sfc": { "tcId": "tc-sfc" } } }));
        assert_eq!(d.rules.len(), 1);
        assert_eq!(d.rules[0].steer_uplink, None);
        assert!(!d.rules[0].own_uplink_far());
        assert!(d.flows.is_empty() && d.removed_rules.is_empty());
        // Redirected instead (TS 29.512 redirectInfo): its own FAR again.
        let d = s.apply(
            &json!({ "traffContDecs": { "tc-sfc": { "tcId": "tc-sfc", "redirectInfo": {
            "redirectEnabled": true, "redirectAddressType": "IPV4_ADDR", "redirectServerAddress": "10.201.0.80",
        } } } }),
        );
        let redirect = d.rules[0].redirect.as_ref().unwrap();
        assert_eq!((redirect.address_type, redirect.address.as_str()), (0, "10.201.0.80"));
        assert_eq!(d.rules[0].uplink_far_id(), 100 + u32::from(d.rules[0].id));
        // Disabled: none.
        let d = s.apply(
            &json!({ "traffContDecs": { "tc-sfc": { "tcId": "tc-sfc", "redirectInfo": {
            "redirectEnabled": false, "redirectAddressType": "IPV4_ADDR", "redirectServerAddress": "10.201.0.80",
        } } } }),
        );
        assert_eq!(d.rules[0].redirect, None);
    }

    #[test]
    fn bad_rules_are_left_out() {
        let mut s = SessionQos::default();
        s.apply(&json!({
            "pccRules": {
                "orphan": { "flowInfos": [{ "flowDescription": "permit out 6 from any to assigned" }], "precedence": 5, "refQosData": ["nope"] },
                "range": { "flowInfos": [{ "flowDescription": "permit out 6 from 10.0.0.0/8 to assigned" }], "precedence": 5, "refQosData": ["q"] },
            },
            "qosDecs": { "q": { "5qi": 9 } },
        }));
        assert!(s.rules().is_empty() && s.flows().is_empty());
    }

    /// Ethernet sessions' PCC rules have Ethernet flows (TS 29.514
    /// `ethFlowDescription`); IP ones are left out, and so are flows the
    /// UPF does not match on.
    /// An Unstructured session takes no PCC rules: only its default QoS
    /// flow carries its traffic.
    #[test]
    fn unstructured_takes_no_pcc_rules() {
        let mut s = SessionQos::unstructured();
        s.apply(&json!({
            "pccRules": {
                "ip": { "flowInfos": [{ "flowDescription": "permit out 6 from any to assigned" }], "precedence": 5, "refQosData": ["q"] },
                "eth": { "flowInfos": [{ "ethFlowDescription": { "ethType": "88B5" } }], "precedence": 7, "refQosData": ["q"] },
            },
            "qosDecs": { "q": { "5qi": 9 } },
        }));
        assert!(s.rules().is_empty());
    }

    #[test]
    fn ethernet_flows() {
        let mut s = SessionQos::ethernet();
        let flow =
            |eth: Value| json!({ "flowInfos": [{ "ethFlowDescription": eth }], "precedence": 7, "refQosData": ["q"] });
        s.apply(&json!({
            "pccRules": {
                "plc": flow(json!({ "ethType": "88B5", "sourceMacAddr": "02-00-00-00-00-5e", "vlanTags": ["2007"] })),
                "ptp": { "flowInfos": [{ "ethFlowDescription": { "ethType": "88f7" }, "flowDirection": "UPLINK" }], "precedence": 8, "refQosData": ["q"] },
                "ip": { "flowInfos": [{ "flowDescription": "permit out 6 from any to assigned" }], "precedence": 5, "refQosData": ["q"] },
                "ue-side": flow(json!({ "ethType": "0800", "destMacAddr": "02-00-00-00-00-0a" })),
                "range": flow(json!({ "ethType": "0800", "sourceMacAddr": "02-00-00-00-00-01", "srcMacAddrEnd": "02-00-00-00-00-09" })),
                "two-tags": flow(json!({ "ethType": "0800", "vlanTags": ["0001", "0002"] })),
            },
            "qosDecs": { "q": { "5qi": 9 } },
        }));
        let rules = s.rules();
        assert_eq!(rules.len(), 2);
        let server = [0x02, 0, 0, 0, 0, 0x5e];
        let plc = EthFlow {
            remote_mac: Some(server),
            ethertype: 0x88b5,
            c_vid: Some(7),
            s_vid: None,
        };
        let plc_rule = rules.iter().find(|r| r.precedence == 7).unwrap();
        // Bidirectional with the peer's address: a filter each way.
        assert_eq!(
            plc_rule.filters,
            [
                (Filter::Ethernet(plc), FlowDirection::Downlink),
                (Filter::Ethernet(plc), FlowDirection::Uplink),
            ]
        );
        let ptp = rules.iter().find(|r| r.precedence == 8).unwrap();
        assert_eq!(ptp.directions(), (true, false));

        // The UE's packet filters: source MAC (downlink), destination MAC
        // (uplink), C-TAG VID, Ethertype.
        let nas = qos_rules(std::slice::from_ref(plc_rule), &[], &[]);
        let mut contents = vec![0x82, 0x02, 0, 0, 0, 0, 0x5e, 0x83, 0x00, 0x07, 0x87, 0x88, 0xb5];
        let mut expected = vec![0x01 << 4 | 1, contents.len() as u8];
        expected.extend_from_slice(&contents);
        contents[0] = 0x81;
        expected.extend_from_slice(&[0x02 << 4 | 2, contents.len() as u8]);
        expected.extend_from_slice(&contents);
        assert_eq!(&nas[4..4 + expected.len()], expected.as_slice());

        // An IP session takes no Ethernet flows.
        let mut ip = SessionQos::default();
        ip.apply(&json!({
            "pccRules": { "plc": flow(json!({ "ethType": "88B5" })) },
            "qosDecs": { "q": { "5qi": 9 } },
        }));
        assert!(ip.rules().is_empty());
    }

    #[test]
    fn failures_have_codes() {
        let mut s = SessionQos::default();
        let (_, failed) = s.apply_reporting(&json!({
            "pccRules": {
                "orphan": { "flowInfos": [{ "flowDescription": "permit out 6 from any to assigned" }], "precedence": 5, "refQosData": ["nope"] },
                "noflows": { "flowInfos": [], "precedence": 5, "refQosData": ["q"] },
                "badqos": { "flowInfos": [{ "flowDescription": "permit out 6 from any to assigned" }], "precedence": 5, "refQosData": ["gbr"] },
                "redirect": { "flowInfos": [{ "flowDescription": "permit out 6 from any to assigned" }], "precedence": 5, "refQosData": ["q"], "refTcData": ["tc-r"] },
                "ok": { "flowInfos": [{ "flowDescription": "permit out 6 from any to assigned" }], "precedence": 5, "refQosData": ["q"] },
            },
            "qosDecs": { "q": { "5qi": 9 }, "gbr": { "5qi": 1 } },
            "traffContDecs": { "tc-r": { "tcId": "tc-r", "redirectInfo": { "redirectEnabled": true } } },
        }));
        let codes: BTreeMap<&str, &str> = failed.iter().map(|f| (f.rule.as_str(), f.code)).collect();
        assert_eq!(codes["orphan"], "NO_QOS_FLOW_BOUND");
        assert_eq!(codes["noflows"], "MISS_FLOW_INFO");
        assert_eq!(codes["badqos"], "UNSUCC_QOS_VAL");
        assert_eq!(codes["redirect"], "RES_LIM");
        assert!(!codes.contains_key("ok"));
        assert_eq!(s.pcc_rule_ids(), ["ok"]);
    }

    #[test]
    fn gating_and_arp() {
        let mut s = SessionQos::default();
        let mut d = decision(false);
        d["pccRules"]["web"]["refTcData"] = json!(["tc-web"]);
        d["traffContDecs"] = json!({ "tc-web": { "tcId": "tc-web", "flowStatus": "ENABLED-UPLINK" } });
        d["qosDecs"]["qos-web"]["arp"] =
            json!({ "priorityLevel": 3, "preemptCap": "MAY_PREEMPT", "preemptVuln": "PREEMPTABLE" });
        s.apply(&d);
        assert_eq!(
            s.rules()[0].gate,
            Gate {
                uplink: true,
                downlink: false
            }
        );
        let arp = s.flows()[0].qos.arp;
        assert_eq!((arp.priority, arp.may_preempt, arp.preemptable), (3, true, true));
        // The gate opens: the rule changes, nothing else.
        let diff = s.apply(&json!({ "traffContDecs": { "tc-web": { "tcId": "tc-web", "flowStatus": "ENABLED" } } }));
        assert_eq!(diff.rules.len(), 1);
        assert!(diff.flows.is_empty());
        assert_eq!(s.rules()[0].gate, Gate::OPEN);
    }

    #[test]
    fn refused_changes_are_undone() {
        let mut old = SessionQos::default();
        old.apply(&decision(false));
        // The PCF adds voice and changes web's 5QI.
        let mut sent = old.clone();
        let mut d = decision(true);
        d["qosDecs"]["qos-web"]["5qi"] = json!(7);
        sent.apply(&d);
        // The UE refuses: voice goes, web goes back to 5QI 6.
        let (undone, rules) = sent.refuse(&old, &sent);
        assert_eq!(rules, ["voice", "web"]);
        assert_eq!((undone.rules(), undone.flows()), (old.rules(), old.flows()));
        // A later change to web stands.
        let mut later = sent.clone();
        later.apply(&json!({ "qosDecs": { "qos-web": { "5qi": 8 } } }));
        let (undone, rules) = later.refuse(&old, &sent);
        assert_eq!(rules, ["voice"]);
        assert_eq!(undone.flows()[0].qos.five_qi, 8);
        // A removal stays.
        let mut removed = old.clone();
        removed.apply(&json!({ "pccRules": { "web": null } }));
        let (undone, rules) = removed.refuse(&old, &removed);
        assert!(rules.is_empty() && undone.rules().is_empty());
    }

    #[test]
    fn nas_encodings() {
        let mut s = SessionQos::default();
        s.apply(&decision(true));
        let rules = s.rules();
        let voice = rules.iter().find(|r| r.qfi == 2).unwrap();
        let octets = qos_rules(std::slice::from_ref(voice), &[], &[]);
        assert_eq!(
            octets,
            [
                voice.id, 0x00, 0x13, // ID, length 19
                0x21, // create, DQR 0, one filter
                0x31, 0x0e, // bidirectional, filter 1, 14 octets
                0x10, 10, 201, 0, 2, 0xff, 0xff, 0xff, 0xff, // remote address
                0x30, 17, // protocol
                0x50, 0x13, 0x88, // remote port 5000
                10,   // precedence
                0x02, // QFI
            ]
        );
        let deleted = qos_rules(&[], &[], std::slice::from_ref(voice));
        assert_eq!(deleted, [voice.id, 0x00, 0x01, 0x40]);

        let flows = flow_descriptions(&s.flows()[..1], &[], &[3]);
        assert_eq!(
            flows,
            [
                0x02, 0x20, 0x45, // QFI 2, create, E=1, 5 parameters
                0x01, 1, 1, // 5QI 1
                0x02, 3, 0x01, 0, 64, // GFBR UL 64 kbps
                0x03, 3, 0x01, 0, 64, // GFBR DL
                0x04, 3, 0x01, 0, 128, // MFBR UL
                0x05, 3, 0x01, 0, 128, // MFBR DL
                0x03, 0x40, 0x00, // QFI 3 deleted
            ]
        );
        let f: FlowDescription = "permit out 17 from 10.201.0.2 5000 to assigned".parse().unwrap();
        assert_eq!(
            for_upf(&f, Some(Ipv4Addr::new(10, 45, 0, 2)), None),
            "permit out 17 from 10.201.0.2 5000 to 10.45.0.2"
        );
        let ue6: std::net::Ipv6Addr = "fd00:45:0:1::".parse().unwrap();
        let any: FlowDescription = "permit out 17 from any 5000 to assigned".parse().unwrap();
        assert_eq!(
            for_upf(&any, Some(Ipv4Addr::new(10, 45, 0, 2)), Some(ue6)),
            "permit out 17 from any 5000 to assigned",
            "for both families"
        );
        assert_eq!(
            for_upf(&any, None, Some(ue6)),
            "permit out 17 from any 5000 to fd00:45:0:1::"
        );
        let v6: FlowDescription = "permit out 17 from 2001:db8::5 to assigned".parse().unwrap();
        assert_eq!(
            for_upf(&v6, Some(Ipv4Addr::new(10, 45, 0, 2)), Some(ue6)),
            "permit out 17 from 2001:db8::5 to fd00:45:0:1::"
        );
        assert_eq!(
            packet_filter_contents(&v6)[..18],
            [
                [0x21].as_slice(),
                &"2001:db8::5".parse::<std::net::Ipv6Addr>().unwrap().octets(),
                &[128]
            ]
            .concat()[..],
            "IPv6 remote address/prefix length"
        );
    }

    /// QoS monitoring data (ADR 0008): one control per data in use, on the
    /// flows of the rules that refer to it; data that cannot be had (no
    /// frequency, periodic without a period) or is missing monitors
    /// nothing; reports carry what was asked alone.
    #[test]
    fn qos_monitoring_by_data() {
        use corus_pfcp::ies::{QosMeasurement, requested_qos as rq};
        let rule = |qos: &str, qm: &str| {
            json!({
                "flowInfos": [{ "flowDescription": "permit out 17 from 10.0.0.1 to assigned" }],
                "precedence": 10, "refQosData": [qos], "refQosMon": [qm],
            })
        };
        let mut s = SessionQos::default();
        s.apply(&json!({
            "pccRules": {
                "a": rule("q1", "delay"), "b": rule("q2", "delay"), "c": rule("q2", "periodic"), "d": rule("q1", "missing"),
            },
            "qosDecs": { "q1": { "5qi": 9 }, "q2": { "5qi": 8 } },
            "qosMonDecs": {
                "delay": { "qmId": "delay", "reqQosMonParams": ["DOWNLINK", "ROUND_TRIP"], "repFreqs": ["EVENT_TRIGGERED"],
                    "repThreshDl": 30, "waitTime": 5 },
                "periodic": { "qmId": "periodic", "reqQosMonParams": ["UPLINK"], "repFreqs": ["PERIODIC"] },
            },
        }));
        let controls = s.qos_monitoring();
        assert_eq!(controls.len(), 1, "periodic has no repPeriod");
        assert_eq!(controls[0].qfis, vec![2, 3]);
        assert_eq!(controls[0].requested, rq::DLPD | rq::RPPD);
        assert_eq!(controls[0].delay_thresholds, (Some(30), None, None));
        assert_eq!(controls[0].minimum_wait, Some(5));

        let on = s.qos_monitoring_on(3);
        assert_eq!(on.len(), 1);
        assert_eq!(on[0].1, vec!["b".to_string()]);
        let measured = on[0].0.measured(&QosMeasurement {
            dl_delay: Some(7),
            ul_delay: Some(3),
            delay_failure: true,
            ul_rate: Some(1_000),
            ..Default::default()
        });
        assert_eq!(Value::Object(measured), json!({ "dlDelays": [7], "pdmf": true }));

        s.apply(&json!({ "qosMonDecs": { "delay": null } }));
        assert!(s.qos_monitoring().is_empty());
    }
}
