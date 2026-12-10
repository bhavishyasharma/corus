//! ATSSS on the UPF (TS 29.244 §5.20, ADR 0014): an MA PDU session's
//! Multi-Access Rules, the state of its two accesses, and how much of each
//! of its QoS flows' downlink goes over 3GPP access.
//!
//! The share folds the steering mode, the accesses' availability, their
//! measurements, the weights, UE assistance and the thresholds into one
//! percentage, which the datapath compares a per-flow hash with
//! (TS 24.193 §6.1.3.1 for the modes).
//!
//! The PMF's side of the PMFP procedures (TS 24.193 §5.4) runs here too:
//! - it answers the UE's ECHO REQUEST, ACCESS REPORT (whose availability
//!   it takes, and reports to the SMF when an SRR asks), PLR COUNT and
//!   REPORT REQUEST (counting the uplink packets of the QoS flow over the
//!   access), and UAD PROVISIONING and UAT COMMAND (the UE's split);
//! - it measures each access's RTT every [`RTT_INTERVAL`] with
//!   [`ECHOES`] echoes, when a MAR's mode or thresholds need it and the
//!   SMF did not say DRTTI;
//! - it measures each access's downlink packet loss every
//!   [`PLR_INTERVAL`], counting over [`PLR_WINDOW`], when a MAR has a
//!   PLR threshold.
//!
//! Its messages go to the address and port the UE's came from, which it
//! learns from them (the ACCESS REPORT the UE sends first), down the
//! access's tunnel.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use corus_pfcp::atsss::{Access, AccessForwarding, AtsssControl, Mar, Thresholds, indicator, mode, priority};
use corus_upf_common::{ACCESS_NON_3GPP, ACTION_FORWARD, DownlinkRule, FlowPolicerKey, NO_ACCESS, Usage};

use super::{Session, Sessions, monitoring};
use crate::pmf::{Datagram, Message, UPF_EPTI};

/// How often the UPF measures an access's RTT, and with how many echoes,
/// answered within T201.
pub(super) const RTT_INTERVAL: Duration = Duration::from_secs(5);
pub(super) const ECHOES: u8 = 3;
const T201: Duration = Duration::from_secs(2);
/// How often the UPF measures an access's downlink packet loss, and for
/// how long it counts; T203 and T204 wait for the UE's answers.
pub(super) const PLR_INTERVAL: Duration = Duration::from_secs(10);
pub(super) const PLR_WINDOW: Duration = Duration::from_secs(5);
const T203: Duration = Duration::from_secs(2);

/// A UPF-initiated RTT measurement on one access (§5.4.4).
#[derive(Debug, Clone)]
pub(super) struct RttProbe {
    epti: u16,
    started: Instant,
    /// The RTT of each echo answered, by request identity.
    answered: BTreeMap<u8, Duration>,
}

/// A UPF-initiated PLR measurement on one access (§5.4.7).
#[derive(Debug, Clone)]
pub(super) enum PlrProbe {
    /// PLR COUNT REQUEST sent: the downlink packets sent until then.
    Asked { epti: u16, at: Instant, base: u64 },
    /// The UE counts, from `base`.
    Counting { until: Instant, base: u64 },
    /// PLR REPORT REQUEST sent: the packets sent while the UE counted.
    Reporting { epti: u16, at: Instant, sent: u64 },
}

/// An MA PDU session's ATSSS state; empty for any other session.
#[derive(Debug, Clone)]
pub(super) struct MultiAccess {
    /// Its MARs, by MAR ID.
    pub mars: BTreeMap<u16, Mar>,
    /// What the SMF asked for in Provide ATSSS Control Information.
    pub control: Option<AtsssControl>,
    /// The PMF's UDP ports given to the session, for the session (`None`)
    /// and per QoS flow: [3GPP access, non-3GPP access].
    pub pmf_ports: Vec<(Option<u8>, [u16; 2])>,
    /// Whether each access is available, by [`index`]. It is until the
    /// SMF (Access Availability Information) or the UE (ACCESS REPORT) says
    /// it is not.
    pub available: [bool; 2],
    /// The latest measurements of each access: round trip time and packet
    /// loss rate (percent).
    pub rtt: [Option<Duration>; 2],
    pub plr: [Option<u8>; 2],
    /// The UE's downlink split while it assists (UAD, TS 24.193 §5.5.3):
    /// the percentage over 3GPP access.
    pub ue_split: Option<u8>,
    /// Where the UE's PMF messages to each of the session's PMF ports
    /// came from: where the UPF's go.
    pub ue_endpoints: BTreeMap<u16, SocketAddr>,
    /// The next EPTI of a UPF-initiated procedure (§5.4.2.2).
    pub next_epti: u16,
    /// RTT and PLR measurements by the UPF, per access, and when the next
    /// are due.
    pub rtt_probe: [Option<RttProbe>; 2],
    pub next_rtt: [Option<Instant>; 2],
    pub plr_probe: [Option<PlrProbe>; 2],
    pub next_plr: [Option<Instant>; 2],
    /// UE-initiated PLR measurements: the uplink packets of each QoS flow
    /// over each access when the UE asked to count, by (QFI, [`index`]).
    pub ul_counting: BTreeMap<(u8, usize), u64>,
}

impl Default for MultiAccess {
    fn default() -> Self {
        MultiAccess {
            mars: BTreeMap::new(),
            control: None,
            pmf_ports: Vec::new(),
            available: [true; 2],
            rtt: [None; 2],
            plr: [None; 2],
            ue_split: None,
            ue_endpoints: BTreeMap::new(),
            next_epti: UPF_EPTI,
            rtt_probe: [None, None],
            next_rtt: [None; 2],
            plr_probe: [None, None],
            next_plr: [None; 2],
            ul_counting: BTreeMap::new(),
        }
    }
}

/// The index of an access in [`MultiAccess`]'s arrays.
pub(super) fn index(access: Access) -> usize {
    match access {
        Access::ThreeGpp => 0,
        Access::NonThreeGpp => 1,
    }
}

/// The share that sends everything over `access`.
fn all_over(access: Access) -> u8 {
    match access {
        Access::ThreeGpp => 100,
        Access::NonThreeGpp => 0,
    }
}

impl MultiAccess {
    /// Whether the session is an MA PDU session: it has MARs, or an
    /// uplink tunnel over non-3GPP access.
    pub fn is_multi_access(&self, pdrs: &BTreeMap<u16, super::Pdr>) -> bool {
        !self.mars.is_empty() || pdrs.values().any(|p| p.access == Access::NonThreeGpp)
    }

    /// The MAR's Access Forwarding Action Information of `access`.
    pub fn forwarding(mar: &Mar, access: Access) -> Option<&AccessForwarding> {
        match access {
            Access::ThreeGpp => mar.three_gpp.as_ref(),
            Access::NonThreeGpp => mar.non_three_gpp.as_ref(),
        }
    }

    /// The share over 3GPP access of the downlink of a QoS flow steered by
    /// `mar`, in percent, or [`NO_ACCESS`]. `usable` says, by [`index`],
    /// whether each access's FAR forwards down a tunnel.
    ///
    /// Only accesses that are in the MAR, usable and available count.
    /// When none is available, the usable ones still are: availability
    /// may be stale, and the tunnels are there.
    pub fn share(&self, mar: &Mar, usable: [bool; 2]) -> u32 {
        let present = [
            mar.three_gpp.is_some() && usable[0],
            mar.non_three_gpp.is_some() && usable[1],
        ];
        let up = [present[0] && self.available[0], present[1] && self.available[1]];
        let up = if up == [false, false] { present } else { up };
        match up {
            [false, false] => NO_ACCESS,
            [true, false] => 100,
            [false, true] => 0,
            [true, true] => u32::from(self.split(mar)),
        }
    }

    /// The share when both accesses are usable, by the steering mode.
    fn split(&self, mar: &Mar) -> u8 {
        let over = |access: Access| {
            let i = index(access);
            exceeds(mar.thresholds.as_ref(), self.rtt[i], self.plr[i])
        };
        // The access whose priority is `wanted`, if only one has it.
        let with_priority = |wanted: u8| {
            let has = |a| Self::forwarding(mar, a).and_then(|f| f.priority) == Some(wanted);
            match (has(Access::ThreeGpp), has(Access::NonThreeGpp)) {
                (true, false) => Some(Access::ThreeGpp),
                (false, true) => Some(Access::NonThreeGpp),
                _ => None,
            }
        };
        match mar.mode {
            // The active access; the standby one when the active one is
            // over the thresholds and it is not.
            mode::ACTIVE_STANDBY => {
                let active = with_priority(priority::ACTIVE).unwrap_or(Access::ThreeGpp);
                if over(active) && !over(active.other()) {
                    all_over(active.other())
                } else {
                    all_over(active)
                }
            }
            // The access with the smaller RTT; 3GPP access until both are
            // measured.
            mode::SMALLEST_DELAY => match self.rtt {
                [Some(a), Some(b)] if b < a => 0,
                _ => 100,
            },
            // By the weights (or the UE's split), unless one access is over
            // the thresholds and the other is not.
            mode::LOAD_BALANCING => match (over(Access::ThreeGpp), over(Access::NonThreeGpp)) {
                (true, false) => 0,
                (false, true) => 100,
                _ => self.weight(mar),
            },
            // The high-priority access; half the flows spill onto the low
            // one while the high one is over the thresholds and the low
            // one is not.
            mode::PRIORITY_BASED => {
                let high = with_priority(priority::HIGH)
                    .or_else(|| with_priority(priority::LOW).map(Access::other))
                    .unwrap_or(Access::ThreeGpp);
                if over(high) && !over(high.other()) {
                    50
                } else {
                    all_over(high)
                }
            }
            _ => 100,
        }
    }

    /// The Load Balancing share: the UE's split while it assists and the
    /// MAR allows it (UEAI), else the 3GPP access's weight.
    fn weight(&self, mar: &Mar) -> u8 {
        if mar.indicator & indicator::UEAI != 0
            && let Some(split) = self.ue_split
        {
            return split.min(100);
        }
        match (
            mar.three_gpp.as_ref().and_then(|f| f.weight),
            mar.non_three_gpp.as_ref().and_then(|f| f.weight),
        ) {
            (Some(w), _) => w.min(100),
            (None, Some(w)) => 100 - w.min(100),
            (None, None) => 50,
        }
    }
}

impl MultiAccess {
    /// An EPTI for a UPF-initiated procedure: 8000H to FFFFH, round.
    fn epti(&mut self) -> u16 {
        let e = self.next_epti;
        self.next_epti = if e == u16::MAX { UPF_EPTI } else { e + 1 };
        e
    }

    /// Whether the UPF measures RTT: a MAR's mode or thresholds need it,
    /// and the SMF did not say not to (DRTTI).
    fn wants_rtt(&self) -> bool {
        let no_rtt = self
            .control
            .as_ref()
            .and_then(|c| c.pmf.as_ref())
            .is_some_and(|p| p.no_rtt);
        !no_rtt
            && self
                .mars
                .values()
                .any(|m| m.mode == mode::SMALLEST_DELAY || m.thresholds.as_ref().is_some_and(|t| t.rtt_ms.is_some()))
    }

    /// Whether the UPF measures packet loss: a MAR has a PLR threshold.
    fn wants_plr(&self) -> bool {
        self.mars
            .values()
            .any(|m| m.thresholds.as_ref().is_some_and(|t| t.plr.is_some()))
    }
}

/// The access of a session's PMF port, and the QoS flow it is for (`None`:
/// the session's).
fn port_of(session: &Session, port: u16) -> Option<(Access, Option<u8>)> {
    session.atsss.pmf_ports.iter().find_map(|(qfi, [p3, pn])| match port {
        p if p == *p3 => Some((Access::ThreeGpp, *qfi)),
        p if p == *pn => Some((Access::NonThreeGpp, *qfi)),
        _ => None,
    })
}

/// The usage key of the session's QoS flow `qfi` over `access`.
fn usage_key(session: &Session, qfi: u8, access: Access) -> FlowPolicerKey {
    FlowPolicerKey {
        session: session.index,
        qfi,
        access: if access == Access::NonThreeGpp {
            ACCESS_NON_3GPP
        } else {
            0
        },
        _pad: [0; 2],
    }
}

impl Sessions {
    fn counted(&self, session: &Session, qfi: u8, access: Access) -> Usage {
        self.datapath.usage(usage_key(session, qfi, access)).unwrap_or_default()
    }

    /// The tunnel down `access` for QoS flow `qfi`: the downlink rule's
    /// for 3GPP access, the steering's for non-3GPP access.
    fn access_rule(&self, session: &Session, access: Access, qfi: u8) -> Option<DownlinkRule> {
        let rule = match access {
            Access::ThreeGpp => session.forwarding?,
            Access::NonThreeGpp => session
                .steering
                .get(&qfi)
                .or_else(|| session.steering.values().next())
                .map(|s| s.1)
                .filter(|r| r.action == ACTION_FORWARD)?,
        };
        Some(DownlinkRule { qfi, ..rule })
    }

    /// Send PMFP `message` to the UE from the PMF's `port`, down the
    /// tunnel of the access the port is for, on QoS flow `qfi`.
    fn send_pmf(&self, session: &Session, port: u16, qfi: u8, message: &Message) {
        let Some((access, _)) = port_of(session, port) else {
            return;
        };
        let Some(ue) = session.atsss.ue_endpoints.get(&port) else {
            return;
        };
        let source = match ue.ip() {
            IpAddr::V4(_) => self.pmf.address.map(IpAddr::V4),
            IpAddr::V6(_) => self.pmf.address6.map(IpAddr::V6),
        };
        let (Some(source), Some(rule)) = (source, self.access_rule(session, access, qfi)) else {
            return;
        };
        let datagram = Datagram {
            source,
            destination: ue.ip(),
            source_port: port,
            destination_port: ue.port(),
            payload: message.encode(),
        };
        let Some(ip) = datagram.to_ip() else { return };
        if let Err(e) = self.datapath.send_downlink(&rule, &ip) {
            tracing::debug!(error = %e, "sending a PMF message failed");
        }
    }

    /// A PMF message from an MA PDU session's UE (ADR 0014): the IP packet
    /// `packet` that came up the uplink tunnel `teid` on QoS flow `qfi`.
    pub fn pmf_message(&self, teid: u32, qfi: u8, packet: &[u8]) {
        let Some(datagram) = Datagram::parse(packet) else {
            return;
        };
        let Some(message) = Message::decode(&datagram.payload) else {
            tracing::debug!("PMF message not understood");
            return;
        };
        let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        let Some(session) = sessions.values_mut().find(|s| {
            s.pdrs
                .values()
                .any(|p| p.teid == Some(teid) || p.redundant.is_some_and(|r| r.teid == teid))
        }) else {
            return;
        };
        let port = datagram.destination_port;
        // To one of the session's PMF ports; its tunnel says the access.
        let Some((access, _)) = port_of(session, port) else {
            return;
        };
        let tunnel_access = session
            .pdrs
            .values()
            .find(|p| p.teid == Some(teid) || p.redundant.is_some_and(|r| r.teid == teid))
            .map_or(access, |p| p.access);
        if tunnel_access != access {
            tracing::debug!(port, ?tunnel_access, "PMF message to another access's port");
        }
        session
            .atsss
            .ue_endpoints
            .insert(port, SocketAddr::new(datagram.source, datagram.source_port));
        let i = index(access);
        let now = Instant::now();
        let mut steer = false;
        let answer = match message {
            Message::EchoRequest { epti, ri, length } => Some(Message::EchoResponse { epti, ri, length }),
            Message::AccessReport {
                epti,
                three_gpp,
                non_three_gpp,
            } => {
                let reported = [three_gpp, non_three_gpp];
                for a in [Access::ThreeGpp, Access::NonThreeGpp] {
                    let available = reported[index(a)];
                    if session.atsss.available[index(a)] == available {
                        continue;
                    }
                    tracing::info!(access = ?a, available, "the UE reports an access's availability");
                    session.atsss.available[index(a)] = available;
                    steer = true;
                    // To the SMF, as its SRRs ask (RRCA, TS 29.244 §5.20.2.3).
                    for (id, _) in session.srrs.iter().filter(|(_, s)| s.availability) {
                        session.stopped.push(monitoring::session_report(
                            *id,
                            vec![corus_pfcp::atsss::access_availability_report(a, available)],
                        ));
                    }
                }
                Some(Message::Acknowledgement { epti })
            }
            Message::PlrCountRequest { epti } => {
                let base = self.counted(session, qfi, access).uplink_packets;
                session.atsss.ul_counting.insert((qfi, i), base);
                Some(Message::PlrCountResponse { epti })
            }
            Message::PlrReportRequest { epti, restart } => {
                let now_count = self.counted(session, qfi, access).uplink_packets;
                let base = if restart {
                    session.atsss.ul_counting.insert((qfi, i), now_count)
                } else {
                    session.atsss.ul_counting.remove(&(qfi, i))
                };
                base.map(|b| Message::PlrReportResponse {
                    epti,
                    count: now_count.saturating_sub(b).min(u64::from(u32::MAX)) as u32,
                    restart,
                })
            }
            Message::UadProvisioning { epti, three_gpp } => {
                session.atsss.ue_split = Some(three_gpp);
                steer = true;
                Some(Message::UadProvisioningComplete { epti })
            }
            Message::UatCommand { epti } => {
                session.atsss.ue_split = None;
                steer = true;
                Some(Message::UatComplete { epti })
            }
            Message::EchoResponse { epti, ri, .. } => {
                if let Some(p) = session.atsss.rtt_probe[i].as_mut().filter(|p| p.epti == epti)
                    && (1..=ECHOES).contains(&ri)
                {
                    p.answered.insert(ri, now.duration_since(p.started));
                    if p.answered.len() == usize::from(ECHOES) {
                        steer |= finish_rtt(session, i);
                    }
                }
                None
            }
            Message::PlrCountResponse { epti } => {
                if let Some(PlrProbe::Asked { epti: e, base, .. }) = session.atsss.plr_probe[i]
                    && e == epti
                {
                    session.atsss.plr_probe[i] = Some(PlrProbe::Counting {
                        until: now + PLR_WINDOW,
                        base,
                    });
                }
                None
            }
            Message::PlrReportResponse { epti, count, .. } => {
                if let Some(PlrProbe::Reporting { epti: e, sent, .. }) = session.atsss.plr_probe[i]
                    && e == epti
                {
                    session.atsss.plr_probe[i] = None;
                    let lost = sent.saturating_sub(u64::from(count));
                    let plr = (lost * 100).checked_div(sent).unwrap_or(0) as u8;
                    tracing::debug!(access = ?access, sent, received = count, plr, "downlink packet loss measured");
                    session.atsss.plr[i] = Some(plr);
                    steer = true;
                }
                None
            }
            Message::Acknowledgement { .. } | Message::UadProvisioningComplete { .. } | Message::UatComplete { .. } => {
                None
            }
        };
        if let Some(a) = answer {
            self.send_pmf(session, port, qfi, &a);
        }
        if steer {
            self.install_steering(session);
        }
    }

    /// The UPF's own RTT and PLR measurements (ADR 0014), on each available
    /// access of each MA PDU session whose UE it has heard from: started
    /// when due, and ended when their timers run out. Called every second.
    pub fn pmf_tick(&self, now: Instant) {
        let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        for session in sessions.values_mut() {
            let Some([p3, pn]) = session.atsss.pmf_ports.iter().find(|(q, _)| q.is_none()).map(|p| p.1) else {
                continue;
            };
            let (wants_rtt, wants_plr) = (session.atsss.wants_rtt(), session.atsss.wants_plr());
            let mut steer = false;
            for (access, port) in [(Access::ThreeGpp, p3), (Access::NonThreeGpp, pn)] {
                let i = index(access);
                let qfi = session.qfi;
                let reachable = session.atsss.available[i]
                    && session.atsss.ue_endpoints.contains_key(&port)
                    && self.access_rule(session, access, qfi).is_some();
                // RTT: an unfinished measurement ends with T201.
                if session.atsss.rtt_probe[i]
                    .as_ref()
                    .is_some_and(|p| now.duration_since(p.started) >= T201)
                {
                    steer |= finish_rtt(session, i);
                }
                let rtt_due = session.atsss.next_rtt[i].is_none_or(|t| now >= t);
                if wants_rtt && reachable && session.atsss.rtt_probe[i].is_none() && rtt_due {
                    let epti = session.atsss.epti();
                    session.atsss.rtt_probe[i] = Some(RttProbe {
                        epti,
                        started: now,
                        answered: BTreeMap::new(),
                    });
                    session.atsss.next_rtt[i] = Some(now + RTT_INTERVAL);
                    for ri in 1..=ECHOES {
                        self.send_pmf(session, port, qfi, &Message::EchoRequest { epti, ri, length: 0 });
                    }
                }
                // PLR: count request, the UE counts, report request.
                let sent_now = self.counted(session, qfi, access).downlink_packets;
                match session.atsss.plr_probe[i].clone() {
                    Some(PlrProbe::Asked { at, .. } | PlrProbe::Reporting { at, .. })
                        if now.duration_since(at) >= T203 =>
                    {
                        session.atsss.plr_probe[i] = None;
                    }
                    Some(PlrProbe::Counting { until, base }) if now >= until => {
                        let epti = session.atsss.epti();
                        let sent = sent_now.saturating_sub(base);
                        session.atsss.plr_probe[i] = Some(PlrProbe::Reporting { epti, at: now, sent });
                        self.send_pmf(session, port, qfi, &Message::PlrReportRequest { epti, restart: false });
                    }
                    None if wants_plr && reachable && session.atsss.next_plr[i].is_none_or(|t| now >= t) => {
                        let epti = session.atsss.epti();
                        session.atsss.plr_probe[i] = Some(PlrProbe::Asked {
                            epti,
                            at: now,
                            base: sent_now,
                        });
                        session.atsss.next_plr[i] = Some(now + PLR_INTERVAL);
                        self.send_pmf(session, port, qfi, &Message::PlrCountRequest { epti });
                    }
                    _ => {}
                }
            }
            if steer {
                self.install_steering(session);
            }
        }
    }
}

/// End the RTT measurement on access `i`: its RTT is the average of the
/// echoes answered (§5.4.4.3); with none answered, it keeps the last.
/// Whether the RTT changed.
fn finish_rtt(session: &mut Session, i: usize) -> bool {
    let Some(probe) = session.atsss.rtt_probe[i].take() else {
        return false;
    };
    if probe.answered.is_empty() {
        return false;
    }
    let average = probe.answered.values().sum::<Duration>() / probe.answered.len() as u32;
    tracing::debug!(access = i, rtt = ?average, "RTT measured");
    session.atsss.rtt[i] = Some(average);
    true
}

/// Whether an access's measurements exceed the thresholds; one without a
/// measurement does not (TS 24.193 §6.1.3.1 NOTE 4).
fn exceeds(thresholds: Option<&Thresholds>, rtt: Option<Duration>, plr: Option<u8>) -> bool {
    let Some(th) = thresholds else {
        return false;
    };
    let rtt_over = matches!((th.rtt_ms, rtt), (Some(limit), Some(r)) if r > Duration::from_millis(u64::from(limit)));
    let plr_over = matches!((th.plr, plr), (Some(limit), Some(p)) if p > limit);
    rtt_over || plr_over
}

#[cfg(test)]
mod tests {
    use super::*;
    use corus_pfcp::atsss::functionality;

    fn access(far_id: u32, weight: Option<u8>, priority: Option<u8>) -> Option<AccessForwarding> {
        Some(AccessForwarding {
            far_id,
            weight,
            priority,
            urr_ids: Vec::new(),
            rat_type: None,
        })
    }

    fn mar(mode: u8, three: Option<AccessForwarding>, non: Option<AccessForwarding>) -> Mar {
        Mar {
            id: 1,
            functionality: functionality::ATSSS_LL,
            mode,
            three_gpp: three,
            non_three_gpp: non,
            thresholds: None,
            indicator: 0,
        }
    }

    const BOTH: [bool; 2] = [true, true];

    #[test]
    fn active_standby_follows_availability() {
        let m = mar(
            mode::ACTIVE_STANDBY,
            access(1, None, Some(priority::STANDBY)),
            access(2, None, Some(priority::ACTIVE)),
        );
        let mut s = MultiAccess::default();
        assert_eq!(s.share(&m, BOTH), 0);
        s.available[1] = false;
        assert_eq!(s.share(&m, BOTH), 100);
        // Neither available: the usable ones still are.
        s.available[0] = false;
        assert_eq!(s.share(&m, BOTH), 0);
        assert_eq!(s.share(&m, [false, false]), NO_ACCESS);
        // Only one access in the MAR.
        let one = mar(mode::ACTIVE_STANDBY, access(1, None, Some(priority::ACTIVE)), None);
        assert_eq!(MultiAccess::default().share(&one, BOTH), 100);
    }

    #[test]
    fn load_balancing_weights_thresholds_and_ue_assistance() {
        let mut m = mar(
            mode::LOAD_BALANCING,
            access(1, Some(70), None),
            access(2, Some(30), None),
        );
        let mut s = MultiAccess::default();
        assert_eq!(s.share(&m, BOTH), 70);
        m.three_gpp.as_mut().unwrap().weight = None;
        assert_eq!(s.share(&m, BOTH), 70);
        m.thresholds = Some(Thresholds {
            rtt_ms: Some(50),
            plr: Some(2),
        });
        s.rtt = [Some(Duration::from_millis(80)), Some(Duration::from_millis(20))];
        assert_eq!(s.share(&m, BOTH), 0);
        s.rtt = [Some(Duration::from_millis(80)), Some(Duration::from_millis(90))];
        assert_eq!(s.share(&m, BOTH), 70);
        s.rtt = [None, None];
        s.plr = [Some(1), Some(5)];
        assert_eq!(s.share(&m, BOTH), 100);
        // UE assistance only with UEAI.
        m.thresholds = None;
        s.ue_split = Some(20);
        assert_eq!(s.share(&m, BOTH), 70);
        m.indicator = indicator::UEAI;
        assert_eq!(s.share(&m, BOTH), 20);
    }

    #[test]
    fn smallest_delay_and_priority_based() {
        let m = mar(mode::SMALLEST_DELAY, access(1, None, None), access(2, None, None));
        let mut s = MultiAccess::default();
        assert_eq!(s.share(&m, BOTH), 100);
        s.rtt = [Some(Duration::from_millis(30)), Some(Duration::from_millis(10))];
        assert_eq!(s.share(&m, BOTH), 0);

        let mut m = mar(
            mode::PRIORITY_BASED,
            access(1, None, Some(priority::LOW)),
            access(2, None, Some(priority::HIGH)),
        );
        m.thresholds = Some(Thresholds {
            rtt_ms: None,
            plr: Some(3),
        });
        let mut s = MultiAccess::default();
        assert_eq!(s.share(&m, BOTH), 0);
        s.plr = [Some(0), Some(10)];
        assert_eq!(s.share(&m, BOTH), 50);
        s.available[1] = false;
        assert_eq!(s.share(&m, BOTH), 100);
        // The high-priority access's FAR does not forward.
        assert_eq!(MultiAccess::default().share(&m, [true, false]), 100);
    }
}
