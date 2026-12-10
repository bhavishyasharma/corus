//! Session Reporting Rules for QoS monitoring (TS 29.244 §5.39):
//! - the data rate of QoS flows (QMDRM, §5.39.3.4), from the datapath's
//!   per flow counts;
//! - their packet delay (QFQM, §5.24.4): DL, UL and round trip, UE to
//!   PSA. Each second the UPF sends a dummy G-PDU with the QMP flag and a
//!   DL Sending Time Stamp (T1) down each measured flow's tunnel; the gNB
//!   answers in an UL PDU session container with that stamp, when it got
//!   it (T2), when it answered (T3) and its own DL and UL delay results
//!   (radio and RAN). With T4 when the answer came, the N3 round trip is
//!   (T4 - T1) - (T3 - T2), which needs no clock synchronisation between
//!   the UPF and the gNB; each direction is taken as half of it
//!   (TS 23.501 §5.33.3.2). A period without an answer is a measurement
//!   failure.
//!
//! Congestion, available bitrate and GTP-U path based delay (GTPUPM) are
//! not measured, and the UPF does not advertise them.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::time::{Duration, Instant};

use corus_pfcp::Ie;
use corus_pfcp::ies::{self, QosMeasurement, QosMonitoringControl, requested_qos as rq};
use corus_pfcp::types::ie as t;
use corus_upf_common::Usage;

/// The averaging window for data rates: the UPF's default (§5.39.3.4;
/// 2000 ms for non-GBR flows). The rates are sampled on the N4 task's
/// one-second tick, so a window lasts 2 to 3 seconds.
pub(super) const AVERAGING_WINDOW: Duration = Duration::from_millis(2000);

/// A Session Reporting Rule: its QoS monitoring, one [`Monitor`] per QoS
/// Monitoring per QoS flow Control Information.
#[derive(Debug, Clone, Default)]
pub(super) struct Srr {
    pub monitors: Vec<Monitor>,
    /// Access Availability Control Information with RRCA: report when an
    /// MA PDU session's access becomes available or unavailable (ATSSS,
    /// §5.20.2.3).
    pub availability: bool,
}

impl Srr {
    /// A Create SRR: its ID and the rule.
    pub fn parse(ie: &Ie, now: Instant) -> Result<(u8, Srr), corus_pfcp::Error> {
        let id = ies::read_uint(ie.child(t::SRR_ID).ok_or(corus_pfcp::Error::Invalid("no SRR ID"))?)? as u8;
        let mut srr = Srr::from_controls(controls(ie)?, now);
        srr.availability = availability(ie);
        Ok((id, srr))
    }

    fn from_controls(controls: Vec<QosMonitoringControl>, now: Instant) -> Srr {
        Srr {
            monitors: controls.into_iter().map(|c| Monitor::new(c, now)).collect(),
            availability: false,
        }
    }

    /// An Update SRR: the new list of controls replaces the old (§5.39.2).
    /// Monitoring that goes on keeps its measurements; what stops is
    /// reported, as QoS Monitoring Reports.
    pub fn update(&mut self, ie: &Ie, counts: &HashMap<u8, Usage>, now: Instant) -> Result<Vec<Ie>, corus_pfcp::Error> {
        if ie.child(t::ACCESS_AVAILABILITY_CONTROL_INFORMATION).is_some() {
            self.availability = availability(ie);
        }
        let mut old = std::mem::take(&mut self.monitors);
        for control in controls(ie)? {
            match old.iter().position(|m| m.control == control) {
                Some(i) => self.monitors.push(old.remove(i)),
                None => self.monitors.push(Monitor::new(control, now)),
            }
        }
        Ok(old.iter().flat_map(|m| m.reports(counts, now)).collect())
    }

    /// The reports of all its monitoring, when it stops.
    pub fn stop(&self, counts: &HashMap<u8, Usage>, now: Instant) -> Vec<Ie> {
        self.monitors.iter().flat_map(|m| m.reports(counts, now)).collect()
    }

    /// Start measuring the flows not measured yet, from `counts`.
    pub fn start(&mut self, counts: &HashMap<u8, Usage>, now: Instant) {
        for m in &mut self.monitors {
            m.start(counts, now);
        }
    }

    /// Sample the counts and return the reports due by `now`.
    pub fn due(&mut self, counts: &HashMap<u8, Usage>, now: Instant) -> Vec<Ie> {
        let mut out = Vec::new();
        for m in &mut self.monitors {
            m.sample(counts, now);
            if m.due(now) {
                out.extend(m.reports(counts, now));
                for d in m.delays.values_mut() {
                    d.measured = false;
                }
            }
        }
        out
    }

    /// The QoS flows whose packet delay it measures.
    pub fn delay_qfis(&self) -> BTreeSet<u8> {
        self.monitors
            .iter()
            .filter(|m| m.measures_delay())
            .flat_map(|m| m.control.qfis.iter().copied())
            .collect()
    }

    /// A QoS monitoring packet with DL Sending Time Stamp `stamp` went down
    /// the flow `qfi`'s tunnel.
    pub fn sent(&mut self, qfi: u8, stamp: u64) {
        for m in self.monitors.iter_mut().filter(|m| m.measures_delay()) {
            if let Some(d) = m.delays.get_mut(&qfi) {
                d.sent.push_back(stamp);
                while d.sent.len() > SENT_KEPT {
                    d.sent.pop_front();
                }
            }
        }
    }

    /// The gNB's answer on the flow `qfi`, received at `received` (NTP).
    pub fn answered(&mut self, qfi: u8, fields: &corus_gtpu::QosMonitoring, received: u64) {
        for m in self.monitors.iter_mut().filter(|m| m.measures_delay()) {
            if let Some(d) = m.delays.get_mut(&qfi)
                && let Some(i) = d.sent.iter().position(|s| *s == fields.dl_sending)
            {
                d.sent.drain(..=i);
                if let Some(delays) = Delays::of(fields, received) {
                    d.last = Some(delays);
                    d.measured = true;
                }
            }
        }
    }

    /// The QoS flows whose data rate it measures.
    pub fn qfis(&self) -> impl Iterator<Item = u8> + '_ {
        self.monitors
            .iter()
            .filter(|m| m.measures_rate())
            .flat_map(|m| m.control.qfis.iter().copied())
    }
}

/// Whether a Create or Update SRR asks for access availability reports.
fn availability(ie: &Ie) -> bool {
    ie.child(t::ACCESS_AVAILABILITY_CONTROL_INFORMATION)
        .is_some_and(corus_pfcp::atsss::reports_access_availability)
}

fn controls(ie: &Ie) -> Result<Vec<QosMonitoringControl>, corus_pfcp::Error> {
    ie.all(t::QOS_MONITORING_PER_QOS_FLOW_CONTROL_INFORMATION)
        .map(QosMonitoringControl::from_ie)
        .collect()
}

/// A Session Report IE (§7.5.8.6, §7.5.7.3) of SRR `id`.
pub(super) fn session_report(id: u8, reports: Vec<Ie>) -> Ie {
    let mut ies = vec![ies::srr_id(id)];
    ies.extend(reports);
    Ie::grouped(t::SESSION_REPORT, ies)
}

/// The DL Sending Time Stamps kept per flow, to match the gNB's answers.
const SENT_KEPT: usize = 4;

/// A flow's packet delays, ms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Delays {
    dl: u32,
    ul: u32,
    rt: u32,
}

impl Delays {
    /// From the gNB's answer, received at `t4` (NTP): `None` if its time
    /// stamps do not add up.
    fn of(f: &corus_gtpu::QosMonitoring, t4: u64) -> Option<Delays> {
        let upf = corus_gtpu::ntp_micros(t4, f.dl_sending)?;
        let gnb = corus_gtpu::ntp_micros(f.ul_sending, f.dl_received)?;
        let n3 = upf.saturating_sub(gnb);
        let ms = |us: u64| us.div_ceil(1000).min(u64::from(u32::MAX)) as u32;
        let (dl_ran, ul_ran) = (f.dl_delay.unwrap_or(0), f.ul_delay.unwrap_or(0));
        Some(Delays {
            dl: dl_ran.saturating_add(ms(n3 / 2)),
            ul: ul_ran.saturating_add(ms(n3 / 2)),
            rt: dl_ran.saturating_add(ul_ran).saturating_add(ms(n3)),
        })
    }
}

/// A QoS flow's packet delay measurement.
#[derive(Debug, Clone, Default)]
struct FlowDelay {
    /// DL Sending Time Stamps of the QMP packets not answered yet.
    sent: VecDeque<u64>,
    /// The last delays measured.
    last: Option<Delays>,
    /// Whether one was measured since the last report.
    measured: bool,
}

/// One QoS Monitoring per QoS flow Control Information's measurements.
#[derive(Debug, Clone)]
pub(super) struct Monitor {
    pub control: QosMonitoringControl,
    /// When it started (NTP seconds), for the reports' Start Time.
    since: u32,
    flows: BTreeMap<u8, FlowRate>,
    delays: BTreeMap<u8, FlowDelay>,
    next_periodic: Option<Instant>,
    /// When the last event triggered report went, for the Minimum Wait
    /// Time.
    last_event: Option<Instant>,
}

/// A QoS flow's data rate: the window being counted, and the rate of the
/// last whole one.
#[derive(Debug, Clone, Copy)]
struct FlowRate {
    window_start: Instant,
    base: Usage,
    /// Uplink and downlink, kbit/s.
    rate: Option<(u64, u64)>,
}

impl FlowRate {
    /// The rate since the window began.
    fn partial(&self, counted: Usage, now: Instant) -> (u64, u64) {
        rate(counted, self.base, now.saturating_duration_since(self.window_start))
    }
}

/// Kbit/s over `elapsed`, rounded up (§8.2.171): octets × 8 / ms. Counts
/// that went back (the datapath counting anew) give 0.
fn rate(counted: Usage, base: Usage, elapsed: Duration) -> (u64, u64) {
    let ms = (elapsed.as_millis() as u64).max(1);
    let kbps = |now: u64, then: u64| now.checked_sub(then).map_or(0, |o| (o * 8).div_ceil(ms));
    (
        kbps(counted.uplink_octets, base.uplink_octets),
        kbps(counted.downlink_octets, base.downlink_octets),
    )
}

impl Monitor {
    fn new(control: QosMonitoringControl, now: Instant) -> Monitor {
        let next_periodic = control
            .measurement_period
            .filter(|_| control.periodic)
            .map(|p| now + Duration::from_secs(p.max(1).into()));
        let delays = if control.requested & (rq::DLPD | rq::ULPD | rq::RPPD) != 0 {
            control.qfis.iter().map(|q| (*q, FlowDelay::default())).collect()
        } else {
            BTreeMap::new()
        };
        Monitor {
            control,
            since: ies::ntp_now(),
            flows: BTreeMap::new(),
            delays,
            next_periodic,
            last_event: None,
        }
    }

    fn measures_rate(&self) -> bool {
        self.control.requested & (rq::DLDR | rq::ULDR) != 0
    }

    fn measures_delay(&self) -> bool {
        !self.delays.is_empty()
    }

    /// Start measuring its flows that are not measured yet.
    fn start(&mut self, counts: &HashMap<u8, Usage>, now: Instant) {
        if !self.measures_rate() {
            return;
        }
        for qfi in &self.control.qfis {
            self.flows.entry(*qfi).or_insert_with(|| FlowRate {
                window_start: now,
                base: counts.get(qfi).copied().unwrap_or_default(),
                rate: None,
            });
        }
    }

    /// Count the QoS flows' traffic, closing the averaging window when it
    /// is over.
    fn sample(&mut self, counts: &HashMap<u8, Usage>, now: Instant) {
        if !self.measures_rate() {
            return;
        }
        self.start(counts, now);
        for qfi in &self.control.qfis {
            let counted = counts.get(qfi).copied().unwrap_or_default();
            if let Some(f) = self.flows.get_mut(qfi)
                && now.saturating_duration_since(f.window_start) >= AVERAGING_WINDOW
            {
                f.rate = Some(f.partial(counted, now));
                f.base = counted;
                f.window_start = now;
            }
        }
    }

    /// Whether a report is due: the Measurement Period is over (periodic),
    /// or a rate reached its threshold, no sooner than the Minimum Wait
    /// Time after the last (event triggered).
    fn due(&mut self, now: Instant) -> bool {
        if !self.measures_rate() && !self.measures_delay() {
            return false;
        }
        let mut due = false;
        if let Some(at) = self.next_periodic
            && at <= now
        {
            let period = Duration::from_secs(self.control.measurement_period.unwrap_or(1).max(1).into());
            self.next_periodic = Some(at + period);
            due = true;
        }
        if self.control.event_triggered {
            let (dl, ul) = self.control.rate_thresholds;
            let requested = self.control.requested;
            let over = self.flows.values().filter_map(|f| f.rate).any(|(up, down)| {
                (requested & rq::DLDR != 0 && dl.is_some_and(|t| down >= t))
                    || (requested & rq::ULDR != 0 && ul.is_some_and(|t| up >= t))
            });
            let (t_dl, t_ul, t_rt) = self.control.delay_thresholds;
            let slow = self
                .delays
                .values()
                .filter(|d| d.measured)
                .filter_map(|d| d.last)
                .any(|d| {
                    (requested & rq::DLPD != 0 && t_dl.is_some_and(|t| d.dl >= t))
                        || (requested & rq::ULPD != 0 && t_ul.is_some_and(|t| d.ul >= t))
                        || (requested & rq::RPPD != 0 && t_rt.is_some_and(|t| d.rt >= t))
                });
            let over = over || slow;
            let wait = Duration::from_secs(self.control.minimum_wait.unwrap_or(0).into());
            if over && self.last_event.is_none_or(|l| now.saturating_duration_since(l) >= wait) {
                self.last_event = Some(now);
                due = true;
            }
        }
        due
    }

    /// QoS Monitoring Reports for its flows: the last window's rates, or
    /// the current window's before there is one.
    fn reports(&self, counts: &HashMap<u8, Usage>, now: Instant) -> Vec<Ie> {
        if !self.measures_rate() && !self.measures_delay() {
            return Vec::new();
        }
        let requested = self.control.requested;
        let time = ies::ntp_now();
        self.control
            .qfis
            .iter()
            .map(|qfi| {
                let counted = counts.get(qfi).copied().unwrap_or_default();
                let (up, down) = match self.flows.get(qfi) {
                    Some(f) => f.rate.unwrap_or_else(|| f.partial(counted, now)),
                    None => (0, 0),
                };
                let mut measurement = QosMeasurement {
                    dl_rate: (requested & rq::DLDR != 0).then_some(down),
                    ul_rate: (requested & rq::ULDR != 0).then_some(up),
                    ..Default::default()
                };
                // The delays measured since the last report; none is a
                // measurement failure (PLMF).
                if let Some(d) = self.delays.get(qfi) {
                    match d.last.filter(|_| d.measured) {
                        Some(l) => {
                            measurement.dl_delay = (requested & rq::DLPD != 0).then_some(l.dl);
                            measurement.ul_delay = (requested & rq::ULPD != 0).then_some(l.ul);
                            measurement.rt_delay = (requested & rq::RPPD != 0).then_some(l.rt);
                        }
                        None => measurement.delay_failure = true,
                    }
                }
                ies::qos_monitoring_report(*qfi, measurement, time, Some(self.since))
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn usage(up: u64, down: u64) -> Usage {
        Usage {
            uplink_octets: up,
            downlink_octets: down,
            ..Default::default()
        }
    }

    fn control() -> QosMonitoringControl {
        QosMonitoringControl {
            qfis: vec![1],
            requested: rq::DLDR | rq::ULDR,
            event_triggered: true,
            periodic: true,
            minimum_wait: Some(10),
            measurement_period: Some(5),
            rate_thresholds: (Some(100), None),
            ..Default::default()
        }
    }

    fn rates(reports: &[Ie]) -> Vec<(Option<u64>, Option<u64>)> {
        reports
            .iter()
            .map(|r| {
                let m = QosMeasurement::from_ie(r.child(t::QOS_MONITORING_MEASUREMENT).unwrap()).unwrap();
                (m.ul_rate, m.dl_rate)
            })
            .collect()
    }

    #[test]
    fn rates_over_the_averaging_window() {
        assert_eq!(rate(usage(250, 0), usage(0, 0), Duration::from_secs(2)), (1, 0));
        assert_eq!(
            rate(usage(251, 0), usage(0, 0), Duration::from_secs(2)),
            (2, 0),
            "rounded up"
        );
        assert_eq!(
            rate(usage(0, 0), usage(10, 10), Duration::from_secs(2)),
            (0, 0),
            "counted anew"
        );
    }

    #[test]
    fn periodic_and_event_triggered_reports() {
        let t0 = Instant::now();
        let s = |secs: u64| t0 + Duration::from_secs(secs);
        let mut srr = Srr::from_controls(vec![control()], t0);
        let mut counts = HashMap::from([(1u8, usage(0, 0))]);
        assert!(srr.due(&counts, t0).is_empty());
        // 2 s at 50 kbit/s down: below the 100 kbit/s threshold.
        counts.insert(1, usage(1000, 12_500));
        assert!(srr.due(&counts, s(2)).is_empty());
        // Then 200 kbit/s down: over it, reported at once.
        counts.insert(1, usage(1000, 62_500));
        assert_eq!(rates(&srr.due(&counts, s(4))), vec![(Some(0), Some(200))]);
        // The Measurement Period (5 s) is over: periodic, with the last
        // whole window's rates; not again for the event during the
        // Minimum Wait Time.
        assert_eq!(rates(&srr.due(&counts, s(5))), vec![(Some(0), Some(200))]);
        counts.insert(1, usage(1000, 112_500));
        assert!(srr.due(&counts, s(6)).is_empty(), "within the Minimum Wait Time");
        // Still 200 kbit/s.
        counts.insert(1, usage(1000, 212_500));
        assert_eq!(srr.due(&counts, s(10)).len(), 1, "the next period");
        counts.insert(1, usage(1000, 312_500));
        assert_eq!(
            srr.due(&counts, s(14)).len(),
            1,
            "the Minimum Wait Time over, still above"
        );
    }

    /// DL, UL and round trip delays, and the failure flag.
    type Measured = (Option<u32>, Option<u32>, Option<u32>, bool);

    fn delays(reports: &[Ie]) -> Vec<Measured> {
        reports
            .iter()
            .map(|r| {
                let m = QosMeasurement::from_ie(r.child(t::QOS_MONITORING_MEASUREMENT).unwrap()).unwrap();
                (m.dl_delay, m.ul_delay, m.rt_delay, m.delay_failure)
            })
            .collect()
    }

    #[test]
    fn packet_delays_from_the_gnbs_answers() {
        let t0 = Instant::now();
        let s = |secs: u64| t0 + Duration::from_secs(secs);
        let mut srr = Srr::from_controls(
            vec![QosMonitoringControl {
                qfis: vec![1],
                requested: rq::DLPD | rq::ULPD | rq::RPPD,
                periodic: true,
                event_triggered: true,
                measurement_period: Some(2),
                delay_thresholds: (None, None, Some(50)),
                minimum_wait: Some(10),
                ..Default::default()
            }],
            t0,
        );
        let counts = HashMap::new();
        assert_eq!(srr.delay_qfis(), BTreeSet::from([1]));
        let ms = |n: u64| (n << 32) / 1000;
        let t1 = 1u64 << 40;
        srr.sent(1, t1);
        // The gNB: got it after its clock says T2, answered 3 ms later,
        // with 4 ms DL and 6 ms UL in the RAN. The UPF got the answer 7 ms
        // after sending: 4 ms on N3 both ways.
        let answer = corus_gtpu::QosMonitoring {
            dl_sending: t1,
            dl_received: 5 << 40,
            ul_sending: (5 << 40) + ms(3),
            dl_delay: Some(4),
            ul_delay: Some(6),
            n3n9_delay: None,
        };
        // An answer to a packet not sent: ignored.
        srr.answered(
            1,
            &corus_gtpu::QosMonitoring {
                dl_sending: 9,
                ..answer
            },
            t1 + ms(7),
        );
        assert!(srr.due(&counts, s(1)).is_empty());
        srr.answered(1, &answer, t1 + ms(7));
        assert_eq!(
            delays(&srr.due(&counts, s(2))),
            vec![(Some(6), Some(8), Some(14), false)]
        );
        // Nothing measured in the next period: a failure.
        srr.sent(1, t1 + ms(2000));
        assert_eq!(delays(&srr.due(&counts, s(4))), vec![(None, None, None, true)]);
        // A round trip at the threshold: reported at once.
        srr.sent(1, t1 + ms(4000));
        let slow = corus_gtpu::QosMonitoring {
            dl_sending: t1 + ms(4000),
            dl_delay: Some(20),
            ul_delay: Some(26),
            ..answer
        };
        srr.answered(1, &slow, t1 + ms(4007));
        assert_eq!(
            delays(&srr.due(&counts, s(5))),
            vec![(Some(22), Some(28), Some(50), false)]
        );
    }

    #[test]
    fn updates_keep_what_goes_on_and_report_what_stops() {
        let t0 = Instant::now();
        let mut srr = Srr::from_controls(vec![control()], t0);
        let counts = HashMap::from([(1u8, usage(0, 0))]);
        srr.due(&counts, t0);
        let other = QosMonitoringControl {
            qfis: vec![2],
            requested: rq::ULDR,
            periodic: true,
            measurement_period: Some(1),
            ..Default::default()
        };
        let update = |controls: Vec<QosMonitoringControl>| {
            let mut ies = vec![ies::srr_id(1)];
            ies.extend(controls.iter().map(QosMonitoringControl::to_ie));
            Ie::grouped(t::UPDATE_SRR, ies)
        };
        let stopped = srr
            .update(&update(vec![control(), other.clone()]), &counts, t0)
            .unwrap();
        assert!(stopped.is_empty());
        assert_eq!(srr.monitors.len(), 2);
        assert!(srr.monitors[0].flows.contains_key(&1), "the first goes on");
        let stopped = srr.update(&update(vec![other]), &counts, t0).unwrap();
        assert_eq!(
            rates(&stopped),
            vec![(Some(0), Some(0))],
            "the first stopped and reported"
        );
        assert_eq!(srr.qfis().collect::<Vec<_>>(), vec![2]);
    }
}
