//! Per GTP-U path QoS monitoring (TS 29.244 §5.24.5; ADR 0008 step 2).
//!
//! An SMF asks, in PFCP Association Setup or Update, for the packet delay
//! towards remote GTP-U peers: named, or every peer its sessions' FARs
//! send to on N3 or N9 (the GTP-U Path Interface Type). The UPF sends each
//! path (a peer, and a DSCP if the SMF gave any) an Echo Request every
//! [`PROBE_INTERVAL`]. A path's packet delay is half the round trip plus
//! the UPF's internal processing time, which the XDP datapath keeps well
//! under a millisecond, so it is taken as 0.
//!
//! Reports go to the SMF in Node Report Requests:
//! - immediate: on the first delay measured after the request;
//! - periodic: each Measurement Period, with the average, minimum and
//!   maximum of the delays measured in it (none if no echo came back);
//! - threshold: when the average, minimum or maximum of the last
//!   [`THRESHOLD_SAMPLES`] delays exceeds the SMF's threshold. The next
//!   report for the same measurement and peer waits for the Minimum
//!   Waiting Time.
//!
//! [`Paths`] is the bookkeeping, with no sockets: the N4 task sends the
//! echoes and the reports.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::net::IpAddr;
use std::time::{Duration, Instant};

use corus_pfcp::ies::{
    self, NodeId, PathQosControl, PathQosInformation, PathQosReport, RemotePeer, qos_report_trigger as trigger,
};

/// How often each monitored path gets an Echo Request.
pub const PROBE_INTERVAL: Duration = Duration::from_secs(1);
/// An Echo Request unanswered this long is given up.
const ECHO_TIMEOUT: Duration = Duration::from_secs(5);
/// Thresholds are checked against the delays of this many last echoes.
pub const THRESHOLD_SAMPLES: usize = 10;

/// A GTP-U path: a peer, and the DSCP its echoes carry.
pub type Path = (IpAddr, Option<u8>);

/// Delays measured on one path: microseconds.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Stats {
    count: u64,
    sum: u64,
    min: u64,
    max: u64,
}

impl Stats {
    fn add(&mut self, us: u64) {
        if self.count == 0 {
            self.min = us;
            self.max = us;
        }
        self.count += 1;
        self.sum += us;
        self.min = self.min.min(us);
        self.max = self.max.max(us);
    }

    fn of(delays: &VecDeque<u64>) -> Self {
        let mut s = Stats::default();
        for d in delays {
            s.add(*d);
        }
        s
    }

    /// Average, minimum and maximum, in ms rounded up: a delay is never 0.
    fn ms(&self) -> (u32, u32, u32) {
        let ms = |us: u64| us.div_ceil(1000).max(1).min(u64::from(u32::MAX)) as u32;
        (ms(self.sum / self.count.max(1)), ms(self.min), ms(self.max))
    }

    fn information(&self, dscp: Option<u8>) -> PathQosInformation {
        let (average, minimum, maximum) = self.ms();
        PathQosInformation {
            average,
            minimum: Some(minimum),
            maximum: Some(maximum),
            dscp,
        }
    }
}

/// A peer an SMF's control covers.
#[derive(Debug)]
struct Peer {
    /// Its path interface, if it is covered by interface type.
    interface: Option<u8>,
    /// Delays since the current periodic window began, by DSCP.
    window: BTreeMap<Option<u8>, Stats>,
    /// When the window began (NTP seconds).
    window_start: u32,
    immediate_sent: bool,
    /// When the last threshold report on the average, minimum and maximum
    /// was sent.
    last_event: [Option<Instant>; 3],
}

impl Peer {
    fn new(interface: Option<u8>) -> Self {
        Peer {
            interface,
            window: BTreeMap::new(),
            window_start: ies::ntp_now(),
            immediate_sent: false,
            last_event: [None; 3],
        }
    }
}

/// One GTP-U Path QoS Control Information of an SMF.
#[derive(Debug)]
struct Watch {
    control: PathQosControl,
    peers: BTreeMap<RemotePeer, Peer>,
    next_periodic: Option<Instant>,
}

impl Watch {
    fn new(control: PathQosControl, now: Instant) -> Self {
        let peers = control.peers.iter().map(|p| (p.clone(), Peer::new(None))).collect();
        let next_periodic = match control.period {
            Some(p) if control.trigger & trigger::PER != 0 => Some(now + Duration::from_secs(p.max(1).into())),
            _ => None,
        };
        Watch {
            control,
            peers,
            next_periodic,
        }
    }

    /// The DSCPs its echoes carry: those the SMF gave, else none.
    fn dscps(&self) -> Vec<Option<u8>> {
        if self.control.dscps.is_empty() {
            vec![None]
        } else {
            self.control.dscps.iter().map(|d| Some(*d)).collect()
        }
    }

    fn report(
        &self,
        peer: &RemotePeer,
        state: &Peer,
        trigger: u8,
        start: Option<u32>,
        info: Vec<PathQosInformation>,
    ) -> PathQosReport {
        PathQosReport {
            peer: peer.clone(),
            interface: state.interface,
            trigger,
            time: ies::ntp_now(),
            start,
            information: info,
        }
    }
}

/// Every SMF's GTP-U path monitoring.
#[derive(Debug, Default)]
pub struct Paths {
    watches: HashMap<NodeId, Vec<Watch>>,
    /// The last delays of each path, for thresholds.
    recent: HashMap<Path, VecDeque<u64>>,
    /// Echo Requests awaiting their responses, by sequence number.
    outstanding: HashMap<u16, (Path, Instant)>,
    sequence: u16,
}

impl Paths {
    /// Replace what the SMF `node` monitors; no controls stops it.
    pub fn set(&mut self, node: NodeId, controls: Vec<PathQosControl>, now: Instant) {
        if controls.is_empty() {
            self.remove(&node);
            return;
        }
        tracing::info!(?node, controls = controls.len(), "GTP-U path QoS monitoring");
        let watches = controls.into_iter().map(|c| Watch::new(c, now)).collect();
        self.watches.insert(node, watches);
        self.forget_unmonitored();
    }

    /// The SMF `node` is gone, or stopped monitoring.
    pub fn remove(&mut self, node: &NodeId) {
        if self.watches.remove(node).is_some() {
            self.forget_unmonitored();
        }
    }

    pub fn is_empty(&self) -> bool {
        self.watches.is_empty()
    }

    /// The peers sessions send to now, with each one's path interface:
    /// what controls by interface type cover.
    pub fn refresh(&mut self, gtpu_peers: &BTreeSet<(IpAddr, u8)>) {
        let mut changed = false;
        for watch in self.watches.values_mut().flatten() {
            let wanted = watch.control.interfaces;
            if wanted == 0 {
                continue;
            }
            let matching: BTreeMap<IpAddr, u8> = gtpu_peers
                .iter()
                .filter(|(_, i)| i & wanted != 0)
                .map(|(a, i)| (*a, *i))
                .collect();
            let before = watch.peers.len();
            // Peers by interface no session sends to any more.
            watch
                .peers
                .retain(|p, s| s.interface.is_none() || matching.contains_key(&p.address));
            for (address, interface) in matching {
                if !watch.peers.keys().any(|p| p.address == address) {
                    watch.peers.insert(RemotePeer::new(address), Peer::new(Some(interface)));
                }
            }
            changed |= watch.peers.len() != before;
        }
        if changed {
            self.forget_unmonitored();
        }
    }

    /// The paths monitored now.
    pub fn paths(&self) -> BTreeSet<Path> {
        let mut paths = BTreeSet::new();
        for watch in self.watches.values().flatten() {
            for peer in watch.peers.keys() {
                for dscp in watch.dscps() {
                    paths.insert((peer.address, dscp));
                }
            }
        }
        paths
    }

    fn forget_unmonitored(&mut self) {
        let paths = self.paths();
        self.recent.retain(|p, _| paths.contains(p));
        self.outstanding.retain(|_, (p, _)| paths.contains(p));
    }

    /// The Echo Requests to send now: a sequence number for each path.
    pub fn probes(&mut self, now: Instant) -> Vec<(u16, Path)> {
        self.outstanding
            .retain(|_, (_, sent)| now.duration_since(*sent) < ECHO_TIMEOUT);
        let mut out = Vec::new();
        for path in self.paths() {
            // The lower half of the sequence numbers: path supervision
            // has the upper ([`crate::supervision::SEQUENCES`]).
            self.sequence = self.sequence.wrapping_add(1) % crate::supervision::SEQUENCES;
            self.outstanding.insert(self.sequence, (path, now));
            out.push((self.sequence, path));
        }
        out
    }

    /// An Echo Response with `sequence` from `from`: the path's delay, and
    /// the immediate and threshold reports it makes due.
    pub fn answered(&mut self, sequence: u16, from: IpAddr, now: Instant) -> Vec<(NodeId, PathQosReport)> {
        let Some(&((peer, dscp), sent)) = self.outstanding.get(&sequence) else {
            return Vec::new();
        };
        if peer != from {
            return Vec::new();
        }
        self.outstanding.remove(&sequence);
        let delay = u64::try_from(now.duration_since(sent).as_micros() / 2).unwrap_or(u64::MAX);
        let recent = self.recent.entry((peer, dscp)).or_default();
        recent.push_back(delay);
        while recent.len() > THRESHOLD_SAMPLES {
            recent.pop_front();
        }
        let last = Stats::of(recent);
        let mut reports = Vec::new();
        for (node, watches) in &mut self.watches {
            for watch in watches {
                if !watch.dscps().contains(&dscp) {
                    continue;
                }
                let mut due = Vec::new();
                for (remote, state) in watch.peers.iter_mut().filter(|(p, _)| p.address == peer) {
                    state.window.entry(dscp).or_default().add(delay);
                    if watch.control.trigger & trigger::IRE != 0 && !state.immediate_sent {
                        state.immediate_sent = true;
                        let mut one = Stats::default();
                        one.add(delay);
                        due.push((remote.clone(), trigger::IRE, one));
                    }
                    if watch.control.trigger & trigger::THR != 0 {
                        let (avg, min, max) = last.ms();
                        let (t_avg, t_min, t_max) = watch.control.thresholds;
                        let wait = Duration::from_secs(watch.control.minimum_wait.unwrap_or(0).into());
                        let mut exceeded = false;
                        for (i, (value, threshold)) in
                            [(avg, t_avg), (min, t_min), (max, t_max)].into_iter().enumerate()
                        {
                            let over = threshold.is_some_and(|t| value > t);
                            let waited = state.last_event[i].is_none_or(|at| now.duration_since(at) >= wait);
                            if over && waited {
                                state.last_event[i] = Some(now);
                                exceeded = true;
                            }
                        }
                        if exceeded {
                            due.push((remote.clone(), trigger::THR, last));
                        }
                    }
                }
                for (remote, why, stats) in due {
                    let state = &watch.peers[&remote];
                    let report = watch.report(&remote, state, why, None, vec![stats.information(dscp)]);
                    reports.push((node.clone(), report));
                }
            }
        }
        reports
    }

    /// The periodic reports due now.
    pub fn due(&mut self, now: Instant) -> Vec<(NodeId, PathQosReport)> {
        let mut reports = Vec::new();
        for (node, watches) in &mut self.watches {
            for watch in watches {
                let Some(next) = watch.next_periodic.filter(|n| *n <= now) else {
                    continue;
                };
                let period = Duration::from_secs(watch.control.period.unwrap_or(1).max(1).into());
                // Catch up without a burst if the UPF was busy.
                let mut next = next + period;
                while next <= now {
                    next += period;
                }
                watch.next_periodic = Some(next);
                let start = ies::ntp_now();
                let mut made = Vec::new();
                for (remote, state) in &mut watch.peers {
                    let info: Vec<PathQosInformation> = state
                        .window
                        .iter()
                        .filter(|(_, s)| s.count > 0)
                        .map(|(dscp, s)| s.information(*dscp))
                        .collect();
                    let window_start = std::mem::replace(&mut state.window_start, start);
                    state.window.clear();
                    if !info.is_empty() {
                        made.push((remote.clone(), window_start, info));
                    }
                }
                for (remote, window_start, info) in made {
                    let state = &watch.peers[&remote];
                    let report = watch.report(&remote, state, trigger::PER, Some(window_start), info);
                    reports.push((node.clone(), report));
                }
            }
        }
        reports
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use corus_pfcp::ies::path_interface;
    use std::net::Ipv4Addr;

    const GNB: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 200, 0, 2));
    const PEER: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 210, 0, 9));

    fn smf() -> NodeId {
        NodeId::Ipv4(Ipv4Addr::new(127, 0, 0, 3))
    }

    /// An echo to each path, answered after `rtt`.
    fn round(paths: &mut Paths, now: Instant, rtt: Duration) -> Vec<(NodeId, PathQosReport)> {
        let probes = paths.probes(now);
        let mut reports = Vec::new();
        for (seq, (peer, _)) in probes {
            reports.extend(paths.answered(seq, peer, now + rtt));
        }
        reports
    }

    #[test]
    fn periodic_and_immediate() {
        let mut paths = Paths::default();
        let t0 = Instant::now();
        paths.set(
            smf(),
            vec![PathQosControl {
                peers: vec![RemotePeer::new(GNB)],
                trigger: trigger::PER | trigger::IRE,
                dscps: vec![46, 0],
                period: Some(10),
                ..Default::default()
            }],
            t0,
        );
        assert_eq!(paths.paths(), BTreeSet::from([(GNB, Some(0)), (GNB, Some(46))]));
        // The first delay of each DSCP: one immediate report, for the first.
        let immediate = round(&mut paths, t0, Duration::from_millis(4));
        assert_eq!(immediate.len(), 1);
        assert_eq!(immediate[0].1.trigger, trigger::IRE);
        assert_eq!(immediate[0].1.information[0].average, 2);
        // A response from elsewhere, or answered twice, counts for nothing.
        let probes = paths.probes(t0 + Duration::from_secs(1));
        assert!(paths.answered(probes[0].0, PEER, t0).is_empty());
        for (seq, (peer, _)) in &probes {
            paths.answered(*seq, *peer, t0 + Duration::from_millis(1020));
        }
        assert!(paths.answered(probes[0].0, GNB, t0).is_empty());
        assert!(paths.due(t0 + Duration::from_secs(9)).is_empty());
        let periodic = paths.due(t0 + Duration::from_secs(10));
        assert_eq!(periodic.len(), 1);
        let r = &periodic[0].1;
        assert_eq!((r.trigger, r.interface), (trigger::PER, None));
        assert!(r.start.is_some());
        // Per DSCP: delays of 2 ms and 10 ms.
        assert_eq!(r.information.len(), 2);
        for info in &r.information {
            assert_eq!(
                (info.average, info.minimum, info.maximum),
                (6, Some(2), Some(10)),
                "{info:?}"
            );
        }
        // An empty window: no report.
        assert!(paths.due(t0 + Duration::from_secs(20)).is_empty());
    }

    #[test]
    fn thresholds_wait_between_reports() {
        let mut paths = Paths::default();
        let t0 = Instant::now();
        paths.set(
            smf(),
            vec![PathQosControl {
                peers: vec![RemotePeer::new(GNB)],
                trigger: trigger::THR,
                thresholds: (None, None, Some(5)),
                minimum_wait: Some(4),
                ..Default::default()
            }],
            t0,
        );
        let at = |s: u64| t0 + Duration::from_secs(s);
        assert!(round(&mut paths, at(0), Duration::from_millis(4)).is_empty());
        // The maximum of the last delays goes over 5 ms.
        let first = round(&mut paths, at(1), Duration::from_millis(20));
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].1.trigger, trigger::THR);
        assert_eq!(first[0].1.information[0].maximum, Some(10));
        // Still over, within the Minimum Waiting Time: nothing.
        assert!(round(&mut paths, at(2), Duration::from_millis(20)).is_empty());
        assert_eq!(round(&mut paths, at(5), Duration::from_millis(20)).len(), 1);
        // Stopped: no more echoes.
        paths.set(smf(), vec![], at(6));
        assert!(paths.probes(at(6)).is_empty());
    }

    #[test]
    fn paths_by_interface_type_follow_sessions() {
        let mut paths = Paths::default();
        paths.set(
            smf(),
            vec![PathQosControl {
                interfaces: path_interface::N3,
                trigger: trigger::IRE,
                ..Default::default()
            }],
            Instant::now(),
        );
        assert!(paths.paths().is_empty());
        paths.refresh(&BTreeSet::from([(GNB, path_interface::N3), (PEER, path_interface::N9)]));
        assert_eq!(paths.paths(), BTreeSet::from([(GNB, None)]));
        let reports = round(&mut paths, Instant::now(), Duration::from_millis(1));
        assert_eq!(reports[0].1.interface, Some(path_interface::N3));
        paths.refresh(&BTreeSet::new());
        assert!(paths.paths().is_empty());
        paths.remove(&smf());
        assert!(paths.is_empty());
    }
}
