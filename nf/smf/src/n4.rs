//! The SMF's side of N4 (TS 29.244): one PFCP association with the UPF,
//! and requests matched to responses by sequence number, retransmitted on
//! T1 expiry (TS 29.244 §6.2). Downlink data reports from the UPF (PFCP
//! Session Report Request, TS 29.244 §7.5.8) are answered and passed on by
//! the SMF's SEID ([`N4::take_reports`]).

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use corus_pfcp::ies::{self, NodeId, cause};
use corus_pfcp::types::{ie as t, message as m};
use corus_pfcp::{Ie, Message};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot, watch};

/// T1, the wait for a response before retransmitting.
const T1: Duration = Duration::from_secs(3);
/// N1, the number of retransmissions.
const N1: usize = 3;

#[derive(Debug)]
pub struct N4 {
    socket: UdpSocket,
    upf: SocketAddr,
    node_id: NodeId,
    recovery: u32,
    next_sequence: AtomicU32,
    pending: Mutex<HashMap<u32, oneshot::Sender<Message>>>,
    associated: watch::Sender<bool>,
    /// The UPF's SEID of each session, by the SMF's.
    remote_seids: Mutex<HashMap<u64, u64>>,
    reports_tx: mpsc::UnboundedSender<Report>,
    reports: Mutex<Option<mpsc::UnboundedReceiver<Report>>>,
    /// The UPF's newest load and overload information (TS 29.244 §6.2.8,
    /// §6.2.9; ADR 0012), the overload with when it ends (`None`: never).
    load: Mutex<Option<ies::LoadControl>>,
    overload: Mutex<Option<(ies::OverloadControl, Option<std::time::Instant>)>>,
    /// New sessions asked for, for shedding a share of them.
    asked: AtomicU32,
}

/// The CP Function Features this SMF has (§8.2.58): LOAD and OVRL.
fn cp_function_features() -> Ie {
    Ie::new(
        t::CP_FUNCTION_FEATURES,
        vec![ies::cp_function_features::LOAD | ies::cp_function_features::OVRL],
    )
}

/// What the UPF reported about a session, by the SMF's SEID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Report {
    /// Downlink data for a UE in CM-IDLE.
    DownlinkData(u64),
    /// Traffic since the previous usage report, and whether a volume quota
    /// was used up (the UPF stopped forwarding).
    Usage(u64, ies::VolumeMeasurement, bool),
    /// The gNB has no tunnel for the session's downlink (a GTP-U Error
    /// Indication, TS 29.244 §5.2.2.3): its TEID and address.
    ErrorIndication(u64, u32, std::net::IpAddr),
    /// QoS monitoring results (TS 29.244 §5.39.4): SRR, QFI and the
    /// measurement.
    QosMonitoring(u64, Vec<(u8, u8, ies::QosMeasurement)>),
    /// GTP-U path packet delays (TS 29.244 §5.24.5), from a Node Report.
    PathQos(Vec<ies::PathQosReport>),
    /// User plane paths that failed (`true`) or recovered (`false`): the
    /// remote GTP-U peers of a Node Report's User Plane Path Failure or
    /// Recovery Report (TS 29.244 §5.12).
    UserPlanePaths(Vec<std::net::IpAddr>, bool),
    /// MAC addresses behind an Ethernet session's UE, detected and removed
    /// (TS 29.244 §5.13.5).
    MacAddresses(u64, MacReport),
    /// The NW-TT's TSC management information (TMIR, TS 29.244 §5.26.2):
    /// its UMIC and PMICs.
    TscManagement(u64, Vec<corus_pfcp::tsn::TscContainer>),
}

/// The MAC address lists of a usage report's Ethernet Traffic
/// Information (TS 29.244 Table 7.5.8.3-3).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MacReport {
    pub detected: Vec<ies::MacAddresses>,
    pub removed: Vec<ies::MacAddresses>,
}

impl MacReport {
    /// From a Session Report Request's usage reports; `None` without MAC
    /// addresses.
    pub fn from_message(request: &Message) -> Option<Self> {
        let mut report = MacReport::default();
        let info = request
            .all(t::USAGE_REPORT_80)
            .filter_map(|u| u.child(t::ETHERNET_TRAFFIC_INFORMATION));
        for i in info {
            let lists = |ty| i.all(ty).filter_map(|l| ies::MacAddresses::from_ie(l).ok());
            report.detected.extend(lists(t::MAC_ADDRESSES_DETECTED));
            report.removed.extend(lists(t::MAC_ADDRESSES_REMOVED));
        }
        (!report.detected.is_empty() || !report.removed.is_empty()).then_some(report)
    }
}

/// Report Type (TS 29.244 §8.2.21): DLDR, USAR, ERIR, TMIR and SESR.
const REPORT_TYPE_DLDR: u8 = 0x01;
const REPORT_TYPE_USAR: u8 = 0x02;
const REPORT_TYPE_ERIR: u8 = 0x04;
const REPORT_TYPE_SESR: u8 = 0x20;
const REPORT_TYPE_TMIR: u8 = corus_pfcp::tsn::REPORT_TYPE_TMIR;

/// The QoS Monitoring Reports in Session Report IEs: SRR, QFI and
/// measurement.
pub fn qos_monitoring<'a>(reports: impl Iterator<Item = &'a Ie>) -> Vec<(u8, u8, ies::QosMeasurement)> {
    let mut out = Vec::new();
    for report in reports {
        let Some(srr) = report.child(t::SRR_ID).and_then(|i| ies::read_uint(i).ok()) else {
            continue;
        };
        for q in report.all(t::QOS_MONITORING_REPORT) {
            let qfi = q.child(t::QFI).and_then(|i| ies::read_uint(i).ok());
            let measurement = q
                .child(t::QOS_MONITORING_MEASUREMENT)
                .and_then(|m| ies::QosMeasurement::from_ie(m).ok());
            if let (Some(qfi), Some(m)) = (qfi, measurement) {
                out.push((srr as u8, qfi as u8, m));
            }
        }
    }
    out
}

#[derive(Debug, thiserror::Error)]
pub enum N4Error {
    #[error("no PFCP response from the UPF")]
    Timeout,
    #[error("the UPF answered with cause {0}")]
    Rejected(u8),
    #[error("PFCP: {0}")]
    Pfcp(#[from] corus_pfcp::Error),
    #[error("N4 socket: {0}")]
    Io(#[from] std::io::Error),
}

impl N4 {
    /// Bind the N4 socket and start receiving; then keep an association with
    /// the UPF.
    pub async fn start(bind: SocketAddr, upf: SocketAddr) -> anyhow::Result<Arc<Self>> {
        N4::start_as(bind, None, upf).await
    }

    /// [`N4::start`], with `address` as the SMF's Node ID and F-SEID
    /// address, where the UPF reaches it (needed if `bind` is the
    /// unspecified address).
    pub async fn start_as(
        bind: SocketAddr,
        address: Option<std::net::Ipv4Addr>,
        upf: SocketAddr,
    ) -> anyhow::Result<Arc<Self>> {
        let socket = UdpSocket::bind(bind).await?;
        let local = socket.local_addr()?;
        let node_id = match (address, local.ip()) {
            (Some(a), _) => NodeId::Ipv4(a),
            (None, IpAddr::V4(a)) if !a.is_unspecified() => NodeId::Ipv4(a),
            (None, IpAddr::V6(a)) if !a.is_unspecified() => NodeId::Ipv6(a),
            _ => anyhow::bail!("N4 is bound to the unspecified address: n4.address must say where the UPF reaches it"),
        };
        let (reports_tx, reports) = mpsc::unbounded_channel();
        let n4 = Arc::new(N4 {
            remote_seids: Mutex::default(),
            reports_tx,
            reports: Mutex::new(Some(reports)),
            socket,
            upf,
            node_id,
            recovery: ies::ntp_now(),
            next_sequence: AtomicU32::new(1),
            pending: Mutex::default(),
            associated: watch::channel(false).0,
            load: Mutex::default(),
            overload: Mutex::default(),
            asked: AtomicU32::new(0),
        });
        tokio::spawn(n4.clone().receive());
        tokio::spawn(n4.clone().associate());
        tracing::info!(addr = %local, upf = %upf, "SMF serving N4");
        Ok(n4)
    }

    /// Keep the UPF's load and overload information in `message`, if newer
    /// than what is kept (by sequence number).
    fn note_load(&self, message: &Message) {
        if let Some(l) = message
            .ie(t::LOAD_CONTROL_INFORMATION)
            .and_then(|i| ies::LoadControl::from_ie(i).ok())
        {
            let mut kept = self.load.lock().unwrap_or_else(|e| e.into_inner());
            if kept.is_none_or(|k| l.sequence > k.sequence) {
                if kept.is_none_or(|k| k.metric != l.metric) {
                    tracing::info!(upf = %self.upf, load = l.metric, "UPF load");
                }
                *kept = Some(l);
            }
        }
        if let Some(o) = message
            .ie(t::OVERLOAD_CONTROL_INFORMATION)
            .and_then(|i| ies::OverloadControl::from_ie(i).ok())
        {
            let mut kept = self.overload.lock().unwrap_or_else(|e| e.into_inner());
            if kept.is_none_or(|(k, _)| o.sequence > k.sequence) {
                if o.metric > 0 {
                    tracing::warn!(upf = %self.upf, reduction = o.metric, period = ?o.period, "UPF overloaded: shedding new sessions");
                } else if kept.is_some_and(|(k, _)| k.metric > 0) {
                    tracing::info!(upf = %self.upf, "UPF no longer overloaded");
                }
                let until = o
                    .period
                    .map(|s| std::time::Instant::now() + Duration::from_secs(u64::from(s)));
                *kept = Some((o, until));
            }
        }
    }

    /// Whether to take one more new session: while the UPF's overload
    /// holds, its reduction metric is the percentage turned away (TS
    /// 29.244 §6.2.9), spread evenly.
    pub fn admits_session(&self) -> bool {
        let reduction = match *self.overload.lock().unwrap_or_else(|e| e.into_inner()) {
            Some((o, until)) if until.is_none_or(|u| std::time::Instant::now() < u) => u32::from(o.metric),
            _ => 0,
        };
        if reduction == 0 {
            return true;
        }
        let n = self.asked.fetch_add(1, Ordering::Relaxed);
        // Of each 100 sessions asked for, `reduction` are turned away.
        (n % 100) * reduction / 100 == ((n % 100) + 1) * reduction / 100
    }

    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    /// Wait until the association with the UPF is up.
    pub async fn wait_associated(&self, timeout: Duration) -> bool {
        let mut rx = self.associated.subscribe();
        tokio::time::timeout(timeout, rx.wait_for(|up| *up)).await.is_ok()
    }

    pub fn is_associated(&self) -> bool {
        *self.associated.borrow()
    }

    /// Remember the UPF's SEID for the SMF's `local` one, for answering the
    /// UPF's requests about the session; `None` forgets it.
    pub fn set_remote_seid(&self, local: u64, remote: Option<u64>) {
        let mut seids = self.remote_seids.lock().unwrap_or_else(|e| e.into_inner());
        match remote {
            Some(remote) => seids.insert(local, remote),
            None => seids.remove(&local),
        };
    }

    /// The UPF's reports about sessions. Taken once.
    pub fn take_reports(&self) -> Option<mpsc::UnboundedReceiver<Report>> {
        self.reports.lock().unwrap_or_else(|e| e.into_inner()).take()
    }

    /// Ask the UPF to measure the packet delay of GTP-U paths (TS 29.244
    /// §5.24.5), in a PFCP Association Update Request; none stops it. The
    /// reports come as [`Report::PathQos`].
    pub async fn monitor_paths(&self, controls: &[ies::PathQosControl]) -> Result<(), N4Error> {
        let mut ies = vec![self.node_id.to_ie()];
        if controls.is_empty() {
            ies.push(Ie::grouped(t::GTP_U_PATH_QOS_CONTROL_INFORMATION, vec![]));
        }
        ies.extend(controls.iter().map(ies::PathQosControl::to_ie));
        self.request(m::ASSOCIATION_UPDATE_REQUEST, None, ies).await.map(|_| ())
    }

    /// Set up the association (TS 29.244 §6.2.6), retrying until the UPF accepts.
    async fn associate(self: Arc<Self>) {
        loop {
            let ies = vec![
                self.node_id.to_ie(),
                ies::recovery_time_stamp(self.recovery),
                cp_function_features(),
            ];
            match self.request(m::ASSOCIATION_SETUP_REQUEST, None, ies).await {
                Ok(_) => {
                    tracing::info!(upf = %self.upf, "PFCP association set up");
                    self.associated.send_replace(true);
                    return;
                }
                Err(e) => {
                    tracing::warn!(upf = %self.upf, error = %e, "PFCP association setup failed; retrying");
                    tokio::time::sleep(Duration::from_secs(2)).await;
                }
            }
        }
    }

    /// Send a request and return the response, which must be accepted.
    pub async fn request(&self, message_type: u8, seid: Option<u64>, ies: Vec<Ie>) -> Result<Message, N4Error> {
        let sequence = self.next_sequence.fetch_add(1, Ordering::Relaxed) & 0x00ff_ffff;
        let octets = Message::new(message_type, seid, sequence, ies).encode()?;
        let (tx, mut rx) = oneshot::channel();
        self.pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(sequence, tx);
        let mut answer = None;
        for _ in 0..=N1 {
            self.socket.send_to(&octets, self.upf).await?;
            if let Ok(Ok(response)) = tokio::time::timeout(T1, &mut rx).await {
                answer = Some(response);
                break;
            }
        }
        self.pending.lock().unwrap_or_else(|e| e.into_inner()).remove(&sequence);
        let response = answer.ok_or(N4Error::Timeout)?;
        // Heartbeat responses carry no Cause.
        if message_type == m::HEARTBEAT_REQUEST {
            return Ok(response);
        }
        match response
            .ie(t::CAUSE)
            .and_then(|c| c.octets())
            .and_then(|o| o.first().copied())
        {
            Some(cause::REQUEST_ACCEPTED) => Ok(response),
            other => Err(N4Error::Rejected(other.unwrap_or(0))),
        }
    }

    async fn receive(self: Arc<Self>) {
        let mut buf = vec![0u8; 65_535];
        loop {
            let (n, from) = match self.socket.recv_from(&mut buf).await {
                Ok(r) => r,
                Err(e) => {
                    tracing::warn!(error = %e, "N4 receive failed");
                    continue;
                }
            };
            let message = match Message::decode(&buf[..n]) {
                Ok((message, _)) => message,
                Err(e) => {
                    tracing::warn!(%from, error = %e, "undecodable PFCP message");
                    continue;
                }
            };
            self.note_load(&message);
            if corus_pfcp::is_request(message.message_type()) {
                self.answer(&message, from).await;
            } else if let Some(tx) = self
                .pending
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&message.header.sequence_number)
            {
                let _ = tx.send(message);
            }
        }
    }

    /// Requests from the UPF: heartbeats, and association setup after a UPF restart.
    async fn answer(&self, request: &Message, from: SocketAddr) {
        let sequence = request.header.sequence_number;
        let response = match request.message_type() {
            m::HEARTBEAT_REQUEST => Message::new(
                m::HEARTBEAT_RESPONSE,
                None,
                sequence,
                vec![ies::recovery_time_stamp(self.recovery)],
            ),
            m::ASSOCIATION_SETUP_REQUEST => {
                self.associated.send_replace(true);
                Message::new(
                    m::ASSOCIATION_SETUP_RESPONSE,
                    None,
                    sequence,
                    vec![
                        self.node_id.to_ie(),
                        ies::cause(cause::REQUEST_ACCEPTED),
                        ies::recovery_time_stamp(self.recovery),
                        cp_function_features(),
                    ],
                )
            }
            m::NODE_REPORT_REQUEST => {
                let flags = request
                    .ie(t::NODE_REPORT_TYPE)
                    .and_then(|r| r.octets())
                    .and_then(|o| o.first().copied())
                    .unwrap_or(0);
                for (flag, report, failed) in [
                    (ies::node_report_type::UPFR, t::USER_PLANE_PATH_FAILURE_REPORT, true),
                    (ies::node_report_type::UPRR, t::USER_PLANE_PATH_RECOVERY_REPORT, false),
                ] {
                    if flags & flag == 0 {
                        continue;
                    }
                    let peers: Vec<std::net::IpAddr> = request
                        .all(report)
                        .flat_map(|r| r.all(t::REMOTE_GTP_U_PEER))
                        .filter_map(|p| ies::RemotePeer::from_ie(p).ok())
                        .map(|p| p.address)
                        .collect();
                    if !peers.is_empty() {
                        let _ = self.reports_tx.send(Report::UserPlanePaths(peers, failed));
                    }
                }
                if flags & ies::node_report_type::GPQR != 0 {
                    let reports: Vec<ies::PathQosReport> = request
                        .all(t::GTP_U_PATH_QOS_REPORT)
                        .filter_map(|r| ies::PathQosReport::from_ie(r).ok())
                        .collect();
                    if !reports.is_empty() {
                        let _ = self.reports_tx.send(Report::PathQos(reports));
                    }
                }
                Message::new(
                    m::NODE_REPORT_RESPONSE,
                    None,
                    sequence,
                    vec![self.node_id.to_ie(), ies::cause(cause::REQUEST_ACCEPTED)],
                )
            }
            m::SESSION_REPORT_REQUEST => {
                let local = request.header.seid.unwrap_or(0);
                let remote = self
                    .remote_seids
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&local)
                    .copied();
                let report_type = request
                    .ie(t::REPORT_TYPE)
                    .and_then(|r| r.octets())
                    .and_then(|o| o.first().copied())
                    .unwrap_or(0);
                let result = match remote {
                    None => cause::SESSION_CONTEXT_NOT_FOUND,
                    Some(_) => {
                        if report_type & REPORT_TYPE_DLDR != 0 {
                            let _ = self.reports_tx.send(Report::DownlinkData(local));
                        }
                        if report_type & REPORT_TYPE_USAR != 0
                            && let Some(usage) = crate::session::usage(request, t::USAGE_REPORT_80)
                        {
                            let exhausted = request
                                .all(t::USAGE_REPORT_80)
                                .filter_map(|r| r.child(t::USAGE_REPORT_TRIGGER))
                                .filter_map(|t| ies::read_triggers(t).ok())
                                .any(|t| t & ies::report_trigger::VOLQU != 0);
                            let _ = self.reports_tx.send(Report::Usage(local, usage, exhausted));
                        }
                        if report_type & REPORT_TYPE_USAR != 0
                            && let Some(macs) = MacReport::from_message(request)
                        {
                            let _ = self.reports_tx.send(Report::MacAddresses(local, macs));
                        }
                        if report_type & REPORT_TYPE_ERIR != 0 {
                            let remotes = request
                                .all(t::ERROR_INDICATION_REPORT)
                                .flat_map(|r| r.all(t::F_TEID))
                                .filter_map(|f| ies::FTeid::from_ie(f).ok());
                            for remote in remotes {
                                if let ies::FTeid::Assigned { teid, ipv4, ipv6 } = remote {
                                    let gnb = ipv4.map(std::net::IpAddr::V4).or(ipv6.map(std::net::IpAddr::V6));
                                    if let Some(gnb) = gnb {
                                        let _ = self.reports_tx.send(Report::ErrorIndication(local, teid, gnb));
                                    }
                                }
                            }
                        }
                        if report_type & REPORT_TYPE_SESR != 0 {
                            let results = qos_monitoring(request.all(t::SESSION_REPORT));
                            if !results.is_empty() {
                                let _ = self.reports_tx.send(Report::QosMonitoring(local, results));
                            }
                        }
                        if report_type & REPORT_TYPE_TMIR != 0 {
                            let containers: Vec<_> = request
                                .all(corus_pfcp::tsn::tsc_ie::REPORT)
                                .filter_map(|ie| corus_pfcp::tsn::TscContainer::from_ie(ie).ok())
                                .flatten()
                                .collect();
                            if !containers.is_empty() {
                                let _ = self.reports_tx.send(Report::TscManagement(local, containers));
                            }
                        }
                        cause::REQUEST_ACCEPTED
                    }
                };
                Message::new(
                    m::SESSION_REPORT_RESPONSE,
                    Some(remote.unwrap_or(0)),
                    sequence,
                    vec![ies::cause(result)],
                )
            }
            other => {
                tracing::debug!(%from, message_type = other, "PFCP request not handled");
                return;
            }
        };
        if let Ok(octets) = response.encode() {
            let _ = self.socket.send_to(&octets, from).await;
        }
    }

    pub fn node_id(&self) -> &NodeId {
        &self.node_id
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The UPF's overload sheds its reduction metric's share of new
    /// sessions while it holds; older information is ignored, and a
    /// metric of 0 ends it.
    #[tokio::test]
    async fn overload_sheds_sessions() {
        let n4 = N4::start("127.0.0.1:0".parse().unwrap(), "127.0.0.1:9".parse().unwrap())
            .await
            .unwrap();
        let with = |o: ies::OverloadControl| {
            Message::new(
                m::SESSION_ESTABLISHMENT_RESPONSE,
                Some(1),
                1,
                vec![ies::cause(cause::REQUEST_ACCEPTED), o.to_ie()],
            )
        };
        let admitted = |n4: &N4| (0..100).filter(|_| n4.admits_session()).count();
        assert_eq!(admitted(&n4), 100);
        let overload = ies::OverloadControl {
            sequence: 10,
            metric: 30,
            period: Some(60),
            aoci: true,
        };
        n4.note_load(&with(overload));
        assert_eq!(admitted(&n4), 70);
        // Older: ignored.
        n4.note_load(&with(ies::OverloadControl {
            sequence: 9,
            metric: 0,
            ..overload
        }));
        assert_eq!(admitted(&n4), 70);
        n4.note_load(&with(ies::OverloadControl {
            sequence: 11,
            metric: 0,
            period: Some(0),
            ..overload
        }));
        assert_eq!(admitted(&n4), 100);
        // Ran out: a period of 0 with a metric.
        n4.note_load(&with(ies::OverloadControl {
            sequence: 12,
            period: Some(0),
            ..overload
        }));
        assert_eq!(admitted(&n4), 100);
    }

    #[test]
    fn mac_reports() {
        let list = |macs: Vec<[u8; 6]>, c_vid| ies::MacAddresses {
            macs,
            c_vid,
            s_vid: None,
        };
        let detected = list(vec![[2, 0, 0, 0, 0, 1]], None);
        let removed = list(vec![[2, 0, 0, 0, 0, 2], [2, 0, 0, 0, 0, 3]], Some(7));
        let usage = |info: Vec<Ie>| {
            Ie::grouped(
                t::USAGE_REPORT_80,
                vec![
                    ies::urr_id(1),
                    ies::usage_report_trigger(ies::report_trigger::MACAR),
                    Ie::grouped(t::ETHERNET_TRAFFIC_INFORMATION, info),
                ],
            )
        };
        let request = Message::new(
            m::SESSION_REPORT_REQUEST,
            Some(1),
            1,
            vec![usage(vec![
                detected.to_ie(t::MAC_ADDRESSES_DETECTED),
                removed.to_ie(t::MAC_ADDRESSES_REMOVED),
            ])],
        );
        assert_eq!(
            MacReport::from_message(&request),
            Some(MacReport {
                detected: vec![detected],
                removed: vec![removed],
            })
        );
        let none = Message::new(m::SESSION_REPORT_REQUEST, Some(1), 2, vec![usage(vec![])]);
        assert_eq!(MacReport::from_message(&none), None);
    }
}
