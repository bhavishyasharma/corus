//! The SMF's side of N4 (TS 29.244): a PFCP association with each UPF, all
//! on the SMF's one PFCP endpoint, and requests matched to responses by
//! sequence number, retransmitted on T1 expiry (TS 29.244 §6.2). Downlink data reports from the UPF (PFCP
//! Session Report Request, TS 29.244 §7.5.8) are answered and passed on by
//! the SMF's SEID ([`N4::take_reports`]).
//!
//! The association is kept with Heartbeats (TS 29.244 §6.2.2). A UPF that
//! stops answering, or answers with a new Recovery Time Stamp (it
//! restarted and lost its sessions), is reported ([`Report::UpfLost`]) and
//! associated with again (TS 23.527 §4.4).

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, Weak};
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
/// How long an answered request's response is kept, to answer its
/// retransmissions alike (TS 29.244 §6.4): the peer's whole retransmission
/// window, with a margin.
const ANSWERED_FOR: Duration = Duration::from_secs(3 * (N1 as u64 + 2));

/// The SMF's PFCP endpoint: its socket, shared by the associations with
/// all its UPFs.
#[derive(Debug)]
struct Endpoint {
    socket: UdpSocket,
    node_id: NodeId,
    recovery: u32,
    next_sequence: AtomicU32,
    pending: Mutex<HashMap<u32, oneshot::Sender<Message>>>,
    /// Responses to the UPFs' requests, by the UPF's address and the
    /// request's sequence number, for retransmissions.
    answered: Mutex<HashMap<(SocketAddr, u32), Answered>>,
    /// The associations, to hand each UPF's requests to its own.
    peers: Mutex<Vec<Weak<N4>>>,
}

/// The association with one UPF.
#[derive(Debug)]
pub struct N4 {
    endpoint: Arc<Endpoint>,
    upf: SocketAddr,
    associated: watch::Sender<bool>,
    /// The UPF's Recovery Time Stamp, from the association.
    upf_recovery: Mutex<Option<u32>>,
    /// How often the UPF is sent a Heartbeat Request.
    heartbeat: Duration,
    /// The UPF's UP Function Features, from the association.
    up_features: Mutex<Vec<u8>>,
    /// The UPF's Node ID, from the association: how its node-level
    /// requests are known when they come from another address than `upf`.
    upf_node: Mutex<Option<NodeId>>,
    /// The UPF's N3 address, for F-TEIDs the SMF allocates (a UPF without
    /// FTUP).
    upf_n3: Option<std::net::Ipv4Addr>,
    /// N3 TEIDs the SMF allocated: the next to try, and those in use.
    teids: Mutex<(u32, std::collections::HashSet<u32>)>,
    /// Woken when a request from the UPF ends the association: a Heartbeat
    /// showing it restarted, or an association release.
    lost: tokio::sync::Notify,
    /// The UPF asked the SMF to release the association (SARR).
    release_asked: std::sync::atomic::AtomicBool,
    /// Whether the next Association Setup Request asks the UPF to keep the
    /// SMF's sessions.
    retain: std::sync::atomic::AtomicBool,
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

/// A response to a request from the UPF: when it was sent, and its octets.
type Answered = (std::time::Instant, Vec<u8>);

/// What the UPF reported about a session, by the SMF's SEID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Report {
    /// Downlink data for a UE in CM-IDLE.
    /// With the PDRs the downlink data matched.
    DownlinkData(u64, Vec<u16>),
    /// Traffic since the previous usage report: the session's total (URR
    /// 1), if reported, and the charging URRs' (ADR 0017); and the triggers
    /// of the report (VOLQU: a volume quota used up, the UPF stopped
    /// forwarding; VOLTH: a volume threshold reached; PERIO).
    Usage(u64, Option<ies::VolumeMeasurement>, Vec<crate::session::UrrUsage>, u32),
    /// The gNB has no tunnel for the session's downlink (a GTP-U Error
    /// Indication, TS 29.244 §5.2.2.3): its TEID and address.
    ErrorIndication(u64, u32, std::net::IpAddr),
    /// The UPF restarted or stopped answering: its sessions are gone.
    UpfLost,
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
    #[error("the UPF does not allocate F-TEIDs (no FTUP) and no N3 address is configured for it (upfs[].n3)")]
    NoN3Address,
    #[error("no N3 TEID left")]
    NoTeid,
}

/// A UPF to associate with: its PFCP address, and its N3 address for a UPF
/// that does not allocate F-TEIDs.
#[derive(Debug, Clone, Copy)]
pub struct Peer {
    pub n4: SocketAddr,
    pub n3: Option<std::net::Ipv4Addr>,
    /// Ask the UPF to keep the SMF's sessions it has (PFCP Session
    /// Retention Information), at the first association: the SMF restarted
    /// and restored them.
    pub retain: bool,
}

/// How the SMF runs N4, besides its socket and the UPF's address.
#[derive(Debug, Clone)]
pub struct Options {
    /// The SMF's Node ID and F-SEID address, where the UPF reaches it
    /// (needed if the socket is bound to the unspecified address).
    pub address: Option<std::net::Ipv4Addr>,
    /// How often the UPF gets a Heartbeat Request.
    pub heartbeat: Duration,
    /// The UPF's N3 address, for a UPF that does not allocate F-TEIDs.
    pub upf_n3: Option<std::net::Ipv4Addr>,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            address: None,
            heartbeat: HEARTBEAT,
            upf_n3: None,
        }
    }
}

/// UP Function Features (TS 29.244 §8.2.25), octet 5: FTUP, the UPF
/// allocates F-TEIDs (CHOOSE).
const FTUP: u8 = 0x10;

impl N4 {
    /// Bind the N4 socket and start receiving; then keep an association with
    /// the UPF.
    pub async fn start(bind: SocketAddr, upf: SocketAddr) -> anyhow::Result<Arc<Self>> {
        N4::start_as(bind, upf, Options::default()).await
    }

    /// [`N4::start`], with [`Options`].
    pub async fn start_as(bind: SocketAddr, upf: SocketAddr, options: Options) -> anyhow::Result<Arc<Self>> {
        let peer = Peer {
            n4: upf,
            n3: options.upf_n3,
            retain: false,
        };
        let mut all = N4::start_all(bind, options.address, options.heartbeat, &[peer]).await?;
        Ok(all.remove(0))
    }

    /// Bind the N4 socket and start receiving; then keep an association with
    /// each of `upfs`, in their order.
    pub async fn start_all(
        bind: SocketAddr,
        address: Option<std::net::Ipv4Addr>,
        heartbeat: Duration,
        upfs: &[Peer],
    ) -> anyhow::Result<Vec<Arc<Self>>> {
        let socket = UdpSocket::bind(bind).await?;
        let local = socket.local_addr()?;
        let node_id = match (address, local.ip()) {
            (Some(a), _) => NodeId::Ipv4(a),
            (None, IpAddr::V4(a)) if !a.is_unspecified() => NodeId::Ipv4(a),
            (None, IpAddr::V6(a)) if !a.is_unspecified() => NodeId::Ipv6(a),
            _ => anyhow::bail!("N4 is bound to the unspecified address: n4.address must say where the UPF reaches it"),
        };
        let endpoint = Arc::new(Endpoint {
            socket,
            node_id,
            recovery: ies::ntp_now(),
            next_sequence: AtomicU32::new(1),
            pending: Mutex::default(),
            answered: Mutex::default(),
            peers: Mutex::default(),
        });
        let all: Vec<Arc<N4>> = upfs
            .iter()
            .map(|peer| {
                let (reports_tx, reports) = mpsc::unbounded_channel();
                Arc::new(N4 {
                    endpoint: endpoint.clone(),
                    upf: peer.n4,
                    remote_seids: Mutex::default(),
                    reports_tx,
                    reports: Mutex::new(Some(reports)),
                    associated: watch::channel(false).0,
                    upf_recovery: Mutex::default(),
                    heartbeat,
                    up_features: Mutex::default(),
                    upf_node: Mutex::default(),
                    upf_n3: peer.n3,
                    teids: Mutex::new((1, Default::default())),
                    lost: tokio::sync::Notify::new(),
                    release_asked: std::sync::atomic::AtomicBool::new(false),
                    retain: std::sync::atomic::AtomicBool::new(peer.retain),
                    load: Mutex::default(),
                    overload: Mutex::default(),
                    asked: AtomicU32::new(0),
                })
            })
            .collect();
        *endpoint.peers.lock().unwrap_or_else(|e| e.into_inner()) = all.iter().map(Arc::downgrade).collect();
        tokio::spawn(endpoint.clone().receive());
        for n4 in &all {
            tokio::spawn(n4.clone().keep_association());
            tracing::info!(addr = %local, upf = %n4.upf, "SMF serving N4");
        }
        Ok(all)
    }

    /// The UPF's PFCP address.
    pub fn upf(&self) -> SocketAddr {
        self.upf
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
        self.endpoint.socket.local_addr()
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
        let mut ies = vec![self.node_id().to_ie()];
        if controls.is_empty() {
            ies.push(Ie::grouped(t::GTP_U_PATH_QOS_CONTROL_INFORMATION, vec![]));
        }
        ies.extend(controls.iter().map(ies::PathQosControl::to_ie));
        self.request(m::ASSOCIATION_UPDATE_REQUEST, None, ies).await.map(|_| ())
    }

    /// Set up the association, keep it with Heartbeats, and set it up again
    /// when the UPF is lost.
    async fn keep_association(self: Arc<Self>) {
        loop {
            self.associate().await;
            self.heartbeats().await;
            self.associated.send_replace(false);
            let _ = self.reports_tx.send(Report::UpfLost);
            if self.release_asked.swap(false, Ordering::Relaxed) {
                // The UPF asked for it: release the
                // association, which removes the sessions left there.
                match self
                    .request(m::ASSOCIATION_RELEASE_REQUEST, None, vec![self.node_id().to_ie()])
                    .await
                {
                    Ok(_) => tracing::info!(upf = %self.upf, "PFCP association released"),
                    Err(e) => tracing::warn!(upf = %self.upf, error = %e, "PFCP association release failed"),
                }
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        }
    }

    /// Set up the association (TS 29.244 §6.2.6), retrying until the UPF
    /// accepts (unless it set one up itself meanwhile).
    async fn associate(&self) {
        while !self.is_associated() {
            let mut ies = vec![
                self.node_id().to_ie(),
                ies::recovery_time_stamp(self.endpoint.recovery),
                cp_function_features(),
            ];
            let retain = self.retain.load(Ordering::Relaxed);
            if retain {
                // PFCP Session Retention Information (TS 29.244 §7.4.4.1):
                // keep the sessions this SMF had before it restarted.
                ies.push(Ie::grouped(t::SESSION_RETENTION_INFORMATION, vec![]));
            }
            match self.request(m::ASSOCIATION_SETUP_REQUEST, None, ies).await {
                Ok(response) => {
                    if retain {
                        self.retain.store(false, Ordering::Relaxed);
                        tracing::info!(upf = %self.upf, "the UPF was asked to keep this SMF's sessions");
                    }
                    tracing::info!(upf = %self.upf, "PFCP association set up");
                    self.upf_restarted(recovery_time_stamp(&response));
                    self.set_up_features(&response);
                    self.associated.send_replace(true);
                }
                Err(e) => {
                    tracing::warn!(upf = %self.upf, error = %e, "PFCP association setup failed; retrying");
                    tokio::time::sleep(Duration::from_secs(2)).await;
                }
            }
        }
    }

    /// Heartbeats (TS 29.244 §6.2.2) until the UPF does not answer, or
    /// answers with a new Recovery Time Stamp.
    async fn heartbeats(&self) {
        loop {
            tokio::select! {
                () = tokio::time::sleep(self.heartbeat) => {}
                () = self.lost.notified() => return,
            }
            let ies = vec![ies::recovery_time_stamp(self.endpoint.recovery)];
            match self.request(m::HEARTBEAT_REQUEST, None, ies).await {
                Ok(response) => {
                    if self.upf_restarted(recovery_time_stamp(&response)) {
                        tracing::warn!(upf = %self.upf, "the UPF restarted; its sessions are gone");
                        return;
                    }
                }
                Err(e) => {
                    tracing::warn!(upf = %self.upf, error = %e, "no Heartbeat Response; the UPF is lost");
                    return;
                }
            }
        }
    }

    fn set_up_features(&self, message: &Message) {
        let features = message
            .ie(t::UP_FUNCTION_FEATURES)
            .and_then(|f| f.octets())
            .map(<[u8]>::to_vec)
            .unwrap_or_default();
        *self.up_features.lock().unwrap_or_else(|e| e.into_inner()) = features;
        if let Some(node) = message.ie(t::NODE_ID).and_then(|n| NodeId::from_ie(n).ok()) {
            *self.upf_node.lock().unwrap_or_else(|e| e.into_inner()) = Some(node);
        }
    }

    /// Whether the UPF allocates F-TEIDs itself (FTUP).
    pub fn upf_allocates_teids(&self) -> bool {
        self.up_features
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .first()
            .is_some_and(|o| o & FTUP != 0)
    }

    /// An N3 F-TEID for a new PDR: CHOOSE (with `choose_id`, so that PDRs
    /// can share it) if the UPF allocates them, else one the SMF allocates
    /// on the UPF's configured N3 address (TS 29.244 §5.5.3).
    pub fn n3_f_teid(&self, choose_id: Option<u8>) -> Result<ies::FTeid, N4Error> {
        if self.upf_allocates_teids() {
            return Ok(ies::FTeid::Choose {
                ipv4: true,
                ipv6: false,
                choose_id,
            });
        }
        let address = self.upf_n3.ok_or(N4Error::NoN3Address)?;
        let mut teids = self.teids.lock().unwrap_or_else(|e| e.into_inner());
        let (next, used) = &mut *teids;
        let start = *next;
        loop {
            let teid = *next;
            *next = next.checked_add(1).unwrap_or(1);
            if teid != 0 && used.insert(teid) {
                return Ok(ies::FTeid::Assigned {
                    teid,
                    ipv4: Some(address),
                    ipv6: None,
                });
            }
            if *next == start {
                return Err(N4Error::NoTeid);
            }
        }
    }

    /// Mark an N3 TEID in use (one of a restored session), so that the SMF
    /// does not allocate it again.
    pub fn claim_teid(&self, teid: u32) {
        if !self.upf_allocates_teids() {
            self.teids.lock().unwrap_or_else(|e| e.into_inner()).1.insert(teid);
        }
    }

    /// Free an N3 TEID the SMF allocated (no-op for the UPF's own).
    pub fn release_teid(&self, teid: u32) {
        self.teids.lock().unwrap_or_else(|e| e.into_inner()).1.remove(&teid);
    }

    /// Remember the UPF's Recovery Time Stamp: whether it differs from the
    /// one known (the UPF restarted).
    fn upf_restarted(&self, stamp: Option<u32>) -> bool {
        let Some(stamp) = stamp else { return false };
        let mut known = self.upf_recovery.lock().unwrap_or_else(|e| e.into_inner());
        let restarted = known.is_some_and(|k| k != stamp);
        *known = Some(stamp);
        restarted
    }

    /// Send a request and return the response, which must be accepted.
    pub async fn request(&self, message_type: u8, seid: Option<u64>, ies: Vec<Ie>) -> Result<Message, N4Error> {
        let endpoint = &self.endpoint;
        let sequence = endpoint.next_sequence.fetch_add(1, Ordering::Relaxed) & 0x00ff_ffff;
        let octets = Message::new(message_type, seid, sequence, ies).encode()?;
        let (tx, mut rx) = oneshot::channel();
        endpoint
            .pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(sequence, tx);
        let mut answer = None;
        for _ in 0..=N1 {
            endpoint.socket.send_to(&octets, self.upf).await?;
            if let Ok(Ok(response)) = tokio::time::timeout(T1, &mut rx).await {
                answer = Some(response);
                break;
            }
        }
        endpoint
            .pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&sequence);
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

    /// Requests from the UPF: heartbeats, and association setup after a UPF restart.
    /// A retransmitted request gets the response the first one got, and is
    /// not acted on again (TS 29.244 §6.4).
    async fn answer(self: &Arc<Self>, request: &Message, from: SocketAddr) {
        let sequence = request.header.sequence_number;
        let earlier = {
            let mut answered = self.endpoint.answered.lock().unwrap_or_else(|e| e.into_inner());
            answered.retain(|_, (at, _)| at.elapsed() < ANSWERED_FOR);
            answered.get(&(from, sequence)).map(|(_, octets)| octets.clone())
        };
        if let Some(octets) = earlier {
            tracing::debug!(%from, sequence, "retransmitted PFCP request; answered again");
            let _ = self.endpoint.socket.send_to(&octets, from).await;
            return;
        }
        let response = match request.message_type() {
            m::HEARTBEAT_REQUEST => {
                if self.upf_restarted(recovery_time_stamp(request)) {
                    tracing::warn!(upf = %from, "the UPF restarted (its Heartbeat says); its sessions are gone");
                    self.lost.notify_one();
                }
                let response = Message::new(
                    m::HEARTBEAT_RESPONSE,
                    None,
                    sequence,
                    vec![ies::recovery_time_stamp(self.endpoint.recovery)],
                );
                if self.retain.load(Ordering::Relaxed) {
                    // This SMF restarted and is to ask the UPF to keep its
                    // sessions: the UPF learns the new Recovery Time Stamp
                    // from the Association Setup Request first, not from
                    // this answer (which would have it drop them).
                    let n4 = self.clone();
                    tokio::spawn(async move {
                        n4.wait_associated(T1).await;
                        if let Ok(octets) = response.encode() {
                            let _ = n4.endpoint.socket.send_to(&octets, from).await;
                        }
                    });
                    return;
                }
                response
            }
            m::ASSOCIATION_SETUP_REQUEST => {
                // From a UPF that restarted: its sessions are gone.
                if self.upf_restarted(recovery_time_stamp(request)) {
                    tracing::warn!(upf = %from, "the UPF restarted and set up the association again; its sessions are gone");
                    let _ = self.reports_tx.send(Report::UpfLost);
                }
                self.set_up_features(request);
                self.associated.send_replace(true);
                Message::new(
                    m::ASSOCIATION_SETUP_RESPONSE,
                    None,
                    sequence,
                    vec![
                        self.node_id().to_ie(),
                        ies::cause(cause::REQUEST_ACCEPTED),
                        ies::recovery_time_stamp(self.endpoint.recovery),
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
                    vec![self.node_id().to_ie(), ies::cause(cause::REQUEST_ACCEPTED)],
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
                            let pdrs = request
                                .all(t::DOWNLINK_DATA_REPORT)
                                .flat_map(|r| r.all(t::PDR_ID))
                                .filter_map(|p| ies::read_uint(p).ok())
                                .filter_map(|p| u16::try_from(p).ok())
                                .collect();
                            let _ = self.reports_tx.send(Report::DownlinkData(local, pdrs));
                        }
                        let total = crate::session::usage(request, t::USAGE_REPORT_80);
                        let charged = crate::session::by_urr(request, t::USAGE_REPORT_80);
                        if report_type & REPORT_TYPE_USAR != 0 && (total.is_some() || !charged.is_empty()) {
                            let triggers = request
                                .all(t::USAGE_REPORT_80)
                                .filter_map(|r| r.child(t::USAGE_REPORT_TRIGGER))
                                .filter_map(|t| ies::read_triggers(t).ok())
                                .fold(0, |all, t| all | t);
                            let _ = self.reports_tx.send(Report::Usage(local, total, charged, triggers));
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
            // TS 29.244 §6.2.7: accepted; with SARR the UPF asks for the
            // association to be released (it is about to go away).
            m::ASSOCIATION_UPDATE_REQUEST => {
                let sarr = request
                    .ie(t::ASSOCIATION_RELEASE_REQUEST)
                    .and_then(|i| i.octets())
                    .and_then(|o| o.first().copied())
                    .is_some_and(|f| f & 0x01 != 0);
                if sarr && self.is_associated() {
                    tracing::warn!(upf = %from, "the UPF asks for the PFCP association to be released; releasing its sessions");
                    self.release_asked.store(true, Ordering::Relaxed);
                    self.lost.notify_one();
                }
                Message::new(
                    m::ASSOCIATION_UPDATE_RESPONSE,
                    None,
                    sequence,
                    vec![self.node_id().to_ie(), ies::cause(cause::REQUEST_ACCEPTED)],
                )
            }
            // TS 29.244 §6.2.8: the UPF releases the association, and with
            // it the sessions.
            m::ASSOCIATION_RELEASE_REQUEST => {
                if self.is_associated() {
                    tracing::warn!(upf = %from, "the UPF released the PFCP association; its sessions are gone");
                    self.lost.notify_one();
                }
                Message::new(
                    m::ASSOCIATION_RELEASE_RESPONSE,
                    None,
                    sequence,
                    vec![self.node_id().to_ie(), ies::cause(cause::REQUEST_ACCEPTED)],
                )
            }
            // Session Set Deletion is by FQ-CSID: the SMF gives none, so no session
            // is in a set the UPF can name.
            m::SESSION_SET_DELETION_REQUEST => Message::new(
                m::SESSION_SET_DELETION_RESPONSE,
                None,
                sequence,
                vec![self.node_id().to_ie(), ies::cause(cause::REQUEST_ACCEPTED)],
            ),
            // Unknown and unexpected requests are discarded.
            other => {
                tracing::debug!(%from, message_type = other, "PFCP request not handled");
                return;
            }
        };
        if let Ok(octets) = response.encode() {
            self.endpoint
                .answered
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert((from, sequence), (std::time::Instant::now(), octets.clone()));
            let _ = self.endpoint.socket.send_to(&octets, from).await;
        }
    }

    pub fn node_id(&self) -> &NodeId {
        &self.endpoint.node_id
    }
}

impl Endpoint {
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
                Err(corus_pfcp::Error::Version(v)) => {
                    // Version Not Supported Response (TS 29.244 §7.4.4.7),
                    // with the sequence number where version 1 has it.
                    tracing::warn!(%from, version = v, "PFCP version not supported");
                    let at = if buf[0] & 0x01 != 0 { 12 } else { 4 };
                    if let Some(s) = buf[..n].get(at..at + 3) {
                        let sequence = u32::from_be_bytes([0, s[0], s[1], s[2]]);
                        let response = Message::new(m::VERSION_NOT_SUPPORTED_RESPONSE, None, sequence, vec![]);
                        if let Ok(octets) = response.encode() {
                            let _ = self.socket.send_to(&octets, from).await;
                        }
                    }
                    continue;
                }
                Err(e) => {
                    tracing::warn!(%from, error = %e, "undecodable PFCP message");
                    continue;
                }
            };
            // Load and overload control from the UPF (TS 29.244 §6.2.10).
            if let Some(n4) = self.peer(&message, from) {
                n4.note_load(&message);
            }
            if corus_pfcp::is_request(message.message_type()) {
                match self.peer(&message, from) {
                    Some(n4) => n4.answer(&message, from).await,
                    None => self.stranger(&message, from).await,
                }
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

    /// The association `message` from `from` belongs to: the UPF at that
    /// address; else the one with the session its SEID names, or with the
    /// Node ID it carries; else the one at that IP address (a UPF may send
    /// from another port). A UPF reached through an address of its own
    /// (a Kubernetes Service) sends its requests from another one.
    fn peer(&self, message: &Message, from: SocketAddr) -> Option<Arc<N4>> {
        let peers: Vec<Arc<N4>> = self
            .peers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter_map(Weak::upgrade)
            .collect();
        let seid = message.header.seid.filter(|s| *s != 0);
        let node = message.ie(t::NODE_ID).and_then(|n| NodeId::from_ie(n).ok());
        peers
            .iter()
            .find(|p| p.upf == from)
            .or_else(|| {
                let s = seid?;
                peers.iter().find(|p| {
                    p.remote_seids
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .contains_key(&s)
                })
            })
            .or_else(|| {
                let n = node.as_ref()?;
                peers
                    .iter()
                    .find(|p| p.upf_node.lock().unwrap_or_else(|e| e.into_inner()).as_ref() == Some(n))
            })
            .or_else(|| peers.iter().find(|p| p.upf.ip() == from.ip()))
            .cloned()
    }

    /// A request from a node that is none of the SMF's UPFs: a Heartbeat is
    /// answered (it needs no association), an Association Setup refused,
    /// the rest dropped.
    async fn stranger(&self, request: &Message, from: SocketAddr) {
        let sequence = request.header.sequence_number;
        let response = match request.message_type() {
            m::HEARTBEAT_REQUEST => Message::new(
                m::HEARTBEAT_RESPONSE,
                None,
                sequence,
                vec![ies::recovery_time_stamp(self.recovery)],
            ),
            m::ASSOCIATION_SETUP_REQUEST => {
                tracing::warn!(%from, "PFCP association setup from a node that is not a configured UPF; refused");
                Message::new(
                    m::ASSOCIATION_SETUP_RESPONSE,
                    None,
                    sequence,
                    vec![
                        self.node_id.to_ie(),
                        ies::cause(cause::REQUEST_REJECTED),
                        ies::recovery_time_stamp(self.recovery),
                    ],
                )
            }
            other => {
                tracing::debug!(%from, message_type = other, "PFCP request from an unknown node dropped");
                return;
            }
        };
        if let Ok(octets) = response.encode() {
            let _ = self.socket.send_to(&octets, from).await;
        }
    }
}

/// How often the UPF gets a Heartbeat Request, by default.
pub const HEARTBEAT: Duration = Duration::from_secs(10);

fn recovery_time_stamp(message: &Message) -> Option<u32> {
    let stamp = ies::read_uint(message.ie(t::RECOVERY_TIME_STAMP)?).ok()?;
    u32::try_from(stamp).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn usage_report(seid: u64, sequence: u32) -> Vec<u8> {
        let report = Ie::grouped(
            t::USAGE_REPORT_80,
            vec![
                ies::urr_id(1),
                ies::ur_seqn(0),
                ies::usage_report_trigger(ies::report_trigger::PERIO),
                ies::VolumeMeasurement {
                    uplink_octets: 100,
                    downlink_octets: 200,
                    uplink_packets: 1,
                    downlink_packets: 2,
                }
                .to_ie(),
            ],
        );
        Message::new(
            m::SESSION_REPORT_REQUEST,
            Some(seid),
            sequence,
            vec![Ie::new(t::REPORT_TYPE, vec![REPORT_TYPE_USAR]), report],
        )
        .encode()
        .unwrap()
    }

    /// A Session Report Request sent again (its response was lost) is
    /// answered again but reported once; a new one is reported.
    #[tokio::test]
    async fn retransmitted_reports_count_once() {
        let upf = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let n4 = N4::start("127.0.0.1:0".parse().unwrap(), upf.local_addr().unwrap())
            .await
            .unwrap();
        n4.set_remote_seid(7, Some(0x99));
        let mut reports = n4.take_reports().unwrap();
        let smf = n4.local_addr().unwrap();
        let mut buf = vec![0u8; 2048];
        let mut response = async |sequence| loop {
            let (n, _) = tokio::time::timeout(Duration::from_secs(2), upf.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            let (message, _) = Message::decode(&buf[..n]).unwrap();
            // The SMF's Association Setup Requests are not answered here.
            if message.message_type() == m::SESSION_REPORT_RESPONSE {
                assert_eq!(message.header.sequence_number, sequence);
                assert_eq!(message.header.seid, Some(0x99));
                return;
            }
        };
        for _ in 0..2 {
            upf.send_to(&usage_report(7, 0x42), smf).await.unwrap();
            response(0x42).await;
        }
        upf.send_to(&usage_report(7, 0x43), smf).await.unwrap();
        response(0x43).await;
        let mut got = Vec::new();
        while let Ok(r) = reports.try_recv() {
            got.push(r);
        }
        assert_eq!(got.len(), 2, "{got:?}");
    }

    /// Without FTUP, the SMF allocates N3 TEIDs on the UPF's N3 address,
    /// none twice while in use; with it, the UPF chooses.
    #[tokio::test]
    async fn n3_f_teids_by_up_function_features() {
        let upf = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (n4, _) = associated(&upf).await;
        assert!(!n4.upf_allocates_teids());
        let n3 = Some(std::net::Ipv4Addr::new(10, 0, 0, 2));
        let a = n4.n3_f_teid(Some(1)).unwrap();
        let b = n4.n3_f_teid(Some(1)).unwrap();
        assert_eq!(
            a,
            ies::FTeid::Assigned {
                teid: 1,
                ipv4: n3,
                ipv6: None
            }
        );
        assert_eq!(
            b,
            ies::FTeid::Assigned {
                teid: 2,
                ipv4: n3,
                ipv6: None
            }
        );

        let ftup = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let n4 = N4::start("127.0.0.1:0".parse().unwrap(), ftup.local_addr().unwrap())
            .await
            .unwrap();
        answer_setup_with(&ftup, Some(&[FTUP, 0])).await;
        assert!(n4.wait_associated(Duration::from_secs(2)).await);
        assert!(n4.upf_allocates_teids());
        assert!(matches!(
            n4.n3_f_teid(Some(1)).unwrap(),
            ies::FTeid::Choose { choose_id: Some(1), .. }
        ));
    }

    /// Without FTUP and without the UPF's N3 address, no F-TEID.
    #[tokio::test]
    async fn no_ftup_needs_the_n3_address() {
        let upf = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let n4 = N4::start("127.0.0.1:0".parse().unwrap(), upf.local_addr().unwrap())
            .await
            .unwrap();
        answer_setup(&upf).await;
        assert!(n4.wait_associated(Duration::from_secs(2)).await);
        assert!(matches!(n4.n3_f_teid(None), Err(N4Error::NoN3Address)));
    }

    /// A UPF's requests from an address the SMF does not send to (a UPF
    /// behind a Kubernetes Service): a session's by its SEID, a node's by
    /// its Node ID; others' not.
    #[tokio::test]
    async fn requests_from_another_address() {
        let upf = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (n4, _) = associated(&upf).await;
        n4.set_remote_seid(7, Some(70));
        let pod: SocketAddr = "10.42.0.9:8805".parse().unwrap();
        let ours = |message: &Message| n4.endpoint.peer(message, pod).is_some_and(|p| Arc::ptr_eq(&p, &n4));
        assert!(ours(&Message::new(m::SESSION_REPORT_REQUEST, Some(7), 1, vec![])));
        assert!(!ours(&Message::new(m::SESSION_REPORT_REQUEST, Some(8), 2, vec![])));
        let node = |a| vec![NodeId::Ipv4(a).to_ie()];
        assert!(ours(&Message::new(
            m::NODE_REPORT_REQUEST,
            None,
            3,
            node(std::net::Ipv4Addr::LOCALHOST)
        )));
        assert!(!ours(&Message::new(
            m::NODE_REPORT_REQUEST,
            None,
            4,
            node(std::net::Ipv4Addr::new(10, 0, 0, 9))
        )));
    }

    /// A UPF socket the SMF is associated with: the SMF's address.
    async fn associated(upf: &UdpSocket) -> (Arc<N4>, SocketAddr) {
        let n4 = N4::start_as(
            "127.0.0.1:0".parse().unwrap(),
            upf.local_addr().unwrap(),
            Options {
                heartbeat: Duration::from_secs(60),
                upf_n3: Some(std::net::Ipv4Addr::new(10, 0, 0, 2)),
                ..Options::default()
            },
        )
        .await
        .unwrap();
        answer_setup(upf).await;
        assert!(n4.wait_associated(Duration::from_secs(2)).await);
        let smf = n4.local_addr().unwrap();
        (n4, smf)
    }

    /// Answer the SMF's next Association Setup Request.
    async fn answer_setup(upf: &UdpSocket) {
        answer_setup_with(upf, None).await;
    }

    /// Answer the SMF's next Association Setup Request, with UP Function
    /// Features if given.
    async fn answer_setup_with(upf: &UdpSocket, features: Option<&[u8]>) {
        let mut buf = vec![0u8; 2048];
        loop {
            let (n, from) = upf.recv_from(&mut buf).await.unwrap();
            let (request, _) = Message::decode(&buf[..n]).unwrap();
            if request.message_type() == m::ASSOCIATION_SETUP_REQUEST {
                let response = Message::new(
                    m::ASSOCIATION_SETUP_RESPONSE,
                    None,
                    request.header.sequence_number,
                    vec![
                        NodeId::Ipv4(std::net::Ipv4Addr::LOCALHOST).to_ie(),
                        ies::cause(cause::REQUEST_ACCEPTED),
                        ies::recovery_time_stamp(1),
                    ]
                    .into_iter()
                    .chain(features.map(|f| Ie::new(t::UP_FUNCTION_FEATURES, f.to_vec())))
                    .collect(),
                );
                upf.send_to(&response.encode().unwrap(), from).await.unwrap();
                return;
            }
        }
    }

    /// Send a request to the SMF and return its response.
    async fn ask(upf: &UdpSocket, smf: SocketAddr, message_type: u8, sequence: u32, ies: Vec<Ie>) -> Message {
        let request = Message::new(message_type, None, sequence, ies);
        upf.send_to(&request.encode().unwrap(), smf).await.unwrap();
        let mut buf = vec![0u8; 2048];
        loop {
            let (n, _) = tokio::time::timeout(Duration::from_secs(2), upf.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            let (message, _) = Message::decode(&buf[..n]).unwrap();
            if message.header.sequence_number == sequence && !corus_pfcp::is_request(message.message_type()) {
                return message;
            }
        }
    }

    fn accepted(message: &Message) -> bool {
        message.ie(t::CAUSE).and_then(|c| c.octets()) == Some(&[cause::REQUEST_ACCEPTED][..])
    }

    /// Association Update, Node Report and Session Set Deletion are
    /// answered; the association stays.
    #[tokio::test]
    async fn node_requests_are_answered() {
        let upf = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (n4, smf) = associated(&upf).await;
        let node = NodeId::Ipv4(std::net::Ipv4Addr::LOCALHOST).to_ie();
        let r = ask(&upf, smf, m::ASSOCIATION_UPDATE_REQUEST, 1, vec![node.clone()]).await;
        assert_eq!(r.message_type(), m::ASSOCIATION_UPDATE_RESPONSE);
        assert!(accepted(&r) && r.ie(t::NODE_ID).is_some());
        let failure = Ie::grouped(
            t::USER_PLANE_PATH_FAILURE_REPORT,
            vec![Ie::new(t::REMOTE_GTP_U_PEER, vec![0x02, 10, 0, 0, 9])],
        );
        let r = ask(
            &upf,
            smf,
            m::NODE_REPORT_REQUEST,
            2,
            vec![node.clone(), Ie::new(t::NODE_REPORT_TYPE, vec![0x01]), failure],
        )
        .await;
        assert_eq!(r.message_type(), m::NODE_REPORT_RESPONSE);
        assert!(accepted(&r));
        let r = ask(&upf, smf, m::SESSION_SET_DELETION_REQUEST, 3, vec![node]).await;
        assert_eq!(r.message_type(), m::SESSION_SET_DELETION_RESPONSE);
        assert!(accepted(&r));
        assert!(n4.is_associated());
    }

    /// A message of another PFCP version gets Version Not Supported.
    #[tokio::test]
    async fn other_versions_are_not_supported() {
        let upf = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (_n4, smf) = associated(&upf).await;
        let mut octets = Message::new(m::HEARTBEAT_REQUEST, None, 0x0a0b0c, vec![ies::recovery_time_stamp(1)])
            .encode()
            .unwrap();
        octets[0] = (octets[0] & 0x1f) | 2 << 5;
        upf.send_to(&octets, smf).await.unwrap();
        let mut buf = vec![0u8; 2048];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), upf.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let (r, _) = Message::decode(&buf[..n]).unwrap();
        assert_eq!(r.message_type(), m::VERSION_NOT_SUPPORTED_RESPONSE);
        assert_eq!(r.header.sequence_number, 0x0a0b0c);
    }

    /// The UPF releases the association: its sessions are reported lost
    /// and the SMF sets up a new association.
    #[tokio::test]
    async fn association_released_by_the_upf() {
        let upf = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (n4, smf) = associated(&upf).await;
        let mut reports = n4.take_reports().unwrap();
        let node = NodeId::Ipv4(std::net::Ipv4Addr::LOCALHOST).to_ie();
        let r = ask(&upf, smf, m::ASSOCIATION_RELEASE_REQUEST, 1, vec![node]).await;
        assert_eq!(r.message_type(), m::ASSOCIATION_RELEASE_RESPONSE);
        assert!(accepted(&r));
        let lost = tokio::time::timeout(Duration::from_secs(2), reports.recv())
            .await
            .unwrap();
        assert_eq!(lost, Some(Report::UpfLost));
        answer_setup(&upf).await;
        assert!(n4.wait_associated(Duration::from_secs(2)).await);
    }

    /// With SARR in an Association Update, the SMF releases the
    /// association itself.
    #[tokio::test]
    async fn association_release_asked_by_the_upf() {
        let upf = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (n4, smf) = associated(&upf).await;
        let mut reports = n4.take_reports().unwrap();
        let node = NodeId::Ipv4(std::net::Ipv4Addr::LOCALHOST).to_ie();
        let sarr = Ie::new(t::ASSOCIATION_RELEASE_REQUEST, vec![0x01]);
        let r = ask(&upf, smf, m::ASSOCIATION_UPDATE_REQUEST, 1, vec![node, sarr]).await;
        assert!(accepted(&r));
        let lost = tokio::time::timeout(Duration::from_secs(2), reports.recv())
            .await
            .unwrap();
        assert_eq!(lost, Some(Report::UpfLost));
        let mut buf = vec![0u8; 2048];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), upf.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let (release, _) = Message::decode(&buf[..n]).unwrap();
        assert_eq!(release.message_type(), m::ASSOCIATION_RELEASE_REQUEST);
    }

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
