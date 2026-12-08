//! The UPF's side of N4 (TS 29.244).
//!
//! - Node procedures: PFCP associations set up, updated and released by
//!   SMFs (§6.2.6 to §6.2.8), Heartbeats both ways (§6.2.2). Session
//!   Establishment needs an association with the SMF's node (cause No
//!   established PFCP Association otherwise). An SMF that restarted (a new
//!   Recovery Time Stamp) or does not answer Heartbeats loses its
//!   association and its sessions.
//! - Session requests ([`Sessions`]). A retransmitted request gets the
//!   response it got the first time (§6.4), so it is not applied twice.
//! - Session Report Requests (§7.5.8): downlink data for a UE in CM-IDLE,
//!   usage, and Error Indications from gNBs. The UPF's own requests are
//!   sent again after T1, up to N1 times (§6.4). A report the SMF answers
//!   with Session context not found deletes the session.

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use corus_pfcp::ies::{self, NodeId, cause};
use corus_pfcp::types::{ie as t, message as m};
use corus_pfcp::{Ie, Message};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

use crate::config::N4Config;
use crate::datapath::Event;
use crate::session::{Report, Sessions};

/// Responses kept for answering retransmissions.
const RESPONSE_CACHE: usize = 1024;

/// UP Function Features (TS 29.244 §8.2.25): DDND (downlink data
/// notification delay), DLBD (DL buffering duration), FTUP (the UP
/// function allocates F-TEIDs) and PFDM (PFD management), octet 5; UEIP
/// (it allocates UE addresses), octet 7 bit 3, if it has pools; QMDRM
/// (per QoS flow data rate monitoring), octet 13 bit 3.
fn up_function_features(ueip: bool) -> Vec<u8> {
    vec![
        0x02 | 0x04 | 0x10 | 0x20,
        0x00,
        if ueip { 0x04 } else { 0x00 },
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        0x04,
    ]
}

/// Report Type (TS 29.244 §8.2.21): DLDR, USAR and ERIR.
const REPORT_TYPE_DLDR: u8 = 0x01;
const REPORT_TYPE_USAR: u8 = 0x02;
const REPORT_TYPE_ERIR: u8 = 0x04;
/// SESR: a Session Report (QoS monitoring).
const REPORT_TYPE_SESR: u8 = 0x20;

/// The PFCP timers (TS 29.244 §6.2.2, §6.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timers {
    pub heartbeat_interval: Duration,
    pub t1: Duration,
    pub n1: u32,
}

impl From<&N4Config> for Timers {
    fn from(c: &N4Config) -> Self {
        Timers {
            heartbeat_interval: Duration::from_millis(c.heartbeat_interval_ms),
            t1: Duration::from_millis(c.t1_ms),
            n1: c.n1,
        }
    }
}

impl Default for Timers {
    fn default() -> Self {
        Timers::from(&N4Config::default())
    }
}

/// An SMF with a PFCP association.
#[derive(Debug)]
struct Peer {
    /// Where its association came from: Heartbeats go there.
    address: SocketAddr,
    recovery: u32,
    /// When the next Heartbeat Request is due.
    heartbeat_due: Instant,
}

/// A request the UPF sent and awaits the response to.
#[derive(Debug)]
struct Outstanding {
    to: SocketAddr,
    octets: Vec<u8>,
    /// When to send it again, and how many more times.
    deadline: Instant,
    retries: u32,
    what: Sent,
}

#[derive(Debug, Clone)]
enum Sent {
    Heartbeat(NodeId),
    /// A Session Report Request with the SMF's SEID.
    Report(u64),
}

pub async fn serve(
    socket: UdpSocket,
    node_id: NodeId,
    timers: Timers,
    sessions: Arc<Sessions>,
    mut events: Option<mpsc::UnboundedReceiver<Event>>,
) {
    let mut n4 = N4 {
        socket,
        node_id,
        timers,
        sessions,
        recovery: ies::ntp_now(),
        sequence: 1,
        peers: HashMap::new(),
        outstanding: HashMap::new(),
        cache: HashMap::new(),
        order: VecDeque::new(),
    };
    let mut buf = vec![0u8; 65_535];
    let mut usage_tick = tokio::time::interval(Duration::from_secs(1));
    // Retransmissions and Heartbeats: often enough for short test timers.
    let mut timer_tick = tokio::time::interval(Duration::from_millis(50).min(timers.t1));
    loop {
        tokio::select! {
            _ = usage_tick.tick() => {
                for ((peer, cp_seid), reports) in n4.sessions.due_usage_reports(Instant::now()) {
                    let mut ies = vec![Ie::new(t::REPORT_TYPE, vec![REPORT_TYPE_USAR])];
                    ies.extend(reports);
                    n4.send_report(peer, cp_seid, ies).await;
                }
                for ((peer, cp_seid), reports) in n4.sessions.due_session_reports(Instant::now()) {
                    let mut ies = vec![Ie::new(t::REPORT_TYPE, vec![REPORT_TYPE_SESR])];
                    ies.extend(reports);
                    n4.send_report(peer, cp_seid, ies).await;
                }
            }
            _ = timer_tick.tick() => n4.timers(Instant::now()).await,
            r = n4.socket.recv_from(&mut buf) => match r {
                Ok((n, from)) => {
                    let message = buf[..n].to_vec();
                    n4.received(&message, from).await;
                }
                Err(e) => tracing::warn!(error = %e, "N4 receive failed"),
            },
            Some(event) = async {
                match events.as_mut() {
                    Some(e) => e.recv().await,
                    None => std::future::pending().await,
                }
            } => n4.event(event).await,
        }
    }
}

struct N4 {
    socket: UdpSocket,
    node_id: NodeId,
    timers: Timers,
    sessions: Arc<Sessions>,
    recovery: u32,
    /// The sequence number of the next request the UPF sends.
    sequence: u32,
    peers: HashMap<NodeId, Peer>,
    /// The UPF's requests awaiting responses, by sequence number.
    outstanding: HashMap<u32, Outstanding>,
    cache: HashMap<(SocketAddr, u32), Vec<u8>>,
    order: VecDeque<(SocketAddr, u32)>,
}

impl N4 {
    async fn received(&mut self, octets: &[u8], from: SocketAddr) {
        let message = match Message::decode(octets) {
            Ok((message, _)) => message,
            Err(corus_pfcp::Error::Version(v)) => {
                // Version Not Supported Response (TS 29.244 §7.4.4.7), with
                // the sequence number where version 1 would have it.
                tracing::warn!(%from, version = v, "PFCP version not supported");
                let seid = octets[0] & 0x01 != 0;
                let at = if seid { 12 } else { 4 };
                if let Some(s) = octets.get(at..at + 3) {
                    let seq = u32::from_be_bytes([0, s[0], s[1], s[2]]);
                    let response = Message::new(m::VERSION_NOT_SUPPORTED_RESPONSE, None, seq, vec![]);
                    if let Ok(out) = response.encode() {
                        let _ = self.socket.send_to(&out, from).await;
                    }
                }
                return;
            }
            Err(e) => {
                tracing::warn!(%from, error = %e, "undecodable PFCP message");
                return;
            }
        };
        if !corus_pfcp::is_request(message.message_type()) {
            self.response(&message, from);
            return;
        }
        let key = (from, message.header.sequence_number);
        if let Some(response) = self.cache.get(&key) {
            let _ = self.socket.send_to(response, from).await;
            return;
        }
        let Some(response) = self.request(&message, from) else {
            return;
        };
        let Ok(octets) = response.encode() else { return };
        let _ = self.socket.send_to(&octets, from).await;
        self.cache.insert(key, octets);
        self.order.push_back(key);
        if self.order.len() > RESPONSE_CACHE
            && let Some(old) = self.order.pop_front()
        {
            self.cache.remove(&old);
        }
    }

    /// The response to a request from an SMF; `None` for one the UPF does
    /// not answer.
    fn request(&mut self, request: &Message, from: SocketAddr) -> Option<Message> {
        let seq = request.header.sequence_number;
        let node = request.ie(t::NODE_ID).and_then(|n| NodeId::from_ie(n).ok());
        let recovery = request
            .ie(t::RECOVERY_TIME_STAMP)
            .and_then(|r| ies::read_uint(r).ok())
            .map(|r| r as u32);
        // A node message: the response, with this UPF's Node ID first.
        let own = self.node_id.to_ie();
        let node_response = |ty: u8, c: u8, extra: Vec<Ie>| {
            let mut ies = vec![own.clone(), ies::cause(c)];
            ies.extend(extra);
            Message::new(ty, None, seq, ies)
        };
        let missing_node = |ty: u8| node_response(ty, cause::MANDATORY_IE_MISSING, vec![ies::offending_ie(t::NODE_ID)]);
        Some(match request.message_type() {
            m::HEARTBEAT_REQUEST => {
                // From an SMF that restarted since it associated: its
                // sessions are gone (TS 29.244 §6.2.2, §19A).
                let restarted = self
                    .peers
                    .iter()
                    .find(|(_, p)| p.address == from)
                    .filter(|(_, p)| recovery.is_some_and(|r| r != p.recovery))
                    .map(|(n, _)| n.clone());
                if let Some(node) = restarted {
                    self.peer_lost(&node, "restarted");
                }
                Message::new(
                    m::HEARTBEAT_RESPONSE,
                    None,
                    seq,
                    vec![ies::recovery_time_stamp(self.recovery)],
                )
            }
            m::ASSOCIATION_SETUP_REQUEST => {
                let Some(node) = node else {
                    return Some(missing_node(m::ASSOCIATION_SETUP_RESPONSE));
                };
                let Some(recovery) = recovery else {
                    return Some(node_response(
                        m::ASSOCIATION_SETUP_RESPONSE,
                        cause::MANDATORY_IE_MISSING,
                        vec![ies::offending_ie(t::RECOVERY_TIME_STAMP)],
                    ));
                };
                // Set up again by an SMF that restarted: its old sessions
                // are gone (§6.2.6.2.2).
                if self.peers.get(&node).is_some_and(|p| p.recovery != recovery) {
                    self.peer_lost(&node, "restarted");
                }
                tracing::info!(%from, ?node, "PFCP association set up");
                self.peers.insert(
                    node,
                    Peer {
                        address: from,
                        recovery,
                        heartbeat_due: Instant::now() + self.timers.heartbeat_interval,
                    },
                );
                node_response(
                    m::ASSOCIATION_SETUP_RESPONSE,
                    cause::REQUEST_ACCEPTED,
                    vec![
                        ies::recovery_time_stamp(self.recovery),
                        Ie::new(
                            t::UP_FUNCTION_FEATURES,
                            up_function_features(self.sessions.allocates_ue_addresses()),
                        ),
                    ],
                )
            }
            m::ASSOCIATION_UPDATE_REQUEST => match node {
                None => missing_node(m::ASSOCIATION_UPDATE_RESPONSE),
                Some(n) if !self.peers.contains_key(&n) => node_response(
                    m::ASSOCIATION_UPDATE_RESPONSE,
                    cause::NO_ESTABLISHED_PFCP_ASSOCIATION,
                    vec![],
                ),
                Some(_) => node_response(m::ASSOCIATION_UPDATE_RESPONSE, cause::REQUEST_ACCEPTED, vec![]),
            },
            m::ASSOCIATION_RELEASE_REQUEST => match node {
                None => missing_node(m::ASSOCIATION_RELEASE_RESPONSE),
                Some(n) if self.peers.remove(&n).is_none() => node_response(
                    m::ASSOCIATION_RELEASE_RESPONSE,
                    cause::NO_ESTABLISHED_PFCP_ASSOCIATION,
                    vec![],
                ),
                Some(n) => {
                    let deleted = self.sessions.delete_node(&n);
                    tracing::info!(%from, node = ?n, deleted, "PFCP association released");
                    node_response(m::ASSOCIATION_RELEASE_RESPONSE, cause::REQUEST_ACCEPTED, vec![])
                }
            },
            // Sessions are deleted as a set by FQ-CSID, which this UPF does
            // not allocate: none matches.
            m::SESSION_SET_DELETION_REQUEST => match node {
                None => missing_node(m::SESSION_SET_DELETION_RESPONSE),
                Some(n) if !self.peers.contains_key(&n) => node_response(
                    m::SESSION_SET_DELETION_RESPONSE,
                    cause::NO_ESTABLISHED_PFCP_ASSOCIATION,
                    vec![],
                ),
                Some(_) => node_response(m::SESSION_SET_DELETION_RESPONSE, cause::REQUEST_ACCEPTED, vec![]),
            },
            m::SESSION_SET_MODIFICATION_REQUEST => node_response(
                m::SESSION_SET_MODIFCATION_RESPONSE,
                cause::SERVICE_NOT_SUPPORTED,
                vec![],
            ),
            // PFD Management (§6.2.5): each Application ID's PFDs replace
            // what it had; none removes them; a request with no
            // application removes every application's.
            m::PFD_MANAGEMENT_REQUEST => {
                let mut apps = Vec::new();
                for entry in request.all(t::APPLICATION_ID_S_PFDS) {
                    let Some(app) = entry.child(t::APPLICATION_ID).and_then(|a| a.octets()) else {
                        return Some(Message::new(
                            m::PFD_MANAGEMENT_RESPONSE,
                            None,
                            seq,
                            vec![
                                ies::cause(cause::MANDATORY_IE_MISSING),
                                ies::offending_ie(t::APPLICATION_ID),
                                self.node_id.to_ie(),
                            ],
                        ));
                    };
                    let mut flows = Vec::new();
                    for contents in entry.all(t::PFD_CONTEXT).flat_map(|c| c.all(t::PFD_CONTENTS)) {
                        match ies::read_pfd_flow_descriptions(contents) {
                            Ok(f) => flows.extend(f),
                            Err(_) => {
                                return Some(Message::new(
                                    m::PFD_MANAGEMENT_RESPONSE,
                                    None,
                                    seq,
                                    vec![
                                        ies::cause(cause::MANDATORY_IE_INCORRECT),
                                        ies::offending_ie(t::PFD_CONTENTS),
                                        self.node_id.to_ie(),
                                    ],
                                ));
                            }
                        }
                    }
                    apps.push((String::from_utf8_lossy(app).into_owned(), flows));
                }
                let all = apps.is_empty();
                self.sessions.set_pfds(apps, all);
                Message::new(
                    m::PFD_MANAGEMENT_RESPONSE,
                    None,
                    seq,
                    vec![ies::cause(cause::REQUEST_ACCEPTED), self.node_id.to_ie()],
                )
            }
            m::SESSION_ESTABLISHMENT_REQUEST if node.as_ref().is_some_and(|n| !self.peers.contains_key(n)) => {
                let cp_seid = request
                    .ie(t::F_SEID)
                    .and_then(|f| ies::FSeid::from_ie(f).ok())
                    .map_or(0, |f| f.seid);
                tracing::warn!(%from, ?node, "session establishment without a PFCP association");
                Message::new(
                    m::SESSION_ESTABLISHMENT_RESPONSE,
                    Some(cp_seid),
                    seq,
                    vec![self.node_id.to_ie(), ies::cause(cause::NO_ESTABLISHED_PFCP_ASSOCIATION)],
                )
            }
            ty if ty >= m::SESSION_ESTABLISHMENT_REQUEST => self.sessions.handle(request, from),
            other => {
                tracing::debug!(%from, message_type = other, "PFCP request not handled");
                return None;
            }
        })
    }

    /// A response to one of the UPF's requests.
    fn response(&mut self, response: &Message, from: SocketAddr) {
        let Some(sent) = self.outstanding.remove(&response.header.sequence_number) else {
            return;
        };
        let c = response
            .ie(t::CAUSE)
            .and_then(|c| ies::read_uint(c).ok())
            .map(|c| c as u8);
        match sent.what {
            Sent::Heartbeat(node) => {
                let recovery = response
                    .ie(t::RECOVERY_TIME_STAMP)
                    .and_then(|r| ies::read_uint(r).ok())
                    .map(|r| r as u32);
                if recovery.is_some_and(|r| self.peers.get(&node).is_some_and(|p| p.recovery != r)) {
                    self.peer_lost(&node, "restarted");
                }
            }
            Sent::Report(cp_seid) => match c {
                Some(cause::REQUEST_ACCEPTED) => self.sessions.report_answered(sent.to, cp_seid, response),
                Some(cause::SESSION_CONTEXT_NOT_FOUND) => {
                    let deleted = self.sessions.delete_cp(sent.to, cp_seid);
                    tracing::warn!(%from, cp_seid, deleted, "the SMF has no such session; deleted");
                }
                other => tracing::warn!(%from, cp_seid, cause = ?other, "session report not accepted"),
            },
        }
    }

    /// Retransmissions, Heartbeats and delayed Downlink Data Reports that
    /// are due.
    async fn timers(&mut self, now: Instant) {
        for report in self.sessions.due_downlink_reports(now) {
            self.report_downlink_data(report).await;
        }
        let mut resend = Vec::new();
        let mut failed = Vec::new();
        for (seq, o) in &mut self.outstanding {
            if o.deadline > now {
                continue;
            }
            if o.retries == 0 {
                failed.push(*seq);
                continue;
            }
            o.retries -= 1;
            o.deadline = now + self.timers.t1;
            resend.push((o.octets.clone(), o.to));
        }
        for (octets, to) in resend {
            let _ = self.socket.send_to(&octets, to).await;
        }
        for seq in failed {
            let Some(o) = self.outstanding.remove(&seq) else {
                continue;
            };
            match o.what {
                Sent::Heartbeat(node) => self.peer_lost(&node, "not answering heartbeats"),
                Sent::Report(cp_seid) => {
                    tracing::warn!(to = %o.to, cp_seid, "session report not answered; given up");
                }
            }
        }
        let due: Vec<(NodeId, SocketAddr)> = self
            .peers
            .iter_mut()
            .filter(|(_, p)| p.heartbeat_due <= now)
            .map(|(n, p)| {
                p.heartbeat_due = now + self.timers.heartbeat_interval;
                (n.clone(), p.address)
            })
            .collect();
        for (node, to) in due {
            let waiting = self
                .outstanding
                .values()
                .any(|o| matches!(&o.what, Sent::Heartbeat(n) if *n == node));
            if !waiting {
                let ies = vec![ies::recovery_time_stamp(self.recovery)];
                self.send(m::HEARTBEAT_REQUEST, None, ies, to, Sent::Heartbeat(node))
                    .await;
            }
        }
    }

    /// The SMF `node` restarted or cannot be reached: its association and
    /// sessions are released (TS 29.244 §6.2.6; TS 23.527).
    fn peer_lost(&mut self, node: &NodeId, why: &str) {
        self.peers.remove(node);
        self.outstanding
            .retain(|_, o| !matches!(&o.what, Sent::Heartbeat(n) if n == node));
        let deleted = self.sessions.delete_node(node);
        tracing::warn!(?node, deleted, "SMF {why}: its PFCP association and sessions released");
    }

    async fn event(&mut self, event: Event) {
        match event {
            Event::Buffered { session, packet } => {
                if let Some(report) = self.sessions.buffered(session, packet) {
                    self.report_downlink_data(report).await;
                }
            }
            Event::ErrorIndication { teid, gnb } => {
                for (peer, cp_seid) in self.sessions.sending_to(teid, gnb) {
                    self.report_error_indication(peer, cp_seid, teid, gnb).await;
                }
            }
            Event::Uplink { ue, octets } => self.sessions.sent_uplink(ue, octets),
            Event::ForCp { session, packet } => self.sessions.for_cp(session, &packet),
        }
    }

    /// A Downlink Data Report: once per notification the SMF asks for.
    async fn report_downlink_data(&mut self, r: Report) {
        tracing::info!(peer = %r.peer, cp_seid = r.cp_seid, pdr = r.pdr, qfi = ?r.qfi, "downlink data for an idle UE; reported");
        let mut report = vec![ies::pdr_id(r.pdr)];
        // DL Data Service Information (§8.2.27): QFII and the QFI, for
        // paging by QoS flow.
        report.extend(
            r.qfi
                .map(|q| Ie::new(t::DOWNLINK_DATA_SERVICE_INFORMATION, vec![0x02, q & 0x3f])),
        );
        let ies = vec![
            Ie::new(t::REPORT_TYPE, vec![REPORT_TYPE_DLDR]),
            Ie::grouped(t::DOWNLINK_DATA_REPORT, report),
        ];
        self.send_report(r.peer, r.cp_seid, ies).await;
    }

    /// An Error Indication Report (TS 29.244 §7.5.8.4): the gNB at `gnb`
    /// has no tunnel `teid`, which the session's downlink sends to.
    async fn report_error_indication(&mut self, peer: SocketAddr, cp_seid: u64, teid: u32, gnb: std::net::IpAddr) {
        tracing::info!(%peer, cp_seid, %gnb, teid, "error indication reported");
        let remote = match gnb {
            std::net::IpAddr::V4(a) => ies::FTeid::Assigned {
                teid,
                ipv4: Some(a),
                ipv6: None,
            },
            std::net::IpAddr::V6(a) => ies::FTeid::Assigned {
                teid,
                ipv4: None,
                ipv6: Some(a),
            },
        };
        let ies = vec![
            Ie::new(t::REPORT_TYPE, vec![REPORT_TYPE_ERIR]),
            Ie::grouped(t::ERROR_INDICATION_REPORT, vec![remote.to_ie()]),
        ];
        self.send_report(peer, cp_seid, ies).await;
    }

    /// PFCP Session Report Request (TS 29.244 §7.5.8) to the SMF at `peer`.
    async fn send_report(&mut self, peer: SocketAddr, cp_seid: u64, ies: Vec<Ie>) {
        self.send(
            m::SESSION_REPORT_REQUEST,
            Some(cp_seid),
            ies,
            peer,
            Sent::Report(cp_seid),
        )
        .await;
    }

    /// Send a request, and keep it for retransmission until answered.
    async fn send(&mut self, ty: u8, seid: Option<u64>, ies: Vec<Ie>, to: SocketAddr, what: Sent) {
        let seq = self.sequence;
        self.sequence = (self.sequence + 1) & 0x00ff_ffff;
        let octets = match Message::new(ty, seid, seq, ies).encode() {
            Ok(o) => o,
            Err(e) => {
                tracing::warn!(error = %e, message_type = ty, "encoding a PFCP request failed");
                return;
            }
        };
        let _ = self.socket.send_to(&octets, to).await;
        self.outstanding.insert(
            seq,
            Outstanding {
                to,
                octets,
                deadline: Instant::now() + self.timers.t1,
                retries: self.timers.n1,
                what,
            },
        );
    }
}
