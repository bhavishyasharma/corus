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
//! - GTP-U path QoS monitoring ([`crate::paths`]): Echo Requests from
//!   their own sockets on N3, and Node Report Requests (§7.4.5.1).
//! - Session Report Requests (§7.5.8): downlink data for a UE in CM-IDLE,
//!   usage, and Error Indications from gNBs. The UPF's own requests are
//!   sent again after T1, up to N1 times (§6.4). A report the SMF answers
//!   with Session context not found deletes the session.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use corus_pfcp::ies::{self, NodeId, cause};
use corus_pfcp::types::{ie as t, message as m};
use corus_pfcp::{Ie, Message};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

use crate::config::N4Config;
use crate::datapath::Event;
use crate::load::Load;
use crate::paths::Paths;
use crate::session::{Report, Sessions};
use crate::supervision::{Change, Supervision};

/// Responses kept for answering retransmissions.
const RESPONSE_CACHE: usize = 1024;

/// UP Function Features (TS 29.244 §8.2.25): DDND (downlink data
/// notification delay), DLBD (DL buffering duration), FTUP (the UP
/// function allocates F-TEIDs), PFDM (PFD management) and, with
/// Forwarding Policies, TRST (traffic steering), octet 5; UEIP
/// (it allocates UE addresses), octet 7 bit 3, if it has pools; FRRT
/// (framed routing), octet 6 bit 6; QMDRM
/// (per QoS flow data rate monitoring), octet 13 bit 3; GPQM (per GTP-U
/// path QoS monitoring) and QFQM (per QoS flow packet delay), octet 9
/// bits 3 and 2; ATSSS-LL (ADR 0014), octet 9 bit 1; with a TSN bridge,
/// TSN (ADR 0015), octet 8 bit 7.
fn up_function_features(ueip: bool, trst: bool, tsn: bool) -> Vec<u8> {
    vec![
        // TREU (traffic redirection to an IPv4 address).
        0x02 | 0x04 | 0x10 | 0x20 | 0x80 | if trst { 0x08 } else { 0x00 },
        0x20,
        if ueip { 0x04 } else { 0x00 },
        if tsn { 0x40 } else { 0x00 },
        0x04 | 0x02 | 0x01,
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

/// The GTP-U Path QoS Control Information of an Association Setup or
/// Update Request (TS 29.244 §7.4.4.1.3): `None` if it has none, none to
/// stop monitoring (an IE of null length), `Err` if one is malformed.
fn path_controls(request: &Message) -> Result<Option<Vec<ies::PathQosControl>>, ()> {
    let mut found = false;
    let mut controls = Vec::new();
    for ie in request.all(t::GTP_U_PATH_QOS_CONTROL_INFORMATION) {
        found = true;
        let empty = match &ie.value {
            corus_pfcp::Value::Grouped(v) => v.is_empty(),
            corus_pfcp::Value::Octets(o) => o.is_empty(),
        };
        if !empty {
            controls.push(ies::PathQosControl::from_ie(ie).map_err(|_| ())?);
        }
    }
    Ok(found.then_some(controls))
}

/// The PFCP timers (TS 29.244 §6.2.2, §6.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timers {
    pub heartbeat_interval: Duration,
    pub t1: Duration,
    pub n1: u32,
    /// GTP-U path supervision (ADR 0012): the echo interval, T3 and N3.
    pub echo_interval: Duration,
    pub t3: Duration,
    pub n3: u32,
    /// Load and overload control (ADR 0012).
    pub max_sessions: u32,
    pub overload_threshold: u8,
}

impl From<&N4Config> for Timers {
    fn from(c: &N4Config) -> Self {
        Timers {
            heartbeat_interval: Duration::from_millis(c.heartbeat_interval_ms),
            t1: Duration::from_millis(c.t1_ms),
            n1: c.n1,
            echo_interval: Duration::from_millis(c.gtpu_echo_interval_ms),
            t3: Duration::from_millis(c.gtpu_t3_ms),
            n3: c.gtpu_n3,
            max_sessions: c.max_sessions,
            overload_threshold: c.overload_threshold,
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
    /// Its CP Function Features' first octet (LOAD, OVRL).
    features: u8,
    /// The sequence numbers of the load and overload information it last
    /// got.
    load_sent: u32,
    overload_sent: u32,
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
    /// A Node Report Request to the SMF.
    NodeReport(NodeId),
}

/// The sockets GTP-U path monitoring sends Echo Requests from: on the N3
/// addresses, on ports of their own so the responses reach userspace (the
/// XDP program takes only port 2152).
struct Echoes {
    v4: Option<UdpSocket>,
    v6: Option<UdpSocket>,
}

impl Echoes {
    async fn bind((v4, v6): (Ipv4Addr, Option<Ipv6Addr>)) -> Self {
        let bind = |a: IpAddr, any: IpAddr| async move {
            match UdpSocket::bind((a, 0)).await {
                Ok(s) => Some(s),
                // Not an address of this host (the Memory datapath's
                // tests): any.
                Err(_) => UdpSocket::bind((any, 0)).await.ok(),
            }
        };
        Echoes {
            v4: bind(v4.into(), Ipv4Addr::UNSPECIFIED.into()).await,
            v6: match v6 {
                Some(a) => bind(a.into(), Ipv6Addr::UNSPECIFIED.into()).await,
                None => None,
            },
        }
    }

    /// An Echo Request to `peer`, with `dscp` in its ToS or Traffic Class.
    async fn send(&self, sequence: u16, peer: IpAddr, dscp: Option<u8>) {
        let socket = match peer {
            IpAddr::V4(_) => self.v4.as_ref(),
            IpAddr::V6(_) => self.v6.as_ref(),
        };
        let Some(socket) = socket else { return };
        let tos = u32::from(dscp.unwrap_or(0)) << 2;
        let marked = match peer {
            IpAddr::V4(_) => socket2::SockRef::from(socket).set_tos_v4(tos),
            IpAddr::V6(_) => socket2::SockRef::from(socket).set_tclass_v6(tos),
        };
        if let Err(e) = marked {
            tracing::debug!(error = %e, %peer, "marking an Echo Request failed");
        }
        let echo = corus_gtpu::echo_request(sequence);
        if let Err(e) = socket.send_to(&echo, (peer, corus_upf_common::GTPU_PORT)).await {
            tracing::debug!(error = %e, %peer, "Echo Request not sent");
        }
    }

    /// The next Echo Response: its sequence number and sender.
    async fn response(&self, buf4: &mut [u8], buf6: &mut [u8]) -> (u16, IpAddr) {
        async fn one(socket: Option<&UdpSocket>, buf: &mut [u8]) -> (u16, IpAddr) {
            let Some(socket) = socket else {
                return std::future::pending().await;
            };
            loop {
                if let Ok((n, from)) = socket.recv_from(buf).await
                    && let Some(corus_gtpu::Signalling::EchoResponse { sequence }) =
                        corus_gtpu::parse_signalling(&buf[..n])
                {
                    return (sequence, from.ip());
                }
            }
        }
        tokio::select! {
            r = one(self.v4.as_ref(), buf4) => r,
            r = one(self.v6.as_ref(), buf6) => r,
        }
    }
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
        paths: Paths::default(),
        supervision: Supervision::new(timers.echo_interval, timers.t3, timers.n3),
        load: Load::new(
            timers.max_sessions,
            timers.overload_threshold,
            ies::ntp_now(),
            Instant::now(),
        ),
    };
    let echoes = Echoes::bind(n4.sessions.n3_addresses()).await;
    let mut supervision_tick = tokio::time::interval(n4.supervision.granularity());
    let mut supervised_peers_at: Option<Instant> = None;
    let (mut echo4, mut echo6) = (vec![0u8; 1500], vec![0u8; 1500]);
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
                n4.sessions.send_qos_monitoring_packets();
                n4.sessions.pmf_tick(Instant::now());
                for ((peer, cp_seid), tsc) in n4.sessions.due_tsc_reports(Instant::now()) {
                    let ies = vec![Ie::new(t::REPORT_TYPE, vec![corus_pfcp::tsn::REPORT_TYPE_TMIR]), tsc];
                    n4.send_report(peer, cp_seid, ies).await;
                }
                for ((peer, cp_seid), reports) in n4.sessions.due_session_reports(Instant::now()) {
                    let mut ies = vec![Ie::new(t::REPORT_TYPE, vec![REPORT_TYPE_SESR])];
                    ies.extend(reports);
                    n4.send_report(peer, cp_seid, ies).await;
                }
                if !n4.paths.is_empty() {
                    let now = Instant::now();
                    n4.paths.refresh(&n4.sessions.gtpu_peers());
                    for (sequence, (peer, dscp)) in n4.paths.probes(now) {
                        echoes.send(sequence, peer, dscp).await;
                    }
                    let reports = n4.paths.due(now);
                    n4.send_node_reports(reports).await;
                }
            }
            _ = supervision_tick.tick(), if n4.supervision.enabled() => {
                let now = Instant::now();
                // The peers sessions send to, looked at once a second.
                if supervised_peers_at.is_none_or(|at| now.duration_since(at) >= Duration::from_secs(1)) {
                    supervised_peers_at = Some(now);
                    let peers = n4.sessions.gtpu_peers().into_iter().map(|(a, _)| a);
                    n4.supervision.refresh(peers, now);
                }
                let (requests, changes) = n4.supervision.tick(now);
                for (sequence, peer) in requests {
                    echoes.send(sequence, peer, None).await;
                }
                n4.send_path_reports(changes).await;
            }
            (sequence, from) = echoes.response(&mut echo4, &mut echo6) => {
                if sequence >= crate::supervision::SEQUENCES {
                    let changes = n4.supervision.answered(sequence, from).into_iter().collect();
                    n4.send_path_reports(changes).await;
                } else {
                    let reports = n4.paths.answered(sequence, from, Instant::now());
                    n4.send_node_reports(reports).await;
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
    /// GTP-U path QoS monitoring for SMFs.
    paths: Paths,
    /// GTP-U path supervision (ADR 0012).
    supervision: Supervision,
    /// Load and overload control (ADR 0012).
    load: Load,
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
                let Ok(controls) = path_controls(request) else {
                    return Some(node_response(
                        m::ASSOCIATION_SETUP_RESPONSE,
                        cause::MANDATORY_IE_INCORRECT,
                        vec![ies::offending_ie(t::GTP_U_PATH_QOS_CONTROL_INFORMATION)],
                    ));
                };
                // Set up again by an SMF that restarted: its old sessions
                // are gone (§6.2.6.2.2), unless it asks for them to be kept
                // (PFCP Session Retention Information): it restored them.
                if self.peers.get(&node).is_some_and(|p| p.recovery != recovery) {
                    if request.ie(t::SESSION_RETENTION_INFORMATION).is_some() {
                        tracing::info!(%from, ?node, "the SMF restarted and asks for its sessions to be kept");
                    } else {
                        self.peer_lost(&node, "restarted");
                    }
                }
                tracing::info!(%from, ?node, "PFCP association set up");
                self.paths
                    .set(node.clone(), controls.unwrap_or_default(), Instant::now());
                let features = request
                    .ie(t::CP_FUNCTION_FEATURES)
                    .and_then(|f| f.octets())
                    .and_then(|o| o.first().copied())
                    .unwrap_or(0);
                self.peers.insert(
                    node,
                    Peer {
                        address: from,
                        recovery,
                        features,
                        load_sent: 0,
                        overload_sent: 0,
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
                            up_function_features(
                                self.sessions.allocates_ue_addresses(),
                                self.sessions.steers_traffic(),
                                self.sessions.has_bridges(),
                            ),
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
                // New GTP-U Path QoS Control Information replaces the old;
                // one of null length stops the monitoring (§7.4.4.3).
                Some(n) => match path_controls(request) {
                    Err(()) => node_response(
                        m::ASSOCIATION_UPDATE_RESPONSE,
                        cause::MANDATORY_IE_INCORRECT,
                        vec![ies::offending_ie(t::GTP_U_PATH_QOS_CONTROL_INFORMATION)],
                    ),
                    Ok(controls) => {
                        if let Some(controls) = controls {
                            self.paths.set(n, controls, Instant::now());
                        }
                        node_response(m::ASSOCIATION_UPDATE_RESPONSE, cause::REQUEST_ACCEPTED, vec![])
                    }
                },
            },
            m::ASSOCIATION_RELEASE_REQUEST => match node {
                None => missing_node(m::ASSOCIATION_RELEASE_RESPONSE),
                Some(n) if self.peers.remove(&n).is_none() => node_response(
                    m::ASSOCIATION_RELEASE_RESPONSE,
                    cause::NO_ESTABLISHED_PFCP_ASSOCIATION,
                    vec![],
                ),
                Some(n) => {
                    self.paths.remove(&n);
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
            // Sessions moved to another SMF of a set (§7.4.7, ADR 0012):
            // chosen by CP IP Address. This UPF keeps no FQ-CSIDs or Group
            // Ids, so those choose none.
            m::SESSION_SET_MODIFICATION_REQUEST => {
                const RESPONSE: u8 = m::SESSION_SET_MODIFCATION_RESPONSE;
                let Some(n) = node else {
                    return Some(missing_node(RESPONSE));
                };
                if !self.peers.contains_key(&n) {
                    return Some(node_response(RESPONSE, cause::NO_ESTABLISHED_PFCP_ASSOCIATION, vec![]));
                }
                let incorrect =
                    |ty: u16| node_response(RESPONSE, cause::MANDATORY_IE_INCORRECT, vec![ies::offending_ie(ty)]);
                let alternative = match request.ie(t::ALTERNATIVE_SMF_IP_ADDRESS).map(ies::read_addresses) {
                    None => {
                        return Some(node_response(
                            RESPONSE,
                            cause::MANDATORY_IE_MISSING,
                            vec![ies::offending_ie(t::ALTERNATIVE_SMF_IP_ADDRESS)],
                        ));
                    }
                    Some(Err(_)) => return Some(incorrect(t::ALTERNATIVE_SMF_IP_ADDRESS)),
                    Some(Ok(a)) => a,
                };
                let mut cp = Vec::new();
                for ie in request.all(t::CP_IP_ADDRESS) {
                    match ies::read_addresses(ie) {
                        Ok(a) => cp.extend(a),
                        Err(_) => return Some(incorrect(t::CP_IP_ADDRESS)),
                    }
                }
                let selected = !cp.is_empty() || request.ie(t::FQ_CSID).is_some() || request.ie(t::GROUP_ID).is_some();
                if !selected {
                    return Some(node_response(
                        RESPONSE,
                        cause::CONDITIONAL_IE_MISSING,
                        vec![ies::offending_ie(t::CP_IP_ADDRESS)],
                    ));
                }
                let moved = self.sessions.move_cp(&cp, &alternative);
                tracing::info!(%from, node = ?n, ?cp, ?alternative, moved, "PFCP sessions moved to an alternative SMF");
                node_response(RESPONSE, cause::REQUEST_ACCEPTED, vec![])
            }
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
            // Past max-sessions: refused (ADR 0012).
            m::SESSION_ESTABLISHMENT_REQUEST if self.load.full(self.sessions.count()) => {
                let cp_seid = request
                    .ie(t::F_SEID)
                    .and_then(|f| ies::FSeid::from_ie(f).ok())
                    .map_or(0, |f| f.seid);
                tracing::warn!(%from, "session establishment refused: max-sessions reached");
                let mut response = Message::new(
                    m::SESSION_ESTABLISHMENT_RESPONSE,
                    Some(cp_seid),
                    seq,
                    vec![self.node_id.to_ie(), ies::cause(cause::NO_RESOURCES_AVAILABLE)],
                );
                self.add_load(&mut response.ies, from);
                response
            }
            ty if ty >= m::SESSION_ESTABLISHMENT_REQUEST => {
                let mut response = self.sessions.handle(request, from);
                self.load.update(self.sessions.count(), Instant::now());
                if matches!(
                    ty,
                    m::SESSION_ESTABLISHMENT_REQUEST | m::SESSION_MODIFICATION_REQUEST | m::SESSION_DELETION_REQUEST
                ) {
                    self.add_load(&mut response.ies, from);
                }
                response
            }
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
            Sent::NodeReport(node) => {
                if c != Some(cause::REQUEST_ACCEPTED) {
                    tracing::warn!(%from, ?node, cause = ?c, "node report not accepted");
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
                Sent::NodeReport(node) => {
                    tracing::warn!(to = %o.to, ?node, "node report not answered; given up");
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
        self.paths.remove(node);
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
            Event::QosMonitoring {
                teid,
                qfi,
                fields,
                received,
            } => self.sessions.qos_monitoring_answer(teid, qfi, &fields, received),
            Event::Learned { session, key, ip } => self.sessions.learned(session, key, ip),
            Event::Flood { network, frame } => self.sessions.flood(network, &frame),
            Event::Pmf { teid, qfi, packet } => self.sessions.pmf_message(teid, qfi, &packet),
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

    /// GTP-U Path QoS Reports, in a PFCP Node Report Request (TS 29.244
    /// §7.4.5.1) to each SMF.
    async fn send_node_reports(&mut self, reports: Vec<(NodeId, ies::PathQosReport)>) {
        let mut by_node: HashMap<NodeId, Vec<Ie>> = HashMap::new();
        for (node, report) in reports {
            tracing::debug!(?node, ?report, "GTP-U path QoS report");
            by_node.entry(node).or_default().push(report.to_ie());
        }
        for (node, reports) in by_node {
            let Some(to) = self.peers.get(&node).map(|p| p.address) else {
                continue;
            };
            let mut ies = vec![
                self.node_id.to_ie(),
                Ie::new(t::NODE_REPORT_TYPE, vec![ies::node_report_type::GPQR]),
            ];
            ies.extend(reports);
            self.send(m::NODE_REPORT_REQUEST, None, ies, to, Sent::NodeReport(node))
                .await;
        }
    }

    /// User plane path failures and recoveries (TS 29.244 §5.12), in Node
    /// Report Requests (§7.4.5.1) to each SMF with sessions sending to the
    /// peer: UPFR with a User Plane Path Failure Report, UPRR with a User
    /// Plane Path Recovery Report.
    async fn send_path_reports(&mut self, changes: Vec<Change>) {
        let mut by_node: HashMap<(NodeId, bool), Vec<Ie>> = HashMap::new();
        for change in changes {
            let (address, failed) = match change {
                Change::Failed(a) => (a, true),
                Change::Recovered(a) => (a, false),
            };
            let nodes = self.sessions.nodes_sending_to(address);
            if failed {
                tracing::warn!(peer = %address, smfs = nodes.len(), "GTP-U path failed: no Echo Response");
            } else {
                tracing::info!(peer = %address, smfs = nodes.len(), "GTP-U path recovered");
            }
            for node in nodes {
                by_node
                    .entry((node, failed))
                    .or_default()
                    .push(ies::RemotePeer::new(address).to_ie());
            }
        }
        for ((node, failed), peers) in by_node {
            let Some(to) = self.peers.get(&node).map(|p| p.address) else {
                continue;
            };
            let (report_type, report) = if failed {
                (ies::node_report_type::UPFR, t::USER_PLANE_PATH_FAILURE_REPORT)
            } else {
                (ies::node_report_type::UPRR, t::USER_PLANE_PATH_RECOVERY_REPORT)
            };
            let ies = vec![
                self.node_id.to_ie(),
                Ie::new(t::NODE_REPORT_TYPE, vec![report_type]),
                Ie::grouped(report, peers),
            ];
            self.send(m::NODE_REPORT_REQUEST, None, ies, to, Sent::NodeReport(node))
                .await;
        }
    }

    /// The load and overload information (TS 29.244 §6.2.8, §6.2.9) for a
    /// message to the SMF at `to`, if it supports them (LOAD, OVRL) and
    /// has not had the newest yet.
    fn add_load(&mut self, ies: &mut Vec<Ie>, to: SocketAddr) {
        let Some(peer) = self.peers.values_mut().find(|p| p.address == to) else {
            return;
        };
        let (load, overload) = (self.load.load(), self.load.overload());
        if peer.features & ies::cp_function_features::LOAD != 0 && load.sequence != peer.load_sent {
            peer.load_sent = load.sequence;
            ies.push(load.to_ie());
        }
        if peer.features & ies::cp_function_features::OVRL != 0 && overload.sequence != peer.overload_sent {
            peer.overload_sent = overload.sequence;
            ies.push(overload.to_ie());
        }
    }

    /// PFCP Session Report Request (TS 29.244 §7.5.8) to the SMF at `peer`.
    async fn send_report(&mut self, peer: SocketAddr, cp_seid: u64, mut ies: Vec<Ie>) {
        self.add_load(&mut ies, peer);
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
