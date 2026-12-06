//! PFCP sessions (TS 29.244 §5.2) and the forwarding rules they make.
//!
//! The UPF supports what an IPv4 PDU session with one QoS flow needs:
//! - a PDR from Access with an F-TEID (the UPF may choose it, CHOOSE/CHID)
//!   and a FAR that forwards: an uplink rule keyed by the TEID;
//! - a PDR from Core with the UE's IPv4 address and a FAR that forwards with
//!   a GTP-U/UDP/IPv4 outer header (or drops/buffers until it has one): a
//!   downlink rule keyed by the address;
//! - a QER whose QFI goes into the downlink PDU session container;
//! - for the QoS flows of PCC rules: PDRs with SDF filters (TS 29.244
//!   §5.2.1A.2A) and a QER of their own with the flow's QFI and MBR.
//!   Downlink packets that match a filter get the flow's QFI (see
//!   `corus_upf_common::FlowKey` for how the datapath matches: the most
//!   specific filter wins, not the PDR precedence), and each flow is held
//!   to its MBR in both directions, uplink by the QFI the gNB marks. A GBR
//!   is accepted but not guaranteed: XDP has no scheduler;
//! - during a handover, a PDR from Access with an F-TEID and a FAR that
//!   forwards to Access with an outer header: indirect data forwarding,
//!   relayed in userspace. A FAR update with SNDEM sends an End Marker
//!   down the tunnel the downlink leaves (TS 29.244 §5.2.2.2.1A).
//!
//! Rules are created, updated (PDRs, FARs, QERs, URRs) and removed by
//! Session Modification; a modification that fails changes nothing. QER
//! gates that are closed drop. URRs report when removed, when queried,
//! periodically, on a volume quota, and at the session's end. TEIDs the
//! UPF chooses are never 0 and are freed with their PDRs.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use corus_pfcp::ies::{self, FSeid, FTeid, NodeId, OuterHeaderCreation, UeIpAddress, apply_action, cause, interface};
use corus_pfcp::types::{ie as t, message as m};
use corus_pfcp::{Ie, Message};
use corus_types::flow::FlowDescription;
use corus_upf_common::{
    ACTION_BUFFER, ACTION_DROP, ACTION_FORWARD, ACTION_RELAY, Bucket, DownlinkRule, FlowKey, FlowPolicerKey, Policer,
    UplinkRule, Usage, be_key, be_port,
};

use crate::datapath::Datapath;

#[derive(Debug, Clone)]
struct Pdr {
    source_interface: u8,
    teid: Option<u32>,
    /// Whether the UPF chose `teid` (CHOOSE), so frees it with the PDR.
    chosen: bool,
    ue_ipv4: Option<Ipv4Addr>,
    far_id: Option<u32>,
    precedence: u32,
    /// Its SDF filters' flow descriptions; none for the session's own PDRs.
    sdf: Vec<FlowDescription>,
    qer_ids: Vec<u32>,
    urr_ids: Vec<u32>,
}

/// A PDI's match fields.
struct Pdi {
    source_interface: u8,
    teid: Option<u32>,
    chosen: bool,
    ue_ipv4: Option<Ipv4Addr>,
    sdf: Vec<FlowDescription>,
}

/// A QER: its QFI, MBR (uplink, downlink, kbit/s) and gates.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Qer {
    qfi: Option<u8>,
    mbr: Option<(u64, u64)>,
    /// Gate Status (TS 29.244 §8.2.7): closed gates drop.
    ul_closed: bool,
    dl_closed: bool,
}

fn parse_qer(ie: &Ie) -> Result<(u32, Qer), Reject> {
    let id = ies::read_uint(ie.child(t::QER_ID).ok_or(Reject::missing(t::QER_ID))?)? as u32;
    ie.child(t::GATE_STATUS).ok_or(Reject::missing(t::GATE_STATUS))?;
    let mut qer = Qer::default();
    update_qer(&mut qer, ie)?;
    Ok((id, qer))
}

/// Apply a Create or Update QER's QFI and MBR.
fn update_qer(qer: &mut Qer, ie: &Ie) -> Result<(), Reject> {
    if let Some(q) = ie.child(t::QFI).and_then(|q| q.octets()).and_then(|o| o.first()) {
        qer.qfi = Some(q & 0x3f);
    }
    if let Some(mbr) = ie.child(t::MBR) {
        qer.mbr = Some(ies::read_mbr(mbr)?);
    }
    if let Some(gate) = ie.child(t::GATE_STATUS) {
        let o = *gate
            .octets()
            .and_then(|o| o.first())
            .ok_or(Reject::new(cause::MANDATORY_IE_INCORRECT))?;
        // UL gate in bits 4-3, DL gate in bits 2-1: 0 open, 1 closed.
        qer.ul_closed = (o >> 2) & 0x03 == 1;
        qer.dl_closed = o & 0x03 == 1;
    }
    Ok(())
}

#[derive(Debug, Clone)]
struct Far {
    action: u16,
    /// The destination interface of its forwarding parameters.
    destination: Option<u8>,
    outer_header: Option<OuterHeaderCreation>,
}

/// PFCPSMReq-Flags (TS 29.244 §8.2.59): send End Marker packets (in
/// Update Forwarding Parameters); query all URRs (in the message).
const SNDEM: u8 = 0x02;
const QAURR: u8 = 0x04;

/// What applying a Session Modification leaves to do.
struct Modified {
    /// PDRs with F-TEIDs the UPF chose, created and updated.
    chosen: Vec<(u16, u32)>,
    updated: Vec<(u16, u32)>,
    /// Tunnels the downlink left, for End Markers.
    end_markers: Vec<OuterHeaderCreation>,
    /// The final Usage Reports of removed URRs.
    removed_reports: Vec<Ie>,
}

/// The rule IDs of type `ty` (QER or URR IDs) in a Create or Update PDR.
fn ids(ie: &Ie, ty: u16) -> Result<Vec<u32>, Reject> {
    Ok(ie
        .all(ty)
        .map(|q| ies::read_uint(q).map(|v| v as u32))
        .collect::<Result<Vec<_>, _>>()?)
}

/// The TEIDs the UPF chose for the session's PDRs.
fn chosen_teids(session: &Session) -> HashSet<u32> {
    session
        .pdrs
        .values()
        .filter(|p| p.chosen)
        .filter_map(|p| p.teid)
        .collect()
}

/// The rule ID (a FAR, QER or URR ID, of type `ty`) in an Update or Remove
/// IE.
fn rule_id(ie: &Ie, ty: u16) -> Result<u32, Reject> {
    Ok(ies::read_uint(ie.child(ty).ok_or(Reject::missing(ty))?)? as u32)
}

#[derive(Debug)]
struct Session {
    /// The SMF's node, whose association the session belongs to.
    node: NodeId,
    /// The SMF's SEID, for the header of responses.
    cp_seid: u64,
    /// Where reports go: the CP F-SEID's address.
    peer: SocketAddr,
    pdrs: BTreeMap<u16, Pdr>,
    fars: BTreeMap<u32, Far>,
    qers: BTreeMap<u32, Qer>,
    /// The session's QER (its own PDRs'): the default QFI and the AMBR.
    session_qer: Option<u32>,
    qfi: u8,
    /// QoS flow rules installed, to remove when they change.
    flow_keys: Vec<FlowKey>,
    flow_policers: Vec<FlowPolicerKey>,
    /// Rules installed, to remove when they change.
    uplink: Vec<u32>,
    downlink: Vec<u32>,
    relays: Vec<u32>,
    /// The downlink rule while it forwards to the gNB.
    forwarding: Option<DownlinkRule>,
    /// Downlink packets held while the UE is in CM-IDLE (a buffering FAR),
    /// oldest first, at most [`MAX_HELD`].
    held: VecDeque<Vec<u8>>,
    /// Whether the next held packet is reported to the SMF (the FAR asks to
    /// notify the CP function, NOCP); once reported, not again until the
    /// SMF asks anew.
    report_armed: bool,
    /// Usage Reporting Rules, by URR ID.
    urrs: BTreeMap<u32, Urr>,
    /// The UE whose traffic the datapath counts for the URRs.
    usage_key: Option<u32>,
    /// Downlink traffic sent from userspace (held packets), which the
    /// datapath's counts do not include.
    sent_held: Usage,
    /// The QER's MBR (uplink, downlink) in kbit/s: the session's AMBR.
    mbr: Option<(u64, u64)>,
    /// The UE whose traffic the datapath limits to the MBR.
    policed: Option<u32>,
}

/// A Usage Reporting Rule (TS 29.244 §5.2.2): volume measurement of the
/// whole session, reported every `period` and when the session ends.
#[derive(Debug, Clone)]
struct Urr {
    /// Its Reporting Triggers and Measurement Period (seconds), as the SMF
    /// gave them; `period` is that period if PERIO is among the triggers.
    triggers: u32,
    measurement_period: Option<u64>,
    period: Option<std::time::Duration>,
    next_due: Option<std::time::Instant>,
    /// The next UR-SEQN.
    seqn: u32,
    /// The counts at the last report, and when the current measurement
    /// began (NTP seconds).
    reported: Usage,
    since: u32,
    /// A volume quota, from when `quota_base` was
    /// counted; once used up, the session's traffic is dropped and the SMF
    /// gets a report (VOLQU) until it gives a new quota.
    quota: Option<ies::Volume>,
    quota_base: Usage,
    /// A volume threshold: a report (VOLTH) when the traffic since the last
    /// report reaches it.
    threshold: Option<ies::Volume>,
    exhausted: bool,
    /// Exhausted since the last report.
    quota_hit: bool,
}

/// Downlink packets held per session; beyond, the oldest are dropped.
const MAX_HELD: usize = 64;

/// Where to send a downlink data report: the SMF, its SEID for the
/// session, and the downlink PDR.
pub type Report = (SocketAddr, u64, u16);

/// A PFCP request that cannot be applied: the cause for the response.
#[derive(Debug)]
struct Reject {
    cause: u8,
    /// The IE missing or wrong, for the Offending IE (TS 29.244 §8.2.22).
    offending: Option<u16>,
    /// The rule that could not be created or modified, for the Failed
    /// Rule ID (§8.2.80): its type and ID.
    failed_rule: Option<(u8, u32)>,
}

/// Rule ID types of the Failed Rule ID (TS 29.244 §8.2.80).
const RULE_PDR: u8 = 0;
const RULE_FAR: u8 = 1;
const RULE_QER: u8 = 2;
const RULE_URR: u8 = 3;

impl Reject {
    fn new(cause: u8) -> Self {
        Reject {
            cause,
            offending: None,
            failed_rule: None,
        }
    }

    /// A mandatory IE of type `ty` is missing.
    fn missing(ty: u16) -> Self {
        Reject {
            offending: Some(ty),
            ..Reject::new(cause::MANDATORY_IE_MISSING)
        }
    }

    /// Rule `id` of type `kind` cannot be created or modified.
    fn failed(kind: u8, id: u32) -> Self {
        Reject::new(cause::RULE_CREATION_MODIFICATION_FAILURE).rule(kind, id)
    }

    /// Name the rule, if this is a rule failure that names none yet.
    fn rule(mut self, kind: u8, id: u32) -> Self {
        if self.cause == cause::RULE_CREATION_MODIFICATION_FAILURE && self.failed_rule.is_none() {
            self.failed_rule = Some((kind, id));
        }
        self
    }

    /// The Cause IE, and the Offending IE and Failed Rule ID if there are
    /// any.
    fn ies(&self) -> Vec<Ie> {
        let mut out = vec![ies::cause(self.cause)];
        out.extend(self.offending.map(ies::offending_ie));
        if let Some((kind, id)) = self.failed_rule {
            // A PDR ID has two octets; FAR, QER and URR IDs four.
            let mut v = vec![kind & 0x1f];
            if kind == RULE_PDR {
                v.extend_from_slice(&(id as u16).to_be_bytes());
            } else {
                v.extend_from_slice(&id.to_be_bytes());
            }
            out.push(Ie::new(t::FAILED_RULE_ID, v));
        }
        out
    }
}

impl From<corus_pfcp::Error> for Reject {
    fn from(_: corus_pfcp::Error) -> Self {
        Reject::new(cause::MANDATORY_IE_INCORRECT)
    }
}

/// All sessions, and the datapath their rules go to.
#[derive(Debug)]
pub struct Sessions {
    node_id: NodeId,
    n3: Ipv4Addr,
    datapath: Arc<dyn Datapath>,
    sessions: Mutex<HashMap<u64, Session>>,
    next_seid: AtomicU64,
    next_teid: AtomicU32,
    /// TEIDs the UPF chose and still has PDRs for.
    teids: Mutex<HashSet<u32>>,
}

impl Sessions {
    pub fn new(node_id: NodeId, n3: Ipv4Addr, datapath: Arc<dyn Datapath>) -> Self {
        Sessions {
            node_id,
            n3,
            datapath,
            sessions: Mutex::default(),
            next_seid: AtomicU64::new(1),
            next_teid: AtomicU32::new(1),
            teids: Mutex::default(),
        }
    }

    pub fn datapath(&self) -> &Arc<dyn Datapath> {
        &self.datapath
    }

    pub fn count(&self) -> usize {
        self.sessions.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    /// Handle a session-related request from `from`; returns the response.
    pub fn handle(&self, request: &Message, from: SocketAddr) -> Message {
        let seq = request.header.sequence_number;
        let seid = request.header.seid.unwrap_or(0);
        let respond = |ty: u8, result: Result<(u64, Vec<Ie>), (u64, Reject)>| match result {
            Ok((cp_seid, extra)) => {
                let mut ies = vec![ies::cause(cause::REQUEST_ACCEPTED)];
                ies.extend(extra);
                Message::new(ty, Some(cp_seid), seq, ies)
            }
            // The SMF's SEID if the session is known, else 0 (TS 29.244
            // §7.2.2.4.2).
            Err((cp_seid, reject)) => {
                tracing::warn!(seid, cause = reject.cause, offending = ?reject.offending, "PFCP session request rejected");
                Message::new(ty, Some(cp_seid), seq, reject.ies())
            }
        };
        match request.message_type() {
            m::SESSION_ESTABLISHMENT_REQUEST => self.establish(request, from),
            m::SESSION_MODIFICATION_REQUEST => respond(m::SESSION_MODIFICATION_RESPONSE, self.modify(seid, request)),
            m::SESSION_DELETION_REQUEST => respond(m::SESSION_DELETION_RESPONSE, self.delete(seid).map_err(|r| (0, r))),
            other => {
                tracing::debug!(message_type = other, "session message not handled");
                Message::new(
                    other.wrapping_add(1),
                    Some(0),
                    seq,
                    vec![ies::cause(cause::SERVICE_NOT_SUPPORTED)],
                )
            }
        }
    }

    /// PFCP Session Establishment (TS 29.244 §7.5.2).
    fn establish(&self, request: &Message, from: SocketAddr) -> Message {
        let seq = request.header.sequence_number;
        let cp = match request.ie(t::F_SEID).map(FSeid::from_ie) {
            Some(Ok(f)) => f,
            _ => {
                return Message::new(
                    m::SESSION_ESTABLISHMENT_RESPONSE,
                    Some(0),
                    seq,
                    vec![
                        self.node_id.to_ie(),
                        ies::cause(cause::MANDATORY_IE_MISSING),
                        ies::offending_ie(t::F_SEID),
                    ],
                );
            }
        };
        let Some(node) = request.ie(t::NODE_ID).and_then(|n| NodeId::from_ie(n).ok()) else {
            return Message::new(
                m::SESSION_ESTABLISHMENT_RESPONSE,
                Some(cp.seid),
                seq,
                vec![
                    self.node_id.to_ie(),
                    ies::cause(cause::MANDATORY_IE_MISSING),
                    ies::offending_ie(t::NODE_ID),
                ],
            );
        };
        let mut session = Session {
            node,
            cp_seid: cp.seid,
            // Reports go to the CP F-SEID's address (TS 29.244 §7.5.8), at
            // the port the SMF uses (PFCP's, for a real one).
            peer: SocketAddr::new(cp.ipv4.map_or(from.ip(), std::net::IpAddr::V4), from.port()),
            pdrs: BTreeMap::new(),
            fars: BTreeMap::new(),
            qers: BTreeMap::new(),
            session_qer: None,
            qfi: 0,
            flow_keys: Vec::new(),
            flow_policers: Vec::new(),
            uplink: Vec::new(),
            downlink: Vec::new(),
            relays: Vec::new(),
            forwarding: None,
            held: VecDeque::new(),
            report_armed: false,
            urrs: BTreeMap::new(),
            usage_key: None,
            sent_held: Usage::default(),
            mbr: None,
            policed: None,
        };
        let mut chosen: Vec<(u16, u32)> = Vec::new();
        let mut choose_ids: HashMap<u8, u32> = HashMap::new();
        let result = (|| -> Result<(), Reject> {
            for ie in request.all(t::CREATE_PDR) {
                let (id, pdr) = self.parse_pdr(ie, &mut choose_ids)?;
                if pdr.chosen {
                    chosen.push((id, pdr.teid.expect("chosen")));
                }
                session.pdrs.insert(id, pdr);
            }
            for ie in request.all(t::CREATE_FAR) {
                let (id, far) = parse_far(ie)?;
                session.fars.insert(id, far);
            }
            for ie in request.all(t::CREATE_URR) {
                let (id, urr) = parse_urr(ie)?;
                session.urrs.insert(id, urr);
            }
            for ie in request.all(t::CREATE_QER) {
                let (id, qer) = parse_qer(ie)?;
                session.qers.insert(id, qer);
            }
            derive_qos(&mut session);
            Ok(())
        })();
        if let Err(reject) = result {
            tracing::warn!(cause = reject.cause, offending = ?reject.offending, "PFCP session establishment rejected");
            self.release_teids(chosen.iter().map(|(_, teid)| *teid));
            let mut ies = vec![self.node_id.to_ie()];
            ies.extend(reject.ies());
            return Message::new(m::SESSION_ESTABLISHMENT_RESPONSE, Some(cp.seid), seq, ies);
        }
        let local_seid = self.next_seid.fetch_add(1, Ordering::Relaxed);
        self.classify(&mut session);
        self.install(&mut session);
        self.track_usage(&mut session);
        self.police(&mut session);
        tracing::info!(
            local_seid,
            cp_seid = cp.seid,
            pdrs = session.pdrs.len(),
            "PFCP session established"
        );
        self.sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(local_seid, session);

        let mut ies = vec![
            self.node_id.to_ie(),
            ies::cause(cause::REQUEST_ACCEPTED),
            FSeid {
                seid: local_seid,
                ipv4: match self.node_id {
                    NodeId::Ipv4(a) => Some(a),
                    _ => None,
                },
                ipv6: None,
            }
            .to_ie(),
        ];
        ies.extend(self.pdr_teids(t::CREATED_PDR, chosen));
        Message::new(m::SESSION_ESTABLISHMENT_RESPONSE, Some(cp.seid), seq, ies)
    }

    /// Created PDR or Updated PDR IEs (`ty`) for the F-TEIDs the UPF chose.
    fn pdr_teids(&self, ty: u16, chosen: Vec<(u16, u32)>) -> Vec<Ie> {
        chosen
            .into_iter()
            .map(|(id, teid)| {
                Ie::grouped(
                    ty,
                    vec![
                        ies::pdr_id(id),
                        FTeid::Assigned {
                            teid,
                            ipv4: Some(self.n3),
                            ipv6: None,
                        }
                        .to_ie(),
                    ],
                )
            })
            .collect()
    }

    /// PFCP Session Modification (TS 29.244 §7.5.4). Returns the SMF's
    /// SEID and the response's IEs (Created PDRs, Usage Reports); a
    /// rejected request changes nothing, and its rejection carries the SMF's
    /// SEID if the session is known.
    fn modify(&self, seid: u64, request: &Message) -> Result<(u64, Vec<Ie>), (u64, Reject)> {
        let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        let session = sessions
            .get_mut(&seid)
            .ok_or((0, Reject::new(cause::SESSION_CONTEXT_NOT_FOUND)))?;
        let cp_seid = session.cp_seid;
        let backup = (
            session.pdrs.clone(),
            session.fars.clone(),
            session.qers.clone(),
            session.urrs.clone(),
            session.report_armed,
            session.cp_seid,
            session.peer,
        );
        let teids_before = chosen_teids(session);
        let mut allocated = Vec::new();
        let applied = match self.apply_modification(session, request, &mut allocated) {
            Ok(a) => a,
            Err(reject) => {
                (
                    session.pdrs,
                    session.fars,
                    session.qers,
                    session.urrs,
                    session.report_armed,
                    session.cp_seid,
                    session.peer,
                ) = backup;
                self.release_teids(allocated);
                return Err((cp_seid, reject));
            }
        };
        let teids_after = chosen_teids(session);
        self.release_teids(teids_before.difference(&teids_after).copied());
        let cp_seid = session.cp_seid;
        let mbr = session.mbr;
        derive_qos(session);
        self.classify(session);
        self.install(session);
        if session.mbr != mbr {
            self.police(session);
        }
        self.track_usage(session);
        for old in applied.end_markers {
            match self.datapath.send_end_marker(old.teid, old.ipv4) {
                Ok(()) => tracing::info!(gnb = %old.ipv4, teid = old.teid, "end marker sent"),
                Err(e) => tracing::warn!(error = %e, "sending an end marker failed"),
            }
        }
        self.release_held(session);
        let mut ies = self.pdr_teids(t::CREATED_PDR, applied.chosen);
        ies.extend(self.pdr_teids(t::UPDATED_PDR, applied.updated));
        ies.extend(applied.removed_reports);
        // Usage reports asked for now (Query URR, or QAURR for all).
        let all = request
            .ie(t::PFCPSMREQ_FLAGS)
            .and_then(|f| f.octets())
            .and_then(|o| o.first())
            .is_some_and(|f| f & QAURR != 0);
        let queried: Vec<u32> = request
            .all(t::QUERY_URR)
            .filter_map(|q| q.child(t::URR_ID))
            .filter_map(|u| ies::read_uint(u).ok())
            .map(|u| u as u32)
            .collect();
        if all || !queried.is_empty() {
            ies.extend(
                self.usage_reports(session, t::USAGE_REPORT, ies::report_trigger::IMMER, |id, _| {
                    all || queried.contains(&id)
                }),
            );
        }
        tracing::info!(local_seid = seid, "PFCP session modified");
        Ok((cp_seid, ies))
    }

    /// Apply a Session Modification's rule changes to `session`; on an
    /// error the caller restores the rules.
    /// TEIDs it chooses go in `allocated`, to free if it fails.
    fn apply_modification(
        &self,
        session: &mut Session,
        request: &Message,
        allocated: &mut Vec<u32>,
    ) -> Result<Modified, Reject> {
        // A new CP F-SEID: the SMF moved the session (TS 29.244 §7.5.4.1).
        if let Some(f) = request.ie(t::F_SEID) {
            let f = FSeid::from_ie(f)?;
            session.cp_seid = f.seid;
            if let Some(a) = f.ipv4.filter(|a| std::net::IpAddr::V4(*a) != session.peer.ip()) {
                session.peer = SocketAddr::new(std::net::IpAddr::V4(a), session.peer.port());
            }
        }
        let mut choose_ids = HashMap::new();
        let mut chosen = Vec::new();
        for ie in request.all(t::CREATE_PDR) {
            let (id, pdr) = self.parse_pdr(ie, &mut choose_ids)?;
            if pdr.chosen {
                let teid = pdr.teid.expect("chosen");
                chosen.push((id, teid));
                allocated.push(teid);
            }
            session.pdrs.insert(id, pdr);
        }
        let mut updated = Vec::new();
        for ie in request.all(t::UPDATE_PDR) {
            let id = ies::read_uint(ie.child(t::PDR_ID).ok_or(Reject::missing(t::PDR_ID))?)? as u16;
            let pdi = ie.child(t::PDI).map(|p| self.parse_pdi(p, &mut choose_ids)).transpose();
            // A TEID chosen before the error is known still needs freeing.
            if let Ok(Some(p)) = &pdi
                && p.chosen
            {
                allocated.extend(p.teid);
            }
            let pdi = pdi.map_err(|r| r.rule(RULE_PDR, u32::from(id)))?;
            let pdr = session
                .pdrs
                .get_mut(&id)
                .ok_or(Reject::failed(RULE_PDR, u32::from(id)))?;
            if let Some(p) = pdi {
                if p.chosen {
                    updated.push((id, p.teid.expect("chosen")));
                }
                pdr.source_interface = p.source_interface;
                pdr.teid = p.teid;
                pdr.chosen = p.chosen;
                pdr.ue_ipv4 = p.ue_ipv4;
                pdr.sdf = p.sdf;
            }
            if let Some(far) = ie.child(t::FAR_ID) {
                pdr.far_id = Some(ies::read_uint(far)? as u32);
            }
            if let Some(p) = ie.child(t::PRECEDENCE) {
                pdr.precedence = ies::read_uint(p)? as u32;
            }
            let qers = ids(ie, t::QER_ID)?;
            if !qers.is_empty() {
                pdr.qer_ids = qers;
            }
            let urrs = ids(ie, t::URR_ID)?;
            if !urrs.is_empty() {
                pdr.urr_ids = urrs;
            }
        }
        // Tunnels the downlink leaves with SNDEM: an End Marker goes down
        // each once the new rules are in.
        let mut end_markers = Vec::new();
        for ie in request.all(t::CREATE_FAR) {
            let (id, far) = parse_far(ie)?;
            session.fars.insert(id, far);
        }
        for ie in request.all(t::UPDATE_FAR) {
            let id = rule_id(ie, t::FAR_ID)?;
            let far = session.fars.get_mut(&id).ok_or(Reject::failed(RULE_FAR, id))?;
            if let Some(action) = ie.child(t::APPLY_ACTION) {
                far.action = ies::read_apply_action(action)?;
            }
            if let Some(parameters) = ie.child(t::UPDATE_FORWARDING_PARAMETERS) {
                if let Some(d) = parameters
                    .child(t::DESTINATION_INTERFACE)
                    .and_then(|d| d.octets())
                    .and_then(|o| o.first())
                {
                    far.destination = Some(d & 0x0f);
                }
                if let Some(ohc) = parameters.child(t::OUTER_HEADER_CREATION) {
                    let new = OuterHeaderCreation::from_ie(ohc)?;
                    let sndem = parameters
                        .child(t::PFCPSMREQ_FLAGS)
                        .and_then(|f| f.octets())
                        .and_then(|o| o.first())
                        .is_some_and(|f| f & SNDEM != 0);
                    if let Some(old) = far.outer_header.filter(|old| sndem && *old != new) {
                        end_markers.push(old);
                    }
                    far.outer_header = Some(new);
                }
            }
        }
        // QERs: a new Session-AMBR (TS 23.502 §4.3.3.2), QoS flows added
        // and removed.
        for ie in request.all(t::CREATE_QER) {
            let (id, qer) = parse_qer(ie)?;
            session.qers.insert(id, qer);
        }
        for ie in request.all(t::UPDATE_QER) {
            let id = rule_id(ie, t::QER_ID)?;
            let qer = session.qers.get_mut(&id).ok_or(Reject::failed(RULE_QER, id))?;
            update_qer(qer, ie)?;
        }
        for ie in request.all(t::REMOVE_QER) {
            session.qers.remove(&rule_id(ie, t::QER_ID)?);
        }
        // URRs: created, updated (a new quota when the CHF granted more, a
        // new period or triggers), and removed with a final report each
        // (TS 29.244 §5.2.2.3.1).
        // A URR measures from its creation.
        let counted = self.counted(session);
        for ie in request.all(t::CREATE_URR) {
            let (id, mut urr) = parse_urr(ie)?;
            urr.reported = counted;
            urr.quota_base = counted;
            session.urrs.insert(id, urr);
        }
        for ie in request.all(t::UPDATE_URR) {
            let id = rule_id(ie, t::URR_ID)?;
            let urr = session.urrs.get_mut(&id).ok_or(Reject::failed(RULE_URR, id))?;
            update_urr(urr, ie, counted)?;
        }
        let removed: Vec<u32> = request
            .all(t::REMOVE_URR)
            .map(|ie| rule_id(ie, t::URR_ID))
            .collect::<Result<_, _>>()?;
        let removed_reports = if removed.is_empty() {
            Vec::new()
        } else {
            self.usage_reports(session, t::USAGE_REPORT, ies::report_trigger::TERMR, |id, _| {
                removed.contains(&id)
            })
        };
        for id in &removed {
            session.urrs.remove(id);
        }
        for ie in request.all(t::REMOVE_PDR) {
            let id = ies::read_uint(ie.child(t::PDR_ID).ok_or(Reject::missing(t::PDR_ID))?)? as u16;
            session.pdrs.remove(&id);
        }
        for ie in request.all(t::REMOVE_FAR) {
            session.fars.remove(&rule_id(ie, t::FAR_ID)?);
        }
        // A FAR that asks to notify the CP function arms a downlink data
        // report for the next held packet.
        if request
            .all(t::CREATE_FAR)
            .chain(request.all(t::UPDATE_FAR))
            .filter_map(|f| f.child(t::APPLY_ACTION))
            .filter_map(|a| ies::read_apply_action(a).ok())
            .any(|a| a & apply_action::NOCP != 0)
        {
            session.report_armed = true;
        }
        Ok(Modified {
            chosen,
            updated,
            end_markers,
            removed_reports,
        })
    }

    /// PFCP Session Deletion (TS 29.244 §7.5.6), with the final usage
    /// report of each URR (§5.2.2.3.1).
    fn delete(&self, seid: u64) -> Result<(u64, Vec<Ie>), Reject> {
        let mut session = self
            .sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&seid)
            .ok_or(Reject::new(cause::SESSION_CONTEXT_NOT_FOUND))?;
        let reports = self.usage_reports(&mut session, t::USAGE_REPORT_79, ies::report_trigger::TERMR, |_, _| {
            true
        });
        self.tear_down(&mut session);
        tracing::info!(local_seid = seid, "PFCP session deleted");
        Ok((session.cp_seid, reports))
    }

    /// Remove a session's rules from the datapath.
    fn tear_down(&self, session: &mut Session) {
        self.release_teids(chosen_teids(session));
        if let Some(ue) = session.usage_key.take() {
            self.datapath.untrack_usage(ue);
        }
        if let Some(ue) = session.policed.take() {
            let _ = self.datapath.set_policer(ue, None);
        }
        session.pdrs.clear();
        self.classify(session);
        self.install(session);
    }

    /// Delete the sessions of the SMF `node` without telling it: its
    /// association was released, or it restarted or cannot be reached
    /// (TS 29.244 §6.2.6, §6.2.8). Returns how many.
    pub fn delete_node(&self, node: &NodeId) -> usize {
        self.delete_where(|s| s.node == *node)
    }

    /// Delete the session with the SMF's SEID `cp_seid`, of the SMF at
    /// `peer`, which no longer has it (a Session Report Response with
    /// Session context not found).
    pub fn delete_cp(&self, peer: SocketAddr, cp_seid: u64) -> usize {
        self.delete_where(|s| s.peer == peer && s.cp_seid == cp_seid)
    }

    fn delete_where(&self, matches: impl Fn(&Session) -> bool) -> usize {
        let gone: Vec<Session> = {
            let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            let seids: Vec<u64> = sessions.iter().filter(|(_, s)| matches(s)).map(|(k, _)| *k).collect();
            seids.iter().filter_map(|k| sessions.remove(k)).collect()
        };
        let count = gone.len();
        for mut session in gone {
            self.tear_down(&mut session);
        }
        count
    }

    /// Limit the session's traffic to its QER's MBR (the session AMBR), by
    /// its UE's address.
    fn police(&self, session: &mut Session) {
        let Some((uplink_kbps, downlink_kbps)) = session.mbr else {
            // No MBR any more: no limit.
            if let Some(ue) = session.policed.take() {
                let _ = self.datapath.set_policer(ue, None);
            }
            return;
        };
        let ue = session
            .pdrs
            .values()
            .find(|p| p.source_interface == interface::CORE)
            .and_then(|p| p.ue_ipv4);
        let Some(ue) = ue else { return };
        let key = be_key(ue.octets());
        let policer = Policer {
            uplink: Bucket::for_rate(uplink_kbps.saturating_mul(1000)),
            downlink: Bucket::for_rate(downlink_kbps.saturating_mul(1000)),
        };
        match self.datapath.set_policer(key, Some(policer)) {
            Ok(()) => session.policed = Some(key),
            Err(e) => tracing::warn!(error = %e, "limiting the session's rate failed"),
        }
    }

    /// Start counting the session's traffic if it has URRs: by its UE's
    /// address, from its downlink PDR.
    fn track_usage(&self, session: &mut Session) {
        if session.urrs.is_empty() || session.usage_key.is_some() {
            return;
        }
        let ue = session
            .pdrs
            .values()
            .find(|p| p.source_interface == interface::CORE)
            .and_then(|p| p.ue_ipv4);
        if let Some(ue) = ue {
            let key = be_key(ue.octets());
            match self.datapath.track_usage(key) {
                Ok(()) => session.usage_key = Some(key),
                Err(e) => tracing::warn!(error = %e, "counting the session's traffic failed"),
            }
        }
    }

    /// Usage Report IEs (of `ie_type`, by message) for the session's URRs
    /// that `due` selects: the traffic since each one's last report.
    fn usage_reports(
        &self,
        session: &mut Session,
        ie_type: u16,
        trigger: u32,
        mut due: impl FnMut(u32, &Urr) -> bool,
    ) -> Vec<Ie> {
        let Some(counted) = session.usage_key.and_then(|k| self.datapath.usage(k)) else {
            return Vec::new();
        };
        let now = counted.plus(&session.sent_held);
        let end = ies::ntp_now();
        let mut out = Vec::new();
        for (id, urr) in session.urrs.iter_mut().filter(|(id, u)| due(**id, u)) {
            let delta = now.since(&urr.reported);
            out.push(Ie::grouped(
                ie_type,
                vec![
                    ies::urr_id(*id),
                    ies::ur_seqn(urr.seqn),
                    ies::usage_report_trigger(trigger),
                    ies::start_time(urr.since),
                    ies::end_time(end),
                    ies::VolumeMeasurement {
                        uplink_octets: delta.uplink_octets,
                        downlink_octets: delta.downlink_octets,
                        uplink_packets: delta.uplink_packets,
                        downlink_packets: delta.downlink_packets,
                    }
                    .to_ie(),
                ],
            ));
            urr.seqn = urr.seqn.wrapping_add(1);
            urr.reported = now;
            urr.since = end;
        }
        out
    }

    /// The traffic counted for the session so far, held packets sent from
    /// userspace included.
    fn counted(&self, session: &Session) -> Usage {
        session
            .usage_key
            .and_then(|k| self.datapath.usage(k))
            .unwrap_or_default()
            .plus(&session.sent_held)
    }

    /// Usage reports that are due by `now`, periodic and for volume quotas
    /// used up: where to send each session's, and its Usage Report IEs. A
    /// session with a quota used up stops forwarding.
    pub fn due_usage_reports(&self, now: std::time::Instant) -> Vec<((SocketAddr, u64), Vec<Ie>)> {
        let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = Vec::new();
        for session in sessions.values_mut() {
            let counted = self.counted(session);
            let mut hit = false;
            let mut thresholds = Vec::new();
            for (id, urr) in session.urrs.iter_mut() {
                let used = counted.since(&urr.quota_base);
                if let Some(quota) = urr.quota
                    && !urr.exhausted
                    && quota.reached(used.uplink_octets, used.downlink_octets)
                {
                    urr.exhausted = true;
                    urr.quota_hit = true;
                    hit = true;
                }
                let since = counted.since(&urr.reported);
                if urr.triggers & ies::report_trigger::VOLTH != 0
                    && urr
                        .threshold
                        .is_some_and(|v| v.reached(since.uplink_octets, since.downlink_octets))
                {
                    thresholds.push(*id);
                }
            }
            // Reported if the SMF asked for it (VOLQU); the traffic stops
            // either way.
            let mut reports = self.usage_reports(session, t::USAGE_REPORT_80, ies::report_trigger::VOLQU, |_, u| {
                u.quota_hit && u.triggers & ies::report_trigger::VOLQU != 0
            });
            reports.extend(
                self.usage_reports(session, t::USAGE_REPORT_80, ies::report_trigger::VOLTH, |id, _| {
                    thresholds.contains(&id)
                }),
            );
            if hit {
                for urr in session.urrs.values_mut() {
                    urr.quota_hit = false;
                }
                tracing::info!(cp_seid = session.cp_seid, "volume quota used up; traffic dropped");
                self.install(session);
            }
            reports.extend(
                self.usage_reports(session, t::USAGE_REPORT_80, ies::report_trigger::PERIO, |_, u| {
                    u.next_due.is_some_and(|d| d <= now)
                }),
            );
            for urr in session.urrs.values_mut() {
                if let (Some(period), Some(due)) = (urr.period, urr.next_due)
                    && due <= now
                {
                    urr.next_due = Some(now + period);
                }
            }
            if !reports.is_empty() {
                out.push(((session.peer, session.cp_seid), reports));
            }
        }
        out
    }

    /// A TEID for a CHOOSE F-TEID: not 0 (TS 29.281 §5.1: for signalling)
    /// and not one in use.
    fn allocate_teid(&self) -> u32 {
        let mut teids = self.teids.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            let teid = self.next_teid.fetch_add(1, Ordering::Relaxed);
            if teid != 0 && teids.insert(teid) {
                return teid;
            }
        }
    }

    /// Free TEIDs the UPF chose.
    fn release_teids(&self, gone: impl IntoIterator<Item = u32>) {
        let mut teids = self.teids.lock().unwrap_or_else(|e| e.into_inner());
        for teid in gone {
            teids.remove(&teid);
        }
    }

    fn parse_pdi(&self, pdi: &Ie, choose_ids: &mut HashMap<u8, u32>) -> Result<Pdi, Reject> {
        let source_interface = pdi
            .child(t::SOURCE_INTERFACE)
            .and_then(|s| s.octets())
            .and_then(|o| o.first())
            .map(|i| i & 0x0f)
            .ok_or(Reject::missing(t::SOURCE_INTERFACE))?;
        let mut chosen = false;
        let teid = match pdi.child(t::F_TEID).map(FTeid::from_ie).transpose()? {
            Some(FTeid::Assigned { teid, .. }) => Some(teid),
            Some(FTeid::Choose { choose_id, .. }) => {
                chosen = true;
                Some(match choose_id {
                    Some(c) => *choose_ids.entry(c).or_insert_with(|| self.allocate_teid()),
                    None => self.allocate_teid(),
                })
            }
            None => None,
        };
        let ue_ipv4 = pdi
            .child(t::UE_IP_ADDRESS)
            .map(UeIpAddress::from_ie)
            .transpose()?
            .map(|u| u.ipv4);
        let mut sdf = Vec::new();
        for f in pdi.all(t::SDF_FILTER) {
            let Some(text) = ies::read_sdf_filter(f)? else {
                continue;
            };
            let flow: FlowDescription = text.parse().map_err(|e| {
                tracing::warn!(flow = %text, error = %e, "SDF filter not understood");
                Reject::new(cause::RULE_CREATION_MODIFICATION_FAILURE)
            })?;
            flow.datapath_supported().map_err(|e| {
                tracing::warn!(flow = %text, error = %e, "SDF filter not supported");
                Reject::new(cause::RULE_CREATION_MODIFICATION_FAILURE)
            })?;
            sdf.push(flow);
        }
        Ok(Pdi {
            source_interface,
            teid,
            chosen,
            ue_ipv4,
            sdf,
        })
    }

    fn parse_pdr(&self, ie: &Ie, choose_ids: &mut HashMap<u8, u32>) -> Result<(u16, Pdr), Reject> {
        let id = ies::read_uint(ie.child(t::PDR_ID).ok_or(Reject::missing(t::PDR_ID))?)? as u16;
        let pdi = self
            .parse_pdi(ie.child(t::PDI).ok_or(Reject::missing(t::PDI))?, choose_ids)
            .map_err(|r| r.rule(RULE_PDR, u32::from(id)))?;
        let far_id = ie.child(t::FAR_ID).map(ies::read_uint).transpose()?.map(|v| v as u32);
        let precedence = ie
            .child(t::PRECEDENCE)
            .map(ies::read_uint)
            .transpose()?
            .map_or(u32::MAX, |p| p as u32);
        Ok((
            id,
            Pdr {
                source_interface: pdi.source_interface,
                teid: pdi.teid,
                chosen: pdi.chosen,
                ue_ipv4: pdi.ue_ipv4,
                far_id,
                precedence,
                sdf: pdi.sdf,
                qer_ids: ids(ie, t::QER_ID)?,
                urr_ids: ids(ie, t::URR_ID)?,
            },
        ))
    }

    /// A downlink packet the datapath buffered for the rule with key
    /// `ue_ipv4`: held for the session (TS 29.244 §5.2.4.1), or sent on if
    /// the session forwards again by now. Returns where to report it, for
    /// the first packet after the SMF asked to be notified.
    pub fn buffered(&self, ue_ipv4: u32, packet: Vec<u8>) -> Option<Report> {
        let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        let s = sessions.values_mut().find(|s| s.downlink.contains(&ue_ipv4))?;
        if let Some(rule) = s.forwarding {
            send_held(&*self.datapath, s, &rule, &packet);
            return None;
        }
        if s.held.len() >= MAX_HELD {
            s.held.pop_front();
        }
        s.held.push_back(packet);
        if !s.report_armed {
            return None;
        }
        s.report_armed = false;
        let pdr = s
            .pdrs
            .iter()
            .find(|(_, p)| {
                p.source_interface == interface::CORE && p.ue_ipv4.map(|a| be_key(a.octets())) == Some(ue_ipv4)
            })
            .map(|(id, _)| *id)?;
        Some((s.peer, s.cp_seid, pdr))
    }

    /// The sessions with a FAR that sends to tunnel `teid` at `gnb`: where
    /// to report an Error Indication from that gNB (the SMF, and its SEID).
    pub fn sending_to(&self, teid: u32, gnb: Ipv4Addr) -> Vec<(SocketAddr, u64)> {
        let sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        sessions
            .values()
            .filter(|s| {
                s.fars
                    .values()
                    .filter_map(|f| f.outer_header)
                    .any(|o| o.teid == teid && o.ipv4 == gnb)
            })
            .map(|s| (s.peer, s.cp_seid))
            .collect()
    }

    /// Send the held packets down the session's tunnel, now that it
    /// forwards again.
    fn release_held(&self, session: &mut Session) {
        let Some(rule) = session.forwarding else { return };
        let held: Vec<Vec<u8>> = session.held.drain(..).collect();
        let count = held.len();
        for packet in held {
            send_held(&*self.datapath, session, &rule, &packet);
        }
        if count > 0 {
            tracing::info!(cp_seid = session.cp_seid, packets = count, "held downlink packets sent");
        }
    }

    /// Make the datapath match the session's rules.
    fn install(&self, session: &mut Session) {
        let mut uplink = Vec::new();
        let mut downlink = Vec::new();
        let mut relays = Vec::new();
        let mut forwarding = None;
        let flows = u8::from(!session.flow_keys.is_empty());
        // A volume quota used up: nothing is forwarded until a new one.
        let blocked = session.urrs.values().any(|u| u.exhausted);
        // The PDRs with SDF filters refine the session's own: the flows.
        for pdr in session.pdrs.values().filter(|p| p.sdf.is_empty()) {
            let far = pdr.far_id.and_then(|id| session.fars.get(&id));
            // A closed gate of one of its QERs, in the PDR's direction.
            let qers = || pdr.qer_ids.iter().filter_map(|id| session.qers.get(id));
            let closed = if pdr.source_interface == interface::CORE {
                qers().any(|q| q.dl_closed)
            } else {
                qers().any(|q| q.ul_closed)
            };
            let forward = !blocked && !closed && far.is_some_and(|f| f.action & apply_action::FORW != 0);
            // Buffering (a UE in CM-IDLE): the datapath hands downlink
            // packets to userspace, which holds them.
            let buffer = !forward && !closed && far.is_some_and(|f| f.action & apply_action::BUFF != 0);
            let relay = far
                .filter(|f| forward && f.destination == Some(interface::ACCESS))
                .and_then(|f| f.outer_header);
            match (pdr.source_interface, pdr.teid, pdr.ue_ipv4) {
                // Indirect data forwarding: from one gNB's tunnel to another.
                (interface::ACCESS, Some(teid), _) if relay.is_some() => {
                    let key = be_key(teid.to_be_bytes());
                    let outer = relay.expect("checked");
                    let rule = UplinkRule {
                        ue_ipv4: 0,
                        action: ACTION_RELAY,
                        _pad: [0; 3],
                    };
                    let target = DownlinkRule {
                        action: ACTION_FORWARD,
                        qfi: session.qfi,
                        flows: 0,
                        _pad: 0,
                        teid: be_key(outer.teid.to_be_bytes()),
                        gnb_ipv4: be_key(outer.ipv4.octets()),
                        n3_ipv4: be_key(self.n3.octets()),
                        ifindex: 0,
                        dmac: [0; 6],
                        smac: [0; 6],
                    };
                    if let Err(e) = self
                        .datapath
                        .set_uplink(key, rule)
                        .and_then(|()| self.datapath.set_relay(key, Some(target)))
                    {
                        tracing::warn!(error = %e, "installing a relay failed");
                    }
                    uplink.push(key);
                    relays.push(key);
                }
                (interface::ACCESS, Some(teid), ue) => {
                    let key = be_key(teid.to_be_bytes());
                    let rule = UplinkRule {
                        ue_ipv4: ue.map_or(0, |a| be_key(a.octets())),
                        action: if forward { ACTION_FORWARD } else { ACTION_DROP },
                        _pad: [0; 3],
                    };
                    if let Err(e) = self.datapath.set_uplink(key, rule) {
                        tracing::warn!(error = %e, "installing an uplink rule failed");
                    }
                    uplink.push(key);
                }
                (interface::CORE, _, Some(ue)) => {
                    let key = be_key(ue.octets());
                    let outer = far.and_then(|f| f.outer_header);
                    let rule = DownlinkRule {
                        action: if forward && outer.is_some() {
                            ACTION_FORWARD
                        } else if buffer {
                            ACTION_BUFFER
                        } else {
                            ACTION_DROP
                        },
                        qfi: session.qfi,
                        flows,
                        _pad: 0,
                        teid: outer.map_or(0, |o| be_key(o.teid.to_be_bytes())),
                        gnb_ipv4: outer.map_or(0, |o| be_key(o.ipv4.octets())),
                        n3_ipv4: be_key(self.n3.octets()),
                        // The datapath fills in the next hop.
                        ifindex: 0,
                        dmac: [0; 6],
                        smac: [0; 6],
                    };
                    if rule.action == ACTION_FORWARD {
                        forwarding = Some(rule);
                    }
                    if let Err(e) = self.datapath.set_downlink(key, rule) {
                        tracing::warn!(error = %e, "installing a downlink rule failed");
                    }
                    downlink.push(key);
                }
                _ => {}
            }
        }
        for gone in session.uplink.iter().filter(|k| !uplink.contains(k)) {
            let _ = self.datapath.remove_uplink(*gone);
        }
        for gone in session.relays.iter().filter(|k| !relays.contains(k)) {
            let _ = self.datapath.set_relay(*gone, None);
        }
        session.relays = relays;
        for gone in session.downlink.iter().filter(|k| !downlink.contains(k)) {
            let _ = self.datapath.remove_downlink(*gone);
        }
        session.uplink = uplink;
        session.downlink = downlink;
        session.forwarding = forwarding;
    }
}

/// The session's QER (the first of its own downlink or uplink PDRs'), and
/// from it the default QFI and the Session-AMBR.
fn derive_qos(session: &mut Session) {
    session.session_qer = session
        .pdrs
        .values()
        .filter(|p| p.sdf.is_empty())
        .find_map(|p| p.qer_ids.first().copied());
    let qer = session.session_qer.and_then(|id| session.qers.get(&id));
    session.qfi = qer.and_then(|q| q.qfi).unwrap_or(0);
    session.mbr = qer.and_then(|q| q.mbr);
}

impl Sessions {
    /// Install the session's QoS flows: the downlink flow keys of its PDRs
    /// with SDF filters, each to the QFI of the PDR's own QER (the lowest
    /// precedence value wins a key two PDRs share), and a policer for each
    /// flow QER with an MBR.
    fn classify(&self, session: &mut Session) {
        let ue = session
            .pdrs
            .values()
            .find(|p| p.source_interface == interface::CORE && p.sdf.is_empty())
            .and_then(|p| p.ue_ipv4);
        let mut keys: HashMap<FlowKey, (u32, u8)> = HashMap::new();
        let mut policers: HashMap<FlowPolicerKey, Policer> = HashMap::new();
        if let Some(ue) = ue {
            let ue = be_key(ue.octets());
            for pdr in session.pdrs.values().filter(|p| !p.sdf.is_empty()) {
                let flow_qer = pdr
                    .qer_ids
                    .iter()
                    .filter(|id| Some(**id) != session.session_qer)
                    .find_map(|id| session.qers.get(id));
                let Some((qfi, qer)) = flow_qer.and_then(|q| Some((q.qfi?, q))) else {
                    continue;
                };
                if pdr.source_interface == interface::CORE {
                    for f in &pdr.sdf {
                        let key = FlowKey {
                            ue,
                            remote: f.remote.map_or(0, |(a, _)| be_key(a.octets())),
                            port: f.remote_ports.map_or(0, |(p, _)| be_port(p)),
                            proto: f.protocol.unwrap_or(0),
                            _pad: 0,
                        };
                        let e = keys.entry(key).or_insert((pdr.precedence, qfi));
                        if pdr.precedence < e.0 {
                            *e = (pdr.precedence, qfi);
                        }
                    }
                }
                // The flow's MBR, and its gates: a closed one lets nothing
                // through.
                if qer.mbr.is_some() || qer.ul_closed || qer.dl_closed {
                    let bucket = |closed: bool, kbps: Option<u64>| match (closed, kbps) {
                        (true, _) => Bucket::closed(),
                        (false, Some(k)) => Bucket::for_rate(k.saturating_mul(1000)),
                        (false, None) => Bucket::for_rate(0),
                    };
                    policers.insert(
                        FlowPolicerKey { ue, qfi, _pad: [0; 3] },
                        Policer {
                            uplink: bucket(qer.ul_closed, qer.mbr.map(|m| m.0)),
                            downlink: bucket(qer.dl_closed, qer.mbr.map(|m| m.1)),
                        },
                    );
                }
            }
        }
        for gone in session.flow_keys.iter().filter(|k| !keys.contains_key(k)) {
            let _ = self.datapath.set_flow(*gone, None);
        }
        for (key, (_, qfi)) in &keys {
            if let Err(e) = self.datapath.set_flow(*key, Some(*qfi)) {
                tracing::warn!(error = %e, "installing a QoS flow failed");
            }
        }
        for gone in session.flow_policers.iter().filter(|k| !policers.contains_key(k)) {
            let _ = self.datapath.set_flow_policer(*gone, None);
        }
        for (key, policer) in &policers {
            if let Err(e) = self.datapath.set_flow_policer(*key, Some(*policer)) {
                tracing::warn!(error = %e, "limiting a QoS flow failed");
            }
        }
        let changed = session.flow_keys.len() != keys.len() || session.flow_keys.iter().any(|k| !keys.contains_key(k));
        if changed {
            tracing::info!(filters = keys.len(), policed = policers.len(), "QoS flows installed");
        }
        session.flow_keys = keys.into_keys().collect();
        session.flow_policers = policers.into_keys().collect();
    }
}

/// Send a held packet down the session's tunnel, counting it for usage.
fn send_held(datapath: &dyn Datapath, session: &mut Session, rule: &DownlinkRule, packet: &[u8]) {
    match datapath.send_downlink(rule, packet) {
        Ok(()) => {
            session.sent_held.downlink_octets += packet.len() as u64;
            session.sent_held.downlink_packets += 1;
        }
        Err(e) => tracing::warn!(error = %e, "sending a held packet failed"),
    }
}

/// Create URR: volume measurement, reported periodically if the triggers
/// ask for it. Other measurement methods are not supported.
fn parse_urr(ie: &Ie) -> Result<(u32, Urr), Reject> {
    let id = ies::read_uint(ie.child(t::URR_ID).ok_or(Reject::missing(t::URR_ID))?)? as u32;
    let method = ie
        .child(t::MEASUREMENT_METHOD)
        .and_then(|m| m.octets())
        .and_then(|o| o.first().copied())
        .ok_or(Reject::missing(t::MEASUREMENT_METHOD))?;
    if method & ies::MEASUREMENT_METHOD_VOLUM == 0 {
        return Err(Reject::failed(RULE_URR, id));
    }
    let mut urr = Urr {
        triggers: 0,
        measurement_period: None,
        period: None,
        next_due: None,
        seqn: 0,
        reported: Usage::default(),
        since: ies::ntp_now(),
        quota: None,
        quota_base: Usage::default(),
        threshold: None,
        exhausted: false,
        quota_hit: false,
    };
    update_urr(&mut urr, ie, Usage::default())?;
    Ok((id, urr))
}

/// Apply a Create or Update URR's triggers, period, volume threshold and
/// volume quota; a new quota counts from `counted` (the traffic so far).
fn update_urr(urr: &mut Urr, ie: &Ie, counted: Usage) -> Result<(), Reject> {
    if let Some(threshold) = ie.child(t::VOLUME_THRESHOLD) {
        urr.threshold = Some(ies::Volume::from_ie(threshold)?);
    }
    if let Some(triggers) = ie.child(t::REPORTING_TRIGGERS) {
        urr.triggers = ies::read_triggers(triggers)?;
    }
    if let Some(period) = ie.child(t::MEASUREMENT_PERIOD) {
        urr.measurement_period = Some(ies::read_uint(period)?);
    }
    let period = match urr.measurement_period {
        Some(seconds) if urr.triggers & ies::report_trigger::PERIO != 0 && seconds > 0 => {
            Some(std::time::Duration::from_secs(seconds))
        }
        _ => None,
    };
    if period != urr.period {
        urr.period = period;
        urr.next_due = period.map(|p| std::time::Instant::now() + p);
    }
    if let Some(quota) = ie.child(t::VOLUME_QUOTA) {
        urr.quota = Some(ies::Volume::from_ie(quota)?);
        urr.quota_base = counted;
        urr.exhausted = false;
        urr.quota_hit = false;
    }
    Ok(())
}

fn parse_far(ie: &Ie) -> Result<(u32, Far), Reject> {
    let id = ies::read_uint(ie.child(t::FAR_ID).ok_or(Reject::missing(t::FAR_ID))?)? as u32;
    let action = ies::read_apply_action(ie.child(t::APPLY_ACTION).ok_or(Reject::missing(t::APPLY_ACTION))?)?;
    let parameters = ie.child(t::FORWARDING_PARAMETERS);
    let destination = parameters
        .and_then(|p| p.child(t::DESTINATION_INTERFACE))
        .and_then(|d| d.octets())
        .and_then(|o| o.first())
        .map(|d| d & 0x0f);
    let outer_header = parameters
        .and_then(|p| p.child(t::OUTER_HEADER_CREATION))
        .map(OuterHeaderCreation::from_ie)
        .transpose()?;
    Ok((
        id,
        Far {
            action,
            destination,
            outer_header,
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn teids_skip_zero_and_those_in_use() {
        let sessions = Sessions::new(
            NodeId::Ipv4(Ipv4Addr::LOCALHOST),
            Ipv4Addr::LOCALHOST,
            Arc::new(crate::datapath::Memory::default()),
        );
        sessions.next_teid.store(u32::MAX, Ordering::Relaxed);
        assert_eq!(sessions.allocate_teid(), u32::MAX);
        assert_eq!(sessions.allocate_teid(), 1, "0 is for signalling");
        sessions.next_teid.store(1, Ordering::Relaxed);
        assert_eq!(sessions.allocate_teid(), 2, "1 is in use");
        sessions.release_teids([1]);
        sessions.next_teid.store(1, Ordering::Relaxed);
        assert_eq!(sessions.allocate_teid(), 1, "freed");
    }
}
