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

use std::collections::{BTreeMap, HashMap, VecDeque};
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
    ue_ipv4: Option<Ipv4Addr>,
    far_id: Option<u32>,
    precedence: u32,
    /// Its SDF filters' flow descriptions; none for the session's own PDRs.
    sdf: Vec<FlowDescription>,
    qer_ids: Vec<u32>,
}

/// A QER: its QFI and MBR (uplink, downlink, kbit/s).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Qer {
    qfi: Option<u8>,
    mbr: Option<(u64, u64)>,
}

fn parse_qer(ie: &Ie) -> Result<(u32, Qer), Reject> {
    let id = ies::read_uint(ie.child(t::QER_ID).ok_or(Reject(cause::MANDATORY_IE_MISSING))?)? as u32;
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
    Ok(())
}

#[derive(Debug, Clone)]
struct Far {
    action: u16,
    /// The destination interface of its forwarding parameters.
    destination: Option<u8>,
    outer_header: Option<OuterHeaderCreation>,
}

/// PFCPSMReq-Flags (TS 29.244 §8.2.59): send End Marker packets.
const SNDEM: u8 = 0x02;

#[derive(Debug)]
struct Session {
    /// The SMF's node, whose association the session belongs to.
    node: NodeId,
    /// The SMF's SEID, for the header of responses.
    cp_seid: u64,
    /// Where the SMF sent the establishment from: reports go there.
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
#[derive(Debug)]
struct Urr {
    period: Option<std::time::Duration>,
    next_due: Option<std::time::Instant>,
    /// The next UR-SEQN.
    seqn: u32,
    /// The counts at the last report, and when the current measurement
    /// began (NTP seconds).
    reported: Usage,
    since: u32,
    /// A volume quota (octets, both directions) from when `quota_base` was
    /// counted; once used up, the session's traffic is dropped and the SMF
    /// gets a report (VOLQU) until it gives a new quota.
    quota: Option<u64>,
    quota_base: u64,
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
struct Reject(u8);

impl From<corus_pfcp::Error> for Reject {
    fn from(_: corus_pfcp::Error) -> Self {
        Reject(cause::MANDATORY_IE_INCORRECT)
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
        match request.message_type() {
            m::SESSION_ESTABLISHMENT_REQUEST => self.establish(request, from),
            m::SESSION_MODIFICATION_REQUEST => match self.modify(seid, request) {
                Ok((cp_seid, created)) => {
                    let mut ies = vec![ies::cause(cause::REQUEST_ACCEPTED)];
                    ies.extend(created);
                    Message::new(m::SESSION_MODIFICATION_RESPONSE, Some(cp_seid), seq, ies)
                }
                Err(reject) => self.reply(m::SESSION_MODIFICATION_RESPONSE, seid, seq, Err(reject)),
            },
            m::SESSION_DELETION_REQUEST => match self.delete(seid) {
                Ok((cp_seid, reports)) => {
                    let mut ies = vec![ies::cause(cause::REQUEST_ACCEPTED)];
                    ies.extend(reports);
                    Message::new(m::SESSION_DELETION_RESPONSE, Some(cp_seid), seq, ies)
                }
                Err(reject) => self.reply(m::SESSION_DELETION_RESPONSE, seid, seq, Err(reject)),
            },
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

    fn reply(&self, message_type: u8, seid: u64, seq: u32, result: Result<u64, Reject>) -> Message {
        match result {
            Ok(cp_seid) => Message::new(
                message_type,
                Some(cp_seid),
                seq,
                vec![ies::cause(cause::REQUEST_ACCEPTED)],
            ),
            Err(Reject(c)) => {
                tracing::warn!(seid, cause = c, "PFCP session request rejected");
                Message::new(message_type, Some(0), seq, vec![ies::cause(c)])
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
            peer: from,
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
                let (id, pdr, choose) = self.parse_pdr(ie, &mut choose_ids)?;
                if choose {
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
        if let Err(Reject(c)) = result {
            tracing::warn!(cause = c, "PFCP session establishment rejected");
            return Message::new(
                m::SESSION_ESTABLISHMENT_RESPONSE,
                Some(cp.seid),
                seq,
                vec![self.node_id.to_ie(), ies::cause(c)],
            );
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
        ies.extend(self.created_pdrs(chosen));
        Message::new(m::SESSION_ESTABLISHMENT_RESPONSE, Some(cp.seid), seq, ies)
    }

    /// Created PDR IEs for the F-TEIDs the UPF chose.
    fn created_pdrs(&self, chosen: Vec<(u16, u32)>) -> Vec<Ie> {
        chosen
            .into_iter()
            .map(|(id, teid)| {
                Ie::grouped(
                    t::CREATED_PDR,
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

    /// PFCP Session Modification (TS 29.244 §7.5.4): FARs and the QER's MBR
    /// updated, PDRs and FARs created or removed. Returns the SMF's SEID and Created PDR IEs.
    fn modify(&self, seid: u64, request: &Message) -> Result<(u64, Vec<Ie>), Reject> {
        let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        let session = sessions
            .get_mut(&seid)
            .ok_or(Reject(cause::SESSION_CONTEXT_NOT_FOUND))?;
        let mut choose_ids = HashMap::new();
        let mut chosen = Vec::new();
        for ie in request.all(t::CREATE_PDR) {
            let (id, pdr, choose) = self.parse_pdr(ie, &mut choose_ids)?;
            if choose {
                chosen.push((id, pdr.teid.expect("chosen")));
            }
            session.pdrs.insert(id, pdr);
        }
        // Tunnels the downlink leaves with SNDEM: an End Marker goes down
        // each once the new rules are in.
        let mut end_markers = Vec::new();
        for ie in request.all(t::CREATE_FAR) {
            let (id, far) = parse_far(ie)?;
            session.fars.insert(id, far);
        }
        for ie in request.all(t::UPDATE_FAR) {
            let id = ie
                .child(t::FAR_ID)
                .map(ies::read_uint)
                .transpose()?
                .ok_or(Reject(cause::MANDATORY_IE_MISSING))? as u32;
            let far = session
                .fars
                .get_mut(&id)
                .ok_or(Reject(cause::RULE_CREATION_MODIFICATION_FAILURE))?;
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
            let id = ie
                .child(t::QER_ID)
                .map(ies::read_uint)
                .transpose()?
                .ok_or(Reject(cause::MANDATORY_IE_MISSING))? as u32;
            let qer = session
                .qers
                .get_mut(&id)
                .ok_or(Reject(cause::RULE_CREATION_MODIFICATION_FAILURE))?;
            update_qer(qer, ie)?;
        }
        for ie in request.all(t::REMOVE_QER) {
            if let Some(id) = ie.child(t::QER_ID).map(ies::read_uint).transpose()? {
                session.qers.remove(&(id as u32));
            }
        }
        // A new volume quota for a URR (the CHF granted more).
        let counted = total(&self.counted(session));
        for ie in request.all(t::UPDATE_URR) {
            let id = ie
                .child(t::URR_ID)
                .map(ies::read_uint)
                .transpose()?
                .ok_or(Reject(cause::MANDATORY_IE_MISSING))? as u32;
            let urr = session
                .urrs
                .get_mut(&id)
                .ok_or(Reject(cause::RULE_CREATION_MODIFICATION_FAILURE))?;
            if let Some(quota) = ie
                .child(t::VOLUME_QUOTA)
                .map(ies::read_volume_quota)
                .transpose()?
                .flatten()
            {
                urr.quota = Some(quota);
                urr.quota_base = counted;
                urr.exhausted = false;
                urr.quota_hit = false;
            }
        }
        for ie in request.all(t::REMOVE_PDR) {
            if let Some(id) = ie.child(t::PDR_ID).map(ies::read_uint).transpose()? {
                session.pdrs.remove(&(id as u16));
            }
        }
        for ie in request.all(t::REMOVE_FAR) {
            if let Some(id) = ie.child(t::FAR_ID).map(ies::read_uint).transpose()? {
                session.fars.remove(&(id as u32));
            }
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
        let cp_seid = session.cp_seid;
        let mbr = session.mbr;
        derive_qos(session);
        self.classify(session);
        self.install(session);
        if session.mbr != mbr {
            self.police(session);
        }
        for old in end_markers {
            match self.datapath.send_end_marker(old.teid, old.ipv4) {
                Ok(()) => tracing::info!(gnb = %old.ipv4, teid = old.teid, "end marker sent"),
                Err(e) => tracing::warn!(error = %e, "sending an end marker failed"),
            }
        }
        self.release_held(session);
        tracing::info!(local_seid = seid, "PFCP session modified");
        Ok((cp_seid, self.created_pdrs(chosen)))
    }

    /// PFCP Session Deletion (TS 29.244 §7.5.6).
    /// PFCP Session Deletion (TS 29.244 §7.5.6), with the final usage
    /// report of each URR (§5.2.2.3.1).
    fn delete(&self, seid: u64) -> Result<(u64, Vec<Ie>), Reject> {
        let mut session = self
            .sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&seid)
            .ok_or(Reject(cause::SESSION_CONTEXT_NOT_FOUND))?;
        let reports = self.usage_reports(&mut session, t::USAGE_REPORT_79, ies::report_trigger::TERMR, |_| true);
        self.tear_down(&mut session);
        tracing::info!(local_seid = seid, "PFCP session deleted");
        Ok((session.cp_seid, reports))
    }

    /// Remove a session's rules from the datapath.
    fn tear_down(&self, session: &mut Session) {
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
        mut due: impl FnMut(&Urr) -> bool,
    ) -> Vec<Ie> {
        let Some(counted) = session.usage_key.and_then(|k| self.datapath.usage(k)) else {
            return Vec::new();
        };
        let now = counted.plus(&session.sent_held);
        let end = ies::ntp_now();
        let mut out = Vec::new();
        for (id, urr) in session.urrs.iter_mut().filter(|(_, u)| due(u)) {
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
            let counted = total(&self.counted(session));
            let mut hit = false;
            for urr in session.urrs.values_mut() {
                if let Some(quota) = urr.quota
                    && !urr.exhausted
                    && counted.saturating_sub(urr.quota_base) >= quota
                {
                    urr.exhausted = true;
                    urr.quota_hit = true;
                    hit = true;
                }
            }
            let mut reports =
                self.usage_reports(session, t::USAGE_REPORT_80, ies::report_trigger::VOLQU, |u| u.quota_hit);
            if hit {
                for urr in session.urrs.values_mut() {
                    urr.quota_hit = false;
                }
                tracing::info!(cp_seid = session.cp_seid, "volume quota used up; traffic dropped");
                self.install(session);
            }
            reports.extend(
                self.usage_reports(session, t::USAGE_REPORT_80, ies::report_trigger::PERIO, |u| {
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

    fn parse_pdr(&self, ie: &Ie, choose_ids: &mut HashMap<u8, u32>) -> Result<(u16, Pdr, bool), Reject> {
        let missing = Reject(cause::MANDATORY_IE_MISSING);
        let id = ies::read_uint(ie.child(t::PDR_ID).ok_or(Reject(cause::MANDATORY_IE_MISSING))?)? as u16;
        let pdi = ie.child(t::PDI).ok_or(missing)?;
        let source_interface = pdi
            .child(t::SOURCE_INTERFACE)
            .and_then(|s| s.octets())
            .and_then(|o| o.first())
            .map(|i| i & 0x0f)
            .ok_or(Reject(cause::MANDATORY_IE_MISSING))?;
        let mut choose = false;
        let teid = match pdi.child(t::F_TEID).map(FTeid::from_ie).transpose()? {
            Some(FTeid::Assigned { teid, .. }) => Some(teid),
            Some(FTeid::Choose { choose_id, .. }) => {
                choose = true;
                let allocate = || self.next_teid.fetch_add(1, Ordering::Relaxed);
                Some(match choose_id {
                    Some(c) => *choose_ids.entry(c).or_insert_with(allocate),
                    None => allocate(),
                })
            }
            None => None,
        };
        let ue_ipv4 = pdi
            .child(t::UE_IP_ADDRESS)
            .map(UeIpAddress::from_ie)
            .transpose()?
            .map(|u| u.ipv4);
        let far_id = ie.child(t::FAR_ID).map(ies::read_uint).transpose()?.map(|v| v as u32);
        let precedence = ie
            .child(t::PRECEDENCE)
            .map(ies::read_uint)
            .transpose()?
            .map_or(u32::MAX, |p| p as u32);
        let mut sdf = Vec::new();
        for f in pdi.all(t::SDF_FILTER) {
            let Some(text) = ies::read_sdf_filter(f)? else {
                continue;
            };
            let flow: FlowDescription = text.parse().map_err(|e| {
                tracing::warn!(flow = %text, error = %e, "SDF filter not understood");
                Reject(cause::RULE_CREATION_MODIFICATION_FAILURE)
            })?;
            flow.datapath_supported().map_err(|e| {
                tracing::warn!(flow = %text, error = %e, "SDF filter not supported");
                Reject(cause::RULE_CREATION_MODIFICATION_FAILURE)
            })?;
            sdf.push(flow);
        }
        let qer_ids = ie
            .all(t::QER_ID)
            .map(|q| ies::read_uint(q).map(|v| v as u32))
            .collect::<Result<Vec<_>, _>>()?;
        Ok((
            id,
            Pdr {
                source_interface,
                teid,
                ue_ipv4,
                far_id,
                precedence,
                sdf,
                qer_ids,
            },
            choose,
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
            let forward = !blocked && far.is_some_and(|f| f.action & apply_action::FORW != 0);
            // Buffering (a UE in CM-IDLE): the datapath hands downlink
            // packets to userspace, which holds them.
            let buffer = !forward && far.is_some_and(|f| f.action & apply_action::BUFF != 0);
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
                if let Some((ul, dl)) = qer.mbr {
                    policers.insert(
                        FlowPolicerKey { ue, qfi, _pad: [0; 3] },
                        Policer {
                            uplink: Bucket::for_rate(ul.saturating_mul(1000)),
                            downlink: Bucket::for_rate(dl.saturating_mul(1000)),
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

/// Octets in both directions.
fn total(u: &Usage) -> u64 {
    u.uplink_octets + u.downlink_octets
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
    let id = ies::read_uint(ie.child(t::URR_ID).ok_or(Reject(cause::MANDATORY_IE_MISSING))?)? as u32;
    let method = ie
        .child(t::MEASUREMENT_METHOD)
        .and_then(|m| m.octets())
        .and_then(|o| o.first().copied())
        .ok_or(Reject(cause::MANDATORY_IE_MISSING))?;
    if method & ies::MEASUREMENT_METHOD_VOLUM == 0 {
        return Err(Reject(cause::RULE_CREATION_MODIFICATION_FAILURE));
    }
    let triggers = ie
        .child(t::REPORTING_TRIGGERS)
        .map(ies::read_triggers)
        .transpose()?
        .unwrap_or(0);
    let quota = ie
        .child(t::VOLUME_QUOTA)
        .map(ies::read_volume_quota)
        .transpose()?
        .flatten();
    let period = match ie.child(t::MEASUREMENT_PERIOD).map(ies::read_uint).transpose()? {
        Some(seconds) if triggers & ies::report_trigger::PERIO != 0 && seconds > 0 => {
            Some(std::time::Duration::from_secs(seconds))
        }
        _ => None,
    };
    Ok((
        id,
        Urr {
            period,
            next_due: period.map(|p| std::time::Instant::now() + p),
            seqn: 0,
            reported: Usage::default(),
            since: ies::ntp_now(),
            quota,
            quota_base: 0,
            exhausted: false,
            quota_hit: false,
        },
    ))
}

fn parse_far(ie: &Ie) -> Result<(u32, Far), Reject> {
    let id = ies::read_uint(ie.child(t::FAR_ID).ok_or(Reject(cause::MANDATORY_IE_MISSING))?)? as u32;
    let action = ies::read_apply_action(ie.child(t::APPLY_ACTION).ok_or(Reject(cause::MANDATORY_IE_MISSING))?)?;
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
