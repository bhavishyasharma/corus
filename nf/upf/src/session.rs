//! PFCP sessions (TS 29.244 §5.2) and the forwarding rules they make.
//!
//! The UPF supports what an IPv4 PDU session with one QoS flow needs:
//! - a PDR from Access with an F-TEID (the UPF may choose it, CHOOSE/CHID)
//!   and a FAR that forwards: an uplink rule keyed by the TEID;
//! - a PDR from Core with the UE's IPv4 address and a FAR that forwards with
//!   a GTP-U/UDP/IPv4 outer header (or drops/buffers until it has one): a
//!   downlink rule keyed by the address;
//! - a QER whose QFI goes into the downlink PDU session container.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use corus_pfcp::ies::{self, FSeid, FTeid, NodeId, OuterHeaderCreation, UeIpAddress, apply_action, cause, interface};
use corus_pfcp::types::{ie as t, message as m};
use corus_pfcp::{Ie, Message};
use corus_upf_common::{ACTION_BUFFER, ACTION_DROP, ACTION_FORWARD, DownlinkRule, UplinkRule, be_key};

use crate::datapath::Datapath;

#[derive(Debug, Clone)]
struct Pdr {
    source_interface: u8,
    teid: Option<u32>,
    ue_ipv4: Option<Ipv4Addr>,
    far_id: Option<u32>,
}

#[derive(Debug, Clone)]
struct Far {
    action: u16,
    outer_header: Option<OuterHeaderCreation>,
}

#[derive(Debug)]
struct Session {
    /// The SMF's SEID, for the header of responses.
    cp_seid: u64,
    /// Where the SMF sent the establishment from: reports go there.
    peer: SocketAddr,
    pdrs: BTreeMap<u16, Pdr>,
    fars: BTreeMap<u32, Far>,
    qfi: u8,
    /// Rules installed, to remove when they change.
    uplink: Vec<u32>,
    downlink: Vec<u32>,
    /// The downlink rule while it forwards to the gNB.
    forwarding: Option<DownlinkRule>,
    /// Downlink packets held while the UE is in CM-IDLE (a buffering FAR),
    /// oldest first, at most [`MAX_HELD`].
    held: VecDeque<Vec<u8>>,
    /// Whether the next held packet is reported to the SMF (the FAR asks to
    /// notify the CP function, NOCP); once reported, not again until the
    /// SMF asks anew.
    report_armed: bool,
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
            m::SESSION_MODIFICATION_REQUEST => {
                let result = self.modify(seid, request);
                self.reply(m::SESSION_MODIFICATION_RESPONSE, seid, seq, result)
            }
            m::SESSION_DELETION_REQUEST => {
                let result = self.delete(seid);
                self.reply(m::SESSION_DELETION_RESPONSE, seid, seq, result)
            }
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
                    vec![self.node_id.to_ie(), ies::cause(cause::MANDATORY_IE_MISSING)],
                );
            }
        };
        let mut session = Session {
            cp_seid: cp.seid,
            peer: from,
            pdrs: BTreeMap::new(),
            fars: BTreeMap::new(),
            qfi: 0,
            uplink: Vec::new(),
            downlink: Vec::new(),
            forwarding: None,
            held: VecDeque::new(),
            report_armed: false,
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
            for ie in request.all(t::CREATE_QER) {
                if let Some(q) = ie.child(t::QFI).and_then(|q| q.octets()).and_then(|o| o.first()) {
                    session.qfi = q & 0x3f;
                }
            }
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
        self.install(&mut session);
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
        for (id, teid) in chosen {
            ies.push(Ie::grouped(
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
            ));
        }
        Message::new(m::SESSION_ESTABLISHMENT_RESPONSE, Some(cp.seid), seq, ies)
    }

    /// PFCP Session Modification (TS 29.244 §7.5.4): FARs updated, PDRs and
    /// FARs created or removed.
    fn modify(&self, seid: u64, request: &Message) -> Result<u64, Reject> {
        let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        let session = sessions
            .get_mut(&seid)
            .ok_or(Reject(cause::SESSION_CONTEXT_NOT_FOUND))?;
        let mut choose_ids = HashMap::new();
        for ie in request.all(t::CREATE_PDR) {
            let (id, pdr, _) = self.parse_pdr(ie, &mut choose_ids)?;
            session.pdrs.insert(id, pdr);
        }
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
            if let Some(ohc) = ie
                .child(t::UPDATE_FORWARDING_PARAMETERS)
                .and_then(|p| p.child(t::OUTER_HEADER_CREATION))
            {
                far.outer_header = Some(OuterHeaderCreation::from_ie(ohc)?);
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
        self.install(session);
        self.release_held(session);
        tracing::info!(local_seid = seid, "PFCP session modified");
        Ok(cp_seid)
    }

    /// PFCP Session Deletion (TS 29.244 §7.5.6).
    fn delete(&self, seid: u64) -> Result<u64, Reject> {
        let mut session = self
            .sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&seid)
            .ok_or(Reject(cause::SESSION_CONTEXT_NOT_FOUND))?;
        session.pdrs.clear();
        self.install(&mut session);
        tracing::info!(local_seid = seid, "PFCP session deleted");
        Ok(session.cp_seid)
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
        Ok((
            id,
            Pdr {
                source_interface,
                teid,
                ue_ipv4,
                far_id,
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
            if let Err(e) = self.datapath.send_downlink(&rule, &packet) {
                tracing::warn!(error = %e, "sending a held packet failed");
            }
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

    /// Send the held packets down the session's tunnel, now that it
    /// forwards again.
    fn release_held(&self, session: &mut Session) {
        let Some(rule) = session.forwarding else { return };
        let count = session.held.len();
        for packet in session.held.drain(..) {
            if let Err(e) = self.datapath.send_downlink(&rule, &packet) {
                tracing::warn!(error = %e, "sending a held packet failed");
            }
        }
        if count > 0 {
            tracing::info!(cp_seid = session.cp_seid, packets = count, "held downlink packets sent");
        }
    }

    /// Make the datapath match the session's rules.
    fn install(&self, session: &mut Session) {
        let mut uplink = Vec::new();
        let mut downlink = Vec::new();
        let mut forwarding = None;
        for pdr in session.pdrs.values() {
            let far = pdr.far_id.and_then(|id| session.fars.get(&id));
            let forward = far.is_some_and(|f| f.action & apply_action::FORW != 0);
            // Buffering (a UE in CM-IDLE): the datapath hands downlink
            // packets to userspace, which holds them.
            let buffer = !forward && far.is_some_and(|f| f.action & apply_action::BUFF != 0);
            match (pdr.source_interface, pdr.teid, pdr.ue_ipv4) {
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
                        _pad: [0; 2],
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
        for gone in session.downlink.iter().filter(|k| !downlink.contains(k)) {
            let _ = self.datapath.remove_downlink(*gone);
        }
        session.uplink = uplink;
        session.downlink = downlink;
        session.forwarding = forwarding;
    }
}

fn parse_far(ie: &Ie) -> Result<(u32, Far), Reject> {
    let id = ies::read_uint(ie.child(t::FAR_ID).ok_or(Reject(cause::MANDATORY_IE_MISSING))?)? as u32;
    let action = ies::read_apply_action(ie.child(t::APPLY_ACTION).ok_or(Reject(cause::MANDATORY_IE_MISSING))?)?;
    let outer_header = ie
        .child(t::FORWARDING_PARAMETERS)
        .and_then(|p| p.child(t::OUTER_HEADER_CREATION))
        .map(OuterHeaderCreation::from_ie)
        .transpose()?;
    Ok((id, Far { action, outer_header }))
}
