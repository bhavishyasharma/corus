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
//!   Downlink packets that match a filter get the flow's QFI (of the
//!   filters a packet matches, the PDR with the lowest precedence wins);
//!   uplink packets marked with a flow's QFI must match its uplink filters.
//!   Each flow is held to its MBR in both directions, uplink by the QFI
//!   the gNB marks; a GBR flow is not held to the Session-AMBR. A GBR is
//!   not guaranteed: XDP has no scheduler;
//! - tunnels: a PDR on an F-TEID whose FAR forwards with an outer header,
//!   whose G-PDUs the datapath re-encapsulates: uplink to a PSA over N9,
//!   downlink from a PSA to the gNB (an intermediate UPF), or to a target
//!   gNB during a handover (indirect data forwarding); an uplink
//!   classifier's flow PDRs send their packets out locally or on to the
//!   remote PSA. A FAR update with SNDEM sends an End Marker down the
//!   tunnel the downlink leaves (TS 29.244 §5.2.2.2.1A).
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
use std::time::{Duration, Instant};

use corus_pfcp::ies::{self, FSeid, FTeid, NodeId, OuterHeaderCreation, apply_action, cause, interface};
use corus_pfcp::types::{ie as t, message as m};
use corus_pfcp::{Ie, Message};

mod atsss;
mod monitoring;
pub mod tsn;
use atsss::MultiAccess;
use corus_pfcp::atsss::{self as ma, Access};
use corus_types::flow::FlowDescription;
use corus_upf_common::{
    ACCESS_MULTI, ACCESS_NON_3GPP, ACTION_BUFFER, ACTION_DROP, ACTION_FORWARD, ACTION_TUNNEL, Bucket, DownlinkRule,
    EthFlowKey, FlowKey, FlowPolicerKey, FlowValue, MacKey, PPI_PRESENT, PacketRates, Policer, ProxyKey, RATE_WINDOWS,
    ROUTE_CP, ROUTE_DEFAULT, ROUTE_LOCAL, ROUTE_N6_TUNNEL, ROUTE_REDIRECT, ROUTE_STEER, ROUTE_TUNNEL, Redundant,
    UplinkRule, Usage, be_key, be_key6, be_port, remote_v4,
};
use monitoring::Srr;

use crate::datapath::Datapath;

#[derive(Debug, Clone)]
struct Pdr {
    source_interface: u8,
    teid: Option<u32>,
    /// Whether the UPF chose `teid` (CHOOSE), so frees it with the PDR.
    chosen: bool,
    /// The addresses asked for with a TEID the UPF chose: IPv4, IPv6.
    chosen_for: (bool, bool),
    ue_ipv4: Option<Ipv4Addr>,
    /// The UE's IPv6 /64 prefix (its first address), if any.
    ue_ipv6: Option<std::net::Ipv6Addr>,
    far_id: Option<u32>,
    precedence: u32,
    /// Its SDF filters' flow descriptions; none for the session's own PDRs.
    sdf: Vec<FlowDescription>,
    /// Its Ethernet Packet Filters (an Ethernet session's QoS flow).
    eth_filters: Vec<ies::EthernetPacketFilter>,
    qer_ids: Vec<u32>,
    urr_ids: Vec<u32>,
    /// Its Outer Header Removal description (§8.2.64), if any.
    outer_header_removal: Option<u8>,
    /// The Network Instance of its PDI, if any.
    network_instance: Option<String>,
    /// The Application ID of its PDI: it matches the application's PFDs.
    application: Option<String>,
    /// The UE addresses are for the UPF to choose (CHV4, CHV6); cleared
    /// once chosen.
    choose_ue: Option<ies::ChooseUe>,
    /// Ethernet PDU Session Information's ETHI (§8.2.102): it matches
    /// every frame to the session's MAC addresses (ADR 0010).
    ethi: bool,
    /// Proxying flags in its PDI (see [`Far::proxying`]).
    proxying: u8,
    /// Framed routes (TS 23.501 §5.6.14): networks behind the UE, whose
    /// packets go to it as to its own address.
    framed: Vec<ies::FramedRoute>,
    /// Its second Local F-TEID, for redundant transmission (ADR 0013).
    redundant: Option<RedundantTeid>,
    /// The access its PDI's Source Interface Type names (an MA PDU
    /// session's uplink, ADR 0014): non-3GPP for N3 Trusted or Untrusted
    /// Non-3GPP Access, else 3GPP.
    access: Access,
    /// Its MAR (a downlink PDR of an MA PDU session): the FARs of both
    /// accesses, in place of a FAR ID.
    mar_id: Option<u16>,
}

/// The second Local F-TEID of an uplink PDR, on which the gNB sends the
/// redundant copies of its packets (TS 29.244 §5.24.2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RedundantTeid {
    teid: u32,
    /// Whether the UPF chose it, and for which addresses (IPv4, IPv6).
    chosen: bool,
    chosen_for: (bool, bool),
}

/// A PDI's match fields.
struct Pdi {
    application: Option<String>,
    /// The UE IP Address asks the UPF to choose addresses (CHV4, CHV6).
    choose_ue: Option<ies::ChooseUe>,
    network_instance: Option<String>,
    source_interface: u8,
    teid: Option<u32>,
    chosen: bool,
    chosen_for: (bool, bool),
    ue_ipv4: Option<Ipv4Addr>,
    /// The UE's IPv6 /64 prefix (its first address), if any.
    ue_ipv6: Option<std::net::Ipv6Addr>,
    sdf: Vec<FlowDescription>,
    eth_filters: Vec<ies::EthernetPacketFilter>,
    ethi: bool,
    proxying: u8,
    framed: Vec<ies::FramedRoute>,
    /// Its Redundant Transmission Detection Parameters: absent (`None`),
    /// null length (`Some(None)`: none), or the second F-TEID.
    redundant: Option<Option<RedundantTeid>>,
    access: Access,
}

/// A QER: its QFI, MBR (uplink, downlink, kbit/s) and gates.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Qer {
    qfi: Option<u8>,
    mbr: Option<(u64, u64)>,
    /// Gate Status (TS 29.244 §8.2.7): closed gates drop.
    ul_closed: bool,
    dl_closed: bool,
    /// The GBR (uplink, downlink, kbit/s) of a GBR QoS flow.
    gbr: Option<(u64, u64)>,
    /// Reflective QoS (TS 29.244 §8.2.88): the RQI in downlink packets.
    rqi: bool,
    /// The Paging Policy Indicator for downlink packets (§8.2.116).
    ppi: Option<u8>,
    /// Packet rates to enforce (§5.4.15), the packets still allowed when
    /// it was given, and whether to report that status at release (RCSR).
    packet_rate: Option<ies::PacketRate>,
    rate_status: Option<ies::PacketRateStatus>,
    rcsr: bool,
}

impl Qer {
    /// Its RQI and PPI as the datapath's rules hold them
    /// ([`corus_upf_common::PPI_PRESENT`]).
    fn marks(&self) -> (u8, u8) {
        (u8::from(self.rqi), self.ppi.map_or(0, |p| PPI_PRESENT | p))
    }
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
    // Laid out as an MBR.
    if let Some(gbr) = ie.child(t::GBR) {
        qer.gbr = Some(ies::read_mbr(gbr)?);
    }
    if let Some(rate) = ie.child(t::PACKET_RATE) {
        qer.packet_rate = Some(ies::PacketRate::from_ie(rate).map_err(|_| Reject::new(cause::MANDATORY_IE_INCORRECT))?);
    }
    if let Some(status) = ie.child(t::PACKET_RATE_STATUS) {
        qer.rate_status =
            Some(ies::PacketRateStatus::from_ie(status).map_err(|_| Reject::new(cause::MANDATORY_IE_INCORRECT))?);
    }
    if let Some(c) = ie.child(t::QER_CONTROL_INDICATIONS) {
        qer.rcsr = ies::read_rcsr(c);
    }
    // RQI in bit 1, PPI in bits 3 to 1; an Update QER without them keeps
    // what it had.
    if let Some(rqi) = ie.child(t::RQI) {
        qer.rqi = rqi.octets().and_then(|o| o.first()).is_some_and(|o| o & 0x01 != 0);
    }
    if let Some(ppi) = ie.child(t::PAGING_POLICY_INDICATOR) {
        qer.ppi = ppi.octets().and_then(|o| o.first()).map(|o| o & 0x07);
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
    /// The outer header's ToS: its Transport Level Marking (§8.2.12).
    tos: u8,
    /// The Network Instance of its forwarding parameters, if any.
    network_instance: Option<String>,
    /// Its Destination Interface Type (3GPP Interface Type, §8.2.118).
    interface_type: Option<u8>,
    /// The Forwarding Policy Identifier of its forwarding parameters
    /// (traffic steering, §5.4.8).
    forwarding_policy: Option<String>,
    /// An N6 tunnel its Outer Header Creation asks for (IP-in-IP or
    /// UDP/IPv4, §8.2.56 NOTE 5), instead of a GTP-U one.
    n6_tunnel: Option<ies::N6Tunnel>,
    /// Its Redirect Information (traffic redirection, §5.4.7).
    redirect: Option<ies::RedirectInformation>,
    /// Its Proxying flags (§8.2.97, [`ies::proxying`]): answer ARP and
    /// Neighbour Solicitation for an Ethernet session's UE (ADR 0010).
    proxying: u8,
    /// The second tunnel its packets also go down with DFRT (TS 29.244
    /// §5.24.2.3, ADR 0013).
    redundant: Option<OuterHeaderCreation>,
}

impl Far {
    /// The GTP-U path interface ([`ies::path_interface`]) its tunnel is
    /// on: from its Destination Interface Type, else its Destination
    /// Interface (access is N3, core N9).
    fn path_interface(&self) -> u8 {
        match (self.interface_type, self.destination) {
            (Some(11..=14), _) => ies::path_interface::N3,
            (Some(15 | 21 | 23), _) => ies::path_interface::N9,
            (Some(_), _) => 0,
            (None, Some(ies::interface::ACCESS)) => ies::path_interface::N3,
            (None, Some(ies::interface::CORE)) => ies::path_interface::N9,
            (None, _) => 0,
        }
    }
}

/// The 3GPP Interface Type value (§8.2.118) of a forwarding parameters'
/// Destination Interface Type.
fn interface_type(parameters: &Ie) -> Option<u8> {
    parameters
        .child(t::_3GPP_INTERFACE_TYPE)
        .and_then(|i| i.octets())
        .and_then(|o| o.first())
        .map(|i| i & 0x3f)
}

/// The ToS of a Transport Level Marking (TS 29.244 §8.2.12): the value
/// under its mask.
fn read_tos(ie: &Ie) -> Result<u8, Reject> {
    match ie.octets() {
        Some([value, mask, ..]) => Ok(value & mask),
        _ => Err(Reject::new(cause::MANDATORY_IE_INCORRECT)),
    }
}

/// PFCPSMReq-Flags (TS 29.244 §8.2.59): send End Marker packets (in
/// Update Forwarding Parameters); query all URRs (in the message).
const SNDEM: u8 = 0x02;
const QAURR: u8 = 0x04;

/// A PDR given a TEID the UPF chose: its id, the TEID, the addresses
/// asked for (IPv4, IPv6), and whether it is the PDR's second F-TEID, for
/// redundant transmission.
type Chosen = (u16, u32, (bool, bool), bool);

/// What applying a Session Modification leaves to do.
struct Modified {
    /// PDRs with F-TEIDs the UPF chose, created and updated.
    chosen: Vec<Chosen>,
    updated: Vec<Chosen>,
    /// PDRs given UE addresses the UPF chose.
    ue_chosen: Vec<(u16, ies::UeIp)>,
    /// Tunnels the downlink left, for End Markers.
    end_markers: Vec<OuterHeaderCreation>,
    /// The final Usage Reports of removed URRs.
    removed_reports: Vec<Ie>,
    /// Session Reports of QoS monitoring stopped, for a Session Report
    /// Request (a Modification Response has no place for them).
    stopped: Vec<Ie>,
}

/// The TSC Management Information of a Session Modification Request
/// (TS 29.244 §7.5.4.18, ADR 0015): each container and what it is about.
/// A malformed one, or one for a session not on a TSN bridge (`bridged`),
/// is refused.
fn tsc_containers(request: &Message, bridged: bool) -> Result<Vec<(tsn::Scope, Vec<u8>)>, Reject> {
    use corus_pfcp::tsn::{TscContainer, tsc_ie};
    let mut out = Vec::new();
    for ie in request.all(tsc_ie::REQUEST) {
        let incorrect = || Reject {
            offending: Some(tsc_ie::REQUEST),
            ..Reject::new(cause::MANDATORY_IE_INCORRECT)
        };
        for c in TscContainer::from_ie(ie).map_err(|_| incorrect())? {
            let (scope, container) = match c {
                TscContainer::Port { port, container } => (tsn::Scope::Port(port), container),
                TscContainer::Node(container) => (tsn::Scope::Node, container),
            };
            if !matches!(
                crate::nwtt::Message::decode(&container),
                Some(crate::nwtt::Message::Command(_) | crate::nwtt::Message::NotifyAck)
            ) {
                return Err(incorrect());
            }
            out.push((scope, container));
        }
    }
    if !out.is_empty() && !bridged {
        return Err(Reject {
            offending: Some(tsc_ie::REQUEST),
            ..Reject::new(cause::SERVICE_NOT_SUPPORTED)
        });
    }
    Ok(out)
}

/// A NW-TT container for `scope`, for a TSC Management Information IE.
fn tsn_container(scope: tsn::Scope, container: Vec<u8>) -> corus_pfcp::tsn::TscContainer {
    match scope {
        tsn::Scope::Port(port) => corus_pfcp::tsn::TscContainer::Port { port, container },
        tsn::Scope::Node => corus_pfcp::tsn::TscContainer::Node(container),
    }
}

/// The Outer Header Removal description of a Create or Update PDR.
fn read_ohr(ie: &Ie) -> Result<Option<u8>, Reject> {
    Ok(match ie.child(t::OUTER_HEADER_REMOVAL) {
        Some(o) => Some(
            *o.octets()
                .and_then(|o| o.first())
                .ok_or(Reject::new(cause::MANDATORY_IE_INCORRECT))?,
        ),
        None => None,
    })
}

/// Whether the datapath can do what the rules ask of headers (TS 29.244
/// §5.2.1): it removes GTP-U/UDP/IPv4 from what comes from Access, and
/// removes nothing else. A PDR from Access whose FAR forwards to the core
/// must say so (Outer Header Removal GTP-U/UDP/IPv4, or GTP-U/UDP/IP).
fn check_headers(session: &Session, ipv6: bool) -> Result<(), Reject> {
    use ies::outer_header_removal as ohr;
    let mut tunnels: HashMap<u32, OuterHeaderCreation> = HashMap::new();
    for (id, pdr) in &session.pdrs {
        let failed = Reject::failed(RULE_PDR, u32::from(*id));
        let far = far_of(session, pdr);
        let forwarding = far.is_some_and(|f| f.action & apply_action::FORW != 0);
        let to_core = forwarding && far.is_some_and(|f| f.destination != Some(interface::ACCESS));
        let tunnel = far.filter(|_| forwarding).and_then(|f| f.outer_header);
        // A tunnel this UPF can send in: IPv6 only with an IPv6 N3.
        if tunnel.is_some_and(|t| t.address(true, ipv6).is_none()) {
            tracing::warn!(pdr = id, "a GTP-U/UDP/IPv6 tunnel needs an IPv6 N3 address");
            return Err(failed);
        }
        match (pdr.source_interface, pdr.outer_header_removal) {
            // G-PDUs on a TEID of this UPF, from a gNB or a PSA (N9).
            (
                interface::ACCESS | interface::CORE | interface::CP_FUNCTION,
                Some(ohr::GTPU_UDP_IPV4 | ohr::GTPU_UDP_IPV6 | ohr::GTPU_UDP_IP),
            ) if pdr.teid.is_some() => {}
            // From an N6 tunnel's endpoint: the N6 program removes the
            // outer header of what comes from the endpoints of the FARs'
            // N6 tunnels.
            (interface::CORE, Some(ohr::UDP_IPV4 | ohr::UDP_IPV6 | ohr::IPV4)) if pdr.teid.is_none() => {}
            (interface::ACCESS, None) if to_core && pdr.teid.is_some() && tunnel.is_none() => {
                tracing::warn!(
                    pdr = id,
                    "forwarding G-PDUs to the core with their GTP-U header is not supported"
                );
                return Err(failed);
            }
            (interface::CORE | interface::CP_FUNCTION, None) if forwarding && pdr.teid.is_some() => {
                tracing::warn!(pdr = id, "G-PDUs from the core must have their GTP-U header removed");
                return Err(failed);
            }
            (_, None) => {}
            (_, Some(other)) => {
                tracing::warn!(pdr = id, ohr = other, "outer header removal not supported");
                return Err(failed);
            }
        }
        // One tunnel per TEID: an uplink classifier with one remote PSA
        // (the CP function's is apart).
        if let (Some(teid), Some(t)) = (pdr.teid, tunnel)
            && pdr.source_interface == interface::ACCESS
            && !far.is_some_and(to_cp)
            && tunnels.insert(teid, t).is_some_and(|old| old != t)
        {
            tracing::warn!(pdr = id, "a second tunnel from one TEID is not supported");
            return Err(failed);
        }
    }
    Ok(())
}

/// A Non-IP (Unstructured) PDU session (TS 23.501 §5.6.10.3, ADR 0010)
/// goes to its data network by point-to-point N6 tunnelling over
/// UDP/IPv6, from an IPv6 address the SMF gives it: it needs that address
/// in a PDR, and each FAR forwarding its uplink to the core an N6 tunnel
/// over IPv6 (the payload is not IP, so it cannot be routed).
fn check_non_ip(session: &Session) -> Result<(), Reject> {
    if !session.pdrs.values().any(|p| p.ue_ipv6.is_some()) {
        tracing::warn!("a Non-IP PDU session needs an IPv6 address in its PDRs");
        return Err(Reject {
            offending: Some(t::PDN_TYPE),
            ..Reject::new(cause::SERVICE_NOT_SUPPORTED)
        });
    }
    for pdr in session
        .pdrs
        .values()
        .filter(|p| p.source_interface == interface::ACCESS)
    {
        let Some((id, far)) = far_id_of(session, pdr).and_then(|id| Some((id, session.fars.get(&id)?))) else {
            continue;
        };
        let to_core = far.action & apply_action::FORW != 0 && far.destination != Some(interface::ACCESS);
        if to_core && !far.n6_tunnel.is_some_and(|t| t.address.is_ipv6() && t.port.is_some()) {
            tracing::warn!(far = id, "a Non-IP PDU session's uplink needs a UDP/IPv6 N6 tunnel");
            return Err(Reject::failed(RULE_FAR, id));
        }
    }
    Ok(())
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
    let primary = session.pdrs.values().filter(|p| p.chosen).filter_map(|p| p.teid);
    let redundant = session
        .pdrs
        .values()
        .filter_map(|p| p.redundant)
        .filter(|r| r.chosen)
        .map(|r| r.teid);
    primary.chain(redundant).collect()
}

/// The F-TEIDs a Create or Update PDR's PDI had the UPF choose.
fn chosen_of(
    id: u16,
    teid: Option<u32>,
    chosen: bool,
    chosen_for: (bool, bool),
    redundant: Option<RedundantTeid>,
) -> Vec<Chosen> {
    let mut out = Vec::new();
    if chosen && let Some(teid) = teid {
        out.push((id, teid, chosen_for, false));
    }
    if let Some(r) = redundant.filter(|r| r.chosen) {
        out.push((id, r.teid, r.chosen_for, true));
    }
    out
}

/// The rule ID (a FAR, QER or URR ID, of type `ty`) in an Update or Remove
/// IE.
fn rule_id(ie: &Ie, ty: u16) -> Result<u32, Reject> {
    Ok(ies::read_uint(ie.child(ty).ok_or(Reject::missing(ty))?)? as u32)
}

#[derive(Debug)]
struct Session {
    /// Its index, which the datapath keys its rate limits, usage counts and
    /// QoS flows by.
    index: u32,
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
    /// The session QER's RQI and PPI (see [`Qer::marks`]).
    marks: (u8, u8),
    /// QoS flow rules installed, to remove when they change.
    /// With their QFIs, for reporting a held packet's.
    flow_keys: HashMap<FlowKey, FlowValue>,
    /// Uplink QoS flow keys installed.
    ul_flow_keys: Vec<FlowKey>,
    /// An Ethernet session's downlink flow keys (`ETH_FLOWS`).
    eth_flow_keys: Vec<EthFlowKey>,
    flow_policers: Vec<FlowPolicerKey>,
    /// Rules installed, to remove when they change.
    uplink: Vec<u32>,
    downlink: Vec<u32>,
    /// Downlink rules for IPv6, by /64.
    downlink6: Vec<u64>,
    relays: Vec<u32>,
    /// The downlink rule while it forwards to the gNB.
    forwarding: Option<DownlinkRule>,
    /// Downlink packets held while the UE is in CM-IDLE (a buffering FAR),
    /// oldest first, at most [`MAX_HELD`].
    held: VecDeque<Vec<u8>>,
    /// The Buffering Action Rule (TS 29.244 §5.2.4.1, §7.5.2.6).
    bar: Option<Bar>,
    /// Until when packets are buffered, from the SMF's DL Buffering
    /// Duration; after, they are dropped.
    buffer_until: Option<Instant>,
    /// A Downlink Data Report held back by the BAR's notification delay:
    /// when it is due, and the QFI of the packet.
    report_at: Option<(Instant, Option<u8>)>,
    /// Whether the next held packet is reported to the SMF (the FAR asks to
    /// notify the CP function, NOCP); once reported, not again until the
    /// SMF asks anew.
    report_armed: bool,
    /// Usage Reporting Rules, by URR ID.
    urrs: BTreeMap<u32, Urr>,
    /// The UE whose traffic the datapath counts for the URRs and SRRs.
    usage_keys: Vec<FlowPolicerKey>,
    /// Session Reporting Rules (QoS monitoring), by SRR ID, and the
    /// Session Report IEs of monitoring stopped, to send.
    srrs: BTreeMap<u8, Srr>,
    stopped: Vec<Ie>,
    /// Traffic sent from userspace (held packets, downlink packets too long
    /// for N3, reassembled uplink ones), which the datapath's counts do not
    /// include.
    sent: HashMap<u8, Usage>,
    /// The QER's MBR (uplink, downlink) in kbit/s: the session's AMBR.
    mbr: Option<(u64, u64)>,
    /// The UE whose traffic the datapath limits to the MBR.
    policed: Option<u32>,
    /// The packet rate limits installed: which QER each window is for
    /// (uplink, downlink), and what they were installed from.
    rates: Option<RateSetup>,
    /// The data network the UE's uplink is routed to, other than the
    /// default ([`crate::networks`]).
    routed: Option<(Ipv4Addr, usize)>,
    /// The UE addresses the UPF chose for the session.
    ue_allocated: UeAllocated,
    /// An Ethernet PDU session's data network, by index from 1 (ADR
    /// 0010); 0 for an IP session.
    ethernet: u32,
    /// Whether it is a Non-IP (Unstructured) PDU session (ADR 0010), and
    /// its IPv6 address as the datapath has it.
    non_ip: bool,
    non_ip_address: Option<std::net::Ipv6Addr>,
    /// Its framed routes as the datapath has them, with their downlink
    /// rule keys.
    framed: Vec<(ies::FramedRoute, u64)>,
    /// The MAC addresses learned behind its UE.
    macs: Vec<MacKey>,
    /// Whether its Ethernet downlink rule is installed.
    ethernet_downlink: bool,
    /// The addresses proxied for its UE, with the MAC address answered
    /// with.
    proxies: Vec<(ProxyKey, [u8; 6])>,
    /// MAC address reporting (MACAR, TS 29.244 §5.13.5): whether a URR
    /// asks for it, and the addresses detected and removed since the last
    /// report.
    macar: bool,
    macs_detected: Vec<MacKey>,
    macs_removed: Vec<MacKey>,
    /// When each learned address was last active: the datapath's time for
    /// it, and when that last changed (for the Ethernet Inactivity Timer).
    mac_activity: HashMap<MacKey, (u64, Instant)>,
    /// Redundant transmission as the datapath has it (ADR 0013): the
    /// second downlink tunnel of each duplicated QoS flow, and the uplink
    /// flows whose duplicates are eliminated, by QFI.
    redundant_dl: BTreeMap<u8, Redundant>,
    eliminating: std::collections::BTreeSet<u8>,
    /// ATSSS (ADR 0014): its MARs and the state of its accesses, and the
    /// steering the datapath has, by QFI: the share over 3GPP access and
    /// the non-3GPP access's tunnel.
    atsss: MultiAccess,
    /// The session's DS-TT port on its data network's TSN bridge (ADR
    /// 0015), if the SMF asked for one.
    bridge_port: Option<u16>,
    steering: BTreeMap<u8, (u32, DownlinkRule)>,
}

/// At most how many MAC addresses the UPF learns behind one Ethernet PDU
/// session's UE (TS 23.501 §5.6.10.2 lets it limit them).
pub const MAX_MACS: usize = 64;

/// A session's UE addresses the UPF chose (UEIP, TS 29.244 §5.21): an
/// IPv4 address, an IPv6 /64 (its first address), or both.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct UeAllocated {
    v4: Option<Ipv4Addr>,
    v6: Option<std::net::Ipv6Addr>,
}

/// A Usage Reporting Rule (TS 29.244 §5.2.2): volume and duration of the
/// session's traffic, reported on the triggers the SMF set.
#[derive(Debug, Clone)]
struct Urr {
    /// Measurement Method: VOLUM and/or DURAT.
    method: u8,
    /// Its Reporting Triggers and Measurement Period (seconds), as the SMF
    /// gave them; `period` is that period if PERIO is among the triggers.
    triggers: u32,
    measurement_period: Option<u64>,
    period: Option<Duration>,
    next_due: Option<Instant>,
    /// The next UR-SEQN.
    seqn: u32,
    /// The counts at the last report, and when the current measurement
    /// began (NTP seconds).
    reported: Usage,
    since: u32,
    /// A volume quota, from when `quota_base` was counted; once used up
    /// (or the time quota), the session's traffic is dropped until the SMF
    /// gives a new quota.
    quota: Option<ies::Volume>,
    quota_base: Usage,
    /// A volume threshold: a report (VOLTH) when the traffic since the last
    /// report reaches it.
    threshold: Option<ies::Volume>,
    exhausted: bool,
    /// Duration measurement (DURAT): the time measured, and at the last
    /// report. Measuring pauses while there has been no traffic for the
    /// Inactivity Detection Time.
    duration: Duration,
    duration_reported: Duration,
    inactivity: Option<Duration>,
    time_threshold: Option<Duration>,
    time_quota: Option<Duration>,
    time_quota_base: Duration,
    /// Quota Holding Time: with no traffic for this long, a report (QUHTI),
    /// once until traffic comes again.
    quota_holding: Option<Duration>,
    holding_reported: bool,
    /// Activity: the counts at the last check, when traffic was last seen,
    /// and whether a start of traffic was reported (START, STOPT).
    last_counted: Usage,
    last_check: Option<Instant>,
    last_traffic: Instant,
    started: bool,
    /// URRs whose reports this one goes with (LIUSA).
    linked: Vec<u32>,
    /// Ethernet Inactivity Timer: a MAC address with no uplink frames for
    /// this long is removed from the session (and reported, MACAR).
    ethernet_inactivity: Option<Duration>,
    /// Usage Report Trigger bits due.
    pending: u32,
    /// What the URR has counted ([`Urr::count`]) and what it carries over
    /// from PDRs or QoS flows no longer in the session.
    seen: Usage,
    carried: Usage,
}

impl Urr {
    /// The URR's count, from `raw`, the session's counts of its PDRs'
    /// QoS flows now. When a PDR leaves the session or the URR, or its QoS
    /// flow goes (a PCC rule removed, a modification undone), `raw` falls;
    /// the URR keeps what it had counted, so its next report is not the
    /// counts' wrapped difference.
    fn count(&mut self, raw: Usage) -> Usage {
        let (count, carried) = monotone(raw, self.carried, self.seen);
        (self.seen, self.carried) = (count, carried);
        count
    }

    /// Bring activity and the measured duration up to `now`, given the
    /// session's counts; whether there was traffic since the last check.
    fn update(&mut self, counted: Usage, now: Instant) -> bool {
        let active = counted != self.last_counted;
        self.last_counted = counted;
        if active {
            self.last_traffic = now;
            self.holding_reported = false;
        }
        if let Some(prev) = self.last_check
            && !self
                .inactivity
                .is_some_and(|i| now.saturating_duration_since(self.last_traffic) > i)
        {
            self.duration += now.saturating_duration_since(prev);
        }
        self.last_check = Some(now);
        active
    }
}

/// Downlink packets held per session; beyond, the oldest are dropped.
const MAX_HELD: usize = 64;

/// Where to send a downlink data report: the SMF, its SEID for the
/// session, and the downlink PDR.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Report {
    pub peer: SocketAddr,
    pub cp_seid: u64,
    pub pdr: u16,
    /// The QFI of the packet, for the DL Data Service Information.
    pub qfi: Option<u8>,
}

/// A Buffering Action Rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Bar {
    id: u8,
    /// How long to wait before reporting downlink data.
    notification_delay: Option<Duration>,
    /// How many packets to hold.
    suggested: Option<usize>,
}

/// Create BAR or Update BAR (Session Modification): its notification delay
/// and suggested buffering count (TS 29.244 §7.5.2.6, §7.5.4.11).
fn update_bar(bar: &mut Bar, ie: &Ie) -> Result<(), Reject> {
    if let Some(d) = ie.child(t::DOWNLINK_DATA_NOTIFICATION_DELAY) {
        // In units of 50 ms (§8.2.28).
        bar.notification_delay = Some(Duration::from_millis(50 * ies::read_uint(d)?));
    }
    if let Some(c) = ie.child(t::SUGGESTED_BUFFERING_PACKETS_COUNT) {
        bar.suggested = Some(ies::read_uint(c)? as usize);
    }
    Ok(())
}

fn parse_bar(ie: &Ie) -> Result<Bar, Reject> {
    let id = ies::read_uint(ie.child(t::BAR_ID).ok_or(Reject::missing(t::BAR_ID))?)? as u8;
    let mut bar = Bar {
        id,
        notification_delay: None,
        suggested: None,
    };
    update_bar(&mut bar, ie)?;
    Ok(bar)
}

/// A Timer (TS 29.244 §8.2.33, the DL Buffering Duration): `None` for
/// infinite.
fn read_timer(ie: &Ie) -> Result<Option<Duration>, Reject> {
    let o = *ie
        .octets()
        .and_then(|o| o.first())
        .ok_or(Reject::new(cause::MANDATORY_IE_INCORRECT))?;
    let unit = match o >> 5 {
        0 => 2,
        1 => 60,
        2 => 600,
        3 => 3600,
        4 => 36_000,
        7 => return Ok(None),
        _ => 60,
    };
    Ok(Some(Duration::from_secs(unit * u64::from(o & 0x1f))))
}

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
const RULE_MAR: u8 = 5;
const RULE_SRR: u8 = 6;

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
            // PDR and MAR IDs have two octets, SRR IDs one; FAR, QER and
            // URR IDs four.
            let mut v = vec![kind & 0x1f];
            match kind {
                RULE_PDR | RULE_MAR => v.extend_from_slice(&(id as u16).to_be_bytes()),
                RULE_SRR => v.push(id as u8),
                _ => v.extend_from_slice(&id.to_be_bytes()),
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
    /// The N3 IPv6 address, if N3 is dual-stack (ADR 0007).
    n3_v6: Option<std::net::Ipv6Addr>,
    datapath: Arc<dyn Datapath>,
    sessions: Mutex<HashMap<u64, Session>>,
    next_seid: AtomicU64,
    next_teid: AtomicU32,
    next_index: AtomicU32,
    /// TEIDs the UPF chose and still has PDRs for.
    teids: Mutex<HashSet<u32>>,
    /// The Network Instances of each data network other than the default,
    /// and where UEs' uplinks are routed to them.
    networks: Vec<Vec<String>>,
    routing: Arc<dyn crate::networks::UeRouting>,
    /// UE address pools ([`Sessions::with_pools`]) and the addresses in use.
    pools: Vec<crate::config::UePool>,
    ue_addresses: Mutex<HashSet<Ipv4Addr>>,
    /// IPv6 /64s in use, by their top 64 bits.
    ue_prefixes: Mutex<HashSet<u64>>,
    /// The PFDs of each application (PFD Management, TS 29.244 §5.4.1):
    /// the flow descriptions PDRs with its Application ID match.
    pfds: Mutex<HashMap<String, Vec<FlowDescription>>>,
    /// The index of each Forwarding Policy, by its identifier.
    forwarding_policies: HashMap<String, u32>,
    /// The index of each N6 tunnel FARs have asked for.
    n6_tunnels: Mutex<HashMap<ies::N6Tunnel, u32>>,
    /// The index of each redirect address FARs have asked for.
    redirects: Mutex<HashMap<Ipv4Addr, u32>>,
    /// The index (from 1) of each Ethernet data network, by the Network
    /// Instances it serves (ADR 0010).
    ethernet_networks: HashMap<String, u32>,
    /// The session (by index) each learned MAC address is behind.
    macs: Mutex<HashMap<MacKey, u32>>,
    /// The session (by index) each proxied-for address is behind.
    proxies: Mutex<HashMap<ProxyKey, u32>>,
    /// The session (by index) each framed route goes to.
    framed_routes: Mutex<HashMap<ies::FramedRoute, u32>>,
    /// The PMF of MA PDU sessions (ADR 0014), and its UDP ports in use.
    pmf: crate::config::PmfConfig,
    pmf_ports: Mutex<std::collections::BTreeSet<u16>>,
    /// The TSN bridges (ADR 0015), by their Ethernet data network's index,
    /// and the session (by index) each static filtering entry's address
    /// is behind.
    bridges: Mutex<BTreeMap<u32, tsn::Bridge>>,
    statics: Mutex<HashMap<MacKey, u32>>,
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
            next_index: AtomicU32::new(1),
            teids: Mutex::default(),
            n3_v6: None,
            networks: Vec::new(),
            routing: Arc::new(crate::networks::Recorded::default()),
            pools: Vec::new(),
            ue_addresses: Mutex::default(),
            ue_prefixes: Mutex::default(),
            pfds: Mutex::default(),
            forwarding_policies: HashMap::new(),
            n6_tunnels: Mutex::default(),
            redirects: Mutex::default(),
            ethernet_networks: HashMap::new(),
            macs: Mutex::default(),
            framed_routes: Mutex::default(),
            proxies: Mutex::default(),
            pmf: crate::config::PmfConfig::default(),
            pmf_ports: Mutex::default(),
            bridges: Mutex::default(),
            statics: Mutex::default(),
        }
    }

    /// The TSN bridges of the Ethernet data networks (ADR 0015), in the
    /// datapath's order: each network's bridge, if it is part of one, and
    /// its interface.
    pub fn with_tsn_bridges(self, networks: Vec<(Option<crate::config::TsnBridge>, String)>) -> Self {
        let bridges = networks
            .into_iter()
            .enumerate()
            .filter_map(|(i, (bridge, interface))| {
                let bridge = bridge?;
                let address = bridge
                    .bridge_address
                    .as_deref()
                    .and_then(crate::config::parse_mac)
                    .or_else(|| tsn::interface_address(&interface))
                    .unwrap_or_else(|| {
                        tracing::warn!(%interface, "no MAC address for the TSN bridge; set bridge-address");
                        [0; 6]
                    });
                Some((
                    i as u32 + 1,
                    tsn::Bridge::new(i as u32 + 1, &bridge, &interface, address),
                ))
            })
            .collect();
        *self.bridges.lock().unwrap_or_else(|e| e.into_inner()) = bridges;
        self
    }

    /// Whether any Ethernet data network is part of a TSN bridge (UP
    /// Function Feature TSN).
    pub fn has_bridges(&self) -> bool {
        !self.bridges.lock().unwrap_or_else(|e| e.into_inner()).is_empty()
    }

    /// Take a TSN bridge's state, as the LLDP agent does (ADR 0015).
    pub fn with_bridge<T>(&self, network: u32, f: impl FnOnce(&mut tsn::Bridge) -> T) -> Option<T> {
        self.bridges
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get_mut(&network)
            .map(f)
    }

    /// The Ethernet data networks that are TSN bridges, by index.
    pub fn bridge_networks(&self) -> Vec<u32> {
        self.bridges
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .keys()
            .copied()
            .collect()
    }

    /// Apply static filtering entries' changes (ADR 0015): their addresses
    /// are behind the sessions given, by local SEID, and stay there; or no
    /// longer.
    fn apply_statics(&self, sessions: &HashMap<u64, Session>, changes: Vec<tsn::StaticChange>) {
        if changes.is_empty() {
            return;
        }
        // The bridge names its data network by index; the datapath's keys
        // name its interface (as learned addresses do).
        let datapath_key = |key: MacKey| {
            let network = self.datapath.ethernet_interface(key.network)?;
            Some(MacKey { network, ..key })
        };
        let mut owners = self.macs.lock().unwrap_or_else(|e| e.into_inner());
        let mut statics = self.statics.lock().unwrap_or_else(|e| e.into_inner());
        for change in changes {
            let change = match change {
                tsn::StaticChange::Add(key, seid) => datapath_key(key).map(|k| tsn::StaticChange::Add(k, seid)),
                tsn::StaticChange::Remove(key) => datapath_key(key).map(tsn::StaticChange::Remove),
            };
            let Some(change) = change else {
                tracing::warn!("a static filtering entry for an Ethernet data network without an interface");
                continue;
            };
            match change {
                tsn::StaticChange::Add(key, seid) => {
                    let Some(index) = sessions.get(&seid).map(|s| s.index) else {
                        continue;
                    };
                    statics.insert(key, index);
                    owners.insert(key, index);
                    if let Err(e) = self.datapath.set_mac(key, Some(index)) {
                        tracing::warn!(error = %e, "installing a static filtering entry failed");
                    }
                }
                tsn::StaticChange::Remove(key) => {
                    if let Some(index) = statics.remove(&key)
                        && owners.get(&key) == Some(&index)
                    {
                        owners.remove(&key);
                        let _ = self.datapath.set_mac(key, None);
                    }
                }
            }
        }
    }

    /// The PMF of MA PDU sessions (ATSSS, ADR 0014): the datapath hands
    /// their uplink packets to its addresses to userspace.
    pub fn with_pmf(mut self, pmf: crate::config::PmfConfig) -> Self {
        if (pmf.address.is_some() || pmf.address6.is_some())
            && let Err(e) = self.datapath.set_pmf(pmf.address, pmf.address6)
        {
            tracing::warn!(error = %e, "setting the PMF's address failed");
        }
        self.pmf = pmf;
        self
    }

    /// Two free PMF ports, one per access, if there are.
    fn allocate_pmf_ports(&self) -> Option<[u16; 2]> {
        let mut used = self.pmf_ports.lock().unwrap_or_else(|e| e.into_inner());
        let (first, last) = self.pmf.ports;
        let mut free = (first..=last).filter(|p| *p != 0 && !used.contains(p));
        let ports = [free.next()?, free.next()?];
        used.extend(ports);
        Some(ports)
    }

    fn release_pmf_ports(&self, ports: impl IntoIterator<Item = [u16; 2]>) {
        let mut used = self.pmf_ports.lock().unwrap_or_else(|e| e.into_inner());
        for p in ports.into_iter().flatten() {
            used.remove(&p);
        }
    }

    /// PFD Management (TS 29.244 §6.2.5): `apps` gives each application
    /// its PFDs' flow descriptions, replacing those it had; an empty list
    /// removes them. With `all`, applications not in `apps` lose theirs.
    /// Sessions whose PDRs name a changed application are classified
    /// anew. Flow descriptions the datapath cannot match are left out.
    pub fn set_pfds(&self, apps: Vec<(String, Vec<String>)>, all: bool) {
        let mut changed: Vec<String> = Vec::new();
        {
            let mut pfds = self.pfds.lock().unwrap_or_else(|e| e.into_inner());
            if all {
                changed.extend(pfds.keys().cloned());
                pfds.clear();
            }
            for (app, descriptions) in apps {
                let flows: Vec<FlowDescription> = descriptions
                    .iter()
                    .filter_map(|d| match d.parse::<FlowDescription>() {
                        Ok(f) if f.datapath_supported().is_ok() => Some(f),
                        _ => {
                            tracing::warn!(app, flow = %d, "PFD flow description not supported");
                            None
                        }
                    })
                    .collect();
                tracing::info!(app, pfds = flows.len(), "PFDs provisioned");
                if flows.is_empty() {
                    pfds.remove(&app);
                } else {
                    pfds.insert(app.clone(), flows);
                }
                changed.push(app);
            }
        }
        let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        for session in sessions.values_mut() {
            if session
                .pdrs
                .values()
                .any(|p| p.application.as_ref().is_some_and(|a| changed.contains(a)))
            {
                self.classify(session);
                self.install(session);
            }
        }
    }

    /// The N3 IPv6 address of a dual-stack N3 (ADR 0007): F-TEIDs the UPF
    /// chooses may have it, and tunnels may be over IPv6.
    pub fn with_n3_ipv6(mut self, address: Option<std::net::Ipv6Addr>) -> Self {
        self.n3_v6 = address;
        self
    }

    /// The tunnel fields of a downlink rule for `outer`: over IPv4 if the
    /// far end has an IPv4 address, else over IPv6 (ADR 0007).
    fn tunnel_rule(&self, outer: &OuterHeaderCreation, mut rule: DownlinkRule) -> DownlinkRule {
        rule.teid = be_key(outer.teid.to_be_bytes());
        rule.n3_ipv4 = be_key(self.n3.octets());
        match outer.address(true, self.n3_v6.is_some()) {
            Some(std::net::IpAddr::V4(a)) => rule.gnb_ipv4 = be_key(a.octets()),
            Some(std::net::IpAddr::V6(a)) => {
                rule.outer6 = 1;
                rule.gnb_ipv6 = a.octets();
                rule.n3_ipv6 = self.n3_v6.expect("checked").octets();
            }
            // check_headers rejects it.
            None => {}
        }
        rule
    }

    /// Pools of UE addresses the UPF allocates from (UEIP, TS 29.244
    /// §5.21).
    /// The Forwarding Policies (traffic steering, TS 29.244 §5.4.8): the
    /// identifiers of each, in the order of the datapath's steering
    /// targets.
    pub fn with_forwarding_policies(mut self, policies: Vec<Vec<String>>) -> Self {
        self.forwarding_policies = policies
            .into_iter()
            .enumerate()
            .flat_map(|(i, ids)| ids.into_iter().map(move |id| (id, i as u32)))
            .collect();
        self
    }

    /// Ethernet data networks (ADR 0010), in the datapath's order: the
    /// Network Instances each serves.
    pub fn with_ethernet_networks(mut self, networks: Vec<Vec<String>>) -> Self {
        self.ethernet_networks = networks
            .into_iter()
            .enumerate()
            .flat_map(|(i, names)| names.into_iter().map(move |n| (n, i as u32 + 1)))
            .collect();
        self
    }

    /// Whether the UPF steers traffic (UP Function Feature TRST).
    pub fn steers_traffic(&self) -> bool {
        !self.forwarding_policies.is_empty()
    }

    /// Where a forwarding FAR sends uplink packets on N6 other than by
    /// routing: its Forwarding Policy's N6-LAN ([`ROUTE_STEER`]) or its N6
    /// tunnel ([`ROUTE_N6_TUNNEL`]), with the target's index.
    fn n6_target(&self, far: &Far) -> Option<(u8, u32)> {
        if far.action & apply_action::FORW == 0 {
            return None;
        }
        if let Some(i) = far
            .forwarding_policy
            .as_ref()
            .and_then(|p| self.forwarding_policies.get(p))
        {
            return Some((ROUTE_STEER, *i));
        }
        if let Some(i) = far.redirect.as_ref().and_then(redirect_address).and_then(|a| {
            self.redirects
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&a)
                .copied()
        }) {
            return Some((ROUTE_REDIRECT, i));
        }
        let tunnels = self.n6_tunnels.lock().unwrap_or_else(|e| e.into_inner());
        far.n6_tunnel
            .and_then(|t| tunnels.get(&t))
            .map(|i| (ROUTE_N6_TUNNEL, *i))
    }

    /// The FARs' targets on N6: a FAR naming a Forwarding Policy this UPF
    /// does not have, an N6 tunnel it has no room for, or a redirection it
    /// cannot do (to a URL or SIP URI, which takes an answer from the UPF,
    /// or to IPv6 or a port) is a rule creation/modification failure. N6
    /// tunnels and redirect addresses are given their index (and the
    /// datapath their endpoint or address) the first time a FAR asks for
    /// them, and keep it: a deployment has few.
    /// Each framed route goes through a UE address of its family in its
    /// PDR, and to no other session.
    fn check_framed_routes(&self, session: &Session) -> Result<(), Reject> {
        let owners = self.framed_routes.lock().unwrap_or_else(|e| e.into_inner());
        for (id, pdr) in &session.pdrs {
            for route in &pdr.framed {
                let through = if route.network.is_ipv4() {
                    pdr.ue_ipv4.is_some()
                } else {
                    pdr.ue_ipv6.is_some()
                };
                if !through {
                    tracing::warn!(pdr = id, %route, "a framed route without a UE address of its IP version");
                    return Err(Reject::failed(RULE_PDR, u32::from(*id)));
                }
                if owners.get(route).is_some_and(|s| *s != session.index) {
                    tracing::warn!(pdr = id, %route, "a framed route another session has");
                    return Err(Reject::failed(RULE_PDR, u32::from(*id)));
                }
            }
        }
        Ok(())
    }

    fn check_far_targets(&self, session: &Session) -> Result<(), Reject> {
        for (id, far) in &session.fars {
            if let Some(r) = &far.redirect {
                let Some(address) = redirect_address(r) else {
                    tracing::warn!(far = id, redirect = ?r, "traffic redirection not supported");
                    return Err(Reject::failed(RULE_FAR, *id));
                };
                let mut redirects = self.redirects.lock().unwrap_or_else(|e| e.into_inner());
                if !redirects.contains_key(&address) {
                    let index = redirects.len() as u32;
                    if index >= corus_upf_common::REDIRECTS {
                        tracing::warn!(far = id, %address, "no room for another redirect address");
                        return Err(Reject::failed(RULE_FAR, *id));
                    }
                    if let Err(e) = self.datapath.set_redirect(index, address) {
                        tracing::warn!(far = id, error = %e, "setting up a redirect address failed");
                        return Err(Reject::failed(RULE_FAR, *id));
                    }
                    tracing::info!(%address, index, "redirect address");
                    redirects.insert(address, index);
                }
            }
            if let Some(p) = &far.forwarding_policy
                && !self.forwarding_policies.contains_key(p)
            {
                tracing::warn!(policy = %p, far = id, "no such Forwarding Policy");
                return Err(Reject::failed(RULE_FAR, *id));
            }
            if let Some(tunnel) = far.n6_tunnel {
                let mut tunnels = self.n6_tunnels.lock().unwrap_or_else(|e| e.into_inner());
                if tunnels.contains_key(&tunnel) {
                    continue;
                }
                let index = tunnels.len() as u32;
                if index >= corus_upf_common::N6_TUNNELS {
                    tracing::warn!(far = id, endpoint = %tunnel.address, "no room for another N6 tunnel");
                    return Err(Reject::failed(RULE_FAR, *id));
                }
                if let Err(e) = self.datapath.set_n6_tunnel(index, tunnel) {
                    tracing::warn!(far = id, error = %e, "setting up an N6 tunnel failed");
                    return Err(Reject::failed(RULE_FAR, *id));
                }
                tracing::info!(endpoint = %tunnel.address, port = ?tunnel.port, index, "N6 tunnel");
                tunnels.insert(tunnel, index);
            }
        }
        Ok(())
    }

    /// An MA PDU session's MARs (ATSSS, ADR 0014): ATSSS-LL only, without
    /// the Redundant steering mode; FARs that exist and forward to the
    /// access side; one MAR per QoS flow, on downlink PDRs.
    fn check_mars(&self, session: &Session) -> Result<(), Reject> {
        let unsupported = Reject {
            offending: Some(t::CREATE_MAR),
            ..Reject::new(cause::SERVICE_NOT_SUPPORTED)
        };
        // An Ethernet MA PDU session's PMF would use MAC addresses.
        if !session.atsss.mars.is_empty() && (session.ethernet != 0 || session.non_ip) {
            tracing::warn!("ATSSS for an Ethernet or Non-IP PDU session is not supported");
            return Err(unsupported);
        }
        for (id, mar) in &session.atsss.mars {
            if mar.functionality != ma::functionality::ATSSS_LL || mar.mode >= ma::mode::REDUNDANT {
                tracing::warn!(
                    mar = id,
                    functionality = mar.functionality,
                    mode = mar.mode,
                    "steering not supported"
                );
                return Err(unsupported);
            }
            let failed = || Reject::failed(RULE_MAR, u32::from(*id));
            for access in [&mar.three_gpp, &mar.non_three_gpp].into_iter().flatten() {
                let far = session.fars.get(&access.far_id).ok_or_else(failed)?;
                let tunnel_ok = far
                    .outer_header
                    .is_none_or(|o| o.address(true, self.n3_v6.is_some()).is_some());
                if far.destination.is_some_and(|d| d != interface::ACCESS) || !tunnel_ok {
                    tracing::warn!(mar = id, far = access.far_id, "a MAR's FAR must forward to an access");
                    return Err(failed());
                }
            }
        }
        let mut flows: HashMap<u8, u16> = HashMap::new();
        for (id, pdr) in &session.pdrs {
            let Some(mar) = pdr.mar_id else { continue };
            if !session.atsss.mars.contains_key(&mar) || pdr.source_interface != interface::CORE {
                return Err(Reject::failed(RULE_PDR, u32::from(*id)));
            }
            if let Some(other) = flows.insert(pdr_qfi(session, pdr), mar)
                && other != mar
            {
                tracing::warn!(mar, other, "two MARs for one QoS flow");
                return Err(Reject::failed(RULE_MAR, u32::from(mar)));
            }
        }
        Ok(())
    }

    /// The answer to Provide ATSSS Control Information in `request`
    /// (§5.20.2.2), if it has one: ATSSS-LL, and with PMFI the PMF's
    /// address and two ports for the session, and two more for each QoS
    /// flow measured on its own (PQPM). Ports the session has keep. With
    /// no PMF address configured, there are no PMF Parameters.
    fn provide_atsss(&self, session: &mut Session, request: &Message) -> Option<ma::AtsssParameters> {
        request.ie(t::PROVIDE_ATSSS_CONTROL_INFORMATION)?;
        let control = session.atsss.control.clone()?;
        let has_pmf = self.pmf.address.is_some() || self.pmf.address6.is_some();
        let wanted: Vec<Option<u8>> = match &control.pmf {
            Some(p) if has_pmf => std::iter::once(None).chain(p.qfis.iter().map(|q| Some(*q))).collect(),
            _ => Vec::new(),
        };
        let (kept, gone): (Vec<_>, Vec<_>) = std::mem::take(&mut session.atsss.pmf_ports)
            .into_iter()
            .partition(|(q, _)| wanted.contains(q));
        self.release_pmf_ports(gone.into_iter().map(|(_, p)| p));
        session.atsss.pmf_ports = kept;
        for q in wanted {
            if session.atsss.pmf_ports.iter().any(|(k, _)| *k == q) {
                continue;
            }
            match self.allocate_pmf_ports() {
                Some(p) => session.atsss.pmf_ports.push((q, p)),
                None => tracing::warn!(qfi = ?q, "no PMF ports left"),
            }
        }
        Some(ma::AtsssParameters {
            atsss_ll: control.atsss_ll,
            pmf: session
                .atsss
                .pmf_ports
                .iter()
                .map(|(q, [a, b])| {
                    (
                        *q,
                        ma::PmfAddress {
                            ipv4: self.pmf.address,
                            ipv6: self.pmf.address6,
                            port_3gpp: *a,
                            port_non_3gpp: *b,
                        },
                    )
                })
                .collect(),
        })
    }

    pub fn with_pools(mut self, pools: Vec<crate::config::UePool>) -> Self {
        self.pools = pools;
        self
    }

    /// Whether the UPF allocates UE addresses (UP Function Feature UEIP).
    pub fn allocates_ue_addresses(&self) -> bool {
        !self.pools.is_empty()
    }

    /// The pool of `network` (a DNN or Network Instance) among those with
    /// addresses of a family (`has`), or the only one if it names none or
    /// none matches.
    fn pool(&self, network: Option<&str>, has: fn(&crate::config::UePool) -> bool) -> Option<&crate::config::UePool> {
        let mut pools = self.pools.iter().filter(|p| has(p));
        network
            .and_then(|n| {
                pools
                    .clone()
                    .find(|p| p.dnn == n || p.network_instance.as_deref() == Some(n))
            })
            .or_else(|| match (pools.next(), pools.next()) {
                (Some(only), None) => Some(only),
                _ => None,
            })
    }

    /// A free IPv4 address from the pool of `network` ([`Self::pool`]).
    fn allocate_ue(&self, network: Option<&str>) -> Option<Ipv4Addr> {
        let pool = self.pool(network, |p| !p.ranges.is_empty())?;
        let mut used = self.ue_addresses.lock().unwrap_or_else(|e| e.into_inner());
        for &(first, last) in &pool.ranges {
            for a in u32::from(first)..=u32::from(last) {
                let a = Ipv4Addr::from(a);
                if used.insert(a) {
                    return Some(a);
                }
            }
        }
        None
    }

    /// A free /64 from the pool of `network` ([`Self::pool`]): its first
    /// address.
    fn allocate_ue6(&self, network: Option<&str>) -> Option<std::net::Ipv6Addr> {
        let pool = self.pool(network, |p| !p.ipv6_ranges.is_empty())?;
        let top = |a: std::net::Ipv6Addr| (u128::from(a) >> 64) as u64;
        let mut used = self.ue_prefixes.lock().unwrap_or_else(|e| e.into_inner());
        for &(first, last) in &pool.ipv6_ranges {
            for p in top(first)..=top(last) {
                if used.insert(p) {
                    return Some(std::net::Ipv6Addr::from(u128::from(p) << 64));
                }
            }
        }
        None
    }

    /// Return a session's chosen addresses to their pools.
    fn release_ue(&self, allocated: UeAllocated) {
        if let Some(a) = allocated.v4 {
            self.ue_addresses.lock().unwrap_or_else(|e| e.into_inner()).remove(&a);
        }
        if let Some(a) = allocated.v6 {
            self.ue_prefixes
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&((u128::from(a) >> 64) as u64));
        }
    }

    /// Give the PDRs that ask for them (CHV4, CHV6) the session's UE
    /// addresses, choosing them if the session has none yet. Returns the
    /// PDRs given them, with UE IP Addresses for the response.
    fn choose_ue_addresses(&self, session: &mut Session) -> Result<Vec<(u16, ies::UeIp)>, Reject> {
        let mut out = Vec::new();
        let ids: Vec<u16> = session
            .pdrs
            .iter()
            .filter(|(_, p)| p.choose_ue.is_some())
            .map(|(id, _)| *id)
            .collect();
        for id in ids {
            let choose = session.pdrs[&id].choose_ue.expect("listed");
            let network = session.pdrs[&id].network_instance.clone();
            if choose.v4 && session.ue_allocated.v4.is_none() {
                let a = self
                    .allocate_ue(network.as_deref())
                    .ok_or(Reject::new(cause::NO_RESOURCES_AVAILABLE))?;
                tracing::info!(ue = %a, ?network, "UE address allocated");
                session.ue_allocated.v4 = Some(a);
            }
            if choose.v6 && session.ue_allocated.v6.is_none() {
                let a = self
                    .allocate_ue6(network.as_deref())
                    .ok_or(Reject::new(cause::NO_RESOURCES_AVAILABLE))?;
                tracing::info!(ue = %a, ?network, "UE IPv6 prefix allocated");
                session.ue_allocated.v6 = Some(a);
            }
            let pdr = session.pdrs.get_mut(&id).expect("listed");
            pdr.choose_ue = None;
            let ue = ies::UeIp {
                ipv4: session.ue_allocated.v4.filter(|_| choose.v4),
                ipv6: session.ue_allocated.v6.filter(|_| choose.v6),
                destination: choose.destination,
            };
            if ue.ipv4.is_some() {
                pdr.ue_ipv4 = ue.ipv4;
            }
            if ue.ipv6.is_some() {
                pdr.ue_ipv6 = ue.ipv6;
            }
            out.push((id, ue));
        }
        Ok(out)
    }

    /// Data networks other than the default: the Network Instances each
    /// serves, and how UEs' uplinks are routed to them.
    pub fn with_networks(mut self, networks: Vec<Vec<String>>, routing: Arc<dyn crate::networks::UeRouting>) -> Self {
        self.networks = networks;
        self.routing = routing;
        self
    }

    /// Route the session's uplink to the data network its rules name: the
    /// Network Instance of its FAR to the core, or of its downlink PDR.
    fn route_uplink(&self, session: &mut Session) {
        let ue = session
            .pdrs
            .values()
            .find(|p| p.source_interface == interface::CORE && !is_flow(p))
            .and_then(|p| p.ue_ipv4);
        let name = session
            .pdrs
            .values()
            .filter(|p| p.source_interface == interface::ACCESS)
            .filter_map(|p| far_of(session, p))
            .find(|f| f.destination == Some(interface::CORE))
            .and_then(|f| f.network_instance.clone())
            .or_else(|| {
                session
                    .pdrs
                    .values()
                    .find(|p| p.source_interface == interface::CORE)
                    .and_then(|p| p.network_instance.clone())
            });
        let wanted = ue.zip(name.and_then(|n| self.networks.iter().position(|names| names.contains(&n))));
        if wanted == session.routed {
            return;
        }
        if let Some((old, _)) = session.routed {
            self.routing.route(old, None);
        }
        if let Some((ue, network)) = wanted {
            tracing::info!(%ue, network, "uplink routed to a data network of its own");
            self.routing.route(ue, Some(network));
        }
        session.routed = wanted;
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
            m::SESSION_MODIFICATION_REQUEST => {
                let modified = self.modify(seid, request);
                if modified.is_ok() {
                    self.ethernet_context(seid, request);
                }
                respond(m::SESSION_MODIFICATION_RESPONSE, modified)
            }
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
            index: self.next_index.fetch_add(1, Ordering::Relaxed),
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
            marks: (0, 0),
            flow_keys: HashMap::new(),
            ul_flow_keys: Vec::new(),
            eth_flow_keys: Vec::new(),
            bar: None,
            buffer_until: None,
            report_at: None,
            flow_policers: Vec::new(),
            uplink: Vec::new(),
            downlink: Vec::new(),
            downlink6: Vec::new(),
            relays: Vec::new(),
            forwarding: None,
            held: VecDeque::new(),
            report_armed: false,
            urrs: BTreeMap::new(),
            usage_keys: Vec::new(),
            srrs: BTreeMap::new(),
            stopped: Vec::new(),
            sent: HashMap::new(),
            mbr: None,
            policed: None,
            rates: None,
            routed: None,
            ue_allocated: UeAllocated::default(),
            ethernet: 0,
            non_ip: false,
            non_ip_address: None,
            framed: Vec::new(),
            macs: Vec::new(),
            ethernet_downlink: false,
            proxies: Vec::new(),
            macar: false,
            macs_detected: Vec::new(),
            macs_removed: Vec::new(),
            mac_activity: HashMap::new(),
            redundant_dl: BTreeMap::new(),
            eliminating: std::collections::BTreeSet::new(),
            atsss: MultiAccess::default(),
            bridge_port: None,
            steering: BTreeMap::new(),
        };
        let mut chosen: Vec<Chosen> = Vec::new();
        let mut ue_chosen = Vec::new();
        let mut choose_ids: HashMap<u16, u32> = HashMap::new();
        let mut wants_bridge = false;
        let result = (|| -> Result<(), Reject> {
            // Ethernet and Non-IP (Unstructured) PDU sessions are not served
            // yet (ADR 0010): refused whole, not left matching nothing.
            let kind = request
                .ie(t::PDN_TYPE)
                .and_then(|p| p.octets()?.first().map(|k| k & 0x07));
            for ie in request.all(t::CREATE_PDR) {
                let (id, pdr) = self.parse_pdr(ie, &mut choose_ids)?;
                chosen.extend(chosen_of(id, pdr.teid, pdr.chosen, pdr.chosen_for, pdr.redundant));
                session.pdrs.insert(id, pdr);
            }
            // An Ethernet PDU session needs an Ethernet data network for its
            // Network Instance (ADR 0010).
            let unserved = Reject {
                offending: Some(t::PDN_TYPE),
                ..Reject::new(cause::SERVICE_NOT_SUPPORTED)
            };
            match kind {
                Some(ies::pdn_type::ETHERNET) => {
                    session.ethernet = session
                        .pdrs
                        .values()
                        .filter_map(|p| p.network_instance.as_ref())
                        .find_map(|n| self.ethernet_networks.get(n).copied())
                        .ok_or(unserved)?;
                }
                Some(ies::pdn_type::NON_IP) => session.non_ip = true,
                _ => {}
            }
            for ie in request.all(t::CREATE_FAR) {
                let (id, far) = parse_far(ie)?;
                session.fars.insert(id, far);
            }
            for ie in request.all(t::CREATE_MAR) {
                let mar = ma::Mar::from_ie(ie)?;
                session.atsss.mars.insert(mar.id, mar);
            }
            if let Some(ie) = request.ie(t::PROVIDE_ATSSS_CONTROL_INFORMATION) {
                session.atsss.control = Some(ma::AtsssControl::from_ie(ie)?);
            }
            // A DS-TT port on the session's TSN bridge (ADR 0015): only for
            // an Ethernet session on a bridged network; DetNet's router
            // ports are not served.
            if let Some(ie) = request.ie(t::CREATE_BRIDGE_ROUTER_INFO) {
                let asked = corus_pfcp::tsn::CreateBridgeInfo::from_ie(ie)?;
                let bridged = session.ethernet != 0
                    && self
                        .bridges
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .contains_key(&session.ethernet);
                if asked.router || (asked.bridge && !bridged) {
                    return Err(Reject {
                        offending: Some(t::CREATE_BRIDGE_ROUTER_INFO),
                        ..Reject::new(cause::SERVICE_NOT_SUPPORTED)
                    });
                }
                wants_bridge = asked.bridge;
            }
            self.check_far_targets(&session)?;
            self.check_framed_routes(&session)?;
            if session.non_ip {
                check_non_ip(&session)?;
            }
            for ie in request.all(t::CREATE_URR) {
                let (id, urr) = parse_urr(ie)?;
                session.urrs.insert(id, urr);
            }
            for ie in request.all(t::CREATE_QER) {
                let (id, qer) = parse_qer(ie)?;
                session.qers.insert(id, qer);
            }
            for ie in request.all(t::CREATE_SRR) {
                let (id, srr) = Srr::parse(ie, Instant::now())?;
                session.srrs.insert(id, srr);
            }
            if let Some(ie) = request.ie(t::CREATE_BAR) {
                session.bar = Some(parse_bar(ie)?);
            }
            // A FAR that asks to notify the CP function arms a report.
            session.report_armed = session.fars.values().any(|f| f.action & apply_action::NOCP != 0);
            ue_chosen = self.choose_ue_addresses(&mut session)?;
            check_headers(&session, self.n3_v6.is_some())?;
            derive_qos(&mut session);
            self.check_mars(&session)?;
            Ok(())
        })();
        if let Err(reject) = result {
            tracing::warn!(cause = reject.cause, offending = ?reject.offending, "PFCP session establishment rejected");
            self.release_teids(chosen.iter().map(|(_, teid, _, _)| *teid));
            self.release_ue(session.ue_allocated);
            let mut ies = vec![self.node_id.to_ie()];
            ies.extend(reject.ies());
            return Message::new(m::SESSION_ESTABLISHMENT_RESPONSE, Some(cp.seid), seq, ies);
        }
        let local_seid = self.next_seid.fetch_add(1, Ordering::Relaxed);
        let atsss_parameters = self.provide_atsss(&mut session, request);
        let bridge_info = if wants_bridge {
            let created = self.with_bridge(session.ethernet, |b| {
                Some(corus_pfcp::tsn::CreatedBridgeInfo {
                    port: b.allocate(local_seid)?,
                    bridge_id: b.id,
                })
            });
            match created.flatten() {
                Some(c) => {
                    session.bridge_port = Some(c.port);
                    tracing::info!(local_seid, bridge = c.bridge_id, port = c.port, "DS-TT port given");
                    Some(c)
                }
                None => {
                    tracing::warn!("no DS-TT port free on the TSN bridge");
                    self.release_teids(chosen.iter().map(|(_, teid, _, _)| *teid));
                    self.release_ue(session.ue_allocated);
                    self.release_pmf_ports(session.atsss.pmf_ports.drain(..).map(|(_, p)| p));
                    let mut ies = vec![self.node_id.to_ie()];
                    ies.extend(Reject::new(cause::NO_RESOURCES_AVAILABLE).ies());
                    return Message::new(m::SESSION_ESTABLISHMENT_RESPONSE, Some(cp.seid), seq, ies);
                }
            }
        } else {
            None
        };
        self.classify(&mut session);
        self.install(&mut session);
        self.track_usage(&mut session);
        self.start_monitoring(&mut session);
        start_mac_reporting(&mut session);
        self.police(&mut session);
        self.limit_packet_rates(&mut session);
        self.route_uplink(&mut session);
        tracing::info!(
            local_seid,
            cp_seid = cp.seid,
            pdrs = session.pdrs.len(),
            "PFCP session established"
        );
        let from_cp = cp_function_pdrs(&session);
        let teids = pdr_teid_map(&session);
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
        ies.extend(self.pdr_teids(t::CREATED_PDR, chosen, ue_chosen, &from_cp, &teids));
        ies.extend(atsss_parameters.map(|p| p.to_ie()));
        ies.extend(bridge_info.map(|b| b.to_ie()));
        Message::new(m::SESSION_ESTABLISHMENT_RESPONSE, Some(cp.seid), seq, ies)
    }

    /// Created PDR or Updated PDR IEs (`ty`) for the F-TEIDs and UE
    /// addresses the UPF chose.
    /// F-TEIDs are on the N3 address, but those of PDRs from the CP
    /// function (`from_cp`), on the N4 one: the SMF sends there.
    ///
    /// A second F-TEID for redundant transmission follows the first
    /// (§7.5.3.2); if only the second was chosen, the first (from `teids`,
    /// the PDRs' TEIDs) comes before it, so the CP function can tell
    /// which is which.
    fn pdr_teids(
        &self,
        ty: u16,
        chosen: Vec<Chosen>,
        ue: Vec<(u16, ies::UeIp)>,
        from_cp: &[u16],
        teids: &BTreeMap<u16, Option<u32>>,
    ) -> Vec<Ie> {
        let n4 = match self.node_id {
            NodeId::Ipv4(a) => a,
            _ => self.n3,
        };
        let fteid = |id: u16, teid: u32, (v4, v6): (bool, bool)| {
            FTeid::Assigned {
                teid,
                ipv4: v4.then_some(if from_cp.contains(&id) { n4 } else { self.n3 }),
                ipv6: self.n3_v6.filter(|_| v6),
            }
            .to_ie()
        };
        let mut by_pdr: BTreeMap<u16, Vec<Ie>> = BTreeMap::new();
        let primaries: HashSet<u16> = chosen.iter().filter(|c| !c.3).map(|c| c.0).collect();
        for (id, teid, family, redundant) in chosen {
            let ies = by_pdr.entry(id).or_default();
            if redundant
                && !primaries.contains(&id)
                && let Some(Some(first)) = teids.get(&id)
            {
                ies.push(fteid(id, *first, family));
            }
            ies.push(fteid(id, teid, family));
        }
        for (id, ue) in ue {
            by_pdr.entry(id).or_default().push(ue.to_ie());
        }
        by_pdr
            .into_iter()
            .map(|(id, mut ies)| {
                ies.insert(0, ies::pdr_id(id));
                Ie::grouped(ty, ies)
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
            session.bar,
            session.ue_allocated,
        );
        // The packet rate status asked for, as it is before this request
        // changes the QERs (TS 29.244 §5.4.15.3 NOTE 2).
        let rate_reports: Vec<Ie> = request
            .all(t::QUERY_PACKET_RATE_STATUS_IE_WITHIN_PFCP_SESSION_MODIFICATION_REQUEST)
            .filter_map(|q| q.child(t::QER_ID))
            .filter_map(|q| ies::read_uint(q).ok())
            .filter_map(|id| {
                self.rate_status_report(
                    session,
                    id as u32,
                    t::PACKET_RATE_STATUS_REPORT_IE_WITHIN_PFCP_SESSION_MODIFICATION_RESPONSE,
                )
            })
            .collect();
        // The TSN AF's management containers for the session's bridge (ADR
        // 0015), checked before anything changes.
        let tsc = tsc_containers(request, session.bridge_port.is_some()).map_err(|r| (cp_seid, r))?;
        let srrs_before = session.srrs.clone();
        let atsss_before = session.atsss.clone();
        let teids_before = chosen_teids(session);
        let mut allocated = Vec::new();
        let had_ue = session.ue_allocated;
        let applied = match self.apply_modification(session, request, &mut allocated) {
            Ok(a) => a,
            Err(reject) => {
                let failed_ue = session.ue_allocated;
                (
                    session.pdrs,
                    session.fars,
                    session.qers,
                    session.urrs,
                    session.report_armed,
                    session.cp_seid,
                    session.peer,
                    session.bar,
                    session.ue_allocated,
                ) = backup;
                session.srrs = srrs_before;
                session.atsss = atsss_before;
                self.release_teids(allocated);
                // Addresses chosen for the failed request go back.
                self.release_ue(UeAllocated {
                    v4: failed_ue.v4.filter(|_| had_ue.v4.is_none()),
                    v6: failed_ue.v6.filter(|_| had_ue.v6.is_none()),
                });
                return Err((cp_seid, reject));
            }
        };
        let teids_after = chosen_teids(session);
        self.release_teids(teids_before.difference(&teids_after).copied());
        let cp_seid = session.cp_seid;
        let atsss_parameters = self.provide_atsss(session, request);
        let mbr = session.mbr;
        derive_qos(session);
        self.classify(session);
        self.install(session);
        if session.mbr != mbr {
            self.police(session);
        }
        self.limit_packet_rates(session);
        self.track_usage(session);
        self.start_monitoring(session);
        start_mac_reporting(session);
        self.route_uplink(session);
        for old in applied.end_markers {
            let Some(gnb) = old.address(true, self.n3_v6.is_some()) else {
                continue;
            };
            match self.datapath.send_end_marker(old.teid, gnb) {
                Ok(()) => tracing::info!(%gnb, teid = old.teid, "end marker sent"),
                Err(e) => tracing::warn!(error = %e, "sending an end marker failed"),
            }
        }
        self.release_held(session);
        // The session's UE addresses, once no PDR has them.
        let unused = UeAllocated {
            v4: session
                .ue_allocated
                .v4
                .filter(|a| !session.pdrs.values().any(|p| p.ue_ipv4 == Some(*a))),
            v6: session
                .ue_allocated
                .v6
                .filter(|a| !session.pdrs.values().any(|p| p.ue_ipv6 == Some(*a))),
        };
        self.release_ue(unused);
        if unused.v4.is_some() {
            session.ue_allocated.v4 = None;
        }
        if unused.v6.is_some() {
            session.ue_allocated.v6 = None;
        }
        let from_cp = cp_function_pdrs(session);
        let teids = pdr_teid_map(session);
        let mut ies = self.pdr_teids(t::CREATED_PDR, applied.chosen, applied.ue_chosen, &from_cp, &teids);
        ies.extend(self.pdr_teids(t::UPDATED_PDR, applied.updated, Vec::new(), &from_cp, &teids));
        ies.extend(applied.removed_reports);
        ies.extend(atsss_parameters.map(|p| p.to_ie()));
        session.stopped.extend(applied.stopped);
        ies.extend(rate_reports);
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
        // The NW-TT answers the TSN AF in the response.
        let mut static_changes = Vec::new();
        if !tsc.is_empty() {
            let network = session.ethernet;
            let now = Instant::now();
            self.with_bridge(network, |b| {
                for (scope, container) in tsc {
                    let Some((answer, changes)) = b.handle(scope, &container, seid, now) else {
                        continue;
                    };
                    static_changes.extend(changes);
                    if let Some(answer) = answer {
                        ies.push(tsn_container(scope, answer).to_ie(corus_pfcp::tsn::tsc_ie::RESPONSE));
                    }
                }
            });
        }
        self.apply_statics(&sessions, static_changes);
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
        // The URRs' counts with the rules as they were; again at the end,
        // with the rules changed, so what a PDR or QoS flow leaving a URR
        // had counted stays counted (Urr::count).
        self.observe_urrs(session);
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
            let new = chosen_of(id, pdr.teid, pdr.chosen, pdr.chosen_for, pdr.redundant);
            allocated.extend(new.iter().map(|c| c.1));
            chosen.extend(new);
            session.pdrs.insert(id, pdr);
        }
        let mut updated = Vec::new();
        for ie in request.all(t::UPDATE_PDR) {
            let id = ies::read_uint(ie.child(t::PDR_ID).ok_or(Reject::missing(t::PDR_ID))?)? as u16;
            let pdi = ie.child(t::PDI).map(|p| self.parse_pdi(p, &mut choose_ids)).transpose();
            // A TEID chosen before the error is known still needs freeing.
            if let Ok(Some(p)) = &pdi {
                let new = chosen_of(id, p.teid, p.chosen, p.chosen_for, p.redundant.flatten());
                allocated.extend(new.iter().map(|c| c.1));
            }
            let pdi = pdi.map_err(|r| r.rule(RULE_PDR, u32::from(id)))?;
            let pdr = session
                .pdrs
                .get_mut(&id)
                .ok_or(Reject::failed(RULE_PDR, u32::from(id)))?;
            if let Some(p) = pdi {
                updated.extend(chosen_of(id, p.teid, p.chosen, p.chosen_for, p.redundant.flatten()));
                // Without Redundant Transmission Detection Parameters, the
                // second F-TEID stays; null length removes it.
                if let Some(r) = p.redundant {
                    pdr.redundant = r;
                }
                pdr.source_interface = p.source_interface;
                pdr.teid = p.teid;
                pdr.chosen = p.chosen;
                pdr.chosen_for = p.chosen_for;
                pdr.ue_ipv4 = p.ue_ipv4;
                pdr.ue_ipv6 = p.ue_ipv6;
                pdr.sdf = p.sdf;
                pdr.network_instance = p.network_instance;
                pdr.choose_ue = p.choose_ue;
                pdr.application = p.application;
                pdr.framed = p.framed;
                pdr.access = p.access;
            }
            if let Some(far) = ie.child(t::FAR_ID) {
                pdr.far_id = Some(ies::read_uint(far)? as u32);
            }
            if let Some(mar) = ie.child(t::MAR_ID) {
                pdr.mar_id = Some(ma::read_mar_id(mar)?);
            }
            if let Some(ohr) = read_ohr(ie)? {
                pdr.outer_header_removal = Some(ohr);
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
            if let Some(redundant) = read_redundant_forwarding(ie)? {
                far.redundant = redundant;
            }
            if let Some(parameters) = ie.child(t::UPDATE_FORWARDING_PARAMETERS) {
                if let Some(m) = parameters.child(t::TRANSPORT_LEVEL_MARKING) {
                    far.tos = read_tos(m)?;
                }
                if let Some(n) = parameters.child(t::NETWORK_INSTANCE) {
                    far.network_instance = Some(ies::read_network_instance(n)?);
                }
                if let Some(i) = interface_type(parameters) {
                    far.interface_type = Some(i);
                }
                if let Some(p) = parameters.child(t::FORWARDING_POLICY) {
                    far.forwarding_policy = Some(ies::read_forwarding_policy(p)?);
                }
                if let Some(r) = parameters.child(t::REDIRECT_INFORMATION) {
                    far.redirect = Some(ies::RedirectInformation::from_ie(r)?);
                }
                if let Some(d) = parameters
                    .child(t::DESTINATION_INTERFACE)
                    .and_then(|d| d.octets())
                    .and_then(|o| o.first())
                {
                    far.destination = Some(d & 0x0f);
                }
                if let Some(ohc) = parameters.child(t::OUTER_HEADER_CREATION)
                    && let (_, Some(n6)) = read_ohc(ohc, id)?
                {
                    far.n6_tunnel = Some(n6);
                    far.outer_header = None;
                } else if let Some(ohc) = parameters.child(t::OUTER_HEADER_CREATION) {
                    let new = OuterHeaderCreation::from_ie(ohc)?;
                    far.n6_tunnel = None;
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
        self.check_far_targets(session)?;
        self.check_framed_routes(session)?;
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
        let counts = self.counts(session);
        let non_3gpp = self.non_3gpp_counts(session);
        for ie in request.all(t::CREATE_URR) {
            let (id, mut urr) = parse_urr(ie)?;
            let counted = urr.count(measured(session, &counts, &non_3gpp, id));
            urr.reported = counted;
            urr.quota_base = counted;
            urr.last_counted = counted;
            session.urrs.insert(id, urr);
        }
        for ie in request.all(t::UPDATE_URR) {
            let id = rule_id(ie, t::URR_ID)?;
            let raw = measured(session, &counts, &non_3gpp, id);
            let urr = session.urrs.get_mut(&id).ok_or(Reject::failed(RULE_URR, id))?;
            let counted = urr.count(raw);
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
        // SRRs (QoS monitoring, §5.39.2): what stops is reported.
        let now = Instant::now();
        let mut stopped = Vec::new();
        for ie in request.all(t::CREATE_SRR) {
            let (id, srr) = Srr::parse(ie, now)?;
            session.srrs.insert(id, srr);
        }
        for ie in request.all(t::UPDATE_SRR) {
            let id = rule_id(ie, t::SRR_ID)? as u8;
            let srr = session.srrs.get_mut(&id).ok_or(Reject::failed(RULE_SRR, id.into()))?;
            let reports = srr.update(ie, &counts, now)?;
            if !reports.is_empty() {
                stopped.push(monitoring::session_report(id, reports));
            }
        }
        for ie in request.all(t::REMOVE_SRR) {
            let id = rule_id(ie, t::SRR_ID)? as u8;
            if let Some(srr) = session.srrs.remove(&id) {
                let reports = srr.stop(&counts, now);
                if !reports.is_empty() {
                    stopped.push(monitoring::session_report(id, reports));
                }
            }
        }
        // The BAR.
        if let Some(ie) = request.ie(t::CREATE_BAR) {
            session.bar = Some(parse_bar(ie)?);
        }
        if let Some(ie) = request.ie(t::UPDATE_BAR_86) {
            let id = ies::read_uint(ie.child(t::BAR_ID).ok_or(Reject::missing(t::BAR_ID))?)? as u8;
            match session.bar.as_mut() {
                Some(bar) if bar.id == id => update_bar(bar, ie)?,
                _ => return Err(Reject::new(cause::RULE_CREATION_MODIFICATION_FAILURE)),
            }
        }
        if request.ie(t::REMOVE_BAR).is_some() {
            session.bar = None;
        }
        for ie in request.all(t::REMOVE_PDR) {
            let id = ies::read_uint(ie.child(t::PDR_ID).ok_or(Reject::missing(t::PDR_ID))?)? as u16;
            session.pdrs.remove(&id);
        }
        for ie in request.all(t::REMOVE_FAR) {
            session.fars.remove(&rule_id(ie, t::FAR_ID)?);
        }
        // MARs (ATSSS, ADR 0014), and what the SMF knows of the accesses'
        // availability (§5.20.2.3).
        for ie in request.all(t::CREATE_MAR) {
            let mar = ma::Mar::from_ie(ie)?;
            session.atsss.mars.insert(mar.id, mar);
        }
        for ie in request.all(t::UPDATE_MAR) {
            let id = ma::read_mar_id(ie.child(t::MAR_ID).ok_or(Reject::missing(t::MAR_ID))?)?;
            let failed = || Reject::failed(RULE_MAR, u32::from(id));
            let mar = session.atsss.mars.get_mut(&id).ok_or_else(failed)?;
            mar.update(ie).map_err(|_| failed())?;
        }
        for ie in request.all(t::REMOVE_MAR) {
            let id = ma::read_mar_id(ie.child(t::MAR_ID).ok_or(Reject::missing(t::MAR_ID))?)?;
            session.atsss.mars.remove(&id);
        }
        for ie in request.all(t::ACCESS_AVAILABILITY_INFORMATION) {
            let (access, available) = ma::read_access_availability(ie)?;
            session.atsss.available[atsss::index(access)] = available;
        }
        if let Some(ie) = request.ie(t::PROVIDE_ATSSS_CONTROL_INFORMATION) {
            session.atsss.control = Some(ma::AtsssControl::from_ie(ie)?);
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
            session.buffer_until = None;
        }
        let ue_chosen = self.choose_ue_addresses(session)?;
        check_headers(session, self.n3_v6.is_some())?;
        self.check_mars(session)?;
        self.observe_urrs(session);
        Ok(Modified {
            chosen,
            updated,
            ue_chosen,
            end_markers,
            removed_reports,
            stopped,
        })
    }

    /// Brings each URR's count up to the session's counts under its rules
    /// now.
    fn observe_urrs(&self, session: &mut Session) {
        let counts = self.counts(session);
        let non_3gpp = self.non_3gpp_counts(session);
        let raw: HashMap<u32, Usage> = session
            .urrs
            .keys()
            .map(|id| (*id, measured(session, &counts, &non_3gpp, *id)))
            .collect();
        for (id, urr) in session.urrs.iter_mut() {
            urr.count(raw[id]);
        }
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
        let mut reports = self.usage_reports(&mut session, t::USAGE_REPORT_79, ies::report_trigger::TERMR, |_, _| {
            true
        });
        // The packet rate status of the QERs whose CP function asked for it
        // (RCSR, TS 29.244 §5.4.15.2).
        let rcsr: Vec<u32> = session.qers.iter().filter(|(_, q)| q.rcsr).map(|(id, _)| *id).collect();
        reports.extend(
            rcsr.into_iter()
                .filter_map(|id| self.rate_status_report(&session, id, t::PACKET_RATE_STATUS_REPORT)),
        );
        // QoS monitoring stops: its last measurements (§7.5.7.3).
        let counts = self.counts(&session);
        let now = Instant::now();
        reports.extend(std::mem::take(&mut session.stopped));
        reports.extend(session.srrs.iter().filter_map(|(id, srr)| {
            let r = srr.stop(&counts, now);
            (!r.is_empty()).then(|| monitoring::session_report(*id, r))
        }));
        self.tear_down(&mut session);
        tracing::info!(local_seid = seid, "PFCP session deleted");
        Ok((session.cp_seid, reports))
    }

    /// Remove a session's rules from the datapath.
    /// The session's framed routes, to their downlink rule keys, in the
    /// datapath: those it no longer has removed, new or changed ones set.
    fn set_framed_routes(&self, session: &mut Session, wanted: Vec<(ies::FramedRoute, u64)>) {
        if wanted == session.framed {
            return;
        }
        let mut owners = self.framed_routes.lock().unwrap_or_else(|e| e.into_inner());
        for (route, _) in session
            .framed
            .iter()
            .filter(|(r, _)| !wanted.iter().any(|(w, _)| w == r))
        {
            if owners.get(route) == Some(&session.index) {
                owners.remove(route);
                let _ = self.datapath.set_framed_route(*route, None);
            }
        }
        for (route, key) in wanted.iter().filter(|w| !session.framed.contains(w)) {
            tracing::info!(%route, "framed route");
            owners.insert(*route, session.index);
            if let Err(e) = self.datapath.set_framed_route(*route, Some(*key)) {
                tracing::warn!(error = %e, %route, "installing a framed route failed");
            }
        }
        session.framed = wanted;
    }

    fn tear_down(&self, session: &mut Session) {
        // Its DS-TT port, and the static filtering entries to it.
        if let Some(port) = session.bridge_port.take() {
            let changes = self
                .with_bridge(session.ethernet, |b| b.release(port))
                .unwrap_or_default();
            self.apply_statics(&HashMap::new(), changes);
        }
        self.release_ue(std::mem::take(&mut session.ue_allocated));
        self.release_pmf_ports(session.atsss.pmf_ports.drain(..).map(|(_, p)| p));
        if let Some((ue, _)) = session.routed.take() {
            self.routing.route(ue, None);
        }
        self.release_teids(chosen_teids(session));
        for key in session.usage_keys.drain(..) {
            self.datapath.untrack_usage(key);
        }
        if let Some(ue) = session.policed.take() {
            let _ = self.datapath.set_policer(ue, None);
        }
        if session.rates.take().is_some() {
            let _ = self.datapath.set_packet_rates(session.index, None);
        }
        if session.non_ip_address.take().is_some() {
            let _ = self.datapath.set_non_ip(session.index, None);
        }
        self.set_framed_routes(session, Vec::new());
        if !session.proxies.is_empty() {
            let mut owners = self.proxies.lock().unwrap_or_else(|e| e.into_inner());
            for (key, _) in session.proxies.drain(..) {
                if owners.get(&key) == Some(&session.index) {
                    owners.remove(&key);
                    let _ = self.datapath.set_proxy(key, None);
                }
            }
        }
        if !session.macs.is_empty() {
            let mut owners = self.macs.lock().unwrap_or_else(|e| e.into_inner());
            for key in session.macs.drain(..) {
                if owners.get(&key) == Some(&session.index) {
                    owners.remove(&key);
                    let _ = self.datapath.set_mac(key, None);
                }
            }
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

    /// Limit the session's traffic to its QER's MBR (the session AMBR).
    fn police(&self, session: &mut Session) {
        let Some((uplink_kbps, downlink_kbps)) = session.mbr else {
            // No MBR any more: no limit.
            if let Some(ue) = session.policed.take() {
                let _ = self.datapath.set_policer(ue, None);
            }
            return;
        };
        let key = session.index;
        let policer = Policer {
            uplink: Bucket::for_rate(uplink_kbps.saturating_mul(1000)),
            downlink: Bucket::for_rate(downlink_kbps.saturating_mul(1000)),
            gbr: 0,
        };
        match self.datapath.set_policer(key, Some(policer)) {
            Ok(()) => session.policed = Some(key),
            Err(e) => tracing::warn!(error = %e, "limiting the session's rate failed"),
        }
    }

    /// Limit the session's packet rates as its QERs say (TS 29.244
    /// §5.4.15), installing the windows anew when that changes; a
    /// Packet Rate Status given applies first, until its validity time:
    /// once, from the message that gave it.
    fn limit_packet_rates(&self, session: &mut Session) {
        let setup = RateSetup::of(session);
        let given = setup.windows.iter().flatten().flatten().any(|w| w.initial.is_some());
        for qer in session.qers.values_mut() {
            qer.rate_status = None;
        }
        if !given && session.rates.as_ref().map(RateSetup::limits) == Some(setup.limits()) {
            return;
        }
        if setup.is_empty() {
            if session.rates.take().is_some() {
                let _ = self.datapath.set_packet_rates(session.index, None);
            }
            return;
        }
        let now_ns = self.datapath.clock_ns();
        let now = std::time::SystemTime::now();
        let mut rates = PacketRates::default();
        for (direction, slots) in setup.windows.iter().enumerate() {
            for (i, slot) in slots.iter().enumerate() {
                let Some(w) = slot else { continue };
                let window = if direction == 0 {
                    &mut rates.uplink[i]
                } else {
                    &mut rates.downlink[i]
                };
                window.max = w.max;
                window.unit_ns = w.unit_ns;
                // The status's packets, until its validity time.
                if let Some(initial) = w.initial
                    && let Ok(left) = initial.until.duration_since(now)
                {
                    window.initial = initial.packets;
                    window.initial_end_ns = now_ns + left.as_nanos() as u64;
                }
            }
        }
        match self.datapath.set_packet_rates(session.index, Some(rates)) {
            Ok(()) => {
                tracing::info!(local_seid = session.index, "packet rates limited");
                session.rates = Some(setup);
            }
            Err(e) => tracing::warn!(error = %e, "limiting the session's packet rates failed"),
        }
    }

    /// A Packet Rate Status Report (IE type `ty`) for QER `qer_id`: the
    /// packets its rates still allow, from the datapath's counts, and
    /// until when.
    fn rate_status_report(&self, session: &Session, qer_id: u32, ty: u16) -> Option<Ie> {
        let rate = session.qers.get(&qer_id)?.packet_rate?;
        let windows = session
            .rates
            .as_ref()
            .and_then(|_| self.datapath.packet_rates(session.index))
            .unwrap_or_default();
        let now_ns = self.datapath.clock_ns();
        let mut status = ies::PacketRateStatus::default();
        let mut end_ns = u64::MAX;
        for (direction, (base, additional)) in [
            (rate.uplink, rate.additional_uplink),
            (rate.downlink, rate.additional_downlink),
        ]
        .into_iter()
        .enumerate()
        {
            let Some(base) = base else { continue };
            let (max, unit_ns) = window_limit(base, additional);
            let slot = session.rates.as_ref().and_then(|r| {
                r.windows[direction]
                    .iter()
                    .position(|w| w.is_some_and(|w| w.qer == qer_id))
            });
            let w = slot.map(|i| {
                if direction == 0 {
                    windows.uplink[i]
                } else {
                    windows.downlink[i]
                }
            });
            let initial_extra = slot
                .and_then(|i| session.rates.as_ref()?.windows[direction][i]?.initial)
                .map_or(0, |i| i.extra);
            // The packets left and the additional ones among them (for
            // exception reports; the last used), and until when.
            let (left, extra, end) = match w {
                Some(w) if w.initial_end_ns > now_ns => {
                    (w.initial.saturating_sub(w.count), initial_extra, w.initial_end_ns)
                }
                Some(w) if now_ns.wrapping_sub(w.start_ns) < unit_ns => (
                    max.saturating_sub(w.count),
                    max - u64::from(base.max),
                    w.start_ns + unit_ns,
                ),
                _ => (max, max - u64::from(base.max), now_ns + unit_ns),
            };
            end_ns = end_ns.min(end);
            let extra = extra.min(left);
            let count = |n: u64| Some(n.min(u64::from(u16::MAX)) as u16);
            if direction == 0 {
                status.uplink = count(left - extra);
                status.additional_uplink = additional.and(count(extra));
            } else {
                status.downlink = count(left - extra);
                status.additional_downlink = additional.and(count(extra));
            }
        }
        let until = std::time::SystemTime::now() + std::time::Duration::from_nanos(end_ns.saturating_sub(now_ns));
        status.validity_time = ntp(until);
        Some(Ie::grouped(ty, vec![ies::qer_id(qer_id), status.to_ie()]))
    }

    /// Count the session's traffic if it has URRs, for each of its QoS
    /// flows.
    fn track_usage(&self, session: &mut Session) {
        let wanted: Vec<FlowPolicerKey> = match session.index {
            // PMF measurements count packets too (ADR 0014).
            index if !session.urrs.is_empty() || !session.srrs.is_empty() || !session.atsss.pmf_ports.is_empty() => {
                let mut qfis: Vec<u8> = session.pdrs.values().map(|p| pdr_qfi(session, p)).collect();
                qfis.push(session.qfi);
                qfis.extend(session.srrs.values().flat_map(Srr::qfis));
                qfis.sort_unstable();
                qfis.dedup();
                // An MA PDU session's traffic is counted per access (ADR
                // 0014).
                let accesses: &[u8] = if session.atsss.is_multi_access(&session.pdrs) {
                    &[0, ACCESS_NON_3GPP]
                } else {
                    &[0]
                };
                qfis.into_iter()
                    .flat_map(|qfi| {
                        accesses.iter().map(move |access| FlowPolicerKey {
                            session: index,
                            qfi,
                            access: *access,
                            _pad: [0; 2],
                        })
                    })
                    .collect()
            }
            _ => Vec::new(),
        };
        for gone in session.usage_keys.iter().filter(|k| !wanted.contains(k)) {
            self.datapath.untrack_usage(*gone);
        }
        let mut tracked = Vec::new();
        for key in wanted {
            if session.usage_keys.contains(&key) {
                tracked.push(key);
                continue;
            }
            match self.datapath.track_usage(key) {
                Ok(()) => tracked.push(key),
                Err(e) => tracing::warn!(error = %e, "counting the session's traffic failed"),
            }
        }
        session.usage_keys = tracked;
    }

    /// Usage Report IEs (of `ie_type`, by message) for the session's URRs
    /// that `due` selects, with `trigger`: the traffic since each one's
    /// last report.
    fn usage_reports(
        &self,
        session: &mut Session,
        ie_type: u16,
        trigger: u32,
        mut due: impl FnMut(u32, &Urr) -> bool,
    ) -> Vec<Ie> {
        self.usage_reports_with(session, ie_type, |id, u| due(id, u).then_some(trigger))
    }

    /// Usage Report IEs for the URRs `due` gives triggers for.
    fn usage_reports_with(
        &self,
        session: &mut Session,
        ie_type: u16,
        mut due: impl FnMut(u32, &Urr) -> Option<u32>,
    ) -> Vec<Ie> {
        let counts = self.counts(session);
        let non_3gpp = self.non_3gpp_counts(session);
        let counted: HashMap<u32, Usage> = session
            .urrs
            .keys()
            .map(|id| (*id, measured(session, &counts, &non_3gpp, *id)))
            .collect();
        // The application a URR's PDRs detect, for start and stop reports.
        let applications: HashMap<u32, String> = session
            .urrs
            .keys()
            .filter_map(|id| {
                let app = session
                    .pdrs
                    .values()
                    .filter(|p| p.urr_ids.contains(id))
                    .find_map(|p| p.application.clone())?;
                Some((*id, app))
            })
            .collect();
        let now = Instant::now();
        let end = ies::ntp_now();
        let mut out = Vec::new();
        let mut macs_reported = false;
        for (id, urr) in session.urrs.iter_mut() {
            let Some(trigger) = due(*id, urr) else { continue };
            let counted = urr.count(counted[id]);
            urr.update(counted, now);
            let mut report = vec![
                ies::urr_id(*id),
                ies::ur_seqn(urr.seqn),
                ies::usage_report_trigger(trigger),
                ies::start_time(urr.since),
                ies::end_time(end),
            ];
            // A report of MAC addresses alone has no measurements, and the
            // measurement goes on (§5.2.2.3.1).
            let macs_only = trigger == ies::report_trigger::MACAR;
            if trigger & ies::report_trigger::MACAR != 0 {
                report.push(ethernet_traffic_information(
                    &session.macs_detected,
                    &session.macs_removed,
                ));
                macs_reported = true;
            }
            if macs_only {
                out.push(Ie::grouped(ie_type, report));
                urr.seqn = urr.seqn.wrapping_add(1);
                continue;
            }
            if urr.method & ies::MEASUREMENT_METHOD_VOLUM != 0 {
                let delta = counted.since(&urr.reported);
                report.push(
                    ies::VolumeMeasurement {
                        uplink_octets: delta.uplink_octets,
                        downlink_octets: delta.downlink_octets,
                        uplink_packets: delta.uplink_packets,
                        downlink_packets: delta.downlink_packets,
                    }
                    .to_ie(),
                );
            }
            if urr.method & ies::MEASUREMENT_METHOD_DURAT != 0 {
                let seconds = (urr.duration - urr.duration_reported).as_secs();
                report.push(ies::uint(t::DURATION_MEASUREMENT, seconds, 4));
            }
            // Start or stop of an application's traffic (§8.2.73).
            if trigger & (ies::report_trigger::START | ies::report_trigger::STOPT) != 0
                && let Some(app) = applications.get(id)
            {
                report.push(Ie::grouped(
                    t::APPLICATION_DETECTION_INFORMATION,
                    vec![Ie::new(t::APPLICATION_ID, app.as_bytes().to_vec())],
                ));
            }
            out.push(Ie::grouped(ie_type, report));
            urr.seqn = urr.seqn.wrapping_add(1);
            urr.reported = counted;
            urr.duration_reported = urr.duration;
            urr.since = end;
        }
        if macs_reported {
            session.macs_detected.clear();
            session.macs_removed.clear();
        }
        out
    }

    /// The traffic of each of the session's QoS flows so far, by QFI, what
    /// userspace sent included.
    fn counts(&self, session: &Session) -> HashMap<u8, Usage> {
        // Over both accesses, for an MA PDU session.
        let mut out: HashMap<u8, Usage> = HashMap::new();
        for (qfi, usage) in session
            .usage_keys
            .iter()
            .filter_map(|k| Some((k.qfi, self.datapath.usage(*k)?)))
        {
            let e = out.entry(qfi).or_default();
            *e = e.plus(&usage);
        }
        for (qfi, sent) in &session.sent {
            let e = out.entry(*qfi).or_default();
            *e = e.plus(sent);
        }
        out
    }

    /// An MA PDU session's counts over non-3GPP access, by QFI (ADR 0014).
    fn non_3gpp_counts(&self, session: &Session) -> HashMap<u8, Usage> {
        session
            .usage_keys
            .iter()
            .filter(|k| k.access == ACCESS_NON_3GPP)
            .filter_map(|k| Some((k.qfi, self.datapath.usage(*k)?)))
            .collect()
    }

    /// Start measuring the flows of new QoS monitoring from the counts as
    /// they are now, once the datapath counts them, so that traffic right
    /// after the SRR is created is not missed.
    fn start_monitoring(&self, session: &mut Session) {
        if session.srrs.is_empty() {
            return;
        }
        let counts = self.counts(session);
        let now = Instant::now();
        for srr in session.srrs.values_mut() {
            srr.start(&counts, now);
        }
    }

    /// Packet delay measurement (QFQM, TS 29.244 §5.24.4.3): a QoS
    /// monitoring packet down each measured flow of the sessions that
    /// forward to a gNB. Each second, from the N4 task.
    pub fn send_qos_monitoring_packets(&self) {
        let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        for session in sessions.values_mut() {
            let Some(rule) = session.forwarding else { continue };
            let teid = u32::from_be_bytes(rule.teid.to_ne_bytes());
            let to = SocketAddr::new(rule.far_end(), corus_upf_common::GTPU_PORT);
            let qfis: std::collections::BTreeSet<u8> = session.srrs.values().flat_map(Srr::delay_qfis).collect();
            for qfi in qfis {
                let stamp = corus_gtpu::ntp_timestamp(std::time::SystemTime::now());
                if let Err(e) = self
                    .datapath
                    .send_g_pdu(&corus_gtpu::qos_monitoring_g_pdu(teid, qfi, stamp), to)
                {
                    tracing::debug!(error = %e, %to, "QoS monitoring packet not sent");
                    continue;
                }
                for srr in session.srrs.values_mut() {
                    srr.sent(qfi, stamp);
                }
            }
        }
    }

    /// The gNB's answer to a QoS monitoring packet: an uplink PDU session
    /// container with the QMP flag on the tunnel `teid`, received at
    /// `received` (NTP).
    pub fn qos_monitoring_answer(&self, teid: u32, qfi: u8, fields: &corus_gtpu::QosMonitoring, received: u64) {
        let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        let session = sessions
            .values_mut()
            .find(|s| s.pdrs.values().any(|p| p.teid == Some(teid)));
        if let Some(session) = session {
            for srr in session.srrs.values_mut() {
                srr.answered(qfi, fields, received);
            }
        }
    }

    /// NW-TT notifications due by `now` (TS 24.539 §6.2.2, §6.3.2; ADR
    /// 0015): where to send each, and its TSC Management Information IE,
    /// for a Session Report Request with TMIR.
    pub fn due_tsc_reports(&self, now: Instant) -> Vec<((SocketAddr, u64), Ie)> {
        let sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        let mut bridges = self.bridges.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = Vec::new();
        for bridge in bridges.values_mut() {
            for (seid, scope, container) in bridge.due(now) {
                let Some(s) = sessions.get(&seid) else {
                    continue;
                };
                let ie = tsn_container(scope, container).to_ie(corus_pfcp::tsn::tsc_ie::REPORT);
                out.push(((s.peer, s.cp_seid), ie));
            }
        }
        out
    }

    /// QoS monitoring reports due by `now` (TS 29.244 §5.39.4), and those of
    /// monitoring stopped: where to send each session's, and its Session
    /// Report IEs, one per SRR.
    pub fn due_session_reports(&self, now: Instant) -> Vec<((SocketAddr, u64), Vec<Ie>)> {
        let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = Vec::new();
        for session in sessions.values_mut() {
            if session.srrs.is_empty() && session.stopped.is_empty() {
                continue;
            }
            let counts = self.counts(session);
            let mut reports = std::mem::take(&mut session.stopped);
            for (id, srr) in session.srrs.iter_mut() {
                let due = srr.due(&counts, now);
                if !due.is_empty() {
                    reports.push(monitoring::session_report(*id, due));
                }
            }
            if !reports.is_empty() {
                out.push(((session.peer, session.cp_seid), reports));
            }
        }
        out
    }

    /// Usage reports that are due by `now` (TS 29.244 §5.2.2.2): where to
    /// send each session's, and its Usage Report IEs, one per URR with all
    /// its triggers. A session with a quota used up stops forwarding.
    pub fn due_usage_reports(&self, now: Instant) -> Vec<((SocketAddr, u64), Vec<Ie>)> {
        use ies::report_trigger as rt;
        let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = Vec::new();
        for session in sessions.values_mut() {
            self.age_macs(session, now);
            let macs_changed = !session.macs_detected.is_empty() || !session.macs_removed.is_empty();
            let counts = self.counts(session);
            let non_3gpp = self.non_3gpp_counts(session);
            let counted: HashMap<u32, Usage> = session
                .urrs
                .keys()
                .map(|id| (*id, measured(session, &counts, &non_3gpp, *id)))
                .collect();
            let mut used_up = false;
            for (id, urr) in session.urrs.iter_mut() {
                let counted = urr.count(counted[id]);
                let active = urr.update(counted, now);
                let asked = |trigger: u32| urr.triggers & trigger != 0;
                let mut due = 0;
                if urr.next_due.is_some_and(|d| d <= now) {
                    due |= rt::PERIO;
                    urr.next_due = urr.period.map(|p| now + p);
                }
                // Quotas: used up, the traffic stops; reported if asked.
                let used = counted.since(&urr.quota_base);
                if !urr.exhausted
                    && urr
                        .quota
                        .is_some_and(|q| q.reached(used.uplink_octets, used.downlink_octets))
                {
                    urr.exhausted = true;
                    used_up = true;
                    if asked(rt::VOLQU) {
                        due |= rt::VOLQU;
                    }
                }
                if !urr.exhausted
                    && urr
                        .time_quota
                        .is_some_and(|q| urr.duration.saturating_sub(urr.time_quota_base) >= q)
                {
                    urr.exhausted = true;
                    used_up = true;
                    if asked(rt::TIMQU) {
                        due |= rt::TIMQU;
                    }
                }
                // Thresholds, since the last report.
                let since = counted.since(&urr.reported);
                if asked(rt::VOLTH)
                    && urr
                        .threshold
                        .is_some_and(|v| v.reached(since.uplink_octets, since.downlink_octets))
                {
                    due |= rt::VOLTH;
                }
                if asked(rt::TIMTH)
                    && urr
                        .time_threshold
                        .is_some_and(|t| urr.duration.saturating_sub(urr.duration_reported) >= t)
                {
                    due |= rt::TIMTH;
                }
                let idle = now.saturating_duration_since(urr.last_traffic);
                if asked(rt::QUHTI) && !urr.holding_reported && urr.quota_holding.is_some_and(|h| idle >= h) {
                    urr.holding_reported = true;
                    due |= rt::QUHTI;
                }
                // Start of traffic; its stop after the Inactivity Detection
                // Time.
                if asked(rt::START) && active && !urr.started {
                    urr.started = true;
                    due |= rt::START;
                }
                if asked(rt::STOPT) && urr.started && urr.inactivity.is_some_and(|i| idle >= i) {
                    urr.started = false;
                    due |= rt::STOPT;
                }
                // MAC addresses detected or removed (§5.13.5).
                if asked(rt::MACAR_REPORTING) && macs_changed {
                    due |= rt::MACAR;
                }
                urr.pending |= due;
            }
            // Linked usage reporting: a URR reports with those it is linked
            // to (§5.2.2.4).
            let reporting: Vec<u32> = session
                .urrs
                .iter()
                .filter(|(_, u)| u.pending != 0)
                .map(|(id, _)| *id)
                .collect();
            for urr in session.urrs.values_mut() {
                if urr.triggers & rt::LIUSA_REPORTING != 0
                    && urr.pending == 0
                    && urr.linked.iter().any(|l| reporting.contains(l))
                {
                    urr.pending = rt::LIUSA;
                }
            }
            let reports = self.usage_reports_with(session, t::USAGE_REPORT_80, |_, u| {
                (u.pending != 0).then_some(u.pending)
            });
            for urr in session.urrs.values_mut() {
                urr.pending = 0;
            }
            if used_up {
                tracing::info!(cp_seid = session.cp_seid, "a quota is used up; traffic dropped");
                self.install(session);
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

    fn parse_pdi(&self, pdi: &Ie, choose_ids: &mut HashMap<u16, u32>) -> Result<Pdi, Reject> {
        let source_interface = pdi
            .child(t::SOURCE_INTERFACE)
            .and_then(|s| s.octets())
            .and_then(|o| o.first())
            .map(|i| i & 0x0f)
            .ok_or(Reject::missing(t::SOURCE_INTERFACE))?;
        let mut chosen = false;
        let mut chosen_for = (false, false);
        let teid = match pdi.child(t::F_TEID).map(FTeid::from_ie).transpose()? {
            Some(FTeid::Assigned { teid, .. }) => Some(teid),
            Some(FTeid::Choose { choose_id, ipv4, ipv6 }) => {
                // IPv6 from a dual-stack N3 only (ADR 0007); from the CP
                // function's N4 address, IPv4 only.
                let n3_v6 = self.n3_v6.is_some() && source_interface != interface::CP_FUNCTION;
                if !ipv4 && !(ipv6 && n3_v6) {
                    tracing::warn!(ipv4, ipv6, "no N3 address of the family asked for");
                    return Err(Reject::new(cause::INVALID_F_TEID_ALLOCATION_OPTION));
                }
                chosen_for = (ipv4, ipv6 && n3_v6);
                chosen = true;
                Some(match choose_id {
                    Some(c) => *choose_ids.entry(u16::from(c)).or_insert_with(|| self.allocate_teid()),
                    None => self.allocate_teid(),
                })
            }
            None => None,
        };
        let choose_ue = pdi
            .child(t::UE_IP_ADDRESS)
            .map(ies::ChooseUe::from_ie)
            .transpose()?
            .flatten();
        // Addresses given beside the ones to choose (V4 or V6 set) count.
        let ue = pdi.child(t::UE_IP_ADDRESS).map(ies::UeIp::from_ie).transpose()?;
        let (ue_ipv4, ue_ipv6) = (ue.and_then(|u| u.ipv4), ue.and_then(|u| u.ipv6));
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
        let network_instance = pdi
            .child(t::NETWORK_INSTANCE)
            .map(ies::read_network_instance)
            .transpose()?;
        let application = pdi
            .child(t::APPLICATION_ID)
            .and_then(|a| a.octets())
            .map(|o| String::from_utf8_lossy(o).into_owned());
        // Ethernet Packet Filters (ADR 0010): by the peer's (source) MAC
        // address, Ethertype and VLAN ID. MAC ranges, the UE side's MAC
        // address, IP filters on the payload and bidirectional filters
        // named by ID alone are not supported.
        let mut eth_filters = Vec::new();
        for f in pdi.all(t::ETHERNET_PACKET_FILTER) {
            let f = ies::EthernetPacketFilter::from_ie(f)?;
            let by_reference =
                f.id.is_some() && f.macs.is_empty() && f.ethertype.is_none() && f.c_vid.is_none() && f.s_vid.is_none();
            let unsupported = !f.sdf.is_empty()
                || by_reference
                || f.macs
                    .iter()
                    .any(|m| m.destination.is_some() || m.source_upper.is_some() || m.destination_upper.is_some());
            if unsupported {
                tracing::warn!(filter = ?f, "Ethernet Packet Filter not supported");
                return Err(Reject::new(cause::RULE_CREATION_MODIFICATION_FAILURE));
            }
            eth_filters.push(f);
        }
        let ethi = pdi.child(t::ETHERNET_PDU_SESSION_INFORMATION).is_some_and(ies::ethi);
        let proxying = pdi.child(t::PROXYING).map_or(0, ies::read_proxying);
        // Framed-Route and Framed-IPv6-Route (§8.2.109, §8.2.111);
        // Framed-Routing (§8.2.110), the RADIUS routing protocol, is not
        // spoken: the routes are static.
        let framed = pdi
            .all(t::FRAMED_ROUTE)
            .chain(pdi.all(t::FRAMED_IPV6_ROUTE))
            .map(ies::FramedRoute::from_ie)
            .collect::<Result<Vec<_>, _>>()?;
        // Last, so nothing after it can fail once it has a TEID chosen.
        let redundant = match pdi.child(t::REDUNDANT_TRANSMISSION_PARAMETERS) {
            None => None,
            Some(ie) => Some(self.redundant_teid(ie, source_interface, teid.is_some(), choose_ids)?),
        };
        // Source Interface Type 12 or 13: N3 Trusted or Untrusted
        // Non-3GPP Access (§8.2.118).
        let access = match interface_type(pdi) {
            Some(
                ies::interface_type::N3_TRUSTED_NON_3GPP_ACCESS | ies::interface_type::N3_UNTRUSTED_NON_3GPP_ACCESS,
            ) => Access::NonThreeGpp,
            _ => Access::ThreeGpp,
        };
        Ok(Pdi {
            access,
            redundant,
            framed,
            proxying,
            ethi,
            application,
            choose_ue,
            network_instance,
            source_interface,
            teid,
            chosen,
            chosen_for,
            ue_ipv4,
            ue_ipv6,
            sdf,
            eth_filters,
        })
    }

    /// Redundant Transmission Detection Parameters (TS 29.244 §5.24.2.2):
    /// the second Local F-TEID of an uplink PDR with a first, chosen by the
    /// UPF (CHOOSE) or given; `None` for a null-length IE. CHOOSE IDs
    /// group second F-TEIDs apart from first ones. Its Network Instance
    /// is accepted: this UPF has one N3 network.
    fn redundant_teid(
        &self,
        ie: &Ie,
        source_interface: u8,
        has_teid: bool,
        choose_ids: &mut HashMap<u16, u32>,
    ) -> Result<Option<RedundantTeid>, Reject> {
        let Some(d) = ies::RedundantDetection::from_ie(ie).map_err(|_| Reject::new(cause::MANDATORY_IE_INCORRECT))?
        else {
            return Ok(None);
        };
        if !has_teid || !matches!(source_interface, interface::ACCESS | interface::CORE) {
            tracing::warn!("redundant transmission asked for a PDR with no uplink F-TEID");
            return Err(Reject::new(cause::RULE_CREATION_MODIFICATION_FAILURE));
        }
        Ok(Some(match d.fteid {
            FTeid::Assigned { teid, .. } => RedundantTeid {
                teid,
                chosen: false,
                chosen_for: (false, false),
            },
            FTeid::Choose { choose_id, ipv4, ipv6 } => {
                let n3_v6 = self.n3_v6.is_some();
                if !ipv4 && !(ipv6 && n3_v6) {
                    return Err(Reject::new(cause::INVALID_F_TEID_ALLOCATION_OPTION));
                }
                let teid = match choose_id {
                    Some(c) => *choose_ids
                        .entry(0x100 | u16::from(c))
                        .or_insert_with(|| self.allocate_teid()),
                    None => self.allocate_teid(),
                };
                RedundantTeid {
                    teid,
                    chosen: true,
                    chosen_for: (ipv4, ipv6 && n3_v6),
                }
            }
        }))
    }

    fn parse_pdr(&self, ie: &Ie, choose_ids: &mut HashMap<u16, u32>) -> Result<(u16, Pdr), Reject> {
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
                chosen_for: pdi.chosen_for,
                ue_ipv4: pdi.ue_ipv4,
                ue_ipv6: pdi.ue_ipv6,
                far_id,
                precedence,
                sdf: pdi.sdf,
                eth_filters: pdi.eth_filters,
                qer_ids: ids(ie, t::QER_ID)?,
                urr_ids: ids(ie, t::URR_ID)?,
                outer_header_removal: read_ohr(ie)?,
                network_instance: pdi.network_instance,
                ethi: pdi.ethi,
                proxying: pdi.proxying,
                framed: pdi.framed,
                choose_ue: pdi.choose_ue,
                application: pdi.application,
                redundant: pdi.redundant.flatten(),
                access: pdi.access,
                mar_id: ie.child(t::MAR_ID).map(ma::read_mar_id).transpose()?,
            },
        ))
    }

    /// An Ethernet PDU session's uplink came from the MAC address of `key`
    /// (ADR 0010): frames to it go to the session from now on, up to
    /// [`MAX_MACS`] addresses a session. An address seen behind another
    /// UE moves to this one. With `ip`, from an ARP or Neighbour Discovery
    /// frame, and proxying asked for that family, the datapath answers ARP
    /// requests or Neighbour Solicitations for `ip` with the MAC address.
    pub fn learned(&self, session: u32, key: MacKey, ip: Option<std::net::IpAddr>) {
        self.learn(session, key, ip, true);
    }

    /// [`Sessions::learned`]; a new address is reported to the SMF (MACAR)
    /// if `report`.
    fn learn(&self, session: u32, key: MacKey, ip: Option<std::net::IpAddr>, report: bool) {
        let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        let mut owners = self.macs.lock().unwrap_or_else(|e| e.into_inner());
        let Some(s) = sessions.values_mut().find(|s| s.index == session && s.ethernet != 0) else {
            return;
        };
        let proxying =
            s.pdrs.values().fold(0, |f, p| f | p.proxying) | s.fars.values().fold(0, |f, far| f | far.proxying);
        let mut moved = None;
        // A static filtering entry's address stays where the TSN AF put it
        // (ADR 0015).
        let pinned = self
            .statics
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&key)
            .is_some_and(|owner| *owner != session);
        if pinned {
            return;
        }
        if owners.get(&key) != Some(&session) {
            if s.macs.len() >= MAX_MACS {
                tracing::debug!(session, mac = ?key.mac, "too many MAC addresses behind the UE; not learned");
                return;
            }
            s.macs.push(key);
            s.mac_activity.insert(key, (0, Instant::now()));
            if s.macar && report {
                s.macs_detected.push(key);
            }
            moved = owners.insert(key, session);
            if let Err(e) = self.datapath.set_mac(key, Some(session)) {
                tracing::warn!(error = %e, "installing a learned MAC address failed");
            }
            tracing::debug!(session, mac = ?key.mac, vlan = key.vlan, "MAC address learned");
        }
        let proxy = ip.and_then(|ip| {
            let (family, flag, octets) = match ip {
                std::net::IpAddr::V4(a) => {
                    let mut o = [0u8; 16];
                    o[..4].copy_from_slice(&a.octets());
                    (4, ies::proxying::ARP, o)
                }
                std::net::IpAddr::V6(a) => (6, ies::proxying::INS, a.octets()),
            };
            (proxying & flag != 0).then_some(ProxyKey {
                network: key.network,
                vlan: key.vlan,
                family,
                _pad: 0,
                ip: octets,
            })
        });
        let mut proxy_moved = None;
        if let Some(p) = proxy
            && !s.proxies.contains(&(p, key.mac))
            && (s.proxies.iter().any(|(k, _)| *k == p) || s.proxies.len() < MAX_MACS)
        {
            s.proxies.retain(|(k, _)| *k != p);
            s.proxies.push((p, key.mac));
            proxy_moved = self
                .proxies
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(p, session)
                .filter(|o| *o != session);
            if let Err(e) = self.datapath.set_proxy(p, Some(key.mac)) {
                tracing::warn!(error = %e, "installing a proxied address failed");
            }
            tracing::debug!(session, ip = ?ip, "answering ARP and Neighbour Solicitation for the UE");
        }
        // Gone from the session it was behind before.
        if let Some(previous) = moved.filter(|p| *p != session)
            && let Some(p) = sessions.values_mut().find(|s| s.index == previous)
        {
            p.macs.retain(|k| *k != key);
            p.mac_activity.remove(&key);
            if p.macar {
                p.macs_removed.push(key);
            }
        }
        if let (Some(previous), Some(k)) = (proxy_moved, proxy)
            && let Some(p) = sessions.values_mut().find(|s| s.index == previous)
        {
            p.proxies.retain(|(x, _)| *x != k);
        }
    }

    /// Forget an Ethernet PDU session's MAC addresses with no uplink frames
    /// for the Ethernet Inactivity Timer of a URR reporting them (TS 29.244
    /// §5.13.5), and the addresses proxied with them.
    fn age_macs(&self, session: &mut Session, now: Instant) {
        if session.ethernet == 0 {
            return;
        }
        let Some(timer) = session
            .urrs
            .values()
            .filter(|u| u.triggers & ies::report_trigger::MACAR_REPORTING != 0)
            .filter_map(|u| u.ethernet_inactivity)
            .min()
        else {
            return;
        };
        let mut expired = Vec::new();
        for key in &session.macs {
            let seen = self.datapath.mac_seen(*key).unwrap_or(0);
            let activity = session.mac_activity.entry(*key).or_insert((seen, now));
            if activity.0 != seen {
                *activity = (seen, now);
            } else if now.saturating_duration_since(activity.1) >= timer {
                expired.push(*key);
            }
        }
        if expired.is_empty() {
            return;
        }
        let mut owners = self.macs.lock().unwrap_or_else(|e| e.into_inner());
        let statics = self.statics.lock().unwrap_or_else(|e| e.into_inner());
        for key in &expired {
            session.macs.retain(|k| k != key);
            session.mac_activity.remove(key);
            // A static filtering entry's address stays (ADR 0015).
            if owners.get(key) == Some(&session.index) && statics.get(key) != Some(&session.index) {
                owners.remove(key);
                let _ = self.datapath.set_mac(*key, None);
            }
            if session.macar {
                session.macs_removed.push(*key);
            }
            tracing::debug!(session = session.index, mac = ?key.mac, vlan = key.vlan, "MAC address inactive; forgotten");
        }
        drop(statics);
        drop(owners);
        let gone: Vec<ProxyKey> = session
            .proxies
            .iter()
            .filter(|(p, mac)| {
                expired
                    .iter()
                    .any(|k| k.mac == *mac && k.network == p.network && k.vlan == p.vlan)
            })
            .map(|(p, _)| *p)
            .collect();
        if !gone.is_empty() {
            let mut owners = self.proxies.lock().unwrap_or_else(|e| e.into_inner());
            for p in gone {
                session.proxies.retain(|(x, _)| *x != p);
                if owners.get(&p) == Some(&session.index) {
                    owners.remove(&p);
                    let _ = self.datapath.set_proxy(p, None);
                }
            }
        }
    }

    /// Ethernet Context Information in a Session Modification Request
    /// (TS 29.244 §5.13.6, §7.5.4.21): MAC addresses (from the session's
    /// previous anchor) that are behind the UE, learned as if seen.
    fn ethernet_context(&self, seid: u64, request: &Message) {
        let Some(context) = request.ie(t::ETHERNET_CONTEXT_INFORMATION) else {
            return;
        };
        let (index, network) = {
            let sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            match sessions.get(&seid) {
                Some(s) if s.ethernet != 0 => (s.index, s.ethernet),
                _ => return,
            }
        };
        let Some(interface) = self.datapath.ethernet_interface(network) else {
            return;
        };
        for list in context.all(t::MAC_ADDRESSES_DETECTED) {
            let Ok(list) = ies::MacAddresses::from_ie(list) else {
                tracing::debug!("an Ethernet Context Information MAC address list is malformed");
                continue;
            };
            // The outer tag's VLAN ID, as the datapath keys addresses.
            let vlan = list.s_vid.or(list.c_vid).unwrap_or(0);
            for mac in list.macs {
                let key = MacKey {
                    network: interface,
                    vlan,
                    mac,
                };
                self.learn(index, key, None, false);
            }
        }
    }

    /// A group-addressed frame on Ethernet data network `network` that the
    /// datapath did not answer (ADR 0010): a copy to each of its sessions
    /// whose downlink forwards. Idle UEs are not paged for it.
    pub fn flood(&self, network: u32, frame: &[u8]) {
        let sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        for s in sessions.values().filter(|s| s.ethernet == network) {
            if let Some(rule) = s.forwarding
                && let Err(e) = self.datapath.send_downlink(&rule, frame)
            {
                tracing::debug!(error = %e, "flooding a frame to a session failed");
            }
        }
    }

    /// A downlink packet the datapath buffered for the rule with key
    /// `ue_ipv4`: held for the session (TS 29.244 §5.2.4.1), or sent on if
    /// the session forwards again by now. Returns where to report it, for
    /// the first packet after the SMF asked to be notified.
    pub fn buffered(&self, session: u32, packet: Vec<u8>) -> Option<Report> {
        let now = Instant::now();
        let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        let s = sessions.values_mut().find(|s| s.index == session)?;
        // Forwarding again by now, or too long for the datapath to send:
        // sent from here, with its flow's QFI.
        if let Some(mut rule) = s.forwarding {
            if let Some(flow) = packet_flow(s, &packet) {
                (rule.qfi, rule.rqi, rule.ppi) = (flow.qfi, flow.rqi, flow.ppi);
            }
            send_held(&*self.datapath, s, &rule, &packet);
            return None;
        }
        // The SMF's buffering duration is over: drop (TS 29.244 §5.2.4.1).
        if s.buffer_until.is_some_and(|u| now >= u) {
            s.held.clear();
            return None;
        }
        let qfi = packet_qfi(s, &packet);
        let room = s.bar.and_then(|b| b.suggested).unwrap_or(MAX_HELD).max(1);
        while s.held.len() >= room {
            s.held.pop_front();
        }
        s.held.push_back(packet);
        if !s.report_armed {
            return None;
        }
        s.report_armed = false;
        if let Some(delay) = s.bar.and_then(|b| b.notification_delay).filter(|d| !d.is_zero()) {
            s.report_at = Some((now + delay, qfi));
            return None;
        }
        downlink_report(s, qfi)
    }

    /// An uplink packet of session `session` for the CP function: in the
    /// GTP-U tunnel of the FAR of the uplink PDR it matches (UP to CP data
    /// forwarding, TS 29.244 §5.3.1).
    pub fn for_cp(&self, session: u32, packet: &[u8]) {
        let sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        let Some(s) = sessions.values().find(|s| s.index == session) else {
            return;
        };
        let mut pdrs: Vec<&Pdr> = s
            .pdrs
            .values()
            .filter(|p| p.source_interface == interface::ACCESS && !p.sdf.is_empty())
            .collect();
        pdrs.sort_by_key(|p| p.precedence);
        let far = pdrs
            .into_iter()
            .filter(|p| p.sdf.iter().any(|f| uplink_matches(f, packet)))
            .find_map(|p| far_of(s, p).filter(|f| to_cp(f)));
        let Some(outer) = far.and_then(|f| f.outer_header) else {
            return;
        };
        let pdu = corus_gtpu::uplink_g_pdu(outer.teid, s.qfi, packet);
        let Some(address) = outer.address(true, self.n3_v6.is_some()) else {
            return;
        };
        let to = std::net::SocketAddr::new(address, corus_gtpu::PORT);
        match self.datapath.send_g_pdu(&pdu, to) {
            Ok(()) => tracing::debug!(cp_seid = s.cp_seid, %to, "packet forwarded to the CP function"),
            Err(e) => tracing::warn!(error = %e, "forwarding a packet to the CP function failed"),
        }
    }

    /// Downlink Data Reports whose notification delay is over, for UEs
    /// still in CM-IDLE.
    pub fn due_downlink_reports(&self, now: Instant) -> Vec<Report> {
        let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = Vec::new();
        for s in sessions.values_mut() {
            if let Some((at, qfi)) = s.report_at
                && at <= now
            {
                s.report_at = None;
                if s.forwarding.is_none() && !s.held.is_empty() {
                    out.extend(downlink_report(s, qfi));
                }
            }
        }
        out
    }

    /// The SMF answered a Session Report Request for its session `cp_seid`:
    /// an Update BAR (DL Buffering Duration, Suggested Packet Count) and
    /// DROBU, drop what is buffered (TS 29.244 §7.5.9).
    pub fn report_answered(&self, peer: SocketAddr, cp_seid: u64, response: &Message) {
        let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        let Some(s) = sessions.values_mut().find(|s| s.peer == peer && s.cp_seid == cp_seid) else {
            return;
        };
        if let Some(update) = response.ie(t::UPDATE_BAR) {
            if let Some(Ok(duration)) = update.child(t::DL_BUFFERING_DURATION).map(read_timer) {
                s.buffer_until = duration.map(|d| Instant::now() + d);
            }
            if let Some(Ok(count)) = update.child(t::DL_BUFFERING_SUGGESTED_PACKET_COUNT).map(ies::read_uint)
                && let Some(bar) = s.bar.as_mut()
            {
                bar.suggested = Some(count as usize);
            }
        }
        let drobu = response
            .ie(t::PFCPSRRSP_FLAGS)
            .and_then(|f| f.octets())
            .and_then(|o| o.first())
            .is_some_and(|f| f & 0x01 != 0);
        if drobu {
            s.held.clear();
        }
    }

    /// Userspace sent an uplink packet from `ue`: counted for usage.
    pub fn sent_uplink(&self, ue: u32, octets: u64) {
        let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        // Counted for the default QoS flow: the packet's mark is gone.
        let from_ue = |s: &Session| {
            s.pdrs
                .values()
                .any(|p| p.ue_ipv4.is_some_and(|a| be_key(a.octets()) == ue))
        };
        if let Some(s) = sessions.values_mut().find(|s| from_ue(s)) {
            let sent = s.sent.entry(s.qfi).or_default();
            sent.uplink_octets += octets;
            sent.uplink_packets += 1;
        }
    }

    /// The sessions with a FAR that sends to tunnel `teid` at `gnb`: where
    /// to report an Error Indication from that gNB (the SMF, and its SEID).
    /// The UPF's N3 addresses: IPv4, and IPv6 if N3 is dual-stack.
    pub fn n3_addresses(&self) -> (Ipv4Addr, Option<std::net::Ipv6Addr>) {
        (self.n3, self.n3_v6)
    }

    /// The remote GTP-U peers sessions' FARs send to, with the path
    /// interface ([`ies::path_interface`]) of each.
    pub fn gtpu_peers(&self) -> std::collections::BTreeSet<(std::net::IpAddr, u8)> {
        let sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        let mut peers = std::collections::BTreeSet::new();
        for far in sessions.values().flat_map(|s| s.fars.values()) {
            let interface = far.path_interface();
            for o in far.outer_header.iter().chain(far.redundant.iter()) {
                peers.extend(o.ipv4.map(|a| (std::net::IpAddr::V4(a), interface)));
                peers.extend(o.ipv6.map(|a| (std::net::IpAddr::V6(a), interface)));
            }
        }
        peers
    }

    /// Session Set Modification (TS 29.244 §7.4.7): the sessions whose CP
    /// F-SEID has one of `cp_addresses` report to `alternative` from now on
    /// (its address of the same IP version, else its other one). How many
    /// moved.
    pub fn move_cp(&self, cp_addresses: &[std::net::IpAddr], alternative: &[std::net::IpAddr]) -> usize {
        let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        let mut moved = 0;
        for s in sessions.values_mut().filter(|s| cp_addresses.contains(&s.peer.ip())) {
            let Some(to) = alternative
                .iter()
                .find(|a| a.is_ipv4() == s.peer.is_ipv4())
                .or(alternative.first())
            else {
                continue;
            };
            s.peer = SocketAddr::new(*to, s.peer.port());
            moved += 1;
        }
        moved
    }

    /// The SMFs whose sessions send to the remote GTP-U peer `address`.
    pub fn nodes_sending_to(&self, address: std::net::IpAddr) -> Vec<NodeId> {
        let sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        let mut nodes: Vec<NodeId> = Vec::new();
        for s in sessions.values() {
            let sends = s
                .fars
                .values()
                .flat_map(|f| f.outer_header.into_iter().chain(f.redundant))
                .any(|o| match address {
                    std::net::IpAddr::V4(a) => o.ipv4 == Some(a),
                    std::net::IpAddr::V6(a) => o.ipv6 == Some(a),
                });
            if sends && !nodes.contains(&s.node) {
                nodes.push(s.node.clone());
            }
        }
        nodes
    }

    pub fn sending_to(&self, teid: u32, gnb: std::net::IpAddr) -> Vec<(SocketAddr, u64)> {
        let sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        sessions
            .values()
            .filter(|s| {
                s.fars
                    .values()
                    .flat_map(|f| f.outer_header.into_iter().chain(f.redundant))
                    .any(|o| {
                        o.teid == teid
                            && match gnb {
                                std::net::IpAddr::V4(a) => o.ipv4 == Some(a),
                                std::net::IpAddr::V6(a) => o.ipv6 == Some(a),
                            }
                    })
            })
            .map(|s| (s.peer, s.cp_seid))
            .collect()
    }

    /// Send the held packets down the session's tunnel, now that it
    /// forwards again.
    fn release_held(&self, session: &mut Session) {
        let Some(rule) = session.forwarding else { return };
        session.buffer_until = None;
        session.report_at = None;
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
        let mut downlink6 = Vec::new();
        let mut framed = Vec::new();
        let mut relays = Vec::new();
        let mut forwarding = None;
        let mut ethernet_downlink = false;
        let flows = u8::from(!session.flow_keys.is_empty());
        // A volume quota used up: nothing is forwarded until a new one.
        let blocked = session.urrs.values().any(|u| u.exhausted);
        // The PDRs with SDF filters refine the session's own: the flows.
        for pdr in session.pdrs.values().filter(|p| !is_flow(p)) {
            let far = far_of(session, pdr);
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
            match (pdr.source_interface, pdr.teid, pdr.ue_ipv4) {
                // G-PDUs on a TEID of this UPF: out to N6 (uplink), or on in
                // another tunnel, the one its FAR's outer header names (to a
                // PSA over N9, from a PSA to the gNB, or to a target gNB
                // in a handover), or a branch's (an uplink classifier).
                (src @ (interface::ACCESS | interface::CORE | interface::CP_FUNCTION), Some(teid), ue) => {
                    let key = be_key(teid.to_be_bytes());
                    let own = far.filter(|f| forward && f.outer_header.is_some());
                    let target = own.or_else(|| {
                        (src == interface::ACCESS)
                            .then(|| branch_tunnel(session, teid))
                            .flatten()
                    });
                    let toward_ue =
                        src != interface::ACCESS || own.is_some_and(|f| f.destination == Some(interface::ACCESS));
                    let action = match (forward, own.is_some(), src) {
                        (false, _, _) => ACTION_DROP,
                        (true, true, _) => ACTION_TUNNEL,
                        (true, false, interface::ACCESS) => ACTION_FORWARD,
                        (true, false, _) => ACTION_DROP,
                    };
                    let rule = UplinkRule {
                        ue_ipv4: ue.map_or(0, |a| be_key(a.octets())),
                        action,
                        qfi: session.qfi,
                        // An Ethernet session's QoS flows: its uplink takes
                        // their QFIs, not only the default flow's.
                        flows: u8::from(
                            src == interface::ACCESS
                                && (!session.ul_flow_keys.is_empty() || !session.eth_flow_keys.is_empty()),
                        ),
                        toward_ue: u8::from(toward_ue),
                        session: session.index,
                        ethernet: session.ethernet,
                        ue_ipv6: pdr.ue_ipv6.map_or(0, |a| be_key6(a.octets())),
                        // A Non-IP session's uplink: into its FAR's N6
                        // tunnel.
                        n6_tunnel: far
                            .filter(|_| session.non_ip && forward && src == interface::ACCESS)
                            .and_then(|f| f.n6_tunnel)
                            .and_then(|t| {
                                self.n6_tunnels
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .get(&t)
                                    .copied()
                            })
                            .map_or(0, |i| i + 1),
                        // An MA PDU session's (ADR 0014): which access the
                        // tunnel is, and whether its PMF messages go to
                        // userspace.
                        access: if pdr.access == Access::NonThreeGpp {
                            ACCESS_NON_3GPP
                        } else {
                            0
                        } | if session.atsss.pmf_ports.is_empty() {
                            0
                        } else {
                            ACCESS_MULTI
                        },
                        _pad: [0; 3],
                    };
                    if let Err(e) = self.datapath.set_uplink(key, rule) {
                        tracing::warn!(error = %e, "installing an uplink rule failed");
                    }
                    uplink.push(key);
                    // The redundant tunnel's copies: the same rule.
                    if let Some(r) = pdr.redundant {
                        let key = be_key(r.teid.to_be_bytes());
                        if let Err(e) = self.datapath.set_uplink(key, rule) {
                            tracing::warn!(error = %e, "installing a redundant uplink rule failed");
                        }
                        uplink.push(key);
                    }
                    if let Some(f) = target {
                        let outer = f.outer_header.expect("a tunnel");
                        let tunnel = self.tunnel_rule(
                            &outer,
                            DownlinkRule {
                                action: ACTION_FORWARD,
                                qfi: session.qfi,
                                rqi: session.marks.0,
                                ppi: session.marks.1,
                                tos: f.tos,
                                session: session.index,
                                ..Default::default()
                            },
                        );
                        if let Err(e) = self.datapath.set_relay(key, Some(tunnel)) {
                            tracing::warn!(error = %e, "installing a tunnel failed");
                        }
                        relays.push(key);
                    }
                }
                // An Ethernet session's frames to its MAC addresses.
                (interface::CORE, None, None) if session.ethernet != 0 && pdr.ethi => {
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
                        flows: u8::from(!session.eth_flow_keys.is_empty()),
                        rqi: session.marks.0,
                        ppi: session.marks.1,
                        tos: far.map_or(0, |f| f.tos),
                        n3_ipv4: be_key(self.n3.octets()),
                        session: session.index,
                        ..Default::default()
                    };
                    let rule = match &outer {
                        Some(o) => self.tunnel_rule(o, rule),
                        None => rule,
                    };
                    if rule.action == ACTION_FORWARD {
                        forwarding = Some(rule);
                    }
                    if let Err(e) = self.datapath.set_ethernet_downlink(session.index, Some(rule)) {
                        tracing::warn!(error = %e, "installing an Ethernet downlink rule failed");
                    }
                    ethernet_downlink = true;
                }
                // Packets to the UE, by its IPv4 address and its IPv6 /64.
                (interface::CORE, None, ue) if ue.is_some() || pdr.ue_ipv6.is_some() => {
                    let outer = far.and_then(|f| f.outer_header);
                    // The datapath fills in the next hop.
                    let rule = DownlinkRule {
                        action: if forward && outer.is_some() {
                            ACTION_FORWARD
                        } else if buffer {
                            ACTION_BUFFER
                        } else {
                            ACTION_DROP
                        },
                        qfi: session.qfi,
                        rqi: session.marks.0,
                        ppi: session.marks.1,
                        flows,
                        non_ip: u8::from(session.non_ip),
                        tos: far.map_or(0, |f| f.tos),
                        n3_ipv4: be_key(self.n3.octets()),
                        session: session.index,
                        ..Default::default()
                    };
                    let rule = match &outer {
                        Some(o) => self.tunnel_rule(o, rule),
                        None => rule,
                    };
                    if rule.action == ACTION_FORWARD {
                        forwarding = Some(rule);
                    }
                    if let Some(ue) = ue {
                        let key = be_key(ue.octets());
                        if let Err(e) = self.datapath.set_downlink(key, rule) {
                            tracing::warn!(error = %e, "installing a downlink rule failed");
                        }
                        downlink.push(key);
                    }
                    if let Some(prefix) = pdr.ue_ipv6 {
                        let key = be_key6(prefix.octets());
                        if let Err(e) = self.datapath.set_downlink6(key, rule) {
                            tracing::warn!(error = %e, "installing an IPv6 downlink rule failed");
                        }
                        downlink6.push(key);
                    }
                    // Its framed routes: to the same rule, by its key.
                    for route in &pdr.framed {
                        let key = match route.network {
                            std::net::IpAddr::V4(_) => ue.map(|a| u64::from(be_key(a.octets()))),
                            std::net::IpAddr::V6(_) => pdr.ue_ipv6.map(|a| be_key6(a.octets())),
                        };
                        framed.extend(key.map(|k| (*route, k)));
                    }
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
        for gone in session.downlink6.iter().filter(|k| !downlink6.contains(k)) {
            let _ = self.datapath.remove_downlink6(*gone);
        }
        if session.ethernet_downlink && !ethernet_downlink {
            let _ = self.datapath.set_ethernet_downlink(session.index, None);
        }
        session.ethernet_downlink = ethernet_downlink;
        framed.sort();
        framed.dedup();
        self.set_framed_routes(session, framed);
        // A Non-IP session's address: the source of its uplink tunnel.
        let non_ip = session.pdrs.values().find_map(|p| p.ue_ipv6).filter(|_| session.non_ip);
        if non_ip != session.non_ip_address {
            if let Err(e) = self.datapath.set_non_ip(session.index, non_ip) {
                tracing::warn!(error = %e, "installing a Non-IP session's address failed");
            }
            session.non_ip_address = non_ip;
        }
        session.uplink = uplink;
        session.downlink = downlink;
        session.downlink6 = downlink6;
        session.forwarding = forwarding;
        self.install_redundancy(session);
        self.install_steering(session);
    }

    /// Redundant transmission (TS 29.244 §5.24.2, ADR 0013): the second
    /// downlink tunnel of each QoS flow whose FAR forwards and duplicates
    /// (DFRT), and the uplink flows whose FAR eliminates duplicates
    /// (EDRT).
    fn install_redundancy(&self, session: &mut Session) {
        let mut downlink = BTreeMap::new();
        let mut uplink = std::collections::BTreeSet::new();
        for pdr in session.pdrs.values() {
            let Some(far) = far_of(session, pdr) else {
                continue;
            };
            if far.action & apply_action::FORW == 0 {
                continue;
            }
            let qfi = pdr_qfi(session, pdr);
            match pdr.source_interface {
                interface::CORE if pdr.teid.is_none() && far.action & apply_action::DFRT != 0 => {
                    let Some(o) = far.redundant else { continue };
                    let Some(gnb) = o.address(true, self.n3_v6.is_some()) else {
                        continue;
                    };
                    let (rqi, ppi) = pdr_marks(session, pdr);
                    let mut r = Redundant {
                        teid: be_key(o.teid.to_be_bytes()),
                        rqi,
                        ppi,
                        tos: far.tos,
                        ..Default::default()
                    };
                    match gnb {
                        std::net::IpAddr::V4(a) => r.gnb_ipv4 = be_key(a.octets()),
                        std::net::IpAddr::V6(a) => {
                            r.outer6 = 1;
                            r.gnb_ipv6 = a.octets();
                        }
                    }
                    downlink.insert(qfi, r);
                }
                interface::ACCESS if far.action & apply_action::EDRT != 0 => {
                    uplink.insert(qfi);
                }
                _ => {}
            }
        }
        for qfi in session.redundant_dl.keys().filter(|q| !downlink.contains_key(q)) {
            let _ = self.datapath.set_redundant(session.index, *qfi, None);
        }
        for (qfi, r) in &downlink {
            if session.redundant_dl.get(qfi) != Some(r)
                && let Err(e) = self.datapath.set_redundant(session.index, *qfi, Some(*r))
            {
                tracing::warn!(error = %e, "installing a redundant tunnel failed");
            }
        }
        for qfi in session.eliminating.difference(&uplink) {
            let _ = self.datapath.set_eliminate(session.index, *qfi, false);
        }
        for qfi in uplink.difference(&session.eliminating) {
            if let Err(e) = self.datapath.set_eliminate(session.index, *qfi, true) {
                tracing::warn!(error = %e, "eliminating redundant uplink packets failed");
            }
        }
        session.redundant_dl = downlink;
        session.eliminating = uplink;
    }

    /// ATSSS steering (ADR 0014): for each QoS flow whose downlink PDR has
    /// a MAR, the share of its downlink over 3GPP access, and the non-3GPP
    /// access's tunnel. The 3GPP access's tunnel is the downlink rule's.
    fn install_steering(&self, session: &mut Session) {
        let mut wanted = BTreeMap::new();
        for pdr in session.pdrs.values() {
            if pdr.source_interface != interface::CORE || pdr.teid.is_some() {
                continue;
            }
            let Some(mar) = pdr.mar_id.and_then(|id| session.atsss.mars.get(&id)) else {
                continue;
            };
            let far = |access| {
                MultiAccess::forwarding(mar, access)
                    .and_then(|f| session.fars.get(&f.far_id))
                    .filter(|f| f.action & apply_action::FORW != 0 && f.outer_header.is_some())
            };
            let non_3gpp = far(Access::NonThreeGpp);
            let share = session
                .atsss
                .share(mar, [far(Access::ThreeGpp).is_some(), non_3gpp.is_some()]);
            let qfi = pdr_qfi(session, pdr);
            let rule = match non_3gpp.and_then(|f| Some((f, f.outer_header?))) {
                Some((f, outer)) => {
                    let (rqi, ppi) = pdr_marks(session, pdr);
                    self.tunnel_rule(
                        &outer,
                        DownlinkRule {
                            action: ACTION_FORWARD,
                            qfi,
                            rqi,
                            ppi,
                            tos: f.tos,
                            n3_ipv4: be_key(self.n3.octets()),
                            session: session.index,
                            ..Default::default()
                        },
                    )
                }
                None => DownlinkRule {
                    action: ACTION_DROP,
                    session: session.index,
                    ..Default::default()
                },
            };
            wanted.insert(qfi, (share, rule));
        }
        for qfi in session.steering.keys().filter(|q| !wanted.contains_key(q)) {
            let _ = self.datapath.set_steering(session.index, *qfi, None);
        }
        for (qfi, steering) in &wanted {
            if session.steering.get(qfi) != Some(steering)
                && let Err(e) = self.datapath.set_steering(session.index, *qfi, Some(*steering))
            {
                tracing::warn!(error = %e, "installing ATSSS steering failed");
            }
        }
        session.steering = wanted;
    }
}

/// The FAR of a flow PDR on uplink TEID `teid` that sends its packets on
/// in a tunnel: an uplink classifier's branch to a remote PSA, where the
/// TEID's own traffic goes out locally.
fn branch_tunnel(session: &Session, teid: u32) -> Option<&Far> {
    session
        .pdrs
        .values()
        .filter(|p| is_flow(p) && p.source_interface == interface::ACCESS && p.teid == Some(teid))
        .filter_map(|p| far_of(session, p))
        .find(|f| f.action & apply_action::FORW != 0 && f.outer_header.is_some() && !to_cp(f))
}

/// A FAR forwarding to the CP function, in a GTP-U tunnel (UP to CP data
/// forwarding, TS 29.244 §5.3.1).
fn to_cp(far: &Far) -> bool {
    far.action & apply_action::FORW != 0
        && far.destination == Some(interface::CP_FUNCTION)
        && far.outer_header.is_some()
}

/// Whether an uplink IP packet matches a flow description: its protocol
/// (IPv6's next header) and its destination, the remote.
fn uplink_matches(f: &FlowDescription, packet: &[u8]) -> bool {
    let (proto, remote): (Option<u8>, Option<std::net::IpAddr>) = match packet.first().map(|v| v >> 4) {
        Some(4) => (
            packet.get(9).copied(),
            packet
                .get(16..20)
                .map(|a| std::net::IpAddr::from(<[u8; 4]>::try_from(a).expect("4"))),
        ),
        Some(6) => (
            packet.get(6).copied(),
            packet
                .get(24..40)
                .map(|a| std::net::IpAddr::from(<[u8; 16]>::try_from(a).expect("16"))),
        ),
        _ => return false,
    };
    f.protocol.is_none_or(|p| Some(p) == proto) && f.remote.is_none_or(|(a, _)| Some(a) == remote)
}

/// A packet rate window as a QER sets it up: its QER, the limit and the
/// time unit, and a Packet Rate Status's packets and validity time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RateSlot {
    qer: u32,
    max: u64,
    unit_ns: u64,
    initial: Option<Initial>,
}

/// A Packet Rate Status's packets (`extra` of them additional ones) and its
/// validity time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Initial {
    packets: u64,
    extra: u64,
    until: std::time::SystemTime,
}

/// A session's packet rate windows (uplink, downlink): the QERs of its
/// PDRs with packet rates, by QER ID, up to [`RATE_WINDOWS`] a direction.
#[derive(Debug, Clone, PartialEq, Eq)]
struct RateSetup {
    windows: [[Option<RateSlot>; RATE_WINDOWS]; 2],
}

impl RateSetup {
    fn of(session: &Session) -> RateSetup {
        let mut windows = [[None; RATE_WINDOWS]; 2];
        let used: std::collections::BTreeSet<u32> =
            session.pdrs.values().flat_map(|p| p.qer_ids.iter().copied()).collect();
        for id in used {
            let Some(qer) = session.qers.get(&id) else { continue };
            let Some(rate) = qer.packet_rate else { continue };
            let status = qer.rate_status;
            for (direction, base, additional, left) in [
                (
                    0,
                    rate.uplink,
                    rate.additional_uplink,
                    status.and_then(|s| Some((u64::from(s.uplink?), u64::from(s.additional_uplink.unwrap_or(0))))),
                ),
                (
                    1,
                    rate.downlink,
                    rate.additional_downlink,
                    status.and_then(|s| Some((u64::from(s.downlink?), u64::from(s.additional_downlink.unwrap_or(0))))),
                ),
            ] {
                let Some(base) = base else { continue };
                let (max, unit_ns) = window_limit(base, additional);
                let initial = left
                    .zip(status.map(|s| from_ntp(s.validity_time)))
                    .map(|((packets, extra), until)| Initial {
                        packets: packets + extra,
                        extra,
                        until,
                    });
                if let Some(free) = windows[direction].iter_mut().find(|w| w.is_none()) {
                    *free = Some(RateSlot {
                        qer: id,
                        max,
                        unit_ns,
                        initial,
                    });
                } else {
                    tracing::warn!(qer = id, "more packet rates in a direction than the datapath enforces");
                }
            }
        }
        RateSetup { windows }
    }

    fn is_empty(&self) -> bool {
        self.windows.iter().flatten().all(Option::is_none)
    }

    /// The windows' QERs and limits, without the statuses they started
    /// with.
    fn limits(&self) -> [[Option<(u32, u64, u64)>; RATE_WINDOWS]; 2] {
        self.windows.map(|d| d.map(|w| w.map(|w| (w.qer, w.max, w.unit_ns))))
    }
}

/// A packet rate's limit and window: its packets plus its additional ones
/// (TS 29.244 §5.4.15.2: exception reports, which the UPF cannot tell
/// apart, share the window), the additional rate scaled to the time unit
/// if its own differs.
fn window_limit(base: ies::Rate, additional: Option<ies::Rate>) -> (u64, u64) {
    let unit = base.unit.seconds();
    let extra = additional.map_or(0, |a| u64::from(a.max) * unit / a.unit.seconds());
    (u64::from(base.max) + extra, unit * 1_000_000_000)
}

/// Seconds since 1900 (NTP, TS 29.274 §8.135): 70 years before 1970.
const NTP_UNIX: u64 = 2_208_988_800;

/// A time as an NTP timestamp: seconds since 1900 in the high 32 bits (era
/// 0, or era 1 after 2036, wrapping), a fraction in the low 32.
fn ntp(t: std::time::SystemTime) -> u64 {
    let since = t.duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
    let seconds = (since.as_secs() + NTP_UNIX) & 0xffff_ffff;
    let fraction = (u64::from(since.subsec_nanos()) << 32) / 1_000_000_000;
    (seconds << 32) | fraction
}

/// The time of an NTP timestamp; seconds before 1970 are of era 1 (after
/// 2036).
fn from_ntp(v: u64) -> std::time::SystemTime {
    let mut seconds = v >> 32;
    if seconds < NTP_UNIX {
        seconds += 1 << 32;
    }
    let nanos = ((v & 0xffff_ffff) * 1_000_000_000) >> 32;
    std::time::UNIX_EPOCH + std::time::Duration::new(seconds - NTP_UNIX, nanos as u32)
}

/// The session's QER (the first of its own downlink or uplink PDRs'), and
/// from it the default QFI and the Session-AMBR.
fn derive_qos(session: &mut Session) {
    session.session_qer = session
        .pdrs
        .values()
        .filter(|p| !is_flow(p))
        .find_map(|p| p.qer_ids.first().copied());
    let qer = session.session_qer.and_then(|id| session.qers.get(&id));
    session.qfi = qer.and_then(|q| q.qfi).unwrap_or(0);
    session.marks = qer.map_or((0, 0), Qer::marks);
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
            .find(|p| p.source_interface == interface::CORE && !is_flow(p))
            .filter(|p| p.ue_ipv4.is_some() || p.ue_ipv6.is_some());
        let mut keys: HashMap<FlowKey, FlowValue> = HashMap::new();
        let mut ul_keys: HashMap<FlowKey, FlowValue> = HashMap::new();
        let mut eth_keys: HashMap<EthFlowKey, FlowValue> = HashMap::new();
        let mut policers: HashMap<FlowPolicerKey, Policer> = HashMap::new();
        if ue.is_some() || session.ethernet != 0 {
            let index = session.index;
            let pfds = self.pfds.lock().unwrap_or_else(|e| e.into_inner());
            for pdr in session.pdrs.values().filter(|p| is_flow(p)) {
                let flow_qer = pdr
                    .qer_ids
                    .iter()
                    .filter(|id| Some(**id) != session.session_qer)
                    .find_map(|id| session.qers.get(id));
                // From the data network, or back from the N6-LAN (traffic
                // steering): downlink.
                let uplink = !matches!(pdr.source_interface, interface::CORE | interface::N6_LAN);
                // A downlink flow needs its QFI; an uplink one may be only
                // an uplink classifier's branch, with none of its own.
                let (qfi, qer) = match flow_qer.and_then(|q| Some((q.qfi?, q))) {
                    Some((qfi, q)) => (qfi, Some(q)),
                    None if uplink => (0, None),
                    None => continue,
                };
                // Where an uplink flow's packets go: out to N6 here, or on
                // in the TEID's tunnel (to a remote PSA).
                let far = far_of(session, pdr);
                let target = far.and_then(|f| self.n6_target(f));
                let route = match far {
                    Some(f) if uplink && to_cp(f) => ROUTE_CP,
                    Some(_) if uplink && target.is_some() => target.map_or(ROUTE_DEFAULT, |t| t.0),
                    Some(f) if uplink && f.action & apply_action::FORW != 0 && f.outer_header.is_some() => ROUTE_TUNNEL,
                    Some(f) if uplink && f.action & apply_action::FORW != 0 => ROUTE_LOCAL,
                    _ => ROUTE_DEFAULT,
                };
                // Downlink filters match the source, uplink ones the
                // destination: the remote end either way.
                let keys = if !uplink { &mut keys } else { &mut ul_keys };
                // Its SDF filters, and its application's PFDs.
                let app_flows = pdr.application.as_ref().and_then(|a| pfds.get(a));
                for f in pdr.sdf.iter().chain(app_flows.into_iter().flatten()) {
                    let key = FlowKey {
                        session: index,
                        remote: match f.remote {
                            Some((std::net::IpAddr::V4(a), _)) => remote_v4(a.octets()),
                            Some((std::net::IpAddr::V6(a), _)) => a.octets(),
                            None => [0; 16],
                        },
                        port: f.remote_ports.map_or(0, |(p, _)| be_port(p)),
                        proto: f.protocol.unwrap_or(0),
                        _pad: 0,
                    };
                    let (rqi, ppi) = qer.map_or((0, 0), Qer::marks);
                    let value = FlowValue {
                        qfi,
                        route,
                        rqi,
                        ppi,
                        precedence: pdr.precedence,
                        index: target.map_or(0, |t| t.1),
                    };
                    let e = keys.entry(key).or_insert(value);
                    if pdr.precedence < e.precedence {
                        *e = value;
                    }
                }
                // An Ethernet session's downlink flow: its Ethernet Packet
                // Filters, a key for each peer MAC address (or any).
                if !uplink {
                    let (rqi, ppi) = qer.map_or((0, 0), Qer::marks);
                    let value = FlowValue {
                        qfi,
                        rqi,
                        ppi,
                        precedence: pdr.precedence,
                        ..Default::default()
                    };
                    for f in &pdr.eth_filters {
                        let mut macs: Vec<[u8; 6]> = f.macs.iter().filter_map(|m| m.source).collect();
                        if macs.is_empty() {
                            macs.push([0; 6]);
                        }
                        for mac in macs {
                            let key = EthFlowKey {
                                session: index,
                                ethertype: f.ethertype.unwrap_or(0),
                                // The outer tag's, as the frame is looked up.
                                vlan: f.s_vid.or(f.c_vid).unwrap_or(0),
                                mac,
                                _pad: [0; 2],
                            };
                            let e = eth_keys.entry(key).or_insert(value);
                            if pdr.precedence < e.precedence {
                                *e = value;
                            }
                        }
                    }
                }
                // The flow's MBR, its gates (a closed one lets nothing
                // through), and whether it is GBR, which the AMBR leaves
                // alone.
                if let Some(qer) = qer
                    && (qer.mbr.is_some() || qer.ul_closed || qer.dl_closed || qer.gbr.is_some())
                {
                    let bucket = |closed: bool, kbps: Option<u64>| match (closed, kbps) {
                        (true, _) => Bucket::closed(),
                        (false, Some(k)) => Bucket::for_rate(k.saturating_mul(1000)),
                        (false, None) => Bucket::for_rate(0),
                    };
                    policers.insert(
                        FlowPolicerKey {
                            session: index,
                            qfi,
                            access: 0,
                            _pad: [0; 2],
                        },
                        Policer {
                            uplink: bucket(qer.ul_closed, qer.mbr.map(|m| m.0)),
                            downlink: bucket(qer.dl_closed, qer.mbr.map(|m| m.1)),
                            gbr: u64::from(qer.gbr.is_some()),
                        },
                    );
                }
            }
            // The default uplink PDR steered by a Forwarding Policy or
            // through an N6 tunnel: a flow matching anything, which SDF
            // flows win by precedence.
            for pdr in session
                .pdrs
                .values()
                .filter(|p| p.source_interface == interface::ACCESS && !is_flow(p))
            {
                let target = far_of(session, pdr).and_then(|f| self.n6_target(f));
                if let Some((route, target)) = target {
                    let key = FlowKey {
                        session: index,
                        remote: [0; 16],
                        port: 0,
                        proto: 0,
                        _pad: 0,
                    };
                    let value = FlowValue {
                        route,
                        precedence: pdr.precedence,
                        index: target,
                        ..Default::default()
                    };
                    let e = ul_keys.entry(key).or_insert(value);
                    if pdr.precedence < e.precedence {
                        *e = value;
                    }
                }
            }
        }
        for gone in session.flow_keys.keys().filter(|k| !keys.contains_key(k)) {
            let _ = self.datapath.set_flow(*gone, None);
        }
        for (key, value) in &keys {
            if let Err(e) = self.datapath.set_flow(*key, Some(*value)) {
                tracing::warn!(error = %e, "installing a QoS flow failed");
            }
        }
        for gone in session.eth_flow_keys.iter().filter(|k| !eth_keys.contains_key(k)) {
            let _ = self.datapath.set_eth_flow(*gone, None);
        }
        for (key, value) in &eth_keys {
            if let Err(e) = self.datapath.set_eth_flow(*key, Some(*value)) {
                tracing::warn!(error = %e, "installing an Ethernet QoS flow failed");
            }
        }
        for gone in session.ul_flow_keys.iter().filter(|k| !ul_keys.contains_key(k)) {
            let _ = self.datapath.set_ul_flow(*gone, None);
        }
        for (key, value) in &ul_keys {
            if let Err(e) = self.datapath.set_ul_flow(*key, Some(*value)) {
                tracing::warn!(error = %e, "installing an uplink QoS flow failed");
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
        let changed = session.flow_keys.len() != keys.len() || session.flow_keys.keys().any(|k| !keys.contains_key(k));
        if changed {
            tracing::info!(filters = keys.len(), policed = policers.len(), "QoS flows installed");
        }
        session.flow_keys = keys;
        session.ul_flow_keys = ul_keys.into_keys().collect();
        session.eth_flow_keys = eth_keys.into_keys().collect();
        session.flow_policers = policers.into_keys().collect();
    }
}

/// The PDRs from the CP function (CP to UP data forwarding, such as the
/// SMF's IPv6 Router Advertisements).
fn cp_function_pdrs(session: &Session) -> Vec<u16> {
    session
        .pdrs
        .iter()
        .filter(|(_, p)| p.source_interface == interface::CP_FUNCTION)
        .map(|(id, _)| *id)
        .collect()
}

/// Whether a PDR is a QoS flow's (it has SDF filters or an Application
/// ID), rather than one of the session's own.
fn is_flow(pdr: &Pdr) -> bool {
    !pdr.sdf.is_empty() || pdr.application.is_some() || !pdr.eth_filters.is_empty()
}

/// The FAR a PDR's packets follow: its own; for a downlink PDR with a MAR
/// (ATSSS, ADR 0014), that of the access its downlink rule is for: 3GPP
/// access while its FAR forwards, else non-3GPP access.
fn far_id_of(session: &Session, pdr: &Pdr) -> Option<u32> {
    if pdr.far_id.is_some() {
        return pdr.far_id;
    }
    let mar = session.atsss.mars.get(&pdr.mar_id?)?;
    let ids = [&mar.three_gpp, &mar.non_three_gpp].map(|f| f.as_ref().map(|f| f.far_id));
    let forwards = |id: &u32| session.fars.get(id).is_some_and(|f| f.action & apply_action::FORW != 0);
    ids.iter()
        .flatten()
        .find(|id| forwards(id))
        .or_else(|| ids.iter().flatten().next())
        .copied()
}

fn far_of<'a>(session: &'a Session, pdr: &Pdr) -> Option<&'a Far> {
    far_id_of(session, pdr).and_then(|id| session.fars.get(&id))
}

/// The QFI of a PDR's traffic: its flow QER's, or the session's default.
fn pdr_qfi(session: &Session, pdr: &Pdr) -> u8 {
    if !is_flow(pdr) {
        return session.qfi;
    }
    pdr.qer_ids
        .iter()
        .filter(|id| Some(**id) != session.session_qer)
        .find_map(|id| session.qers.get(id).and_then(|q| q.qfi))
        .unwrap_or(session.qfi)
}

/// What URR `id` measures of the session's `counts` (TS 29.244 §5.2.2):
/// the traffic of the PDRs that list it, by their QoS flow and direction
/// (uplink from Access, downlink from the core); all of the session's if
/// none does.
///
/// A URR in a MAR's Access Forwarding Action Information (ATSSS, ADR 0014)
/// measures the traffic of the MAR's QoS flows over that access: from
/// `non_3gpp`, the counts over non-3GPP access, and the rest of `counts`.
/// A count that never goes down: `raw` plus what is `carried`, raised to
/// what was `seen` where it fell short (the shortfall is carried from then
/// on). The count, and what is carried.
fn monotone(raw: Usage, carried: Usage, seen: Usage) -> (Usage, Usage) {
    let up = |raw: u64, carried: &mut u64, seen: u64| {
        let count = raw.wrapping_add(*carried);
        if count < seen {
            *carried += seen - count;
            seen
        } else {
            count
        }
    };
    let mut c = carried;
    let count = Usage {
        uplink_octets: up(raw.uplink_octets, &mut c.uplink_octets, seen.uplink_octets),
        uplink_packets: up(raw.uplink_packets, &mut c.uplink_packets, seen.uplink_packets),
        downlink_octets: up(raw.downlink_octets, &mut c.downlink_octets, seen.downlink_octets),
        downlink_packets: up(raw.downlink_packets, &mut c.downlink_packets, seen.downlink_packets),
    };
    (count, c)
}

fn measured(session: &Session, counts: &HashMap<u8, Usage>, non_3gpp: &HashMap<u8, Usage>, id: u32) -> Usage {
    for mar in session.atsss.mars.values() {
        for access in [Access::ThreeGpp, Access::NonThreeGpp] {
            if !MultiAccess::forwarding(mar, access).is_some_and(|f| f.urr_ids.contains(&id)) {
                continue;
            }
            let mut qfis: Vec<u8> = session
                .pdrs
                .values()
                .filter(|p| p.mar_id == Some(mar.id))
                .map(|p| pdr_qfi(session, p))
                .collect();
            qfis.sort_unstable();
            qfis.dedup();
            return qfis.iter().fold(Usage::default(), |sum, qfi| {
                let over = non_3gpp.get(qfi).copied().unwrap_or_default();
                let part = match access {
                    Access::NonThreeGpp => over,
                    Access::ThreeGpp => {
                        let all = counts.get(qfi).copied().unwrap_or_default();
                        Usage {
                            uplink_octets: all.uplink_octets.saturating_sub(over.uplink_octets),
                            uplink_packets: all.uplink_packets.saturating_sub(over.uplink_packets),
                            downlink_octets: all.downlink_octets.saturating_sub(over.downlink_octets),
                            downlink_packets: all.downlink_packets.saturating_sub(over.downlink_packets),
                        }
                    }
                };
                sum.plus(&part)
            });
        }
    }
    let mut parts: Vec<(u8, bool)> = session
        .pdrs
        .values()
        .filter(|p| p.urr_ids.contains(&id))
        .map(|p| (pdr_qfi(session, p), p.source_interface == interface::ACCESS))
        .collect();
    if parts.is_empty() {
        return counts.values().fold(Usage::default(), |sum, u| sum.plus(u));
    }
    parts.sort_unstable();
    parts.dedup();
    let mut out = Usage::default();
    for (qfi, uplink) in parts {
        let u = counts.get(&qfi).copied().unwrap_or_default();
        if uplink {
            out.uplink_octets += u.uplink_octets;
            out.uplink_packets += u.uplink_packets;
        } else {
            out.downlink_octets += u.downlink_octets;
            out.downlink_packets += u.downlink_packets;
        }
    }
    out
}

/// The Downlink Data Report for the session's downlink PDR.
fn downlink_report(s: &Session, qfi: Option<u8>) -> Option<Report> {
    let pdr = s
        .pdrs
        .iter()
        .find(|(_, p)| {
            p.source_interface == interface::CORE && !is_flow(p) && (p.ue_ipv4.is_some() || p.ue_ipv6.is_some())
        })
        .map(|(id, _)| *id)?;
    Some(Report {
        peer: s.peer,
        cp_seid: s.cp_seid,
        pdr,
        qfi,
    })
}

/// The QFI a downlink IP packet to `ue` goes with: its QoS flow's, as the
/// datapath would choose it, or the session's default.
fn packet_qfi(s: &Session, packet: &[u8]) -> Option<u8> {
    packet_flow(s, packet).map(|f| f.qfi).or((s.qfi != 0).then_some(s.qfi))
}

/// The QoS flow of the session's a downlink IP packet matches, as the
/// datapath would choose it.
fn packet_flow(s: &Session, packet: &[u8]) -> Option<FlowValue> {
    // The protocol (IPv6's next header), the remote (source) address and
    // where the transport header is, as the XDP program reads them.
    let (proto, remote, transport) = match packet.first().map(|v| v >> 4) {
        Some(4) => {
            let (Some(&proto), Some(remote)) = (packet.get(9), packet.get(12..16)) else {
                return None;
            };
            let transport = (packet[0] == 0x45).then_some(20);
            (proto, remote_v4(remote.try_into().expect("4")), transport)
        }
        Some(6) => {
            let (Some(&proto), Some(remote)) = (packet.get(6), packet.get(8..24)) else {
                return None;
            };
            (proto, remote.try_into().expect("16"), Some(40))
        }
        _ => return None,
    };
    let port = match transport.and_then(|t| packet.get(t..t + 2)) {
        Some(p) if matches!(proto, 6 | 17 | 132) => u16::from_ne_bytes([p[0], p[1]]),
        _ => 0,
    };
    FlowKey::lookups(s.index, remote, proto, port)
        .iter()
        .filter_map(|k| s.flow_keys.get(k))
        .min_by_key(|v| v.precedence)
        .copied()
}

/// MAC address reporting (TS 29.244 §5.13.5) starts when a URR asks for
/// it, with the addresses already learned, and stops with the last one.
fn start_mac_reporting(session: &mut Session) {
    let on = session.ethernet != 0
        && session
            .urrs
            .values()
            .any(|u| u.triggers & ies::report_trigger::MACAR_REPORTING != 0);
    if on && !session.macar {
        session.macs_detected = session.macs.clone();
    }
    if !on {
        session.macs_detected.clear();
        session.macs_removed.clear();
    }
    session.macar = on;
}

/// Ethernet Traffic Information (TS 29.244 Table 7.5.8.3-3): the MAC
/// addresses detected and removed, a list for each VLAN ID (a C-TAG; the
/// datapath does not tell C-TAGs and S-TAGs apart).
fn ethernet_traffic_information(detected: &[MacKey], removed: &[MacKey]) -> Ie {
    let mut lists = Vec::new();
    for (ty, keys) in [
        (t::MAC_ADDRESSES_DETECTED, detected),
        (t::MAC_ADDRESSES_REMOVED, removed),
    ] {
        let mut vlans: Vec<u16> = keys.iter().map(|k| k.vlan).collect();
        vlans.sort_unstable();
        vlans.dedup();
        for vlan in vlans {
            let macs: Vec<[u8; 6]> = keys.iter().filter(|k| k.vlan == vlan).map(|k| k.mac).collect();
            for chunk in macs.chunks(255) {
                let list = ies::MacAddresses {
                    macs: chunk.to_vec(),
                    c_vid: (vlan != 0).then_some(vlan),
                    s_vid: None,
                };
                lists.push(list.to_ie(ty));
            }
        }
    }
    Ie::grouped(t::ETHERNET_TRAFFIC_INFORMATION, lists)
}

/// Send a held packet down the session's tunnel, counting it for usage.
fn send_held(datapath: &dyn Datapath, session: &mut Session, rule: &DownlinkRule, packet: &[u8]) {
    match datapath.send_downlink(rule, packet) {
        Ok(()) => {
            let sent = session.sent.entry(rule.qfi).or_default();
            sent.downlink_octets += packet.len() as u64;
            sent.downlink_packets += 1;
        }
        Err(e) => tracing::warn!(error = %e, "sending a held packet failed"),
    }
}

/// Create URR: volume and/or duration measurement. Event measurement is
/// not supported.
fn parse_urr(ie: &Ie) -> Result<(u32, Urr), Reject> {
    let id = ies::read_uint(ie.child(t::URR_ID).ok_or(Reject::missing(t::URR_ID))?)? as u32;
    ie.child(t::MEASUREMENT_METHOD)
        .ok_or(Reject::missing(t::MEASUREMENT_METHOD))?;
    let now = Instant::now();
    let mut urr = Urr {
        method: 0,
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
        duration: Duration::ZERO,
        duration_reported: Duration::ZERO,
        inactivity: None,
        time_threshold: None,
        time_quota: None,
        time_quota_base: Duration::ZERO,
        quota_holding: None,
        holding_reported: false,
        last_counted: Usage::default(),
        last_check: Some(now),
        last_traffic: now,
        started: false,
        linked: Vec::new(),
        ethernet_inactivity: None,
        pending: 0,
        seen: Usage::default(),
        carried: Usage::default(),
    };
    update_urr(&mut urr, ie, Usage::default()).map_err(|r| r.rule(RULE_URR, id))?;
    Ok((id, urr))
}

/// Apply a Create or Update URR (TS 29.244 §7.5.2.4, §7.5.4.4); a new
/// volume quota counts from `counted` (the traffic so far), a new time
/// quota from now.
fn update_urr(urr: &mut Urr, ie: &Ie, counted: Usage) -> Result<(), Reject> {
    let seconds = |ty: u16| -> Result<Option<Duration>, Reject> {
        Ok(ie.child(ty).map(ies::read_uint).transpose()?.map(Duration::from_secs))
    };
    if let Some(method) = ie.child(t::MEASUREMENT_METHOD) {
        let method = *method
            .octets()
            .and_then(|o| o.first())
            .ok_or(Reject::new(cause::MANDATORY_IE_INCORRECT))?;
        if method & (ies::MEASUREMENT_METHOD_VOLUM | ies::MEASUREMENT_METHOD_DURAT) == 0 {
            return Err(Reject::new(cause::RULE_CREATION_MODIFICATION_FAILURE));
        }
        urr.method = method;
    }
    if let Some(triggers) = ie.child(t::REPORTING_TRIGGERS) {
        urr.triggers = ies::read_triggers(triggers)?;
    }
    if let Some(period) = ie.child(t::MEASUREMENT_PERIOD) {
        urr.measurement_period = Some(ies::read_uint(period)?);
    }
    let period = match urr.measurement_period {
        Some(seconds) if urr.triggers & ies::report_trigger::PERIO != 0 && seconds > 0 => {
            Some(Duration::from_secs(seconds))
        }
        _ => None,
    };
    if period != urr.period {
        urr.period = period;
        urr.next_due = period.map(|p| Instant::now() + p);
    }
    if let Some(threshold) = ie.child(t::VOLUME_THRESHOLD) {
        urr.threshold = Some(ies::Volume::from_ie(threshold)?);
    }
    if let Some(quota) = ie.child(t::VOLUME_QUOTA) {
        urr.quota = Some(ies::Volume::from_ie(quota)?);
        urr.quota_base = counted;
        urr.exhausted = false;
    }
    if let Some(t) = seconds(t::TIME_THRESHOLD)? {
        urr.time_threshold = Some(t);
    }
    if let Some(q) = seconds(t::TIME_QUOTA)? {
        urr.time_quota = Some(q);
        urr.time_quota_base = urr.duration;
        urr.exhausted = false;
    }
    if let Some(h) = seconds(t::QUOTA_HOLDING_TIME)? {
        urr.quota_holding = Some(h);
    }
    if let Some(i) = seconds(t::INACTIVITY_DETECTION_TIME)? {
        urr.inactivity = Some(i);
    }
    if let Some(i) = seconds(t::ETHERNET_INACTIVITY_TIMER)? {
        urr.ethernet_inactivity = Some(i).filter(|i| !i.is_zero());
    }
    let linked = ids(ie, t::LINKED_URR_ID)?;
    if !linked.is_empty() {
        urr.linked = linked;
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
    let (outer_header, n6_tunnel) = match parameters.and_then(|p| p.child(t::OUTER_HEADER_CREATION)) {
        Some(ohc) => read_ohc(ohc, id)?,
        None => (None, None),
    };
    let tos = parameters
        .and_then(|p| p.child(t::TRANSPORT_LEVEL_MARKING))
        .map(read_tos)
        .transpose()?
        .unwrap_or(0);
    let network_instance = parameters
        .and_then(|p| p.child(t::NETWORK_INSTANCE))
        .map(ies::read_network_instance)
        .transpose()?;
    Ok((
        id,
        Far {
            action,
            destination,
            outer_header,
            tos,
            network_instance,
            interface_type: parameters.and_then(interface_type),
            forwarding_policy: parameters
                .and_then(|p| p.child(t::FORWARDING_POLICY))
                .map(ies::read_forwarding_policy)
                .transpose()?,
            n6_tunnel,
            redirect: parameters
                .and_then(|p| p.child(t::REDIRECT_INFORMATION))
                .map(ies::RedirectInformation::from_ie)
                .transpose()?,
            proxying: parameters
                .and_then(|p| p.child(t::PROXYING))
                .map_or(0, ies::read_proxying),
            redundant: read_redundant_forwarding(ie)?.flatten(),
        },
    ))
}

/// A Create or Update FAR's Redundant Transmission Forwarding Parameters
/// (TS 29.244 §5.24.2.3): absent (`None`), null length (`Some(None)`),
/// or the second tunnel's Outer Header Creation. Its Network Instance is
/// accepted: this UPF has one N3 network.
fn read_redundant_forwarding(far: &Ie) -> Result<Option<Option<OuterHeaderCreation>>, Reject> {
    let Some(ie) = far.child(t::REDUNDANT_TRANSMISSION_FORWARDING_PARAMETERS) else {
        return Ok(None);
    };
    let r = ies::RedundantForwarding::from_ie(ie).map_err(|_| Reject::new(cause::MANDATORY_IE_INCORRECT))?;
    Ok(Some(r.map(|r| r.outer_header)))
}

/// Each PDR's (first) TEID, by PDR ID.
fn pdr_teid_map(session: &Session) -> BTreeMap<u16, Option<u32>> {
    session.pdrs.iter().map(|(id, p)| (*id, p.teid)).collect()
}

/// The RQI and PPI of a PDR's QoS flow: its flow QER's, or the session's.
fn pdr_marks(session: &Session, pdr: &Pdr) -> (u8, u8) {
    if !is_flow(pdr) {
        return session.marks;
    }
    pdr.qer_ids
        .iter()
        .filter(|id| Some(**id) != session.session_qer)
        .filter_map(|id| session.qers.get(id))
        .find(|q| q.qfi.is_some())
        .map_or(session.marks, Qer::marks)
}

/// The IPv4 address traffic is redirected to: the datapath redirects to
/// an IPv4 address (Redirect Address Type IPv4), nothing else.
fn redirect_address(r: &ies::RedirectInformation) -> Option<Ipv4Addr> {
    (r.address_type == ies::redirect_address_type::IPV4)
        .then(|| r.address.parse().ok())
        .flatten()
}

/// An Outer Header Creation: GTP-U, or an N6 tunnel. One the UPF cannot
/// create fails FAR `id`.
fn read_ohc(ohc: &Ie, id: u32) -> Result<(Option<OuterHeaderCreation>, Option<ies::N6Tunnel>), Reject> {
    match ies::N6Tunnel::from_ie(ohc) {
        Ok(Some(n6)) => Ok((None, Some(n6))),
        Ok(None) => Ok((Some(OuterHeaderCreation::from_ie(ohc)?), None)),
        Err(e) => {
            tracing::warn!(far = id, error = %e, "outer header creation not supported");
            Err(Reject::failed(RULE_FAR, id))
        }
    }
}

#[cfg(test)]
mod monotone_tests {
    use super::*;

    fn octets(up: u64, down: u64) -> Usage {
        Usage {
            uplink_octets: up,
            downlink_octets: down,
            ..Usage::default()
        }
    }

    /// A QoS flow leaves a URR: its count holds, and grows again from
    /// there with the flows left, never wrapping.
    #[test]
    fn a_urr_count_never_goes_down() {
        let (count, carried) = monotone(octets(100, 300), Usage::default(), Usage::default());
        assert_eq!((count, carried), (octets(100, 300), Usage::default()));
        // The media flow (200 octets down) goes.
        let (count, carried) = monotone(octets(100, 100), carried, count);
        assert_eq!(count, octets(100, 300), "held, not wrapped");
        assert_eq!(carried, octets(0, 200));
        // More traffic on the flows left.
        let (count, _) = monotone(octets(150, 160), carried, count);
        assert_eq!(count, octets(150, 360));
        assert_eq!(count.since(&octets(100, 300)), octets(50, 60), "the next report");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_interfaces_of_fars() {
        let far = |interface_type, destination| Far {
            action: ies::apply_action::FORW,
            destination,
            outer_header: None,
            tos: 0,
            network_instance: None,
            interface_type,
            forwarding_policy: None,
            n6_tunnel: None,
            redirect: None,
            proxying: 0,
            redundant: None,
        };
        use ies::path_interface::{N3, N9};
        assert_eq!(far(Some(11), Some(ies::interface::CORE)).path_interface(), N3);
        assert_eq!(far(Some(21), None).path_interface(), N9);
        assert_eq!(far(Some(17), Some(ies::interface::ACCESS)).path_interface(), 0, "N6");
        assert_eq!(far(None, Some(ies::interface::ACCESS)).path_interface(), N3);
        assert_eq!(far(None, Some(ies::interface::CORE)).path_interface(), N9);
        assert_eq!(far(None, None).path_interface(), 0);
    }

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
