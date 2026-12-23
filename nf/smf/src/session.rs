//! SM contexts (TS 23.502 §4.3.2.2.1) and their PFCP sessions on the UPF.
//!
//! Each PDU session has two PDRs, two FARs and one QER:
//! - PDR 1 (uplink): from Access, GTP-U on the N3 F-TEID the UPF chooses;
//!   outer header removed; FAR 1 forwards to Core (N6).
//! - PDR 2 (downlink): from Core, to the UE's address; FAR 2 drops until the
//!   gNB's tunnel is known, then forwards to Access with an outer header.
//! - QER 1: gate open, QFI 1, the Session-AMBR.
//! - For each PCC rule (see [`crate::qos`]): an uplink and a downlink PDR
//!   with its SDF filters, precedence and QoS flow's QER as well as QER 1,
//!   on FARs 1 and 2; and for each QoS flow, a QER with its QFI and, for
//!   GBR, its MBR and GBR.
//! - During an N2 handover with indirect data forwarding, PDR 3 and FAR 3:
//!   from Access on a new N3 F-TEID, forwarded to the target gNB's
//!   forwarding tunnel.
//! - With redundant transmission on N3 (ADR 0013), for the whole session:
//!   the uplink PDRs have a second N3 F-TEID the UPF chooses, FAR 1
//!   eliminates duplicates (EDRT), and once the gNB gives a second tunnel
//!   FAR 2 duplicates down it (DFRT).
//! - For an MA PDU session (ATSSS, ADR 0014): PDR 2 names MAR 1 instead of
//!   FAR 2. MAR 1 steers with ATSSS-LL, FAR 2 its 3GPP access; the UPF
//!   is asked for ATSSS-LL and, if wanted, the PMF. A non-3GPP access adds
//!   PDR 6 (uplink, on its own F-TEID) and FAR 6 (down its tunnel), and
//!   MAR 1 its non-3GPP access ([`add_non_3gpp_access`]).
//!
//! A session may have an edge UPF in front of this one, its PDU session
//! anchor (ADR 0016): an intermediate UPF that terminates N3 and relays
//! over N9 ([`Edge`], [`establish_edge`]). The anchor does not tell it from
//! a gNB: its uplink PDRs take the edge's G-PDUs on the same F-TEID, and
//! FAR 2 tunnels the downlink to the edge. The edge's own session has the
//! same PDR and FAR numbers on the gNB's side (FAR 2 down to the gNB, PDR 3
//! and FAR 3 for indirect forwarding), so what moves the downlink between
//! gNBs is done there.

use std::net::{Ipv4Addr, Ipv6Addr};

use corus_nas::types::SNssai;
use corus_pfcp::ies::{self, FSeid, FTeid, NodeId, OuterHeaderCreation, VolumeMeasurement, apply_action, interface};
use corus_pfcp::types::{ie as t, message as m};
use corus_pfcp::{Ie, Message};

use crate::n4::{N4, N4Error};
use crate::qos::{self, SessionQos};

fn ssc_mode_1() -> u8 {
    crate::gsm::SSC_MODE_1
}

/// A session being moved to another anchor (ADR 0018).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Relocating {
    /// SSC mode 2: released.
    Released,
    /// SSC mode 3: the UE told, and the session released at this time.
    Until(chrono::DateTime<chrono::Utc>),
}

/// One PDU session; kept in the UDSF as JSON ([`crate::kept`]).
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct SmContext {
    pub supi: String,
    pub pdu_session_id: u8,
    pub dnn: String,
    #[serde(with = "crate::kept::snssai")]
    pub s_nssai: SNssai,
    /// The PDU session type (TS 24.501 §9.11.4.11) and the UE's addresses:
    /// IPv4, the first address of its IPv6 /64, or both.
    pub pdu_session_type: u8,
    pub ue_ipv4: Option<Ipv4Addr>,
    pub ue_ipv6: Option<std::net::Ipv6Addr>,
    /// The UPF's F-TEID for packets from the SMF to the UE ([`CP_PDR`]),
    /// for an IPv6 session.
    pub upf_cp: Option<(Ipv4Addr, u32)>,
    /// The AMF serving the UE (its NF instance ID), for N1N2 transfers.
    pub amf_instance_id: String,
    /// The AMF's AMF Set (an NF Set ID), from the binding it sent
    /// (`3gpp-Sbi-Binding`, TS 29.500 §6.12): where N1N2 transfers go when
    /// the AMF is gone (ADR 0024).
    #[serde(default)]
    pub amf_set: Option<String>,
    /// Where the AMF hears that the SMF released the SM context
    /// (`smContextStatusUri`, TS 29.502 §5.2.2.5).
    pub status_uri: String,
    pub local_seid: u64,
    pub upf_seid: u64,
    /// The UPF's N3 tunnel.
    pub upf_n3: Tunnel,
    /// The UPF's second N3 tunnel, for redundant transmission (ADR 0013).
    pub upf_n3_redundant: Option<Tunnel>,
    /// The gNB's N3 tunnel, while the user plane is active.
    pub gnb_n3: Option<Tunnel>,
    /// Additional downlink tunnels and the QoS flows on each (dual
    /// connectivity, TS 38.413 §9.3.4.2), while the user plane is active.
    pub extra_tunnels: Vec<ExtraTunnel>,
    /// The target gNB's N3 tunnel during an N2 handover, from preparation
    /// until the UE arrives there.
    pub handover_target: Option<Tunnel>,
    /// The QoS flows the handover's target could not set up: they go when
    /// the UE arrives there.
    pub handover_failed: Vec<u8>,
    /// Whether the handover's source can forward data to the target
    /// directly (over Xn), rather than through the UPF.
    pub direct_forwarding: bool,
    /// The UPF's TEID that relays forwarded data (indirect forwarding).
    pub indirect_forwarding: Option<u32>,
    /// The SM policy association at the PCF, if there is one.
    pub sm_policy: Option<String>,
    /// What the PCF asked for besides the rules (triggers, revalidation,
    /// conditions).
    pub control: crate::policy::PolicyControl,
    /// Whether the PCF asked to hear of MAC addresses detected behind the
    /// UE, or removed (the `UE_MAC_CH` policy control request trigger, TS
    /// 29.512 §5.6.3.6), for an Ethernet session.
    pub ue_mac_ch: bool,
    /// Whether the PCF asked for the session's TSN bridge information and
    /// the UPF's management containers (the `TSN_BRIDGE_INFO` trigger).
    pub tsn_bridge_info: bool,
    /// The charging session at the CHF, if the session is charged.
    pub charging: Option<crate::charging::Charging>,
    /// The PCC rules and QoS flows (see [`crate::qos`]).
    pub qos: SessionQos,
    /// What the UE was last told: its QoS rules and flows, and its
    /// Session-AMBR and default 5QI. A change made while the user plane was
    /// down reaches it once the user plane is back.
    pub qos_at_ue: SessionQos,
    pub policy_at_ue: crate::subscription::SessionPolicy,
    /// The Session-AMBR and default QoS, for setting up the user plane
    /// again after it was deactivated.
    pub policy: crate::subscription::SessionPolicy,
    /// The traffic the UPF has reported so far.
    #[serde(with = "crate::kept::volume")]
    pub usage: VolumeMeasurement,
    /// The user plane security policy, for the gNB.
    pub up_security: crate::security::UpSecurity,
    /// A network command the UE has not answered yet (not kept: after a
    /// restart the UE is not waited on).
    #[serde(skip)]
    pub pending: Option<Pending>,
    /// There is no PFCP session to delete: the UPF lost it (it restarted
    /// or failed), or it was released ahead of the context.
    pub pfcp_released: bool,
    /// The usage in the PFCP session's last reports, when it went before
    /// the SM context (for charging when the context goes).
    #[serde(with = "crate::kept::opt_volume")]
    pub final_usage: Option<VolumeMeasurement>,
    /// The UE's address is free again (released before the context).
    pub address_released: bool,
    /// The PFCP session has the charging URRs of ADR 0017 (URR 2 and up).
    /// A context kept from before has none, and is released on restore.
    #[serde(default)]
    pub charging_urrs: bool,
    /// The usage monitoring keys' state (ADR 0017).
    #[serde(default)]
    pub monitored: std::collections::BTreeMap<String, crate::monitoring::Monitored>,
    /// The subscription's framed routes, as text (`a.b.c.d/len`), for the
    /// UPF's downlink PDR when it changes.
    #[serde(default)]
    pub framed_routes: Vec<String>,
    /// The prefix delegated to the UE over DHCPv6 (F1b).
    #[serde(default)]
    pub delegated: Option<crate::dhcpv6::Delegated>,
    /// The SSC mode (ADR 0018); a context kept from before has SSC mode 1.
    #[serde(default = "ssc_mode_1")]
    pub ssc_mode: u8,
    /// The session is being moved to another anchor (ADR 0018); for SSC
    /// mode 3, when it is released if the UE has not released it first.
    #[serde(default)]
    pub relocating: Option<Relocating>,
    /// For SSC mode 3: the PDU session the UE established in its place
    /// (naming it `oldPduSessionId`), once it has.
    #[serde(default)]
    pub successor: Option<u8>,
    /// The P-CSCF address families the UE asked for (IPv4, IPv6) and
    /// was given those the session carries: an IMS session, for P-CSCF
    /// restoration (TS 23.380 §5.8).
    #[serde(default)]
    pub p_cscf_asked: (bool, bool),
    /// The UE supports P-CSCF re-selection (TS 23.380 §5.8.2.2).
    #[serde(default)]
    pub p_cscf_reselection: bool,
    /// The UPF of the session, by index in [`crate::Smf::upfs`].
    pub upf: usize,
    /// The subscribed policy (Nudm_SDM), to tell what a change of the
    /// subscription changes; `None` if the DNN's configuration stood in.
    pub subscribed: Option<crate::subscription::SessionPolicy>,
    /// The subscription's charging characteristics, for the CHF.
    pub charging_characteristics: Option<String>,
    /// The Nudm_SDM subscription to the session's subscription data.
    pub sdm_subscription: Option<String>,
    /// Whether the SMF is registered at the UDM for the session
    /// (Nudm_UECM).
    pub udm_registered: bool,
    /// The UE's GPSI, if the AMF gave it (for event reports).
    #[serde(default)]
    pub gpsi: Option<String>,
    /// The subscription at the AMF to the UE's presence in the LADN's
    /// service area, for a session to an LADN.
    #[serde(default)]
    pub ladn_subscription: Option<String>,
    /// An emergency session (TS 23.501 §5.16.4): not by subscription.
    #[serde(default)]
    pub emergency: bool,
    /// The PTI of the UE's request for QoS the PCF is deciding on: the
    /// MODIFICATION COMMAND (or REJECT) answers it.
    #[serde(skip)]
    pub requested_pti: Option<u8>,
    /// The PCF is deciding on the UE's request, one operation after
    /// another: the UE is told once it has decided them all.
    #[serde(skip)]
    pub asking_pcf: bool,
    /// The session as the DN-AAA that authenticated it knows it.
    #[serde(default)]
    pub dn_aaa: Option<crate::secondary::AaaSession>,
    /// The access type, RAT type and serving PLMN, for event reports.
    #[serde(default)]
    pub access: crate::events::Access,
    /// The UPF buffers downlink data for the UE (in CM-IDLE) until its user
    /// plane is back.
    #[serde(default)]
    pub buffering: bool,
    /// An MA PDU session (ATSSS, ADR 0014): its steering, and what the UPF
    /// answered for it (ATSSS-LL, the PMF's addresses). Not kept in the
    /// UDSF.
    #[serde(skip)]
    pub multi_access: Option<MultiAccess>,
    #[serde(skip)]
    pub atsss: Option<corus_pfcp::atsss::AtsssParameters>,
    /// For a session to a TSC DNN: the UPF's TSN bridge and the session's
    /// DS-TT port (ADR 0015). Not kept in the UDSF.
    #[serde(skip)]
    pub bridge: Option<corus_pfcp::tsn::CreatedBridgeInfo>,
    /// The intermediate UPF in front of the anchor, if there is one
    /// (ADR 0016).
    #[serde(default)]
    pub edge: Option<Edge>,
    /// A home-routed session's V-SMF (ADR 0019): this SMF is its H-SMF,
    /// and N1 and N2 go through the V-SMF, not the AMF.
    #[serde(default)]
    pub home: Option<HomeRouted>,
    /// A visited session's H-SMF (ADR 0019): this SMF is its V-SMF, and
    /// its UPF the V-UPF, an edge in front of the H-SMF's anchor.
    #[serde(default)]
    pub visited: Option<Visited>,
    /// The UE's internal group IDs (`internalGroupIds` of its session
    /// management subscription data), for event subscriptions to groups.
    #[serde(default)]
    pub internal_group_ids: Vec<String>,
    /// The downlink data first buffered for the UE in CM-IDLE, for its
    /// delivery status reports (DDDS).
    #[serde(default)]
    pub downlink_buffered: Option<crate::events::Downlink>,
    /// Where this SMF's callbacks for the session are (its apiRoot as the
    /// AMF reached it), for those it gives in requests of its own.
    #[serde(default)]
    pub callback_root: String,
    /// The last outcome of installing the session's traffic routing
    /// reported (TRAFF_ROUTE_REQ_OUTCOME), by AF (`notificationUri` and
    /// `notifCorreId` joined by a space; empty for event subscribers).
    #[serde(default)]
    pub route_outcomes: std::collections::BTreeMap<String, serde_json::Value>,
    /// The gNB-side UPF an N2 handover's target is prepared with, if the
    /// target's tracking area needs a change of it (ADR 0016): it takes
    /// over when the UE arrives.
    #[serde(default)]
    pub handover_access: Option<Access>,
    /// The UE's tracking area (TAC), as last known.
    #[serde(default)]
    pub tac: Option<String>,
    /// The target's tracking area during an N2 handover.
    #[serde(default)]
    pub handover_tac: Option<String>,
    /// Local breakout at the edge, an uplink classifier (ADR 0016).
    #[serde(default)]
    pub breakout: Option<Breakout>,
}

/// The UPF on the gNB's side of a session (ADR 0016).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Access {
    /// The anchor, with no intermediate UPF.
    Anchor,
    /// An intermediate UPF.
    Edge(Edge),
}

impl Access {
    pub fn edge(self) -> Option<Edge> {
        match self {
            Access::Anchor => None,
            Access::Edge(e) => Some(e),
        }
    }
}

impl SmContext {
    /// The N3 tunnel the gNB sends the uplink to: the edge's, if the
    /// session has one, else the anchor's.
    pub fn n3(&self) -> Tunnel {
        self.edge.map_or(self.upf_n3, |e| e.n3)
    }

    /// The UPF and its SEID for the session on the gNB's side: where the
    /// downlink to the gNB is set, buffered and forwarded.
    /// A visited session's V-UPF, as an edge (ADR 0019).
    pub fn v_upf(&self) -> Option<Edge> {
        let v = self.visited.as_ref()?;
        Some(Edge {
            upf: self.upf,
            local_seid: self.local_seid,
            upf_seid: self.upf_seid,
            n3: self.upf_n3,
            n9: v.n9,
        })
    }

    pub fn access(&self) -> (usize, u64) {
        self.edge.map_or((self.upf, self.upf_seid), |e| (e.upf, e.upf_seid))
    }

    /// Whether `local_seid` is one of the session's N4 sessions.
    pub fn has_seid(&self, local_seid: u64) -> bool {
        self.local_seid == local_seid || self.edges().any(|e| e.local_seid == local_seid)
    }

    /// Whether the session uses UPF `upf`.
    pub fn uses_upf(&self, upf: usize) -> bool {
        self.upf == upf || self.edges().any(|e| e.upf == upf)
    }

    /// The session's intermediate UPFs: the one in use, and the one an N2
    /// handover's target is prepared with.
    pub fn edges(&self) -> impl Iterator<Item = Edge> {
        self.edge.into_iter().chain(self.handover_access.and_then(Access::edge))
    }

    /// The flows other than the default one that the access network sets
    /// up: the H-SMF's, for a visited session.
    pub fn an_flows(&self) -> Vec<crate::qos::Flow> {
        match &self.visited {
            Some(v) => v.flows.clone(),
            None => self.qos.flows(),
        }
    }

    /// The session's PDU Session Resource Setup Request Transfer: the
    /// UPF's tunnel, the Session-AMBR, the default QoS flow and the PCC
    /// rules' flows.
    pub fn setup_transfer(&self) -> Vec<u8> {
        let p = self.policy;
        crate::n2::setup_request_transfer(
            (self.n3(), self.upf_n3_redundant.filter(|_| self.edge.is_none())),
            (
                u64::from(p.ambr_uplink_kbps) * 1000,
                u64::from(p.ambr_downlink_kbps) * 1000,
            ),
            p.five_qi,
            p.arp,
            &self.an_flows(),
            &self.up_security,
            self.pdu_session_type,
        )
    }
}

/// The V-SMF of a home-routed session (ADR 0019).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct HomeRouted {
    /// Its `vsmfPduSessionUri`: status notifications to it, updates to
    /// its `/modify`.
    pub vsmf_uri: String,
    pub vsmf_id: Option<String>,
    /// The V-UPF's N9 tunnel (`vcnTunnelInfo`): the anchor's downlink.
    pub v_upf: Tunnel,
}

/// The H-SMF of a visited session (ADR 0019).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Visited {
    /// The session's resource at the H-SMF (`.../pdu-sessions/{ref}`).
    pub h_smf_uri: String,
    /// The H-UPF's tunnel (`hcnTunnelInfo`): the V-UPF's uplink.
    pub h_upf: Tunnel,
    /// The V-UPF's N9 tunnel (`vcnTunnelInfo`): the H-UPF's downlink.
    pub n9: Tunnel,
    /// The flows other than the default one, as the H-SMF gave them: what
    /// the access network sets up.
    pub flows: Vec<crate::qos::Flow>,
    /// Where the UE was last reported (`UserLocation`), for the H-SMF at
    /// its next update.
    #[serde(default)]
    pub ue_location: Option<serde_json::Value>,
}

/// A PDU SESSION MODIFICATION COMMAND or RELEASE COMMAND waiting for the
/// UE's answer, sent again on T3591 or T3592 expiry (TS 24.501 §6.3.2.5,
/// §6.3.3.5).
#[derive(Debug, Clone)]
pub struct Pending {
    /// Which command this is, so that a timer for an older one stops.
    pub id: u64,
    /// The command.
    pub n1: Vec<u8>,
    pub kind: PendingKind,
}

#[derive(Debug, Clone)]
pub enum PendingKind {
    /// A modification, with what the UE had before it.
    Modification {
        policy: crate::subscription::SessionPolicy,
        qos: Box<SessionQos>,
    },
    Release,
}

/// An additional downlink tunnel at the RAN and the QoS flows it carries.
pub type ExtraTunnel = (Tunnel, Vec<u8>);

/// The FAR of the `i`th additional downlink tunnel.
fn extra_far(i: usize) -> u32 {
    10 + i as u32
}

/// Point each downlink PDR at its QoS flow's tunnel (dual connectivity):
/// flows on an additional tunnel to its FAR, the rest to FAR 2 (the
/// gNB's). FARs for tunnels in `new` are created or updated, then those
/// only in `old` removed.
pub async fn set_extra_tunnels(
    n4: &N4,
    upf_seid: u64,
    qos: &SessionQos,
    old: &[ExtraTunnel],
    new: &[ExtraTunnel],
) -> Result<(), N4Error> {
    if old.is_empty() && new.is_empty() {
        return Ok(());
    }
    let mut ies = Vec::new();
    for (i, (tunnel, _)) in new.iter().enumerate() {
        let forwarding = |kind| {
            Ie::grouped(
                kind,
                vec![
                    ies::destination_interface(interface::ACCESS),
                    tunnel.outer_header().to_ie(),
                ],
            )
        };
        ies.push(if i < old.len() {
            Ie::grouped(
                t::UPDATE_FAR,
                vec![
                    ies::far_id(extra_far(i)),
                    ies::apply_action(apply_action::FORW),
                    forwarding(t::UPDATE_FORWARDING_PARAMETERS),
                ],
            )
        } else {
            Ie::grouped(
                t::CREATE_FAR,
                vec![
                    ies::far_id(extra_far(i)),
                    ies::apply_action(apply_action::FORW),
                    forwarding(t::FORWARDING_PARAMETERS),
                ],
            )
        });
    }
    // The downlink PDRs and their flows: PDR 2 for the default flow, and
    // each PCC rule's downlink PDR.
    let downlink = std::iter::once((2u16, crate::gsm::DEFAULT_QFI)).chain(
        qos.rules()
            .into_iter()
            .filter(|r| r.directions().1)
            .map(|r| (r.pdr_ids().1, r.qfi)),
    );
    let on = |tunnels: &[ExtraTunnel], qfi: u8| tunnels.iter().position(|(_, flows)| flows.contains(&qfi));
    for (pdr, qfi) in downlink {
        if on(old, qfi).is_none() && on(new, qfi).is_none() {
            continue;
        }
        let far = on(new, qfi).map_or(2, extra_far);
        ies.push(Ie::grouped(t::UPDATE_PDR, vec![ies::pdr_id(pdr), ies::far_id(far)]));
    }
    if !ies.is_empty() {
        n4.request(m::SESSION_MODIFICATION_REQUEST, Some(upf_seid), ies).await?;
    }
    let remove: Vec<Ie> = (new.len()..old.len())
        .map(|i| Ie::grouped(t::REMOVE_FAR, vec![ies::far_id(extra_far(i))]))
        .collect();
    if !remove.is_empty() {
        n4.request(m::SESSION_MODIFICATION_REQUEST, Some(upf_seid), remove)
            .await?;
    }
    Ok(())
}

/// A GTP-U tunnel's end: its TEID and IPv4 and/or IPv6 addresses (as an
/// NGAP Transport Layer Address of 32, 128 or 160 bits carries them, TS
/// 38.414 §5.1, and a PFCP F-TEID or Outer Header Creation).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Tunnel {
    pub teid: u32,
    pub ipv4: Option<Ipv4Addr>,
    pub ipv6: Option<Ipv6Addr>,
}

impl Tunnel {
    pub fn v4(address: Ipv4Addr, teid: u32) -> Tunnel {
        Tunnel {
            teid,
            ipv4: Some(address),
            ipv6: None,
        }
    }

    pub fn v6(address: Ipv6Addr, teid: u32) -> Tunnel {
        Tunnel {
            teid,
            ipv4: None,
            ipv6: Some(address),
        }
    }

    /// For sending to it: the UPF uses the family it has (both given, it
    /// chooses, TS 29.244 §8.2.56).
    pub fn outer_header(&self) -> OuterHeaderCreation {
        OuterHeaderCreation {
            teid: self.teid,
            ipv4: self.ipv4,
            ipv6: self.ipv6,
        }
    }

    fn f_teid(&self) -> FTeid {
        FTeid::Assigned {
            teid: self.teid,
            ipv4: self.ipv4,
            ipv6: self.ipv6,
        }
    }
}

impl std::fmt::Display for Tunnel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:#x}@", self.teid)?;
        match (self.ipv4, self.ipv6) {
            (Some(a), Some(b)) => write!(f, "{a}/{b}"),
            (Some(a), None) => write!(f, "{a}"),
            (None, Some(b)) => write!(f, "{b}"),
            (None, None) => write!(f, "?"),
        }
    }
}

/// The N3 F-TEIDs the SMF asks the UPF to choose: IPv4, IPv6, or both, as
/// it has (ADR 0007).
fn choose_n3(choose_id: Option<u8>) -> FTeid {
    FTeid::Choose {
        ipv4: true,
        ipv6: true,
        choose_id,
    }
}

/// Outer Header Removal on N3: GTP-U/UDP/IP, over either family.
fn n3_removal() -> Ie {
    ies::outer_header_removal(ies::outer_header_removal::GTPU_UDP_IP)
}

/// Where the UPF terminates the session.
#[derive(Debug, Clone)]
pub struct Established {
    pub upf_seid: u64,
    pub upf_n3: Tunnel,
    /// The second N3 F-TEID, for redundant transmission.
    pub upf_n3_redundant: Option<Tunnel>,
    /// The F-TEID for packets from the SMF ([`CP_PDR`]), for IPv6.
    pub upf_cp: Option<(Ipv4Addr, u32)>,
    /// For an MA PDU session: what the UPF answered to Provide ATSSS
    /// Control Information (ATSSS-LL, and the PMF's addresses).
    pub atsss: Option<corus_pfcp::atsss::AtsssParameters>,
    /// The UPF's TSN bridge and the session's DS-TT port (ADR 0015).
    pub bridge: Option<corus_pfcp::tsn::CreatedBridgeInfo>,
}

/// An intermediate UPF in front of the session's anchor (ADR 0016): its
/// N4 session, its N3 tunnel (for the gNB's uplink) and its N9 tunnel (for
/// the anchor's downlink).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Edge {
    /// The UPF, by index in [`crate::Smf::upfs`].
    pub upf: usize,
    pub local_seid: u64,
    pub upf_seid: u64,
    pub n3: Tunnel,
    pub n9: Tunnel,
}

/// Local breakout at a session's edge, an uplink classifier (ADR 0016):
/// the DNAI, the QoS rules whose traffic goes out to N6 there, and the
/// QoS flows of their QERs.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Breakout {
    pub dnai: String,
    pub rules: Vec<u8>,
    #[serde(default)]
    pub qfis: Vec<u8>,
    /// The rules' PDRs at the edge.
    #[serde(default)]
    pub pdrs: Vec<u16>,
    /// The charging URRs at the edge (ADR 0017).
    #[serde(default)]
    pub urrs: Vec<u32>,
}

/// An uplink classifier's FAR out to N6, and its PDR for the rest of the
/// downlink from N6 (the default QoS flow's, to FAR 2, the gNB).
const BREAKOUT_FAR: u32 = 7;
const BREAKOUT_N6_PDR: u16 = 7;

/// What breaks out at an uplink classifier: the QoS rules (IP filters,
/// open gates), their QoS flows, and for the classifier's own QER 1 and
/// URR 1, the Session-AMBR and the usage reporting period.
#[derive(Debug)]
pub struct BreakoutRules<'a> {
    pub rules: &'a [qos::Rule],
    /// The URRs on the rest of the downlink from N6, beside URR 1 (ADR
    /// 0017): the default rating group's and the session-level monitoring
    /// key's.
    pub default_urrs: Vec<u32>,
    pub flows: &'a [qos::Flow],
    pub ambr_kbps: (u64, u64),
    pub usage_period: u32,
    pub ue: UeAddresses,
    pub dnn: &'a str,
}

impl BreakoutRules<'_> {
    /// The rules that break out: those with IP filters whose gates are
    /// open (a gated one stays at the anchor, which gates it).
    pub fn breaking_out(&self) -> Vec<&qos::Rule> {
        self.rules
            .iter()
            .filter(|r| r.gate == qos::Gate::OPEN)
            .filter(|r| r.filters.iter().any(|(f, _)| matches!(f, qos::Filter::Ip(_))))
            .collect()
    }
}

/// Set what breaks out at `edge` (an uplink classifier, ADR 0016), from
/// `old` to `new`:
/// - each rule's uplink on the edge's N3 F-TEID out to N6 there, ahead of
///   PDR 1 to the anchor, and its downlink from N6 to the gNB (FAR 2);
///   the rest of the downlink from N6 to the gNB in the default QoS flow;
/// - QER 1 with the Session-AMBR and the default QFI, a QER per QoS flow
///   (its QFI, MBR and GBR), URR 1 measuring all of it.
///
/// The rules' charging URRs (ADR 0017) are there too, with the same IDs
/// as at the anchor, the default rating group's on the rest of the
/// downlink from N6.
///
/// Without rules, the edge is a plain I-UPF again: its URRs go. Returns
/// the new [`Breakout`] (its DNAI for the caller to set), and the usage of
/// the URRs removed: URR 1's, and the charging URRs'.
pub async fn set_breakout(
    n4: &N4,
    edge: &Edge,
    old: &Breakout,
    new: &BreakoutRules<'_>,
) -> Result<(Breakout, Option<VolumeMeasurement>, Vec<UrrUsage>), N4Error> {
    let rules = new.breaking_out();
    let mut urrs: Vec<u32> = new
        .default_urrs
        .iter()
        .copied()
        .chain(rules.iter().map(|r| r.charging_urr))
        .chain(rules.iter().flat_map(|r| r.monitoring_urrs.iter().copied()))
        .collect();
    urrs.sort_unstable();
    urrs.dedup();
    if rules.is_empty() {
        urrs.clear();
    }
    let mut remove = Vec::new();
    for id in &old.pdrs {
        remove.push(Ie::grouped(t::REMOVE_PDR, vec![ies::pdr_id(*id)]));
    }
    for id in old.urrs.iter().filter(|u| !urrs.contains(u)) {
        remove.push(Ie::grouped(t::REMOVE_URR, vec![ies::urr_id(*id)]));
    }
    for qfi in &old.qfis {
        remove.push(Ie::grouped(t::REMOVE_QER, vec![ies::qer_id(qos::qer_id(*qfi))]));
    }
    let (was, is) = (!old.rules.is_empty(), !rules.is_empty());
    if was && !is {
        remove.push(Ie::grouped(t::REMOVE_PDR, vec![ies::pdr_id(BREAKOUT_N6_PDR)]));
        remove.push(Ie::grouped(t::REMOVE_FAR, vec![ies::far_id(BREAKOUT_FAR)]));
        remove.push(Ie::grouped(t::REMOVE_QER, vec![ies::qer_id(1)]));
        remove.push(Ie::grouped(t::REMOVE_URR, vec![ies::urr_id(1)]));
    }
    let (mut last, mut charged) = (None, Vec::new());
    if !remove.is_empty() {
        let response = n4
            .request(m::SESSION_MODIFICATION_REQUEST, Some(edge.upf_seid), remove)
            .await?;
        last = usage(&response, t::USAGE_REPORT);
        charged = by_urr(&response, t::USAGE_REPORT);
    }
    if !is {
        return Ok((Breakout::default(), last, charged));
    }
    let (ue, dnn) = (new.ue, new.dnn);
    let ue_ip = |destination| {
        ies::UeIp {
            ipv4: ue.0,
            ipv6: ue.1,
            destination,
        }
        .to_ie()
    };
    let mut create: Vec<Ie> = urrs
        .iter()
        .filter(|u| !old.urrs.contains(u))
        .map(|u| charging_urr(*u, new.usage_period, &UrrQuota::default()))
        .collect();
    let mut pdrs = Vec::new();
    let n6_urrs = || {
        std::iter::once(1)
            .chain(new.default_urrs.iter().copied())
            .map(ies::urr_id)
    };
    if was {
        create.push(Ie::grouped(
            t::UPDATE_QER,
            vec![ies::qer_id(1), ies::mbr(new.ambr_kbps.0, new.ambr_kbps.1)],
        ));
        create.push(Ie::grouped(
            t::UPDATE_PDR,
            std::iter::once(ies::pdr_id(BREAKOUT_N6_PDR)).chain(n6_urrs()).collect(),
        ));
    } else {
        create.push(Ie::grouped(
            t::CREATE_FAR,
            vec![
                ies::far_id(BREAKOUT_FAR),
                ies::apply_action(apply_action::FORW),
                Ie::grouped(
                    t::FORWARDING_PARAMETERS,
                    vec![
                        ies::destination_interface(interface::CORE),
                        ies::network_instance(dnn),
                        ies::interface_type(ies::interface_type::N6),
                    ],
                ),
            ],
        ));
        create.push(Ie::grouped(
            t::CREATE_QER,
            vec![
                ies::qer_id(1),
                Ie::new(t::GATE_STATUS, vec![0]),
                ies::qfi(crate::gsm::DEFAULT_QFI),
                ies::mbr(new.ambr_kbps.0, new.ambr_kbps.1),
            ],
        ));
        let mut urr = vec![ies::urr_id(1), ies::measurement_method(ies::MEASUREMENT_METHOD_VOLUM)];
        urr.extend(quota_ies(new.usage_period, None, None, false, 0));
        if new.usage_period > 0 {
            urr.push(ies::measurement_period(new.usage_period));
        }
        create.push(Ie::grouped(t::CREATE_URR, urr));
        create.push(Ie::grouped(
            t::CREATE_PDR,
            vec![
                ies::pdr_id(BREAKOUT_N6_PDR),
                ies::precedence(255),
                Ie::grouped(
                    t::PDI,
                    vec![
                        ies::source_interface(interface::CORE),
                        ies::network_instance(dnn),
                        ue_ip(true),
                    ],
                ),
                ies::far_id(2),
                ies::qer_id(1),
            ]
            .into_iter()
            .chain(n6_urrs())
            .collect(),
        ));
    }
    let mut qfis: Vec<u8> = rules.iter().map(|r| r.qfi).collect();
    qfis.sort_unstable();
    qfis.dedup();
    for flow in new.flows.iter().filter(|f| qfis.contains(&f.qfi)) {
        let mut qer = vec![
            ies::qer_id(qos::qer_id(flow.qfi)),
            Ie::new(t::GATE_STATUS, vec![0]),
            ies::qfi(flow.qfi),
        ];
        if let (Some(m), Some(g)) = (flow.qos.mbr, flow.qos.gbr) {
            qer.push(ies::mbr(m.0 / 1000, m.1 / 1000));
            qer.push(ies::gbr(g.0 / 1000, g.1 / 1000));
        }
        create.push(Ie::grouped(t::CREATE_QER, qer));
    }
    for rule in &rules {
        let (up_id, down_id) = rule.pdr_ids();
        let filters = |downlink: bool| -> Vec<Ie> {
            use corus_types::flow::FlowDirection as D;
            rule.filters
                .iter()
                .filter(|(_, d)| *d == D::Bidirectional || (*d == D::Downlink) == downlink)
                .filter_map(|(f, _)| match f {
                    qos::Filter::Ip(f) => Some(ies::sdf_filter(&qos::for_upf(f, ue.0, ue.1))),
                    qos::Filter::Ethernet(_) => None,
                })
                .collect()
        };
        let qers: Vec<Ie> = [
            ies::urr_id(1),
            ies::urr_id(rule.charging_urr),
            ies::qer_id(1),
            ies::qer_id(qos::qer_id(rule.qfi)),
        ]
        .into_iter()
        .chain(rule.monitoring_urrs.iter().map(|u| ies::urr_id(*u)))
        .collect();
        let up = filters(false);
        if !up.is_empty() {
            let mut pdi = vec![
                ies::source_interface(interface::ACCESS),
                ies::interface_type(ies::interface_type::N3_3GPP_ACCESS),
                edge.n3.f_teid().to_ie(),
                ies::network_instance(dnn),
                ue_ip(false),
            ];
            pdi.extend(up);
            let mut pdr = vec![
                ies::pdr_id(up_id),
                ies::precedence(u32::from(rule.precedence)),
                Ie::grouped(t::PDI, pdi),
                n3_removal(),
                ies::far_id(BREAKOUT_FAR),
            ];
            pdr.extend(qers.iter().cloned());
            create.push(Ie::grouped(t::CREATE_PDR, pdr));
            pdrs.push(up_id);
        }
        let down = filters(true);
        if !down.is_empty() {
            let mut pdi = vec![
                ies::source_interface(interface::CORE),
                ies::network_instance(dnn),
                ue_ip(true),
            ];
            pdi.extend(down);
            let mut pdr = vec![
                ies::pdr_id(down_id),
                ies::precedence(u32::from(rule.precedence)),
                Ie::grouped(t::PDI, pdi),
                ies::far_id(2),
            ];
            pdr.extend(qers.iter().cloned());
            create.push(Ie::grouped(t::CREATE_PDR, pdr));
            pdrs.push(down_id);
        }
    }
    n4.request(m::SESSION_MODIFICATION_REQUEST, Some(edge.upf_seid), create)
        .await?;
    let breakout = Breakout {
        dnai: String::new(),
        rules: rules.iter().map(|r| r.id).collect(),
        qfis,
        pdrs,
        urrs,
    };
    Ok((breakout, last, charged))
}

/// The CHOOSE ID of an edge's N9 F-TEID (its N3 one is [`N3_CHOOSE_ID`]).
const N9_CHOOSE_ID: u8 = 2;

/// Set up an intermediate UPF's session (ADR 0016): PDR 1 takes G-PDUs on
/// its N3 F-TEID and FAR 1 tunnels them over N9 to `anchor`, the anchor's
/// N3 F-TEID; PDR 2 takes the anchor's downlink on its N9 F-TEID, and FAR 2
/// drops it until the gNB's tunnel is known, as at the anchor. The QFIs go
/// with the packets, so the edge needs no QoS rules of its own.
pub async fn establish_edge(n4: &N4, upf: usize, local_seid: u64, anchor: Tunnel) -> Result<Edge, N4Error> {
    establish_edge_to(n4, upf, local_seid, Some(anchor)).await
}

/// [`establish_edge`], with the anchor not known yet (a V-UPF before the
/// H-SMF answers, ADR 0019): FAR 1 drops the uplink until
/// [`forward_uplink`].
pub async fn establish_edge_to(n4: &N4, upf: usize, local_seid: u64, anchor: Option<Tunnel>) -> Result<Edge, N4Error> {
    let n3 = n4.n3_f_teid(Some(N3_CHOOSE_ID))?;
    let n9 = match n4.n3_f_teid(Some(N9_CHOOSE_ID)) {
        Ok(f) => f,
        Err(e) => {
            release_f_teid(n4, &n3);
            return Err(e);
        }
    };
    let uplink_pdr = Ie::grouped(
        t::CREATE_PDR,
        vec![
            ies::pdr_id(1),
            ies::precedence(255),
            Ie::grouped(
                t::PDI,
                vec![
                    ies::source_interface(interface::ACCESS),
                    ies::interface_type(ies::interface_type::N3_3GPP_ACCESS),
                    n3.to_ie(),
                ],
            ),
            n3_removal(),
            ies::far_id(1),
        ],
    );
    let downlink_pdr = Ie::grouped(
        t::CREATE_PDR,
        vec![
            ies::pdr_id(2),
            ies::precedence(255),
            Ie::grouped(
                t::PDI,
                vec![
                    ies::source_interface(interface::CORE),
                    ies::interface_type(ies::interface_type::N9),
                    n9.to_ie(),
                ],
            ),
            n3_removal(),
            ies::far_id(2),
        ],
    );
    let uplink_far = Ie::grouped(
        t::CREATE_FAR,
        match anchor {
            Some(anchor) => vec![
                ies::far_id(1),
                ies::apply_action(apply_action::FORW),
                Ie::grouped(
                    t::FORWARDING_PARAMETERS,
                    vec![
                        ies::destination_interface(interface::CORE),
                        ies::interface_type(ies::interface_type::N9),
                        anchor.outer_header().to_ie(),
                    ],
                ),
            ],
            None => vec![ies::far_id(1), ies::apply_action(apply_action::DROP)],
        },
    );
    let downlink_far = Ie::grouped(
        t::CREATE_FAR,
        vec![ies::far_id(2), ies::apply_action(apply_action::DROP)],
    );
    let smf = match n4.node_id() {
        NodeId::Ipv4(a) => Some(*a),
        _ => None,
    };
    let response = n4
        .request(
            m::SESSION_ESTABLISHMENT_REQUEST,
            Some(0),
            vec![
                n4.node_id().to_ie(),
                FSeid {
                    seid: local_seid,
                    ipv4: smf,
                    ipv6: None,
                }
                .to_ie(),
                uplink_pdr,
                downlink_pdr,
                uplink_far,
                downlink_far,
            ],
        )
        .await;
    let release = || {
        release_f_teid(n4, &n3);
        release_f_teid(n4, &n9);
    };
    let response = match response {
        Ok(r) => r,
        Err(e) => {
            release();
            return Err(e);
        }
    };
    let tunnels = (|| {
        let missing = N4Error::Pfcp(corus_pfcp::Error::Missing("F-SEID"));
        let upf_seid = FSeid::from_ie(response.ie(t::F_SEID).ok_or(missing)?)?.seid;
        Ok::<_, N4Error>((
            upf_seid,
            created_or_given(&response, 1, &n3)?,
            created_or_given(&response, 2, &n9)?,
        ))
    })();
    let (upf_seid, n3, n9) = match tunnels {
        Ok(t) => t,
        Err(e) => {
            release();
            return Err(e);
        }
    };
    n4.set_remote_seid(local_seid, Some(upf_seid));
    Ok(Edge {
        upf,
        local_seid,
        upf_seid,
        n3,
        n9,
    })
}

/// An MA PDU session's steering (ATSSS, ADR 0014).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MultiAccess {
    /// The ATSSS-LL steering mode (TS 29.244 §8.2.164).
    pub mode: u8,
    /// Whether the UPF runs the PMF for it.
    pub pmf: bool,
}

/// The MAR of an MA PDU session's downlink, and the PDR and FAR of its
/// non-3GPP access.
pub const MAR_ID: u16 = 1;
pub const NON_3GPP_PDR: u16 = 6;
pub const NON_3GPP_FAR: u32 = 6;
const NON_3GPP_CHOOSE_ID: u8 = 4;

/// MAR 1 with 3GPP access on FAR 2: active (Active-Standby), high
/// (Priority-based), all the weight until a non-3GPP access comes.
fn create_mar(mode: u8) -> Ie {
    use corus_pfcp::atsss as ma;
    ma::Mar {
        id: MAR_ID,
        functionality: ma::functionality::ATSSS_LL,
        mode,
        three_gpp: Some(ma::AccessForwarding {
            far_id: 2,
            weight: (mode == ma::mode::LOAD_BALANCING).then_some(100),
            priority: match mode {
                ma::mode::ACTIVE_STANDBY => Some(ma::priority::ACTIVE),
                ma::mode::PRIORITY_BASED => Some(ma::priority::HIGH),
                _ => None,
            },
            urr_ids: Vec::new(),
            rat_type: None,
        }),
        non_three_gpp: None,
        thresholds: None,
        indicator: 0,
    }
    .to_ie()
}

/// What a session's rules carry beyond its addresses.
#[derive(Debug, Clone, Default)]
pub struct Rules {
    /// The PCC rules' PDRs and QoS flows' QERs.
    pub qos: SessionQos,
    /// How often the UPF reports usage, in seconds (0: only when the
    /// session ends).
    pub usage_period: u32,
    /// The Session-AMBR (uplink, downlink) in kbit/s, for the QER's MBR.
    pub ambr_kbps: Option<(u64, u64)>,
    /// Volume quotas from the CHF, by charging URR (ADR 0017): octets in
    /// both directions, and a threshold, a report when this much more
    /// traffic has passed (since the last report), so that the CHF is
    /// asked for more before the quota is used up.
    pub quotas: std::collections::BTreeMap<u32, UrrQuota>,
    /// The UE's IPv6 /64 prefix (its first address), for an IPv4v6
    /// session (ADR 0007).
    pub ue_ipv6: Option<std::net::Ipv6Addr>,
    /// The SMF's GTP-U tunnel for the session's Router Solicitations: its
    /// address and the TEID.
    pub smf_tunnel: Option<(Ipv4Addr, u32)>,
    /// For the default QoS flow's downlink: Reflective QoS (the RQI) and a
    /// Paging Policy Indicator (TS 29.244 §8.2.88, §8.2.116).
    pub rqi: bool,
    pub ppi: Option<u8>,
    /// Packet rates for small data rate control (TS 23.501 §5.31.14.3),
    /// with their status reported at release (RCSR) to carry over to the
    /// UE's next PDU session.
    pub packet_rate: Option<ies::PacketRate>,
    /// An N6 tunnel to the data network (explicit N6 traffic routing, TS
    /// 23.501 §5.6.7): the session's uplink goes through it, and its
    /// downlink comes back through it.
    pub n6_tunnel: Option<ies::N6Tunnel>,
    /// Framed routes (TS 23.501 §5.6.14): networks behind the UE, in the
    /// downlink PDR (those of an IP version the UE has an address of).
    pub framed_routes: Vec<ies::FramedRoute>,
    /// The PDU session type, as TS 24.501 numbers it (and PFCP's PDN Type,
    /// §8.2.79, does too); 0 for the type the UE's addresses give.
    pub pdn_type: u8,
    /// For an Ethernet session: the UPF answers ARP and Neighbour
    /// Solicitation for the UE (Proxying, §8.2.97, in the uplink FAR).
    pub proxying: bool,
    /// For an Ethernet session, URR 1 also reports the MAC addresses
    /// behind the UE (MACAR, §5.13.5), and those without frames for this
    /// many seconds (the Ethernet Inactivity Timer; 0 for none).
    pub ethernet_inactivity: u32,
    /// Redundant transmission on N3 (TS 23.501 §5.33.2.2, ADR 0013): a
    /// second N3 F-TEID, and FAR 1 eliminating duplicates.
    pub redundant: bool,
    /// An MA PDU session (ATSSS, ADR 0014): its downlink steered by MAR 1.
    pub multi_access: Option<MultiAccess>,
    /// For an Ethernet session to a TSC DNN: ask the UPF for its TSN
    /// bridge and a DS-TT port for the session (BII, ADR 0015).
    pub tsc: bool,
}

/// The second N3 F-TEID of an uplink PDR, for redundant transmission
/// (Redundant Transmission Detection Parameters, TS 29.244 §5.24.2.2).
fn redundant_n3(fteid: FTeid) -> Ie {
    ies::RedundantDetection {
        fteid,
        network_instance: None,
    }
    .to_ie()
}

/// The PDI of the session's downlink (PDR 2): the UE's addresses, and the
/// framed routes of an IP version it has an address of.
fn downlink_pdi(dnn: &str, pdn_type: u8, (ue_ipv4, ue_ipv6): UeAddresses, framed_routes: &[ies::FramedRoute]) -> Ie {
    let ue_ip = (ue_ipv4.is_some() || ue_ipv6.is_some()).then(|| {
        ies::UeIp {
            ipv4: ue_ipv4,
            ipv6: ue_ipv6,
            destination: true,
        }
        .to_ie()
    });
    Ie::grouped(
        t::PDI,
        vec![ies::source_interface(interface::CORE), ies::network_instance(dnn)]
            .into_iter()
            .chain(ue_ip)
            // An Ethernet session's downlink: every frame for the MAC
            // addresses learned from its uplink (§5.13.1).
            .chain((pdn_type == ies::pdn_type::ETHERNET).then(ies::ethernet_pdu_session_information))
            .chain(
                framed_routes
                    .iter()
                    .filter(|r| {
                        pdn_type != ies::pdn_type::NON_IP
                            && if r.network.is_ipv4() {
                                ue_ipv4.is_some()
                            } else {
                                ue_ipv6.is_some()
                            }
                    })
                    .map(ies::FramedRoute::to_ie),
            )
            .collect(),
    )
}

/// The session's framed routes changed (a prefix delegated, F1b): PDR 2's
/// PDI again, with `framed_routes`.
pub async fn set_framed_routes(
    n4: &N4,
    upf_seid: u64,
    dnn: &str,
    pdn_type: u8,
    ue: UeAddresses,
    framed_routes: &[ies::FramedRoute],
) -> Result<(), N4Error> {
    let update = Ie::grouped(
        t::UPDATE_PDR,
        vec![ies::pdr_id(2), downlink_pdi(dnn, pdn_type, ue, framed_routes)],
    );
    n4.request(m::SESSION_MODIFICATION_REQUEST, Some(upf_seid), vec![update])
        .await
        .map(drop)
}

/// The CHOOSE ID of the second N3 F-TEID, which the uplink PDRs share.
const N3_REDUNDANT_CHOOSE_ID: u8 = 3;

/// PFCP Session Establishment (TS 29.244 §7.5.2), with URR 1 measuring the
/// session's volume and QER 1 limiting it to the Session-AMBR.
pub async fn establish(
    n4: &N4,
    local_seid: u64,
    ue_ipv4: Option<Ipv4Addr>,
    dnn: &str,
    rules: Rules,
) -> Result<Established, N4Error> {
    let usage_period = rules.usage_period;
    let n3 = n4.n3_f_teid(Some(N3_CHOOSE_ID))?;
    let pdn_type = match (rules.pdn_type, ue_ipv4, rules.ue_ipv6) {
        (0, Some(_), Some(_)) => ies::pdn_type::IPV4V6,
        (0, None, Some(_)) => ies::pdn_type::IPV6,
        (0, _, _) => ies::pdn_type::IPV4,
        (t, _, _) => t,
    };
    // The UE's addresses, for an IP session.
    let ue_ip = |destination| {
        (ue_ipv4.is_some() || rules.ue_ipv6.is_some()).then(|| {
            ies::UeIp {
                ipv4: ue_ipv4,
                ipv6: rules.ue_ipv6,
                destination,
            }
            .to_ie()
        })
    };
    // The default PDRs' URRs beside URR 1: the default rating group's and
    // the session-level monitoring key's (ADR 0017).
    let default_urrs = || rules.qos.default_urrs().into_iter().map(ies::urr_id);
    let uplink_pdr = Ie::grouped(
        t::CREATE_PDR,
        vec![
            ies::pdr_id(1),
            ies::precedence(255),
            Ie::grouped(
                t::PDI,
                vec![
                    ies::source_interface(interface::ACCESS),
                    ies::interface_type(ies::interface_type::N3_3GPP_ACCESS),
                    n3.to_ie(),
                    ies::network_instance(dnn),
                ]
                .into_iter()
                .chain(ue_ip(false))
                .chain(
                    rules
                        .redundant
                        .then(|| redundant_n3(choose_n3(Some(N3_REDUNDANT_CHOOSE_ID)))),
                )
                .collect(),
            ),
            n3_removal(),
            ies::far_id(1),
            ies::urr_id(1),
            ies::qer_id(1),
        ]
        .into_iter()
        .chain(default_urrs())
        .collect(),
    );
    let downlink_pdr = Ie::grouped(
        t::CREATE_PDR,
        vec![
            ies::pdr_id(2),
            ies::precedence(255),
            downlink_pdi(dnn, pdn_type, (ue_ipv4, rules.ue_ipv6), &rules.framed_routes),
            // An MA PDU session's downlink is steered by its MAR.
            match rules.multi_access {
                Some(_) => corus_pfcp::atsss::mar_id(MAR_ID),
                None => ies::far_id(2),
            },
            ies::urr_id(1),
            ies::qer_id(1),
        ]
        .into_iter()
        .chain(default_urrs())
        .chain(rules.n6_tunnel.map(|t| {
            ies::outer_header_removal(match (t.address, t.port) {
                (std::net::IpAddr::V6(_), _) => ies::outer_header_removal::UDP_IPV6,
                (_, Some(_)) => ies::outer_header_removal::UDP_IPV4,
                (_, None) => ies::outer_header_removal::IPV4,
            })
        }))
        .collect(),
    );
    // URR 1: the session's total (ADR 0017), and an Ethernet session's MAC
    // address reports.
    let mut urr = vec![ies::urr_id(1), ies::measurement_method(ies::MEASUREMENT_METHOD_VOLUM)];
    let ethernet = pdn_type == ies::pdn_type::ETHERNET;
    let extra_triggers = extra_triggers(pdn_type);
    urr.extend(quota_ies(usage_period, None, None, false, extra_triggers));
    if ethernet && rules.ethernet_inactivity > 0 {
        urr.push(ies::ethernet_inactivity_timer(rules.ethernet_inactivity));
    }
    if usage_period > 0 {
        urr.push(ies::measurement_period(usage_period));
    }
    let urr = Ie::grouped(t::CREATE_URR, urr);
    // The charging URRs: the default rating group's, and one per other
    // key of the PCC rules, with their quotas; and the monitoring URRs,
    // with their thresholds.
    let charging_urrs: Vec<Ie> = rules
        .qos
        .charging_urrs()
        .keys()
        .map(|id| charging_urr(*id, usage_period, &rules.quotas.get(id).copied().unwrap_or_default()))
        .chain(rules.qos.monitoring_urrs().iter().map(|(id, key)| {
            let m = rules.qos.monitoring(key);
            monitoring_urr(
                *id,
                m.map(|m| m.threshold).unwrap_or_default(),
                m.and_then(|m| m.inactivity),
            )
        }))
        .collect();
    let uplink_far = Ie::grouped(
        t::CREATE_FAR,
        vec![
            ies::far_id(1),
            ies::apply_action(if rules.redundant {
                apply_action::FORW | apply_action::EDRT
            } else {
                apply_action::FORW
            }),
            Ie::grouped(
                t::FORWARDING_PARAMETERS,
                [
                    ies::destination_interface(interface::CORE),
                    ies::network_instance(dnn),
                    ies::interface_type(ies::interface_type::N6),
                ]
                .into_iter()
                .chain(rules.n6_tunnel.map(|t| t.to_ie()))
                .chain(
                    (pdn_type == ies::pdn_type::ETHERNET && rules.proxying)
                        .then(|| ies::proxying(ies::proxying::ARP | ies::proxying::INS)),
                )
                .collect(),
            ),
        ],
    );
    let downlink_far = Ie::grouped(
        t::CREATE_FAR,
        vec![ies::far_id(2), ies::apply_action(apply_action::DROP)],
    );
    let mut qer = vec![
        ies::qer_id(1),
        Ie::new(t::GATE_STATUS, vec![0]),
        ies::qfi(crate::gsm::DEFAULT_QFI),
    ];
    if let Some((uplink, downlink)) = rules.ambr_kbps {
        qer.push(ies::mbr(uplink, downlink));
    }
    if rules.rqi {
        qer.push(Ie::new(t::RQI, vec![0x01]));
    }
    if let Some(ppi) = rules.ppi {
        qer.push(Ie::new(t::PAGING_POLICY_INDICATOR, vec![ppi & 0x07]));
    }
    if let Some(rate) = rules.packet_rate {
        qer.push(rate.to_ie());
        qer.push(ies::qer_control_indications(true));
    }
    let qer = Ie::grouped(t::CREATE_QER, qer);
    let n3_redundant = if rules.redundant {
        Some(n4.n3_f_teid(Some(N3_REDUNDANT_CHOOSE_ID))?)
    } else {
        None
    };
    let mut flows = create_flows(
        &rules.qos,
        &SessionQos::default(),
        (ue_ipv4, rules.ue_ipv6),
        dnn,
        (n3, n3_redundant),
        false,
    );
    // IPv6: Router Solicitations to the SMF, on the N3 F-TEID, ahead of
    // the other uplink PDRs.
    if let (Some(ue6), Some((smf, teid))) = (rules.ue_ipv6, rules.smf_tunnel) {
        flows.push(Ie::grouped(
            t::CREATE_PDR,
            vec![
                ies::pdr_id(RS_PDR),
                ies::precedence(1),
                Ie::grouped(
                    t::PDI,
                    vec![
                        ies::source_interface(interface::ACCESS),
                        ies::interface_type(ies::interface_type::N3_3GPP_ACCESS),
                        n3.to_ie(),
                        ies::network_instance(dnn),
                        ies::UeIp {
                            ipv4: None,
                            ipv6: Some(ue6),
                            destination: false,
                        }
                        .to_ie(),
                        ies::sdf_filter(ROUTER_SOLICITATIONS),
                    ],
                ),
                n3_removal(),
                ies::far_id(RS_FAR),
            ],
        ));
        // DHCPv6 to the servers (prefix delegation, F1b), to the SMF too.
        flows.push(Ie::grouped(
            t::CREATE_PDR,
            vec![
                ies::pdr_id(DHCP_PDR),
                ies::precedence(1),
                Ie::grouped(
                    t::PDI,
                    vec![
                        ies::source_interface(interface::ACCESS),
                        ies::interface_type(ies::interface_type::N3_3GPP_ACCESS),
                        n3.to_ie(),
                        ies::network_instance(dnn),
                        ies::UeIp {
                            ipv4: None,
                            ipv6: Some(ue6),
                            destination: false,
                        }
                        .to_ie(),
                        ies::sdf_filter(DHCPV6),
                    ],
                ),
                n3_removal(),
                ies::far_id(RS_FAR),
            ],
        ));
        flows.push(Ie::grouped(
            t::CREATE_FAR,
            vec![
                ies::far_id(RS_FAR),
                ies::apply_action(apply_action::FORW),
                Ie::grouped(
                    t::FORWARDING_PARAMETERS,
                    vec![
                        ies::destination_interface(interface::CP_FUNCTION),
                        OuterHeaderCreation::v4(teid, smf).to_ie(),
                    ],
                ),
            ],
        ));
    }
    // IPv6: a PDR for the SMF's Router Advertisements to the UE (not for
    // an Unstructured session's address, which the UE does not see).
    if rules.ue_ipv6.is_some() && pdn_type != ies::pdn_type::NON_IP {
        flows.push(Ie::grouped(
            t::CREATE_PDR,
            vec![
                ies::pdr_id(CP_PDR),
                ies::precedence(255),
                Ie::grouped(
                    t::PDI,
                    vec![
                        ies::source_interface(interface::CP_FUNCTION),
                        FTeid::Choose {
                            ipv4: true,
                            ipv6: false,
                            choose_id: Some(CP_CHOOSE_ID),
                        }
                        .to_ie(),
                        ies::network_instance(dnn),
                    ],
                ),
                ies::outer_header_removal(ies::outer_header_removal::GTPU_UDP_IPV4),
                ies::far_id(2),
            ],
        ));
    }
    if let Some(ma) = rules.multi_access {
        flows.push(create_mar(ma.mode));
        flows.push(
            corus_pfcp::atsss::AtsssControl {
                atsss_ll: true,
                pmf: ma.pmf.then(Default::default),
                ..Default::default()
            }
            .to_ie(),
        );
    }
    if rules.tsc {
        flows.push(
            corus_pfcp::tsn::CreateBridgeInfo {
                bridge: true,
                router: false,
            }
            .to_ie(),
        );
    }
    // QoS monitoring (TS 29.244 §5.39, ADR 0008) in SRR 1.
    let monitoring = rules.qos.qos_monitoring();
    if !monitoring.is_empty() {
        flows.push(qos_monitoring_srr(t::CREATE_SRR, &monitoring));
    }
    let smf = match n4.node_id() {
        NodeId::Ipv4(a) => Some(*a),
        _ => None,
    };
    let response = n4
        .request(
            m::SESSION_ESTABLISHMENT_REQUEST,
            Some(0),
            vec![
                n4.node_id().to_ie(),
                FSeid {
                    seid: local_seid,
                    ipv4: smf,
                    ipv6: None,
                }
                .to_ie(),
                // Conditional: present for a PDU session (§7.5.2.1).
                ies::pdn_type(pdn_type),
                uplink_pdr,
                downlink_pdr,
                uplink_far,
                downlink_far,
                urr,
                qer,
            ]
            .into_iter()
            .chain(charging_urrs)
            .chain(flows)
            .collect(),
        )
        .await;
    let response = match response {
        Ok(r) => r,
        Err(e) => {
            release_f_teid(n4, &n3);
            return Err(e);
        }
    };
    let established = established(&response, &n3)?;
    n4.set_remote_seid(local_seid, Some(established.upf_seid));
    Ok(established)
}

/// The CHOOSE ID of the session's N3 F-TEID, which the PCC rules' uplink
/// PDRs share with PDR 1.
const N3_CHOOSE_ID: u8 = 1;

/// The QER with both gates closed (TS 29.244 §8.2.7), which the PDRs of a
/// PCC rule's gated directions point to besides their others: their
/// traffic is dropped.
const CLOSED_QER: u32 = 2;

/// Whether any of the PCC rules has a closed gate.
fn gated(qos: &SessionQos) -> bool {
    qos.rules().iter().any(|r| r.gate != qos::Gate::OPEN)
}

/// The PDR of packets from the SMF to the UE (CP to UP data forwarding:
/// IPv6 Router Advertisements, ADR 0007), on an F-TEID the UPF chooses on
/// its N4 address; its FAR is the downlink's, so they go where downlink
/// packets go.
pub const CP_PDR: u16 = 4;
const CP_CHOOSE_ID: u8 = 2;

/// The PDR of the UE's Router Solicitations (ICMPv6 to all routers), and
/// its FAR, which forwards them to the SMF (UP to CP data forwarding,
/// ADR 0007).
const RS_PDR: u16 = 5;
const RS_FAR: u32 = 5;
const ROUTER_SOLICITATIONS: &str = "permit out 58 from ff02::2 to assigned";

/// The PDR of the UE's DHCPv6 messages to the servers (prefix delegation,
/// F1b): to the SMF, through the Router Solicitations' FAR.
const DHCP_PDR: u16 = 8;
const DHCPV6: &str = "permit out 17 from ff02::1:2 547 to assigned";

/// The UE's addresses: IPv4, the IPv6 /64, or both.
pub type UeAddresses = (Option<Ipv4Addr>, Option<std::net::Ipv6Addr>);

/// Create PDR and QER IEs for what `new` has that `old` does not (or has
/// otherwise): QERs for the QoS flows, PDRs for the PCC rules, and the
/// closed QER if they need it and the UPF does not have it yet.
fn create_flows(
    new: &SessionQos,
    old: &SessionQos,
    ue: UeAddresses,
    dnn: &str,
    (n3, n3_redundant): (FTeid, Option<FTeid>),
    closed: bool,
) -> Vec<Ie> {
    let diff = old.diff(new);
    let mut out = Vec::new();
    if gated(new) && !closed {
        out.push(Ie::grouped(
            t::CREATE_QER,
            vec![ies::qer_id(CLOSED_QER), Ie::new(t::GATE_STATUS, vec![0b0101])],
        ));
    }
    for flow in &diff.flows {
        let mut qer = vec![
            ies::qer_id(qos::qer_id(flow.qfi)),
            Ie::new(t::GATE_STATUS, vec![0]),
            ies::qfi(flow.qfi),
        ];
        if let (Some(m), Some(g)) = (flow.qos.mbr, flow.qos.gbr) {
            qer.push(ies::mbr(m.0 / 1000, m.1 / 1000));
            qer.push(ies::gbr(g.0 / 1000, g.1 / 1000));
        }
        out.push(Ie::grouped(t::CREATE_QER, qer));
    }
    for rule in &diff.rules {
        let (up_id, down_id) = rule.pdr_ids();
        let filters = |downlink: bool| -> Vec<Ie> {
            rule.filters
                .iter()
                .filter(|(_, d)| match d {
                    corus_types::flow::FlowDirection::Bidirectional => true,
                    corus_types::flow::FlowDirection::Downlink => downlink,
                    corus_types::flow::FlowDirection::Uplink => !downlink,
                })
                .map(|(f, _)| match f {
                    qos::Filter::Ip(f) => ies::sdf_filter(&qos::for_upf(f, ue.0, ue.1)),
                    qos::Filter::Ethernet(f) => ies::EthernetPacketFilter {
                        macs: f
                            .remote_mac
                            .map(|m| ies::MacAddress {
                                source: Some(m),
                                ..Default::default()
                            })
                            .into_iter()
                            .collect(),
                        ethertype: Some(f.ethertype),
                        c_vid: f.c_vid,
                        s_vid: f.s_vid,
                        ..Default::default()
                    }
                    .to_ie(),
                })
                .collect()
        };
        // Ethernet sessions have no UE address; their downlink PDRs are
        // for the MAC addresses behind the UE (ETHI, §5.13.1).
        let ue_ip = |destination| {
            (ue.0.is_some() || ue.1.is_some()).then(|| {
                ies::UeIp {
                    ipv4: ue.0,
                    ipv6: ue.1,
                    destination,
                }
                .to_ie()
            })
        };
        let ethernet = rule.filters.iter().any(|(f, _)| matches!(f, qos::Filter::Ethernet(_)));
        let (up, down) = rule.directions();
        if up {
            let mut pdi = vec![
                ies::source_interface(interface::ACCESS),
                ies::interface_type(ies::interface_type::N3_3GPP_ACCESS),
                n3.to_ie(),
                ies::network_instance(dnn),
            ];
            pdi.extend(ue_ip(false));
            pdi.extend(filters(false));
            pdi.extend(n3_redundant.map(redundant_n3));
            // A steered or redirected uplink gets its own FAR naming the
            // forwarding policy or the redirect destination (TS 29.244
            // §5.4.7, §5.4.8).
            if rule.own_uplink_far() {
                let mut parameters = vec![
                    ies::destination_interface(interface::CORE),
                    ies::network_instance(dnn),
                    ies::interface_type(ies::interface_type::N6),
                ];
                parameters.extend(rule.steer_uplink.as_deref().map(ies::forwarding_policy));
                parameters.extend(rule.redirect.as_ref().map(|r| r.to_ie()));
                out.push(Ie::grouped(
                    t::CREATE_FAR,
                    vec![
                        ies::far_id(rule.uplink_far_id()),
                        ies::apply_action(apply_action::FORW),
                        Ie::grouped(t::FORWARDING_PARAMETERS, parameters),
                    ],
                ));
            }
            let mut pdr = vec![
                ies::pdr_id(up_id),
                ies::precedence(u32::from(rule.precedence)),
                Ie::grouped(t::PDI, pdi),
                n3_removal(),
                ies::far_id(rule.uplink_far_id()),
                ies::urr_id(1),
                ies::urr_id(rule.charging_urr),
                ies::qer_id(1),
                ies::qer_id(qos::qer_id(rule.qfi)),
            ];
            pdr.extend(rule.monitoring_urrs.iter().map(|u| ies::urr_id(*u)));
            if !rule.gate.uplink {
                pdr.push(ies::qer_id(CLOSED_QER));
            }
            out.push(Ie::grouped(t::CREATE_PDR, pdr));
        }
        if down {
            let mut pdi = vec![ies::source_interface(interface::CORE), ies::network_instance(dnn)];
            pdi.extend(ue_ip(true));
            pdi.extend(ethernet.then(ies::ethernet_pdu_session_information));
            pdi.extend(filters(true));
            let mut pdr = vec![
                ies::pdr_id(down_id),
                ies::precedence(u32::from(rule.precedence)),
                Ie::grouped(t::PDI, pdi),
                ies::far_id(2),
                ies::urr_id(1),
                ies::urr_id(rule.charging_urr),
                ies::qer_id(1),
                ies::qer_id(qos::qer_id(rule.qfi)),
            ];
            pdr.extend(rule.monitoring_urrs.iter().map(|u| ies::urr_id(*u)));
            if !rule.gate.downlink {
                pdr.push(ies::qer_id(CLOSED_QER));
            }
            out.push(Ie::grouped(t::CREATE_PDR, pdr));
        }
    }
    out
}

/// Bring the UPF's flow rules from `old` to `new` (PFCP Session
/// Modification): rules and QERs removed or changed go first, then the
/// new and changed ones are created.
pub async fn update_flows(
    n4: &N4,
    upf_seid: u64,
    (upf_n3, upf_n3_redundant): (Tunnel, Option<Tunnel>),
    ue: UeAddresses,
    dnn: &str,
    old: &SessionQos,
    new: &SessionQos,
) -> Result<(), N4Error> {
    let diff = old.diff(new);
    let mut remove = Vec::new();
    let changed_rules = diff.rules.iter().map(|r| r.id);
    let gone_rules = diff.removed_rules.iter().map(|r| r.id);
    for id in changed_rules.chain(gone_rules) {
        if let Some(rule) = old.rules().into_iter().find(|r| r.id == id) {
            let (up, down) = rule.pdr_ids();
            let (has_up, has_down) = rule.directions();
            if has_up {
                remove.push(Ie::grouped(t::REMOVE_PDR, vec![ies::pdr_id(up)]));
                if rule.own_uplink_far() {
                    remove.push(Ie::grouped(t::REMOVE_FAR, vec![ies::far_id(rule.uplink_far_id())]));
                }
            }
            if has_down {
                remove.push(Ie::grouped(t::REMOVE_PDR, vec![ies::pdr_id(down)]));
            }
        }
    }
    let old_qfis: Vec<u8> = old.flows().iter().map(|f| f.qfi).collect();
    for qfi in diff
        .flows
        .iter()
        .map(|f| f.qfi)
        .filter(|q| old_qfis.contains(q))
        .chain(diff.removed_flows.iter().copied())
    {
        remove.push(Ie::grouped(t::REMOVE_QER, vec![ies::qer_id(qos::qer_id(qfi))]));
    }
    if gated(old) && !gated(new) {
        remove.push(Ie::grouped(t::REMOVE_QER, vec![ies::qer_id(CLOSED_QER)]));
    }
    if !remove.is_empty() {
        n4.request(m::SESSION_MODIFICATION_REQUEST, Some(upf_seid), remove)
            .await?;
    }
    let n3 = upf_n3.f_teid();
    // Against what is left at the UPF: `old` without what was removed.
    let mut kept = old.clone();
    kept.retain_unchanged(new);
    let create = create_flows(
        new,
        &kept,
        ue,
        dnn,
        (n3, upf_n3_redundant.map(|t| t.f_teid())),
        gated(old),
    );
    if !create.is_empty() {
        n4.request(m::SESSION_MODIFICATION_REQUEST, Some(upf_seid), create)
            .await?;
    }
    Ok(())
}

/// Free an F-TEID the SMF allocated.
fn release_f_teid(n4: &N4, f_teid: &FTeid) {
    if let FTeid::Assigned { teid, .. } = f_teid {
        n4.release_teid(*teid);
    }
}

/// The UPF's SEID and PDR 1's N3 F-TEID.
fn established(response: &Message, n3: &FTeid) -> Result<Established, N4Error> {
    let missing = |what| N4Error::Pfcp(corus_pfcp::Error::Missing(what));
    let upf_seid = FSeid::from_ie(response.ie(t::F_SEID).ok_or(missing("F-SEID"))?)?.seid;
    Ok(Established {
        upf_seid,
        upf_n3: created_or_given(response, 1, n3)?,
        upf_n3_redundant: created_f_teids(response, 1)?.get(1).copied(),
        upf_cp: created_f_teid(response, u64::from(CP_PDR))
            .ok()
            .and_then(|t| Some((t.ipv4?, t.teid))),
        atsss: response
            .ie(t::ATSSS_CONTROL_PARAMETERS)
            .map(corus_pfcp::atsss::AtsssParameters::from_ie)
            .transpose()?,
        bridge: response
            .ie(t::CREATED_BRIDGE_ROUTER_INFO)
            .map(corus_pfcp::tsn::CreatedBridgeInfo::from_ie)
            .transpose()?,
    })
}

/// A non-3GPP access for an MA PDU session (ATSSS, ADR 0014; an N3IWF's
/// or a TNGF's tunnel, `untrusted` or not): PDR 6 takes the uplink on an
/// N3 F-TEID the UPF chooses, FAR 6 sends downlink down `tunnel`, and
/// MAR 1 steers over it too, as the standby, low-priority or an equal
/// share. Returns that F-TEID, for the access network.
pub async fn add_non_3gpp_access(
    n4: &N4,
    upf_seid: u64,
    dnn: &str,
    ue: UeAddresses,
    tunnel: Tunnel,
    untrusted: bool,
    mode: u8,
) -> Result<Tunnel, N4Error> {
    use corus_pfcp::atsss as ma;
    let mut pdi = vec![
        ies::source_interface(interface::ACCESS),
        ies::interface_type(if untrusted {
            ies::interface_type::N3_UNTRUSTED_NON_3GPP_ACCESS
        } else {
            ies::interface_type::N3_TRUSTED_NON_3GPP_ACCESS
        }),
        choose_n3(Some(NON_3GPP_CHOOSE_ID)).to_ie(),
        ies::network_instance(dnn),
    ];
    if ue.0.is_some() || ue.1.is_some() {
        pdi.push(
            ies::UeIp {
                ipv4: ue.0,
                ipv6: ue.1,
                destination: false,
            }
            .to_ie(),
        );
    }
    let pdr = Ie::grouped(
        t::CREATE_PDR,
        vec![
            ies::pdr_id(NON_3GPP_PDR),
            ies::precedence(255),
            Ie::grouped(t::PDI, pdi),
            n3_removal(),
            ies::far_id(1),
            ies::urr_id(1),
            ies::urr_id(qos::DEFAULT_CHARGING_URR),
            ies::qer_id(1),
        ],
    );
    let far = Ie::grouped(
        t::CREATE_FAR,
        vec![
            ies::far_id(NON_3GPP_FAR),
            ies::apply_action(apply_action::FORW),
            Ie::grouped(
                t::FORWARDING_PARAMETERS,
                vec![
                    ies::destination_interface(interface::ACCESS),
                    tunnel.outer_header().to_ie(),
                ],
            ),
        ],
    );
    let access = ma::AccessForwarding {
        far_id: NON_3GPP_FAR,
        weight: (mode == ma::mode::LOAD_BALANCING).then_some(50),
        priority: match mode {
            ma::mode::ACTIVE_STANDBY => Some(ma::priority::STANDBY),
            ma::mode::PRIORITY_BASED => Some(ma::priority::LOW),
            _ => None,
        },
        urr_ids: Vec::new(),
        rat_type: None,
    };
    let mut changes = vec![access.to_ie(ma::Access::NonThreeGpp)];
    if mode == ma::mode::LOAD_BALANCING {
        changes.push(Ie::grouped(
            t::UPDATE_3GPP_ACCESS_FORWARDING_ACTION_INFORMATION,
            vec![Ie::new(t::WEIGHT, vec![50])],
        ));
    }
    let response = n4
        .request(
            m::SESSION_MODIFICATION_REQUEST,
            Some(upf_seid),
            vec![pdr, far, ma::update_mar(MAR_ID, changes)],
        )
        .await?;
    created_f_teid(&response, u64::from(NON_3GPP_PDR))
}

/// The UE left the MA PDU session's non-3GPP access: its PDR and FAR go,
/// and MAR 1 steers over 3GPP access alone.
pub async fn remove_non_3gpp_access(n4: &N4, upf_seid: u64) -> Result<(), N4Error> {
    use corus_pfcp::atsss as ma;
    n4.request(
        m::SESSION_MODIFICATION_REQUEST,
        Some(upf_seid),
        vec![
            ma::update_mar(MAR_ID, vec![ma::remove_access(ma::Access::NonThreeGpp)]),
            Ie::grouped(t::REMOVE_PDR, vec![ies::pdr_id(NON_3GPP_PDR)]),
            Ie::grouped(t::REMOVE_FAR, vec![ies::far_id(NON_3GPP_FAR)]),
        ],
    )
    .await?;
    Ok(())
}

/// The F-TEID the UPF chose for a PDR, from its Created PDR.
fn created_f_teid(response: &Message, pdr_id: u64) -> Result<Tunnel, N4Error> {
    created_f_teids(response, pdr_id)?
        .first()
        .copied()
        .ok_or(N4Error::Pfcp(corus_pfcp::Error::Missing("F-TEID")))
}

/// The F-TEIDs the UPF chose for a PDR, from its Created PDR: the first,
/// then the second for redundant transmission, if any (§7.5.3.2).
fn created_f_teids(response: &Message, pdr_id: u64) -> Result<Vec<Tunnel>, N4Error> {
    let missing = |what| N4Error::Pfcp(corus_pfcp::Error::Missing(what));
    let created = response
        .all(t::CREATED_PDR)
        .find(|pdr| pdr.child(t::PDR_ID).and_then(|i| ies::read_uint(i).ok()) == Some(pdr_id))
        .ok_or(missing("Created PDR"))?;
    created
        .all(t::F_TEID)
        .map(|f| match FTeid::from_ie(f)? {
            FTeid::Assigned { teid, ipv4, ipv6 } if ipv4.is_some() || ipv6.is_some() => Ok(Tunnel { teid, ipv4, ipv6 }),
            _ => Err(missing("an assigned F-TEID")),
        })
        .collect()
}

/// A PDR's F-TEID: the one the SMF gave, or the one the UPF chose.
fn created_or_given(response: &Message, pdr_id: u64, given: &FTeid) -> Result<Tunnel, N4Error> {
    match given {
        FTeid::Assigned { teid, ipv4, ipv6 } => Ok(Tunnel {
            teid: *teid,
            ipv4: *ipv4,
            ipv6: *ipv6,
        }),
        _ => created_f_teid(response, pdr_id),
    }
}

/// Forward an edge's uplink (FAR 1) over N9 to `anchor`: a V-UPF's, once
/// the H-SMF has given its anchor's tunnel (ADR 0019).
pub async fn forward_uplink(n4: &N4, upf_seid: u64, anchor: Tunnel) -> Result<(), N4Error> {
    let update = vec![
        ies::far_id(1),
        ies::apply_action(apply_action::FORW),
        Ie::grouped(
            t::UPDATE_FORWARDING_PARAMETERS,
            vec![
                ies::destination_interface(interface::CORE),
                ies::interface_type(ies::interface_type::N9),
                anchor.outer_header().to_ie(),
            ],
        ),
    ];
    n4.request(
        m::SESSION_MODIFICATION_REQUEST,
        Some(upf_seid),
        vec![Ie::grouped(t::UPDATE_FAR, update)],
    )
    .await?;
    Ok(())
}

/// Forward downlink traffic to the gNB's tunnel (PFCP Session Modification),
/// and with `redundant`, its packets duplicated down the gNB's second
/// tunnel too (DFRT, TS 29.244 §5.24.2.3).
pub async fn forward_downlink(n4: &N4, upf_seid: u64, gnb: Tunnel, redundant: Option<Tunnel>) -> Result<(), N4Error> {
    update_downlink(n4, upf_seid, gnb, false, Some(redundant)).await
}

/// Move the downlink to another gNB's tunnel, as at the end of a handover:
/// the UPF sends an End Marker down the old one (SNDEM, TS 23.502
/// §4.9.1.2.2, TS 29.244 §5.2.2.2.1A). A second tunnel to the old gNB
/// goes (`redundant`: the session had one).
pub async fn switch_downlink(n4: &N4, upf_seid: u64, gnb: Tunnel, redundant: bool) -> Result<(), N4Error> {
    update_downlink(n4, upf_seid, gnb, true, redundant.then_some(None)).await
}

/// PFCPSMReq-Flags (TS 29.244 §8.2.59): SNDEM.
const SNDEM: u8 = 0x02;

/// `redundant`: unchanged (`None`), removed (`Some(None)`, a null-length
/// IE), or the second tunnel.
async fn update_downlink(
    n4: &N4,
    upf_seid: u64,
    gnb: Tunnel,
    end_marker: bool,
    redundant: Option<Option<Tunnel>>,
) -> Result<(), N4Error> {
    let mut parameters = vec![
        ies::destination_interface(interface::ACCESS),
        gnb.outer_header().to_ie(),
    ];
    if end_marker {
        parameters.push(Ie::new(t::PFCPSMREQ_FLAGS, vec![SNDEM]));
    }
    let duplicate = matches!(redundant, Some(Some(_)));
    let mut update = vec![
        ies::far_id(2),
        ies::apply_action(if duplicate {
            apply_action::FORW | apply_action::DFRT
        } else {
            apply_action::FORW
        }),
        Ie::grouped(t::UPDATE_FORWARDING_PARAMETERS, parameters),
    ];
    match redundant {
        Some(Some(second)) => update.push(
            ies::RedundantForwarding {
                outer_header: second.outer_header(),
                network_instance: None,
            }
            .to_ie(),
        ),
        Some(None) => update.push(Ie::grouped(t::REDUNDANT_TRANSMISSION_FORWARDING_PARAMETERS, vec![])),
        None => {}
    }
    let update = Ie::grouped(t::UPDATE_FAR, update);
    n4.request(m::SESSION_MODIFICATION_REQUEST, Some(upf_seid), vec![update])
        .await
        .map(drop)
}

/// A new Session-AMBR for QER 1's MBR (PFCP Session Modification, TS 23.502
/// §4.3.3.2 step 2b), in kbit/s.
pub async fn update_ambr(n4: &N4, upf_seid: u64, ambr_kbps: (u64, u64)) -> Result<(), N4Error> {
    let update = Ie::grouped(t::UPDATE_QER, vec![ies::qer_id(1), ies::mbr(ambr_kbps.0, ambr_kbps.1)]);
    n4.request(m::SESSION_MODIFICATION_REQUEST, Some(upf_seid), vec![update])
        .await
        .map(drop)
}

/// SRR 1 with the QoS monitoring `controls`, as a Create or Update SRR.
fn qos_monitoring_srr(ie_type: u16, controls: &[ies::QosMonitoringControl]) -> Ie {
    let mut srr = vec![ies::srr_id(1)];
    srr.extend(controls.iter().map(ies::QosMonitoringControl::to_ie));
    Ie::grouped(ie_type, srr)
}

/// SRR 1's QoS monitoring from `old` to `new` (ADR 0008): created, its
/// controls replaced (§5.39.2: what stops is reported), or removed.
pub async fn update_qos_monitoring(
    n4: &N4,
    upf_seid: u64,
    old: &[ies::QosMonitoringControl],
    new: &[ies::QosMonitoringControl],
) -> Result<(), N4Error> {
    let srr = match (old.is_empty(), new.is_empty()) {
        _ if old == new => return Ok(()),
        (true, _) => qos_monitoring_srr(t::CREATE_SRR, new),
        (false, false) => qos_monitoring_srr(t::UPDATE_SRR, new),
        (false, true) => Ie::grouped(t::REMOVE_SRR, vec![ies::srr_id(1)]),
    };
    n4.request(m::SESSION_MODIFICATION_REQUEST, Some(upf_seid), vec![srr])
        .await
        .map(drop)
}

/// URR 1's Reporting Triggers other than for usage, for a session of
/// `pdn_type`: an Ethernet one's MAC address reports (TS 29.244 §5.13.5).
pub fn extra_triggers(pdn_type: u8) -> u32 {
    if pdn_type == ies::pdn_type::ETHERNET {
        ies::report_trigger::MACAR_REPORTING
    } else {
        0
    }
}

/// URR 1's Reporting Triggers, Volume Quota and Volume Threshold: periodic
/// reports if `period`, a quota and a threshold if given, and `extra`
/// triggers. Without a quota but with `replace`, one too large to reach, so
/// that a session stopped on an earlier one forwards again.
fn quota_ies(period: u32, quota: Option<u64>, threshold: Option<u64>, replace: bool, extra: u32) -> Vec<Ie> {
    let mut triggers = extra;
    if period > 0 {
        triggers |= ies::report_trigger::PERIO;
    }
    if quota.is_some() {
        triggers |= ies::report_trigger::VOLQU;
    }
    if threshold.is_some() {
        triggers |= ies::report_trigger::VOLTH;
    }
    let mut out = vec![ies::reporting_triggers(triggers)];
    if let Some(q) = quota.or(replace.then_some(u64::MAX)) {
        out.push(ies::volume_quota(q));
    }
    if let Some(t) = threshold {
        out.push(volume_threshold(t));
    }
    out
}

fn volume_threshold(octets: u64) -> Ie {
    ies::Volume {
        total: Some(octets),
        uplink: None,
        downlink: None,
    }
    .to_ie(t::VOLUME_THRESHOLD)
}

/// A new quota for charging URR `urr` (PFCP Session Modification, Update
/// URR), with its thresholds, or none: the UPF forwards again if the last
/// one was used up.
pub async fn set_quota(n4: &N4, upf_seid: u64, urr: u32, period: u32, quota: &UrrQuota) -> Result<(), N4Error> {
    let mut urr = vec![ies::urr_id(urr)];
    urr.extend(charging_ies(period, quota, true));
    let update = Ie::grouped(t::UPDATE_URR, urr);
    n4.request(m::SESSION_MODIFICATION_REQUEST, Some(upf_seid), vec![update])
        .await
        .map(drop)
}

/// Charging URR `urr`'s volume and time thresholds again (those given):
/// the UPF counts them from its last report.
pub async fn set_threshold(
    n4: &N4,
    upf_seid: u64,
    urr: u32,
    volume: Option<u64>,
    time: Option<u64>,
) -> Result<(), N4Error> {
    let mut ies = vec![ies::urr_id(urr)];
    ies.extend(volume.map(volume_threshold));
    ies.extend(time.map(|t| ies::uint(t::TIME_THRESHOLD, t.min(u64::from(u32::MAX)), 4)));
    let update = Ie::grouped(t::UPDATE_URR, ies);
    n4.request(m::SESSION_MODIFICATION_REQUEST, Some(upf_seid), vec![update])
        .await
        .map(drop)
}

/// The traffic since URR 1's last report, now (Query URR, TS 29.244
/// §7.5.4): none if the UPF says nothing.
pub async fn query_usage(n4: &N4, upf_seid: u64) -> Result<VolumeMeasurement, N4Error> {
    let query = Ie::grouped(t::QUERY_URR, vec![ies::urr_id(1)]);
    let response = n4
        .request(m::SESSION_MODIFICATION_REQUEST, Some(upf_seid), vec![query])
        .await?;
    Ok(usage(&response, t::USAGE_REPORT).unwrap_or_default())
}

/// TSC management containers from the PCF (a UMIC, and PMICs of NW-TT
/// ports) for the UPF's bridge (TS 29.244 §5.26.2, ADR 0015): the UPF's
/// answers, from the Session Modification Response.
pub async fn tsc_management(
    n4: &N4,
    upf_seid: u64,
    containers: &[corus_pfcp::tsn::TscContainer],
) -> Result<Vec<corus_pfcp::tsn::TscContainer>, N4Error> {
    use corus_pfcp::tsn;
    let ies = containers.iter().map(|c| c.to_ie(tsn::tsc_ie::REQUEST)).collect();
    let response = n4.request(m::SESSION_MODIFICATION_REQUEST, Some(upf_seid), ies).await?;
    let mut answers = Vec::new();
    for ie in response.all(tsn::tsc_ie::RESPONSE) {
        answers.extend(tsn::TscContainer::from_ie(ie)?);
    }
    Ok(answers)
}

/// The PDR and FAR of indirect data forwarding.
const FORWARDING_PDR: u16 = 3;
const FORWARDING_FAR: u32 = 3;

/// Indirect data forwarding for an N2 handover (TS 23.502 §4.9.1.3.2): PDR
/// 3 receives the source gNB's forwarded downlink on an N3 F-TEID the UPF
/// chooses, and FAR 3 sends it to the target gNB's forwarding tunnel.
/// Returns that F-TEID, for the source.
pub async fn create_forwarding(n4: &N4, upf_seid: u64, target: Tunnel) -> Result<Tunnel, N4Error> {
    let relay = n4.n3_f_teid(None)?;
    let pdr = Ie::grouped(
        t::CREATE_PDR,
        vec![
            ies::pdr_id(FORWARDING_PDR),
            ies::precedence(255),
            Ie::grouped(t::PDI, vec![ies::source_interface(interface::ACCESS), relay.to_ie()]),
            n3_removal(),
            ies::far_id(FORWARDING_FAR),
        ],
    );
    let far = Ie::grouped(
        t::CREATE_FAR,
        vec![
            ies::far_id(FORWARDING_FAR),
            ies::apply_action(apply_action::FORW),
            Ie::grouped(
                t::FORWARDING_PARAMETERS,
                vec![
                    ies::destination_interface(interface::ACCESS),
                    target.outer_header().to_ie(),
                ],
            ),
        ],
    );
    let response = match n4
        .request(m::SESSION_MODIFICATION_REQUEST, Some(upf_seid), vec![pdr, far])
        .await
    {
        Ok(r) => r,
        Err(e) => {
            release_f_teid(n4, &relay);
            return Err(e);
        }
    };
    created_or_given(&response, u64::from(FORWARDING_PDR), &relay)
}

/// Remove indirect data forwarding.
pub async fn remove_forwarding(n4: &N4, upf_seid: u64) -> Result<(), N4Error> {
    let remove = vec![
        Ie::grouped(t::REMOVE_PDR, vec![ies::pdr_id(FORWARDING_PDR)]),
        Ie::grouped(t::REMOVE_FAR, vec![ies::far_id(FORWARDING_FAR)]),
    ];
    n4.request(m::SESSION_MODIFICATION_REQUEST, Some(upf_seid), remove)
        .await
        .map(drop)
}

/// Stop forwarding downlink traffic: buffer it and notify the SMF (TS
/// 23.502 §4.2.6, AN release). The UPF drops what it cannot buffer.
pub async fn buffer_downlink(n4: &N4, upf_seid: u64) -> Result<(), N4Error> {
    let update = Ie::grouped(
        t::UPDATE_FAR,
        vec![
            ies::far_id(2),
            ies::apply_action(apply_action::BUFF | apply_action::NOCP),
        ],
    );
    n4.request(m::SESSION_MODIFICATION_REQUEST, Some(upf_seid), vec![update])
        .await
        .map(drop)
}

/// Discard what the UPF buffered for the session's downlink (its FAR to
/// DROP), then buffer anew, notifying the SMF of the next downlink data.
pub async fn discard_downlink(n4: &N4, upf_seid: u64) -> Result<(), N4Error> {
    let drop_all = Ie::grouped(
        t::UPDATE_FAR,
        vec![ies::far_id(2), ies::apply_action(apply_action::DROP)],
    );
    n4.request(m::SESSION_MODIFICATION_REQUEST, Some(upf_seid), vec![drop_all])
        .await?;
    buffer_downlink(n4, upf_seid).await
}

/// PFCP Session Deletion: the traffic since the last usage report, from
/// the UPF's final usage reports, if it sent any.
pub async fn delete(n4: &N4, upf_seid: u64) -> Result<Option<VolumeMeasurement>, N4Error> {
    delete_all(n4, upf_seid).await.map(|(total, _)| total)
}

/// [`delete`], with the charging URRs' last usage too (ADR 0017).
pub async fn delete_all(n4: &N4, upf_seid: u64) -> Result<(Option<VolumeMeasurement>, Vec<UrrUsage>), N4Error> {
    let response = n4.request(m::SESSION_DELETION_REQUEST, Some(upf_seid), vec![]).await?;
    Ok((
        usage(&response, t::USAGE_REPORT_79),
        by_urr(&response, t::USAGE_REPORT_79),
    ))
}

/// A URR's usage: its ID and Volume Measurement.
pub type UrrUsage = (u32, Measured);

/// What a Usage Report says of its URR: the volume, the duration (if
/// measured, in seconds), and its triggers (H6b).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Measured {
    pub volume: VolumeMeasurement,
    pub seconds: Option<u64>,
    pub triggers: u32,
}

impl Measured {
    pub fn octets(&self) -> u64 {
        self.volume.uplink_octets + self.volume.downlink_octets
    }

    /// Whether it measured anything.
    pub fn is_empty(&self) -> bool {
        self.octets() == 0 && self.seconds.unwrap_or(0) == 0
    }

    pub fn add(&self, other: &Measured) -> Measured {
        Measured {
            volume: add(&self.volume, &other.volume),
            seconds: match (self.seconds, other.seconds) {
                (None, None) => None,
                (a, b) => Some(a.unwrap_or(0) + b.unwrap_or(0)),
            },
            triggers: self.triggers | other.triggers,
        }
    }
}

impl From<VolumeMeasurement> for Measured {
    fn from(volume: VolumeMeasurement) -> Self {
        Measured {
            volume,
            ..Default::default()
        }
    }
}

/// The URR of a Usage Report (1 if it names none).
fn report_urr(report: &Ie) -> u32 {
    report
        .child(t::URR_ID)
        .and_then(|u| ies::read_uint(u).ok())
        .map_or(1, |u| u as u32)
}

/// The session's total in a message's Usage Reports: URR 1's (ADR 0017),
/// summed if there are several.
pub fn usage(message: &Message, ie_type: u16) -> Option<VolumeMeasurement> {
    let mut reports = message
        .all(ie_type)
        .filter(|r| report_urr(r) == 1)
        .filter_map(|r| r.child(t::VOLUME_MEASUREMENT))
        .filter_map(|v| VolumeMeasurement::from_ie(v).ok())
        .peekable();
    reports.peek()?;
    Some(reports.fold(VolumeMeasurement::default(), |sum, v| add(&sum, &v)))
}

/// The other URRs' usage in a message's Usage Reports (the charging ones,
/// ADR 0017), by URR.
pub fn by_urr(message: &Message, ie_type: u16) -> Vec<UrrUsage> {
    message
        .all(ie_type)
        .filter(|r| report_urr(r) != 1)
        .map(|r| {
            let measured = Measured {
                volume: r
                    .child(t::VOLUME_MEASUREMENT)
                    .and_then(|v| VolumeMeasurement::from_ie(v).ok())
                    .unwrap_or_default(),
                seconds: r.child(t::DURATION_MEASUREMENT).and_then(|d| ies::read_uint(d).ok()),
                triggers: r
                    .child(t::USAGE_REPORT_TRIGGER)
                    .and_then(|t| ies::read_triggers(t).ok())
                    .unwrap_or(0),
            };
            (report_urr(r), measured)
        })
        .collect()
}

/// A charging URR's quota from the CHF (ADR 0017, H6b): volume and time,
/// each with a threshold (a report when this much more has passed since
/// the last report); a quota holding time (a report after this long
/// without traffic); and whether to report the start of traffic (for a
/// rating group whose quota was given back).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UrrQuota {
    pub volume: Option<u64>,
    pub volume_threshold: Option<u64>,
    pub time: Option<u64>,
    pub time_threshold: Option<u64>,
    pub holding: Option<u64>,
    pub start: bool,
}

/// A charging URR's Reporting Triggers and quota IEs. With `replace`, a
/// quota not given is one too large to reach, so that traffic stopped on
/// an earlier one passes again.
fn charging_ies(period: u32, q: &UrrQuota, replace: bool) -> Vec<Ie> {
    use ies::report_trigger as rt;
    let mut triggers = 0;
    for (on, bit) in [
        (period > 0, rt::PERIO),
        (q.volume.is_some(), rt::VOLQU),
        (q.volume_threshold.is_some(), rt::VOLTH),
        (q.time.is_some(), rt::TIMQU),
        (q.time_threshold.is_some(), rt::TIMTH),
        (q.holding.is_some(), rt::QUHTI),
        (q.start, rt::START),
    ] {
        if on {
            triggers |= bit;
        }
    }
    let mut out = vec![ies::reporting_triggers(triggers)];
    if let Some(v) = q.volume.or(replace.then_some(u64::MAX)) {
        out.push(ies::volume_quota(v));
    }
    if let Some(v) = q.volume_threshold {
        out.push(volume_threshold(v));
    }
    if let Some(t) = q.time.or(replace.then_some(u64::from(u32::MAX))) {
        out.push(ies::uint(t::TIME_QUOTA, t.min(u64::from(u32::MAX)), 4));
    }
    if let Some(t) = q.time_threshold {
        out.push(ies::uint(t::TIME_THRESHOLD, t.min(u64::from(u32::MAX)), 4));
    }
    if let Some(h) = q.holding {
        out.push(ies::uint(t::QUOTA_HOLDING_TIME, h.min(u64::from(u32::MAX)), 4));
    }
    out
}

/// A charging URR (ADR 0017): volume and duration (H6b), reported
/// periodically, with its quota if given.
fn charging_urr(id: u32, period: u32, quota: &UrrQuota) -> Ie {
    let mut urr = vec![
        ies::urr_id(id),
        ies::measurement_method(ies::MEASUREMENT_METHOD_VOLUM | ies::MEASUREMENT_METHOD_DURAT),
    ];
    urr.extend(charging_ies(period, quota, false));
    if period > 0 {
        urr.push(ies::measurement_period(period));
    }
    Ie::grouped(t::CREATE_URR, urr)
}

/// A monitoring URR (ADR 0017): volume and duration (H6b), reported when
/// `threshold` is reached (if it has one), and when queried or removed;
/// not periodically, so that the UPF counts the threshold from the last
/// report to the PCF. With `inactivity`, time without traffic for that
/// many seconds is not counted.
fn monitoring_urr(id: u32, threshold: qos::Limit, inactivity: Option<u64>) -> Ie {
    let mut urr = vec![
        ies::urr_id(id),
        ies::measurement_method(ies::MEASUREMENT_METHOD_VOLUM | ies::MEASUREMENT_METHOD_DURAT),
    ];
    urr.extend(monitoring_ies(threshold));
    urr.extend(inactivity.map(|i| ies::uint(t::INACTIVITY_DETECTION_TIME, i.min(u64::from(u32::MAX)), 4)));
    Ie::grouped(t::CREATE_URR, urr)
}

/// A monitoring URR's Reporting Triggers and thresholds: VOLTH and the
/// Volume Threshold, TIMTH and the Time Threshold, as it has them; none if
/// it is empty (disarmed).
fn monitoring_ies(threshold: qos::Limit) -> Vec<Ie> {
    use ies::report_trigger as rt;
    let mut triggers = 0;
    let mut out = Vec::new();
    if threshold.has_volume() {
        triggers |= rt::VOLTH;
        out.push(
            ies::Volume {
                total: threshold.total,
                uplink: threshold.uplink,
                downlink: threshold.downlink,
            }
            .to_ie(t::VOLUME_THRESHOLD),
        );
    }
    if let Some(time) = threshold.time {
        triggers |= rt::TIMTH;
        out.push(ies::uint(t::TIME_THRESHOLD, time.min(u64::from(u32::MAX)), 4));
    }
    out.insert(0, ies::reporting_triggers(triggers));
    out
}

/// A monitoring URR to create: its ID, threshold and inactivity time.
pub type MonitoringUrr = (u32, qos::Limit, Option<u64>);

/// Create monitoring URRs (before PDRs name them), with their thresholds.
pub async fn create_monitoring_urrs(n4: &N4, upf_seid: u64, urrs: &[MonitoringUrr]) -> Result<(), N4Error> {
    if urrs.is_empty() {
        return Ok(());
    }
    let create = urrs.iter().map(|(id, t, i)| monitoring_urr(*id, *t, *i)).collect();
    n4.request(m::SESSION_MODIFICATION_REQUEST, Some(upf_seid), create)
        .await
        .map(drop)
}

/// A monitoring URR's threshold, again or anew; an empty one disarms it.
pub async fn set_monitoring(n4: &N4, upf_seid: u64, urr: u32, threshold: qos::Limit) -> Result<(), N4Error> {
    let mut update = vec![ies::urr_id(urr)];
    update.extend(monitoring_ies(threshold));
    n4.request(
        m::SESSION_MODIFICATION_REQUEST,
        Some(upf_seid),
        vec![Ie::grouped(t::UPDATE_URR, update)],
    )
    .await
    .map(drop)
}

/// The default PDRs' URRs (PDRs 1 and 2), anew: URR 1 and `urrs`.
pub async fn set_default_urrs(n4: &N4, upf_seid: u64, urrs: &[u32]) -> Result<(), N4Error> {
    let update = [1, 2]
        .into_iter()
        .map(|pdr| {
            Ie::grouped(
                t::UPDATE_PDR,
                [ies::pdr_id(pdr), ies::urr_id(1)]
                    .into_iter()
                    .chain(urrs.iter().map(|u| ies::urr_id(*u)))
                    .collect(),
            )
        })
        .collect();
    n4.request(m::SESSION_MODIFICATION_REQUEST, Some(upf_seid), update)
        .await
        .map(drop)
}

/// Create charging URRs `ids` (before PDRs name them).
pub async fn create_charging_urrs(n4: &N4, upf_seid: u64, ids: &[u32], period: u32) -> Result<(), N4Error> {
    if ids.is_empty() {
        return Ok(());
    }
    let create = ids
        .iter()
        .map(|id| charging_urr(*id, period, &UrrQuota::default()))
        .collect();
    n4.request(m::SESSION_MODIFICATION_REQUEST, Some(upf_seid), create)
        .await
        .map(drop)
}

/// Remove URRs `ids` (once no PDR names them): their last usage.
pub async fn remove_urrs(n4: &N4, upf_seid: u64, ids: &[u32]) -> Result<Vec<UrrUsage>, N4Error> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let remove = ids
        .iter()
        .map(|id| Ie::grouped(t::REMOVE_URR, vec![ies::urr_id(*id)]))
        .collect();
    let response = n4
        .request(m::SESSION_MODIFICATION_REQUEST, Some(upf_seid), remove)
        .await?;
    Ok(by_urr(&response, t::USAGE_REPORT))
}

/// The usage since their last reports of URR 1 and charging URRs `ids`,
/// now (Query URR): the total, and the charging URRs'.
pub async fn query_all(n4: &N4, upf_seid: u64, ids: &[u32]) -> Result<(VolumeMeasurement, Vec<UrrUsage>), N4Error> {
    let query = std::iter::once(1)
        .chain(ids.iter().copied())
        .map(|id| Ie::grouped(t::QUERY_URR, vec![ies::urr_id(id)]))
        .collect();
    let response = n4
        .request(m::SESSION_MODIFICATION_REQUEST, Some(upf_seid), query)
        .await?;
    Ok((
        usage(&response, t::USAGE_REPORT).unwrap_or_default(),
        by_urr(&response, t::USAGE_REPORT),
    ))
}

pub fn add(a: &VolumeMeasurement, b: &VolumeMeasurement) -> VolumeMeasurement {
    VolumeMeasurement {
        uplink_octets: a.uplink_octets + b.uplink_octets,
        downlink_octets: a.downlink_octets + b.downlink_octets,
        uplink_packets: a.uplink_packets + b.uplink_packets,
        downlink_packets: a.downlink_packets + b.downlink_packets,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An Ethernet session's PCC rule becomes PDRs with Ethernet Packet
    /// Filters and no UE IP address; the downlink one has ETHI.
    #[test]
    fn ethernet_flow_pdrs() {
        let mut qos = SessionQos::ethernet();
        qos.apply(&serde_json::json!({
            "pccRules": { "plc": {
                "flowInfos": [{ "ethFlowDescription": { "ethType": "88B5", "sourceMacAddr": "02-00-00-00-00-5e" } }],
                "precedence": 7, "refQosData": ["q"],
            } },
            "qosDecs": { "q": { "5qi": 9 } },
        }));
        let ies = create_flows(
            &qos,
            &SessionQos::default(),
            (None, None),
            "factory",
            (choose_n3(Some(N3_CHOOSE_ID)), None),
            false,
        );
        let pdis: Vec<&Ie> = ies
            .iter()
            .filter(|ie| ie.ty == t::CREATE_PDR)
            .filter_map(|pdr| pdr.child(t::PDI))
            .collect();
        assert_eq!(pdis.len(), 2);
        for pdi in &pdis {
            assert!(pdi.child(t::UE_IP_ADDRESS).is_none());
            let filter = ies::EthernetPacketFilter::from_ie(pdi.child(t::ETHERNET_PACKET_FILTER).unwrap()).unwrap();
            assert_eq!(filter.ethertype, Some(0x88b5));
            assert_eq!(filter.macs[0].source, Some([0x02, 0, 0, 0, 0, 0x5e]));
        }
        let downlink = pdis
            .iter()
            .filter(|pdi| pdi.child(t::ETHERNET_PDU_SESSION_INFORMATION).is_some())
            .count();
        assert_eq!(downlink, 1);
    }

    /// An MA PDU session's MAR: ATSSS-LL in the configured mode, 3GPP
    /// access on FAR 2 as the active one, until a non-3GPP access comes.
    #[test]
    fn multi_access_rule() {
        use corus_pfcp::atsss as ma;
        let mar = ma::Mar::from_ie(&create_mar(ma::mode::ACTIVE_STANDBY)).unwrap();
        assert_eq!(mar.id, MAR_ID);
        assert_eq!(mar.functionality, ma::functionality::ATSSS_LL);
        let access = mar.three_gpp.unwrap();
        assert_eq!(access.far_id, 2);
        assert_eq!(access.priority, Some(ma::priority::ACTIVE));
        assert!(mar.non_three_gpp.is_none());
        let balanced = ma::Mar::from_ie(&create_mar(ma::mode::LOAD_BALANCING)).unwrap();
        assert_eq!(balanced.three_gpp.unwrap().weight, Some(100));
    }
}
