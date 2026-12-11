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

use std::net::{Ipv4Addr, Ipv6Addr};

use corus_nas::types::SNssai;
use corus_pfcp::ies::{self, FSeid, FTeid, NodeId, OuterHeaderCreation, VolumeMeasurement, apply_action, interface};
use corus_pfcp::types::{ie as t, message as m};
use corus_pfcp::{Ie, Message};

use crate::n4::{N4, N4Error};
use crate::qos::{self, SessionQos};

/// One PDU session.
#[derive(Debug, Clone)]
pub struct SmContext {
    pub supi: String,
    pub pdu_session_id: u8,
    pub dnn: String,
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
    pub local_seid: u64,
    pub upf_seid: u64,
    /// The UPF's N3 tunnel.
    pub upf_n3: Tunnel,
    /// The UPF's second N3 tunnel, for redundant transmission (ADR 0013).
    pub upf_n3_redundant: Option<Tunnel>,
    /// The gNB's N3 tunnel, while the user plane is active.
    pub gnb_n3: Option<Tunnel>,
    /// The target gNB's N3 tunnel during an N2 handover, from preparation
    /// until the UE arrives there.
    pub handover_target: Option<Tunnel>,
    /// Whether the handover's source can forward data to the target
    /// directly (over Xn), rather than through the UPF.
    pub direct_forwarding: bool,
    /// Whether the UPF relays forwarded data (indirect forwarding).
    pub indirect_forwarding: bool,
    /// The SM policy association at the PCF, if there is one.
    pub sm_policy: Option<String>,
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
    pub usage: VolumeMeasurement,
    /// An MA PDU session (ATSSS, ADR 0014): its steering, and what the UPF
    /// answered for it (ATSSS-LL, the PMF's addresses).
    pub multi_access: Option<MultiAccess>,
    pub atsss: Option<corus_pfcp::atsss::AtsssParameters>,
    /// For a session to a TSC DNN: the UPF's TSN bridge and the session's
    /// DS-TT port (ADR 0015).
    pub bridge: Option<corus_pfcp::tsn::CreatedBridgeInfo>,
}

impl SmContext {
    /// The session's PDU Session Resource Setup Request Transfer: the
    /// UPF's tunnel, the Session-AMBR, the default QoS flow and the PCC
    /// rules' flows.
    pub fn setup_transfer(&self) -> Vec<u8> {
        let p = self.policy;
        crate::n2::setup_request_transfer(
            self.upf_n3,
            self.upf_n3_redundant,
            (
                u64::from(p.ambr_uplink_kbps) * 1000,
                u64::from(p.ambr_downlink_kbps) * 1000,
            ),
            p.five_qi,
            p.arp_priority,
            &self.qos.flows(),
            self.pdu_session_type,
        )
    }
}

/// A GTP-U tunnel's end: its TEID and IPv4 and/or IPv6 addresses (as an
/// NGAP Transport Layer Address of 32, 128 or 160 bits carries them, TS
/// 38.414 §5.1, and a PFCP F-TEID or Outer Header Creation).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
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
    /// A volume quota for URR 1 (octets, both directions), from the CHF.
    pub volume_quota: Option<u64>,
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
    /// QoS monitoring (TS 29.244 §5.39) for SRR 1.
    pub qos_monitoring: Vec<ies::QosMonitoringControl>,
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
                    choose_n3(Some(N3_CHOOSE_ID)).to_ie(),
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
        ],
    );
    let downlink_pdr = Ie::grouped(
        t::CREATE_PDR,
        vec![
            ies::pdr_id(2),
            ies::precedence(255),
            Ie::grouped(
                t::PDI,
                vec![ies::source_interface(interface::CORE), ies::network_instance(dnn)]
                    .into_iter()
                    .chain(ue_ip(true))
                    // An Ethernet session's downlink: every frame for the
                    // MAC addresses learned from its uplink (§5.13.1).
                    .chain((pdn_type == ies::pdn_type::ETHERNET).then(ies::ethernet_pdu_session_information))
                    .chain(
                        rules
                            .framed_routes
                            .iter()
                            .filter(|r| {
                                pdn_type != ies::pdn_type::NON_IP
                                    && if r.network.is_ipv4() {
                                        ue_ipv4.is_some()
                                    } else {
                                        rules.ue_ipv6.is_some()
                                    }
                            })
                            .map(ies::FramedRoute::to_ie),
                    )
                    .collect(),
            ),
            // An MA PDU session's downlink is steered by its MAR.
            match rules.multi_access {
                Some(_) => corus_pfcp::atsss::mar_id(MAR_ID),
                None => ies::far_id(2),
            },
            ies::urr_id(1),
            ies::qer_id(1),
        ]
        .into_iter()
        .chain(rules.n6_tunnel.map(|t| {
            ies::outer_header_removal(match (t.address, t.port) {
                (std::net::IpAddr::V6(_), _) => ies::outer_header_removal::UDP_IPV6,
                (_, Some(_)) => ies::outer_header_removal::UDP_IPV4,
                (_, None) => ies::outer_header_removal::IPV4,
            })
        }))
        .collect(),
    );
    let mut urr = vec![ies::urr_id(1), ies::measurement_method(ies::MEASUREMENT_METHOD_VOLUM)];
    let mut triggers = 0;
    if usage_period > 0 {
        triggers |= ies::report_trigger::PERIO;
    }
    if rules.volume_quota.is_some() {
        triggers |= ies::report_trigger::VOLQU;
    }
    let ethernet = pdn_type == ies::pdn_type::ETHERNET;
    if ethernet {
        triggers |= ies::report_trigger::MACAR_REPORTING;
    }
    urr.push(ies::reporting_triggers(triggers));
    if ethernet && rules.ethernet_inactivity > 0 {
        urr.push(ies::ethernet_inactivity_timer(rules.ethernet_inactivity));
    }
    if usage_period > 0 {
        urr.push(ies::measurement_period(usage_period));
    }
    if let Some(quota) = rules.volume_quota {
        urr.push(ies::volume_quota(quota));
    }
    let urr = Ie::grouped(t::CREATE_URR, urr);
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
    let n3 = choose_n3(Some(N3_CHOOSE_ID));
    let n3_redundant = rules.redundant.then(|| choose_n3(Some(N3_REDUNDANT_CHOOSE_ID)));
    let mut flows = create_flows(
        &rules.qos,
        &SessionQos::default(),
        (ue_ipv4, rules.ue_ipv6),
        dnn,
        (n3, n3_redundant),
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
    if !rules.qos_monitoring.is_empty() {
        let mut srr = vec![ies::srr_id(1)];
        srr.extend(rules.qos_monitoring.iter().map(ies::QosMonitoringControl::to_ie));
        flows.push(Ie::grouped(t::CREATE_SRR, srr));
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
            .chain(flows)
            .collect(),
        )
        .await?;
    let established = established(&response)?;
    n4.set_remote_seid(local_seid, Some(established.upf_seid));
    Ok(established)
}

/// The CHOOSE ID of the session's N3 F-TEID, which the PCC rules' uplink
/// PDRs share with PDR 1.
const N3_CHOOSE_ID: u8 = 1;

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

/// Create PDR and QER IEs for what `new` has that `old` does not (or has
/// otherwise): QERs for the QoS flows, PDRs for the PCC rules.
/// The UE's addresses: IPv4, the IPv6 /64, or both.
pub type UeAddresses = (Option<Ipv4Addr>, Option<std::net::Ipv6Addr>);

fn create_flows(
    new: &SessionQos,
    old: &SessionQos,
    ue: UeAddresses,
    dnn: &str,
    (n3, n3_redundant): (FTeid, Option<FTeid>),
) -> Vec<Ie> {
    let diff = old.diff(new);
    let mut out = Vec::new();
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
            out.push(Ie::grouped(
                t::CREATE_PDR,
                vec![
                    ies::pdr_id(up_id),
                    ies::precedence(u32::from(rule.precedence)),
                    Ie::grouped(t::PDI, pdi),
                    n3_removal(),
                    ies::far_id(rule.uplink_far_id()),
                    ies::urr_id(1),
                    ies::qer_id(1),
                    ies::qer_id(qos::qer_id(rule.qfi)),
                ],
            ));
        }
        if down {
            let mut pdi = vec![ies::source_interface(interface::CORE), ies::network_instance(dnn)];
            pdi.extend(ue_ip(true));
            pdi.extend(ethernet.then(ies::ethernet_pdu_session_information));
            pdi.extend(filters(true));
            out.push(Ie::grouped(
                t::CREATE_PDR,
                vec![
                    ies::pdr_id(down_id),
                    ies::precedence(u32::from(rule.precedence)),
                    Ie::grouped(t::PDI, pdi),
                    ies::far_id(2),
                    ies::urr_id(1),
                    ies::qer_id(1),
                    ies::qer_id(qos::qer_id(rule.qfi)),
                ],
            ));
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
    if !remove.is_empty() {
        n4.request(m::SESSION_MODIFICATION_REQUEST, Some(upf_seid), remove)
            .await?;
    }
    let n3 = upf_n3.f_teid();
    // Against what is left at the UPF: `old` without what was removed.
    let mut kept = old.clone();
    kept.retain_unchanged(new);
    let create = create_flows(new, &kept, ue, dnn, (n3, upf_n3_redundant.map(|t| t.f_teid())));
    if !create.is_empty() {
        n4.request(m::SESSION_MODIFICATION_REQUEST, Some(upf_seid), create)
            .await?;
    }
    Ok(())
}

/// The UPF's SEID and the N3 F-TEID it chose for PDR 1.
fn established(response: &Message) -> Result<Established, N4Error> {
    let missing = |what| N4Error::Pfcp(corus_pfcp::Error::Missing(what));
    let upf_seid = FSeid::from_ie(response.ie(t::F_SEID).ok_or(missing("F-SEID"))?)?.seid;
    Ok(Established {
        upf_seid,
        upf_n3: created_f_teid(response, 1)?,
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

/// A new volume quota for URR 1 (PFCP Session Modification, Update URR):
/// the UPF forwards again if the last one was used up.
pub async fn update_quota(n4: &N4, upf_seid: u64, quota: u64) -> Result<(), N4Error> {
    let update = Ie::grouped(t::UPDATE_URR, vec![ies::urr_id(1), ies::volume_quota(quota)]);
    n4.request(m::SESSION_MODIFICATION_REQUEST, Some(upf_seid), vec![update])
        .await
        .map(drop)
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
    let pdr = Ie::grouped(
        t::CREATE_PDR,
        vec![
            ies::pdr_id(FORWARDING_PDR),
            ies::precedence(255),
            Ie::grouped(
                t::PDI,
                vec![ies::source_interface(interface::ACCESS), choose_n3(None).to_ie()],
            ),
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
    let response = n4
        .request(m::SESSION_MODIFICATION_REQUEST, Some(upf_seid), vec![pdr, far])
        .await?;
    created_f_teid(&response, u64::from(FORWARDING_PDR))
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

/// PFCP Session Deletion: the traffic since the last usage report, from
/// the UPF's final usage reports, if it sent any.
pub async fn delete(n4: &N4, upf_seid: u64) -> Result<Option<VolumeMeasurement>, N4Error> {
    let response = n4.request(m::SESSION_DELETION_REQUEST, Some(upf_seid), vec![]).await?;
    Ok(usage(&response, t::USAGE_REPORT_79))
}

/// The sum of the Volume Measurements in a message's Usage Reports.
pub fn usage(message: &Message, ie_type: u16) -> Option<VolumeMeasurement> {
    let mut reports = message
        .all(ie_type)
        .filter_map(|r| r.child(t::VOLUME_MEASUREMENT))
        .filter_map(|v| VolumeMeasurement::from_ie(v).ok())
        .peekable();
    reports.peek()?;
    Some(reports.fold(VolumeMeasurement::default(), |sum, v| add(&sum, &v)))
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
