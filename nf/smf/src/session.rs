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

use std::net::Ipv4Addr;

use corus_nas::types::SNssai;
use corus_pfcp::ies::{
    self, FSeid, FTeid, NodeId, OuterHeaderCreation, UeIpAddress, VolumeMeasurement, apply_action, interface,
};
use corus_pfcp::types::{ie as t, message as m};
use corus_pfcp::{Ie, Message};

use crate::n4::{N4, N4Error};
use crate::qos::{self, SessionQos};

/// One PDU session; kept in the UDSF as JSON ([`crate::kept`]).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SmContext {
    pub supi: String,
    pub pdu_session_id: u8,
    pub dnn: String,
    #[serde(with = "crate::kept::snssai")]
    pub s_nssai: SNssai,
    pub ue_ipv4: Ipv4Addr,
    /// The AMF serving the UE (its NF instance ID), for N1N2 transfers.
    pub amf_instance_id: String,
    /// Where the AMF hears that the SMF released the SM context
    /// (`smContextStatusUri`, TS 29.502 §5.2.2.5).
    pub status_uri: String,
    pub local_seid: u64,
    pub upf_seid: u64,
    /// The UPF's N3 tunnel.
    pub upf_n3: (Ipv4Addr, u32),
    /// The gNB's N3 tunnel, while the user plane is active.
    pub gnb_n3: Option<(Ipv4Addr, u32)>,
    /// Additional downlink tunnels and the QoS flows on each (dual
    /// connectivity, TS 38.413 §9.3.4.2), while the user plane is active.
    pub extra_tunnels: Vec<Tunnel>,
    /// The target gNB's N3 tunnel during an N2 handover, from preparation
    /// until the UE arrives there.
    pub handover_target: Option<(Ipv4Addr, u32)>,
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
}

impl SmContext {
    /// The session's PDU Session Resource Setup Request Transfer: the
    /// UPF's tunnel, the Session-AMBR, the default QoS flow and the PCC
    /// rules' flows.
    pub fn setup_transfer(&self) -> Vec<u8> {
        let p = self.policy;
        crate::n2::setup_request_transfer(
            self.upf_n3.0,
            self.upf_n3.1,
            (
                u64::from(p.ambr_uplink_kbps) * 1000,
                u64::from(p.ambr_downlink_kbps) * 1000,
            ),
            p.five_qi,
            p.arp,
            &self.qos.flows(),
            &self.up_security,
        )
    }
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
        qos: SessionQos,
    },
    Release,
}

/// A downlink tunnel at the RAN and the QoS flows it carries.
pub type Tunnel = ((Ipv4Addr, u32), Vec<u8>);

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
    old: &[Tunnel],
    new: &[Tunnel],
) -> Result<(), N4Error> {
    if old.is_empty() && new.is_empty() {
        return Ok(());
    }
    let mut ies = Vec::new();
    for (i, ((address, teid), _)) in new.iter().enumerate() {
        let forwarding = |kind| {
            Ie::grouped(
                kind,
                vec![
                    ies::destination_interface(interface::ACCESS),
                    OuterHeaderCreation {
                        teid: *teid,
                        ipv4: *address,
                    }
                    .to_ie(),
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
    let on = |tunnels: &[Tunnel], qfi: u8| tunnels.iter().position(|(_, flows)| flows.contains(&qfi));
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

/// Where the UPF terminates the session.
#[derive(Debug, Clone, Copy)]
pub struct Established {
    pub upf_seid: u64,
    pub upf_n3: (Ipv4Addr, u32),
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
    /// A volume threshold for URR 1: a report when this much more traffic
    /// has passed (since the last report), so that the CHF is asked for
    /// more quota before it is used up.
    pub volume_threshold: Option<u64>,
}

/// PFCP Session Establishment (TS 29.244 §7.5.2), with URR 1 measuring the
/// session's volume and QER 1 limiting it to the Session-AMBR.
pub async fn establish(
    n4: &N4,
    local_seid: u64,
    ue_ipv4: Ipv4Addr,
    dnn: &str,
    rules: Rules,
) -> Result<Established, N4Error> {
    let usage_period = rules.usage_period;
    let n3 = n4.n3_f_teid(Some(N3_CHOOSE_ID))?;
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
                    UeIpAddress {
                        ipv4: ue_ipv4,
                        destination: false,
                    }
                    .to_ie(),
                ],
            ),
            ies::outer_header_removal(ies::outer_header_removal::GTPU_UDP_IPV4),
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
                vec![
                    ies::source_interface(interface::CORE),
                    ies::network_instance(dnn),
                    UeIpAddress {
                        ipv4: ue_ipv4,
                        destination: true,
                    }
                    .to_ie(),
                ],
            ),
            ies::far_id(2),
            ies::urr_id(1),
            ies::qer_id(1),
        ],
    );
    let mut urr = vec![ies::urr_id(1), ies::measurement_method(ies::MEASUREMENT_METHOD_VOLUM)];
    urr.extend(quota_ies(
        usage_period,
        rules.volume_quota,
        rules.volume_threshold,
        false,
    ));
    if usage_period > 0 {
        urr.push(ies::measurement_period(usage_period));
    }
    let urr = Ie::grouped(t::CREATE_URR, urr);
    let uplink_far = Ie::grouped(
        t::CREATE_FAR,
        vec![
            ies::far_id(1),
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
    let qer = Ie::grouped(t::CREATE_QER, qer);
    let flows = create_flows(&rules.qos, &SessionQos::default(), ue_ipv4, dnn, n3, false);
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
                ies::pdn_type(ies::pdn_type::IPV4),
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

/// Create PDR and QER IEs for what `new` has that `old` does not (or has
/// otherwise): QERs for the QoS flows, PDRs for the PCC rules, and the
/// closed QER if they need it and the UPF does not have it yet.
fn create_flows(new: &SessionQos, old: &SessionQos, ue: Ipv4Addr, dnn: &str, n3: FTeid, closed: bool) -> Vec<Ie> {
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
                .map(|(f, _)| ies::sdf_filter(&qos::for_upf(f, ue)))
                .collect()
        };
        let (up, down) = rule.directions();
        if up {
            let mut pdi = vec![
                ies::source_interface(interface::ACCESS),
                ies::interface_type(ies::interface_type::N3_3GPP_ACCESS),
                n3.to_ie(),
                ies::network_instance(dnn),
                UeIpAddress {
                    ipv4: ue,
                    destination: false,
                }
                .to_ie(),
            ];
            pdi.extend(filters(false));
            let mut pdr = vec![
                ies::pdr_id(up_id),
                ies::precedence(u32::from(rule.precedence)),
                Ie::grouped(t::PDI, pdi),
                ies::outer_header_removal(ies::outer_header_removal::GTPU_UDP_IPV4),
                ies::far_id(1),
                ies::urr_id(1),
                ies::qer_id(1),
                ies::qer_id(qos::qer_id(rule.qfi)),
            ];
            if !rule.gate.uplink {
                pdr.push(ies::qer_id(CLOSED_QER));
            }
            out.push(Ie::grouped(t::CREATE_PDR, pdr));
        }
        if down {
            let mut pdi = vec![
                ies::source_interface(interface::CORE),
                ies::network_instance(dnn),
                UeIpAddress {
                    ipv4: ue,
                    destination: true,
                }
                .to_ie(),
            ];
            pdi.extend(filters(true));
            let mut pdr = vec![
                ies::pdr_id(down_id),
                ies::precedence(u32::from(rule.precedence)),
                Ie::grouped(t::PDI, pdi),
                ies::far_id(2),
                ies::urr_id(1),
                ies::qer_id(1),
                ies::qer_id(qos::qer_id(rule.qfi)),
            ];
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
    upf_n3: (Ipv4Addr, u32),
    ue: Ipv4Addr,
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
    let n3 = FTeid::Assigned {
        teid: upf_n3.1,
        ipv4: Some(upf_n3.0),
        ipv6: None,
    };
    // Against what is left at the UPF: `old` without what was removed.
    let mut kept = old.clone();
    kept.retain_unchanged(new);
    let create = create_flows(new, &kept, ue, dnn, n3, gated(old));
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
        upf_n3: created_f_teid(response, 1, n3)?,
    })
}

/// A PDR's IPv4 F-TEID: the one the SMF gave, or the one the UPF chose, from
/// its Created PDR.
fn created_f_teid(response: &Message, pdr_id: u64, given: &FTeid) -> Result<(Ipv4Addr, u32), N4Error> {
    if let FTeid::Assigned {
        teid,
        ipv4: Some(address),
        ..
    } = given
    {
        return Ok((*address, *teid));
    }
    let missing = |what| N4Error::Pfcp(corus_pfcp::Error::Missing(what));
    let created = response
        .all(t::CREATED_PDR)
        .find(|pdr| pdr.child(t::PDR_ID).and_then(|i| ies::read_uint(i).ok()) == Some(pdr_id))
        .ok_or(missing("Created PDR"))?;
    match FTeid::from_ie(created.child(t::F_TEID).ok_or(missing("F-TEID"))?)? {
        FTeid::Assigned {
            teid,
            ipv4: Some(address),
            ..
        } => Ok((address, teid)),
        _ => Err(missing("an assigned IPv4 F-TEID")),
    }
}

/// Forward downlink traffic to the gNB's tunnel (PFCP Session Modification).
pub async fn forward_downlink(n4: &N4, upf_seid: u64, gnb: (Ipv4Addr, u32)) -> Result<(), N4Error> {
    update_downlink(n4, upf_seid, gnb, false).await
}

/// Move the downlink to another gNB's tunnel, as at the end of a handover:
/// the UPF sends an End Marker down the old one (SNDEM, TS 23.502
/// §4.9.1.2.2, TS 29.244 §5.2.2.2.1A).
pub async fn switch_downlink(n4: &N4, upf_seid: u64, gnb: (Ipv4Addr, u32)) -> Result<(), N4Error> {
    update_downlink(n4, upf_seid, gnb, true).await
}

/// PFCPSMReq-Flags (TS 29.244 §8.2.59): SNDEM.
const SNDEM: u8 = 0x02;

async fn update_downlink(n4: &N4, upf_seid: u64, gnb: (Ipv4Addr, u32), end_marker: bool) -> Result<(), N4Error> {
    let mut parameters = vec![
        ies::destination_interface(interface::ACCESS),
        OuterHeaderCreation {
            teid: gnb.1,
            ipv4: gnb.0,
        }
        .to_ie(),
    ];
    if end_marker {
        parameters.push(Ie::new(t::PFCPSMREQ_FLAGS, vec![SNDEM]));
    }
    let update = Ie::grouped(
        t::UPDATE_FAR,
        vec![
            ies::far_id(2),
            ies::apply_action(apply_action::FORW),
            Ie::grouped(t::UPDATE_FORWARDING_PARAMETERS, parameters),
        ],
    );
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

/// URR 1's Reporting Triggers, Volume Quota and Volume Threshold: periodic
/// reports if `period`, a quota and a threshold if given. Without a quota
/// but with `replace`, one too large to reach, so that a session stopped on
/// an earlier one forwards again.
fn quota_ies(period: u32, quota: Option<u64>, threshold: Option<u64>, replace: bool) -> Vec<Ie> {
    let mut triggers = 0;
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

/// A new quota for URR 1 (PFCP Session Modification, Update URR), with its
/// threshold, or none: the UPF forwards again if the last one was used up.
pub async fn set_quota(
    n4: &N4,
    upf_seid: u64,
    period: u32,
    quota: Option<u64>,
    threshold: Option<u64>,
) -> Result<(), N4Error> {
    let mut urr = vec![ies::urr_id(1)];
    urr.extend(quota_ies(period, quota, threshold, true));
    let update = Ie::grouped(t::UPDATE_URR, urr);
    n4.request(m::SESSION_MODIFICATION_REQUEST, Some(upf_seid), vec![update])
        .await
        .map(drop)
}

/// URR 1's volume threshold again: the UPF counts it from its last report.
pub async fn set_threshold(n4: &N4, upf_seid: u64, threshold: u64) -> Result<(), N4Error> {
    let update = Ie::grouped(t::UPDATE_URR, vec![ies::urr_id(1), volume_threshold(threshold)]);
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

/// The PDR and FAR of indirect data forwarding.
const FORWARDING_PDR: u16 = 3;
const FORWARDING_FAR: u32 = 3;

/// Indirect data forwarding for an N2 handover (TS 23.502 §4.9.1.3.2): PDR
/// 3 receives the source gNB's forwarded downlink on an N3 F-TEID the UPF
/// chooses, and FAR 3 sends it to the target gNB's forwarding tunnel.
/// Returns that F-TEID, for the source.
pub async fn create_forwarding(n4: &N4, upf_seid: u64, target: (Ipv4Addr, u32)) -> Result<(Ipv4Addr, u32), N4Error> {
    let relay = n4.n3_f_teid(None)?;
    let pdr = Ie::grouped(
        t::CREATE_PDR,
        vec![
            ies::pdr_id(FORWARDING_PDR),
            ies::precedence(255),
            Ie::grouped(t::PDI, vec![ies::source_interface(interface::ACCESS), relay.to_ie()]),
            ies::outer_header_removal(ies::outer_header_removal::GTPU_UDP_IPV4),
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
                    OuterHeaderCreation {
                        teid: target.1,
                        ipv4: target.0,
                    }
                    .to_ie(),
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
    created_f_teid(&response, u64::from(FORWARDING_PDR), &relay)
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
