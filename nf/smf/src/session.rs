//! SM contexts (TS 23.502 §4.3.2.2.1) and their PFCP sessions on the UPF.
//!
//! Each PDU session has two PDRs, two FARs and one QER:
//! - PDR 1 (uplink): from Access, GTP-U on the N3 F-TEID the UPF chooses;
//!   outer header removed; FAR 1 forwards to Core (N6).
//! - PDR 2 (downlink): from Core, to the UE's address; FAR 2 drops until the
//!   gNB's tunnel is known, then forwards to Access with an outer header.
//! - QER 1: gate open, QFI 1.

use std::net::Ipv4Addr;

use corus_nas::types::SNssai;
use corus_pfcp::ies::{
    self, FSeid, FTeid, NodeId, OuterHeaderCreation, UeIpAddress, VolumeMeasurement, apply_action, interface,
};
use corus_pfcp::types::{ie as t, message as m};
use corus_pfcp::{Ie, Message};

use crate::n4::{N4, N4Error};

/// One PDU session.
#[derive(Debug, Clone)]
pub struct SmContext {
    pub supi: String,
    pub pdu_session_id: u8,
    pub dnn: String,
    pub s_nssai: SNssai,
    pub ue_ipv4: Ipv4Addr,
    /// The AMF serving the UE (its NF instance ID), for N1N2 transfers.
    pub amf_instance_id: String,
    pub local_seid: u64,
    pub upf_seid: u64,
    /// The UPF's N3 tunnel.
    pub upf_n3: (Ipv4Addr, u32),
    /// The gNB's N3 tunnel, while the user plane is active.
    pub gnb_n3: Option<(Ipv4Addr, u32)>,
    /// The target gNB's N3 tunnel during an N2 handover, from preparation
    /// until the UE arrives there.
    pub handover_target: Option<(Ipv4Addr, u32)>,
    /// The Session-AMBR and default QoS, for setting up the user plane
    /// again after it was deactivated.
    pub policy: crate::subscription::SessionPolicy,
    /// The traffic the UPF has reported so far.
    pub usage: VolumeMeasurement,
}

/// Where the UPF terminates the session.
#[derive(Debug, Clone, Copy)]
pub struct Established {
    pub upf_seid: u64,
    pub upf_n3: (Ipv4Addr, u32),
}

/// What a session's rules carry beyond its addresses.
#[derive(Debug, Clone, Copy, Default)]
pub struct Rules {
    /// How often the UPF reports usage, in seconds (0: only when the
    /// session ends).
    pub usage_period: u32,
    /// The Session-AMBR (uplink, downlink) in kbit/s, for the QER's MBR.
    pub ambr_kbps: Option<(u64, u64)>,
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
    let uplink_pdr = Ie::grouped(
        t::CREATE_PDR,
        vec![
            ies::pdr_id(1),
            ies::precedence(255),
            Ie::grouped(
                t::PDI,
                vec![
                    ies::source_interface(interface::ACCESS),
                    FTeid::Choose {
                        ipv4: true,
                        ipv6: false,
                        choose_id: None,
                    }
                    .to_ie(),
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
    if usage_period > 0 {
        urr.push(ies::reporting_triggers(ies::report_trigger::PERIO));
        urr.push(ies::measurement_period(usage_period));
    } else {
        urr.push(ies::reporting_triggers(0));
    }
    let urr = Ie::grouped(t::CREATE_URR, urr);
    let uplink_far = Ie::grouped(
        t::CREATE_FAR,
        vec![
            ies::far_id(1),
            ies::apply_action(apply_action::FORW),
            Ie::grouped(
                t::FORWARDING_PARAMETERS,
                vec![ies::destination_interface(interface::CORE), ies::network_instance(dnn)],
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
                urr,
                qer,
            ],
        )
        .await?;
    let established = established(&response)?;
    n4.set_remote_seid(local_seid, Some(established.upf_seid));
    Ok(established)
}

/// The UPF's SEID and the N3 F-TEID it chose for PDR 1.
fn established(response: &Message) -> Result<Established, N4Error> {
    let missing = |what| N4Error::Pfcp(corus_pfcp::Error::Missing(what));
    let upf_seid = FSeid::from_ie(response.ie(t::F_SEID).ok_or(missing("F-SEID"))?)?.seid;
    let created = response
        .all(t::CREATED_PDR)
        .find(|pdr| pdr.child(t::PDR_ID).and_then(|i| ies::read_uint(i).ok()) == Some(1))
        .ok_or(missing("Created PDR"))?;
    match FTeid::from_ie(created.child(t::F_TEID).ok_or(missing("F-TEID"))?)? {
        FTeid::Assigned {
            teid,
            ipv4: Some(address),
            ..
        } => Ok(Established {
            upf_seid,
            upf_n3: (address, teid),
        }),
        _ => Err(missing("an assigned IPv4 F-TEID")),
    }
}

/// Forward downlink traffic to the gNB's tunnel (PFCP Session Modification).
pub async fn forward_downlink(n4: &N4, upf_seid: u64, gnb: (Ipv4Addr, u32)) -> Result<(), N4Error> {
    let update = Ie::grouped(
        t::UPDATE_FAR,
        vec![
            ies::far_id(2),
            ies::apply_action(apply_action::FORW),
            Ie::grouped(
                t::UPDATE_FORWARDING_PARAMETERS,
                vec![
                    ies::destination_interface(interface::ACCESS),
                    OuterHeaderCreation {
                        teid: gnb.1,
                        ipv4: gnb.0,
                    }
                    .to_ie(),
                ],
            ),
        ],
    );
    n4.request(m::SESSION_MODIFICATION_REQUEST, Some(upf_seid), vec![update])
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
