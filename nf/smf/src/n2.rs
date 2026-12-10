//! The NGAP content the SMF builds and reads (TS 38.413 §9.3.4): the PDU
//! session resource transfers that travel through the AMF as N2 SM
//! information.

use bitvec::prelude::*;
use corus_ngap::*;

use crate::gsm::DEFAULT_QFI;
use crate::session::Tunnel;

/// N2 SM information types (TS 29.502 §6.1.6.3.6).
pub mod info_type {
    pub const PDU_RES_SETUP_REQ: &str = "PDU_RES_SETUP_REQ";
    pub const PDU_RES_SETUP_RSP: &str = "PDU_RES_SETUP_RSP";
    pub const PDU_RES_SETUP_FAIL: &str = "PDU_RES_SETUP_FAIL";
    pub const PDU_RES_REL_CMD: &str = "PDU_RES_REL_CMD";
    pub const PDU_RES_REL_RSP: &str = "PDU_RES_REL_RSP";
    pub const PATH_SWITCH_REQ: &str = "PATH_SWITCH_REQ";
    pub const PATH_SWITCH_REQ_ACK: &str = "PATH_SWITCH_REQ_ACK";
    pub const HANDOVER_CMD: &str = "HANDOVER_CMD";
    pub const PDU_RES_MOD_REQ: &str = "PDU_RES_MOD_REQ";
    pub const PDU_RES_MOD_RSP: &str = "PDU_RES_MOD_RSP";
}

/// A GTP tunnel: its Transport Layer Address the IPv4 address (32 bits),
/// the IPv6 one (128) or both, IPv4 first (160; TS 38.414 §5.1).
fn gtp_tunnel(tunnel: Tunnel) -> UPTransportLayerInformation {
    let mut address = Vec::with_capacity(20);
    if let Some(a) = tunnel.ipv4 {
        address.extend_from_slice(&a.octets());
    }
    if let Some(a) = tunnel.ipv6 {
        address.extend_from_slice(&a.octets());
    }
    UPTransportLayerInformation::GTPTunnel(GTPTunnel {
        transport_layer_address: TransportLayerAddress(BitVec::from_vec(address)),
        gtp_teid: GTP_TEID(tunnel.teid.to_be_bytes().to_vec()),
        ie_extensions: None,
    })
}

/// The default QoS flow's parameters: a non-GBR 5QI and its ARP.
fn flow_qos(five_qi: u8, arp_priority: u8) -> QosFlowLevelQosParameters {
    QosFlowLevelQosParameters {
        qos_characteristics: QosCharacteristics::NonDynamic5QI(NonDynamic5QIDescriptor {
            five_qi: FiveQI(five_qi),
            priority_level_qos: None,
            averaging_window: None,
            maximum_data_burst_volume: None,
            ie_extensions: None,
        }),
        allocation_and_retention_priority: AllocationAndRetentionPriority {
            priority_level_arp: PriorityLevelARP(arp_priority.clamp(1, 15)),
            pre_emption_capability: Pre_emptionCapability(Pre_emptionCapability::SHALL_NOT_TRIGGER_PRE_EMPTION),
            pre_emption_vulnerability: Pre_emptionVulnerability(Pre_emptionVulnerability::NOT_PRE_EMPTABLE),
            ie_extensions: None,
        },
        gbr_qos_information: None,
        reflective_qos_attribute: None,
        additional_qos_flow_information: None,
        ie_extensions: None,
    }
}

/// A PCC rule's QoS flow's parameters, with its GBR information if it has
/// a GBR 5QI.
fn pcc_flow_qos(f: &crate::qos::Flow) -> QosFlowLevelQosParameters {
    let mut q = flow_qos(f.qos.five_qi, f.qos.arp_priority);
    if let (Some(m), Some(g)) = (f.qos.mbr, f.qos.gbr) {
        q.gbr_qos_information = Some(GBR_QosInformation {
            maximum_flow_bit_rate_dl: BitRate(m.1),
            maximum_flow_bit_rate_ul: BitRate(m.0),
            guaranteed_flow_bit_rate_dl: BitRate(g.1),
            guaranteed_flow_bit_rate_ul: BitRate(g.0),
            notification_control: None,
            maximum_packet_loss_rate_dl: None,
            maximum_packet_loss_rate_ul: None,
            ie_extensions: None,
        });
    }
    q
}

/// PDU Session Resource Modify Request Transfer (TS 38.413 §9.3.4.3), as
/// after an SM policy update (TS 23.502 §4.3.3.2): the Session-AMBR, the
/// default QoS flow and the PCC rules' flows added or changed, and those
/// released.
pub fn modify_request_transfer(
    ambr_ul_bps: u64,
    ambr_dl_bps: u64,
    five_qi: u8,
    arp_priority: u8,
    flows: &[crate::qos::Flow],
    released: &[u8],
) -> Vec<u8> {
    use PDUSessionResourceModifyRequestTransferProtocolIEs_EntryValue as V;
    let entry = |id, value| PDUSessionResourceModifyRequestTransferProtocolIEs_Entry {
        id: ProtocolIE_ID(id),
        criticality: Criticality(Criticality::REJECT),
        value,
    };
    let mut list = vec![QosFlowAddOrModifyRequestItem {
        qos_flow_identifier: QosFlowIdentifier(DEFAULT_QFI),
        qos_flow_level_qos_parameters: Some(flow_qos(five_qi, arp_priority)),
        e_rab_id: None,
        ie_extensions: None,
    }];
    list.extend(flows.iter().map(|f| QosFlowAddOrModifyRequestItem {
        qos_flow_identifier: QosFlowIdentifier(f.qfi),
        qos_flow_level_qos_parameters: Some(pcc_flow_qos(f)),
        e_rab_id: None,
        ie_extensions: None,
    }));
    let mut ies = vec![
        entry(
            ID_PDU_SESSION_AGGREGATE_MAXIMUM_BIT_RATE,
            V::Id_PDUSessionAggregateMaximumBitRate(PDUSessionAggregateMaximumBitRate {
                pdu_session_aggregate_maximum_bit_rate_dl: BitRate(ambr_dl_bps),
                pdu_session_aggregate_maximum_bit_rate_ul: BitRate(ambr_ul_bps),
                ie_extensions: None,
            }),
        ),
        entry(
            ID_QOS_FLOW_ADD_OR_MODIFY_REQUEST_LIST,
            V::Id_QosFlowAddOrModifyRequestList(QosFlowAddOrModifyRequestList(list)),
        ),
    ];
    if !released.is_empty() {
        let items = released
            .iter()
            .map(|qfi| QosFlowWithCauseItem {
                qos_flow_identifier: QosFlowIdentifier(*qfi),
                cause: Cause::Nas(CauseNas(CauseNas::NORMAL_RELEASE)),
                ie_extensions: None,
            })
            .collect();
        ies.push(entry(
            ID_QOS_FLOW_TO_RELEASE_LIST,
            V::Id_QosFlowToReleaseList(QosFlowListWithCause(items)),
        ));
    }
    let transfer = PDUSessionResourceModifyRequestTransfer {
        protocol_i_es: PDUSessionResourceModifyRequestTransferProtocolIEs(ies),
    };
    encode_value(&transfer).expect("the transfer encodes")
}

/// PDU Session Resource Setup Request Transfer (TS 38.413 §9.3.4.1): the
/// UPF's N3 tunnel, the session type and AMBR, and the default QoS flow.
pub fn setup_request_transfer(
    upf: Tunnel,
    upf_redundant: Option<Tunnel>,
    (ambr_ul_bps, ambr_dl_bps): (u64, u64),
    five_qi: u8,
    arp_priority: u8,
    flows: &[crate::qos::Flow],
    pdu_session_type: u8,
) -> Vec<u8> {
    use PDUSessionResourceSetupRequestTransferProtocolIEs_EntryValue as V;
    let session_type = match pdu_session_type {
        crate::gsm::PDU_SESSION_TYPE_IPV6 => PDUSessionType::IPV6,
        crate::gsm::PDU_SESSION_TYPE_IPV4V6 => PDUSessionType::IPV4V6,
        crate::gsm::PDU_SESSION_TYPE_ETHERNET => PDUSessionType::ETHERNET,
        crate::gsm::PDU_SESSION_TYPE_UNSTRUCTURED => PDUSessionType::UNSTRUCTURED,
        _ => PDUSessionType::IPV4,
    };
    let entry = |id, criticality, value| PDUSessionResourceSetupRequestTransferProtocolIEs_Entry {
        id: ProtocolIE_ID(id),
        criticality: Criticality(criticality),
        value,
    };
    // Redundant transmission (ADR 0013): every flow of the session, over
    // both tunnels.
    let redundant = || {
        upf_redundant.map(|_| {
            QosFlowSetupRequestItemIE_Extensions(vec![QosFlowSetupRequestItemIE_Extensions_Entry {
                id: ProtocolExtensionID(ID_REDUNDANT_QOS_FLOW_INDICATOR),
                criticality: Criticality(Criticality::IGNORE),
                extension_value: QosFlowSetupRequestItemIE_Extensions_EntryExtensionValue::Id_RedundantQosFlowIndicator(
                    RedundantQosFlowIndicator(RedundantQosFlowIndicator::TRUE),
                ),
            }])
        })
    };
    let mut list = vec![QosFlowSetupRequestItem {
        qos_flow_identifier: QosFlowIdentifier(DEFAULT_QFI),
        qos_flow_level_qos_parameters: flow_qos(five_qi, arp_priority),
        e_rab_id: None,
        ie_extensions: redundant(),
    }];
    list.extend(flows.iter().map(|f| QosFlowSetupRequestItem {
        qos_flow_identifier: QosFlowIdentifier(f.qfi),
        qos_flow_level_qos_parameters: pcc_flow_qos(f),
        e_rab_id: None,
        ie_extensions: redundant(),
    }));
    let mut ies = vec![
        entry(
            ID_PDU_SESSION_AGGREGATE_MAXIMUM_BIT_RATE,
            Criticality::REJECT,
            V::Id_PDUSessionAggregateMaximumBitRate(PDUSessionAggregateMaximumBitRate {
                pdu_session_aggregate_maximum_bit_rate_dl: BitRate(ambr_dl_bps),
                pdu_session_aggregate_maximum_bit_rate_ul: BitRate(ambr_ul_bps),
                ie_extensions: None,
            }),
        ),
        entry(
            ID_UL_NGU_UP_TNL_INFORMATION,
            Criticality::REJECT,
            V::Id_UL_NGU_UP_TNLInformation(gtp_tunnel(upf)),
        ),
        entry(
            ID_PDU_SESSION_TYPE,
            Criticality::REJECT,
            V::Id_PDUSessionType(PDUSessionType(session_type)),
        ),
        entry(
            ID_QOS_FLOW_SETUP_REQUEST_LIST,
            Criticality::REJECT,
            V::Id_QosFlowSetupRequestList(QosFlowSetupRequestList(list)),
        ),
    ];
    if let Some(second) = upf_redundant {
        ies.insert(
            2,
            entry(
                ID_REDUNDANT_UL_NGU_UP_TNL_INFORMATION,
                Criticality::IGNORE,
                V::Id_RedundantUL_NGU_UP_TNLInformation(gtp_tunnel(second)),
            ),
        );
    }
    let transfer = PDUSessionResourceSetupRequestTransfer {
        protocol_i_es: PDUSessionResourceSetupRequestTransferProtocolIEs(ies),
    };
    encode_value(&transfer).expect("the transfer encodes")
}

/// The gNB's N3 tunnel from a PDU Session Resource Setup Response Transfer
/// (TS 38.413 §9.3.4.2).
pub fn setup_response_tunnel(octets: &[u8]) -> Option<Tunnel> {
    let transfer: PDUSessionResourceSetupResponseTransfer = decode_value(octets).ok()?;
    tunnel(transfer.dl_qos_flow_per_tnl_information.up_transport_layer_information)
}

/// The gNB's second N3 tunnel for redundant transmission (Redundant DL
/// QoS Flow per TNL Information) from a PDU Session Resource Setup
/// Response Transfer, if it gave one.
pub fn setup_response_redundant_tunnel(octets: &[u8]) -> Option<Tunnel> {
    use PDUSessionResourceSetupResponseTransferIE_Extensions_EntryExtensionValue as V;
    let transfer: PDUSessionResourceSetupResponseTransfer = decode_value(octets).ok()?;
    transfer
        .ie_extensions?
        .0
        .into_iter()
        .find_map(|e| match e.extension_value {
            V::Id_RedundantDLQosFlowPerTNLInformation(i) => tunnel(i.up_transport_layer_information),
            _ => None,
        })
}

/// The target gNB's N3 tunnel from a Path Switch Request Transfer (TS
/// 38.413 §9.3.4.8).
pub fn path_switch_tunnel(octets: &[u8]) -> Option<Tunnel> {
    let transfer: PathSwitchRequestTransfer = decode_value(octets).ok()?;
    tunnel(transfer.dl_ngu_up_tnl_information)
}

/// Whether the source gNB has a direct forwarding path to the target, from
/// a Handover Required Transfer (TS 38.413 §9.3.4.14).
pub fn direct_forwarding(octets: &[u8]) -> bool {
    decode_value::<HandoverRequiredTransfer>(octets)
        .ok()
        .and_then(|t| t.direct_forwarding_path_availability)
        .is_some()
}

/// What the target gNB admitted, from a Handover Request Acknowledge
/// Transfer (TS 38.413 §9.3.4.11).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Admitted {
    /// Its N3 tunnel for the session.
    pub tunnel: Tunnel,
    /// Its tunnel for data forwarded from the source, and the QoS flows it
    /// accepts forwarded data for.
    pub forwarding: Option<(Tunnel, Vec<u8>)>,
}

pub fn handover_acknowledge(octets: &[u8]) -> Option<Admitted> {
    let transfer: HandoverRequestAcknowledgeTransfer = decode_value(octets).ok()?;
    let flows: Vec<u8> = transfer
        .qos_flow_setup_response_list
        .0
        .iter()
        .filter(|f| f.data_forwarding_accepted.is_some())
        .map(|f| f.qos_flow_identifier.0)
        .collect();
    let forwarding = transfer
        .dl_forwarding_up_tnl_information
        .and_then(tunnel)
        .filter(|_| !flows.is_empty())
        .map(|t| (t, flows));
    Some(Admitted {
        tunnel: tunnel(transfer.dl_ngu_up_tnl_information)?,
        forwarding,
    })
}

/// Path Switch Request Acknowledge Transfer (TS 38.413 §9.3.4.9): the
/// UPF's N3 tunnel, unchanged.
pub fn path_switch_acknowledge_transfer(upf: Tunnel) -> Vec<u8> {
    let transfer = PathSwitchRequestAcknowledgeTransfer {
        ul_ngu_up_tnl_information: Some(gtp_tunnel(upf)),
        security_indication: None,
        ie_extensions: None,
    };
    encode_value(&transfer).expect("the transfer encodes")
}

/// Handover Command Transfer (TS 38.413 §9.3.4.10): where the source
/// forwards downlink data, and for which QoS flows; or no data forwarding.
pub fn handover_command_transfer(forwarding: Option<(Tunnel, &[u8])>) -> Vec<u8> {
    let (tunnel, flows) = match forwarding {
        Some((tunnel, flows)) => (
            Some(gtp_tunnel(tunnel)),
            Some(QosFlowToBeForwardedList(
                flows
                    .iter()
                    .map(|q| QosFlowToBeForwardedItem {
                        qos_flow_identifier: QosFlowIdentifier(*q),
                        ie_extensions: None,
                    })
                    .collect(),
            )),
        ),
        None => (None, None),
    };
    let transfer = HandoverCommandTransfer {
        dl_forwarding_up_tnl_information: tunnel,
        qos_flow_to_be_forwarded_list: flows,
        data_forwarding_response_drb_list: None,
        ie_extensions: None,
    };
    encode_value(&transfer).expect("the transfer encodes")
}

fn tunnel(information: UPTransportLayerInformation) -> Option<Tunnel> {
    let UPTransportLayerInformation::GTPTunnel(tunnel) = information else {
        return None;
    };
    let bits = tunnel.transport_layer_address.0.len();
    let address = tunnel.transport_layer_address.0.into_vec();
    let v4 = |o: &[u8]| <[u8; 4]>::try_from(o).ok().map(std::net::Ipv4Addr::from);
    let v6 = |o: &[u8]| <[u8; 16]>::try_from(o).ok().map(std::net::Ipv6Addr::from);
    let (ipv4, ipv6) = match bits {
        32 => (v4(address.get(..4)?), None),
        128 => (None, v6(address.get(..16)?)),
        160 => (v4(address.get(..4)?), v6(address.get(4..20)?)),
        _ => return None,
    };
    let teid: [u8; 4] = tunnel.gtp_teid.0.as_slice().try_into().ok()?;
    Some(Tunnel {
        teid: u32::from_be_bytes(teid),
        ipv4,
        ipv6,
    })
}

/// PDU Session Resource Release Command Transfer (TS 38.413 §9.3.4.12).
pub fn release_command_transfer() -> Vec<u8> {
    let transfer = PDUSessionResourceReleaseCommandTransfer {
        cause: Cause::Nas(CauseNas(CauseNas::NORMAL_RELEASE)),
        ie_extensions: None,
    };
    encode_value(&transfer).expect("the transfer encodes")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    /// Transport Layer Addresses of 32, 128 and 160 bits (TS 38.414 §5.1).
    #[test]
    fn dual_stack_tunnels() {
        let v4 = Ipv4Addr::new(10, 0, 0, 9);
        let v6: Ipv6Addr = "2001:db8::9".parse().unwrap();
        for t in [
            Tunnel::v4(v4, 7),
            Tunnel::v6(v6, 8),
            Tunnel {
                teid: 9,
                ipv4: Some(v4),
                ipv6: Some(v6),
            },
        ] {
            let information = gtp_tunnel(t);
            let UPTransportLayerInformation::GTPTunnel(g) = &information else {
                panic!()
            };
            let bits = 32 * usize::from(t.ipv4.is_some()) + 128 * usize::from(t.ipv6.is_some());
            assert_eq!(g.transport_layer_address.0.len(), bits);
            assert_eq!(tunnel(information), Some(t));
        }
    }

    /// Redundant transmission (ADR 0013): the UPF's second tunnel and the
    /// flows' Redundant QoS Flow Indicator go to the gNB; its second
    /// tunnel comes back.
    #[test]
    fn redundant_transfers() {
        use PDUSessionResourceSetupRequestTransferProtocolIEs_EntryValue as V;
        let octets = setup_request_transfer(
            Tunnel::v4(Ipv4Addr::new(10, 0, 0, 2), 0x1234),
            Some(Tunnel::v4(Ipv4Addr::new(10, 0, 0, 2), 0x5678)),
            (1_000_000, 2_000_000),
            82,
            8,
            &[],
            1,
        );
        let transfer: PDUSessionResourceSetupRequestTransfer = decode_value(&octets).unwrap();
        let Some(UPTransportLayerInformation::GTPTunnel(second)) =
            find_ie!(transfer.protocol_i_es, V::Id_RedundantUL_NGU_UP_TNLInformation)
        else {
            panic!("no redundant UL tunnel")
        };
        assert_eq!(second.gtp_teid.0, 0x5678u32.to_be_bytes());
        let Some(QosFlowSetupRequestList(flows)) = find_ie!(transfer.protocol_i_es, V::Id_QosFlowSetupRequestList)
        else {
            panic!()
        };
        let indicator = &flows[0].ie_extensions.as_ref().expect("an indicator").0[0];
        assert_eq!(
            indicator.extension_value,
            QosFlowSetupRequestItemIE_Extensions_EntryExtensionValue::Id_RedundantQosFlowIndicator(
                RedundantQosFlowIndicator(RedundantQosFlowIndicator::TRUE)
            )
        );

        let per_tnl = |t| QosFlowPerTNLInformation {
            up_transport_layer_information: gtp_tunnel(t),
            associated_qos_flow_list: AssociatedQosFlowList(vec![AssociatedQosFlowItem {
                qos_flow_identifier: QosFlowIdentifier(1),
                qos_flow_mapping_indication: None,
                ie_extensions: None,
            }]),
            ie_extensions: None,
        };
        let second = Tunnel::v4(Ipv4Addr::new(10, 0, 0, 10), 8);
        let response = PDUSessionResourceSetupResponseTransfer {
            dl_qos_flow_per_tnl_information: per_tnl(Tunnel::v4(Ipv4Addr::new(10, 0, 0, 9), 7)),
            additional_dl_qos_flow_per_tnl_information: None,
            security_result: None,
            qos_flow_failed_to_setup_list: None,
            ie_extensions: Some(PDUSessionResourceSetupResponseTransferIE_Extensions(vec![
                PDUSessionResourceSetupResponseTransferIE_Extensions_Entry {
                    id: ProtocolExtensionID(ID_REDUNDANT_DL_QOS_FLOW_PER_TNL_INFORMATION),
                    criticality: Criticality(Criticality::IGNORE),
                    extension_value:
                        PDUSessionResourceSetupResponseTransferIE_Extensions_EntryExtensionValue::Id_RedundantDLQosFlowPerTNLInformation(
                            per_tnl(second),
                        ),
                },
            ])),
        };
        let octets = encode_value(&response).unwrap();
        assert_eq!(setup_response_redundant_tunnel(&octets), Some(second));
    }

    #[test]
    fn transfers_round_trip() {
        let octets = setup_request_transfer(
            Tunnel::v4(Ipv4Addr::new(10, 0, 0, 2), 0x1234),
            None,
            (1_000_000, 2_000_000),
            9,
            8,
            &[],
            1,
        );
        let transfer: PDUSessionResourceSetupRequestTransfer = decode_value(&octets).unwrap();
        use PDUSessionResourceSetupRequestTransferProtocolIEs_EntryValue as V;
        let Some(UPTransportLayerInformation::GTPTunnel(tunnel)) =
            find_ie!(transfer.protocol_i_es, V::Id_UL_NGU_UP_TNLInformation)
        else {
            panic!()
        };
        assert_eq!(tunnel.gtp_teid.0, 0x1234u32.to_be_bytes());

        let response = PDUSessionResourceSetupResponseTransfer {
            dl_qos_flow_per_tnl_information: QosFlowPerTNLInformation {
                up_transport_layer_information: gtp_tunnel(Tunnel::v4(Ipv4Addr::new(10, 0, 0, 9), 7)),
                associated_qos_flow_list: AssociatedQosFlowList(vec![AssociatedQosFlowItem {
                    qos_flow_identifier: QosFlowIdentifier(1),
                    qos_flow_mapping_indication: None,
                    ie_extensions: None,
                }]),
                ie_extensions: None,
            },
            additional_dl_qos_flow_per_tnl_information: None,
            security_result: None,
            qos_flow_failed_to_setup_list: None,
            ie_extensions: None,
        };
        let octets = encode_value(&response).unwrap();
        assert_eq!(
            setup_response_tunnel(&octets),
            Some(Tunnel::v4(Ipv4Addr::new(10, 0, 0, 9), 7))
        );
        assert!(!release_command_transfer().is_empty());

        let octets = modify_request_transfer(10_000_000, 20_000_000, 8, 7, &[], &[2]);
        let transfer: PDUSessionResourceModifyRequestTransfer = decode_value(&octets).unwrap();
        use PDUSessionResourceModifyRequestTransferProtocolIEs_EntryValue as M;
        let ambr = find_ie!(transfer.protocol_i_es, M::Id_PDUSessionAggregateMaximumBitRate).unwrap();
        assert_eq!(ambr.pdu_session_aggregate_maximum_bit_rate_dl, BitRate(20_000_000));
    }
}
