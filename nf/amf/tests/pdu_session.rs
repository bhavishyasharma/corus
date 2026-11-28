//! A PDU session end to end, in process: registration as in
//! `registration.rs`, then the UE's PDU SESSION ESTABLISHMENT REQUEST through
//! the AMF to the SMF, the SMF's PFCP session on a simulated UPF, the accept
//! and the N2 setup request to the gNB, the gNB's tunnel back to the SMF and
//! the UPF, and release when the UE deregisters.

mod common;

use std::net::Ipv4Addr;
use std::time::Duration;

use bitvec::prelude::*;
use common::*;
use corus_nas::gmm::{GmmBody, GmmMessage, iei};
use corus_nas::gsm::{self, GsmBody, GsmMessage};
use corus_nas::security::header_type;
use corus_nas::types::{MobileIdentity, Ngksi, SNssai};
use corus_ngap::*;
use corus_pfcp::ies::{OuterHeaderCreation, read_apply_action};
use corus_pfcp::types::{ie as t, message as m};

const GNB_N3: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 9);
const GNB_TEID: u32 = 0x77;

/// UL NAS TRANSPORT with a PDU SESSION ESTABLISHMENT REQUEST for "internet".
fn establishment_request(psi: u8) -> GmmMessage {
    let mut sm = GsmMessage::new(
        psi,
        1,
        GsmBody::EstablishmentRequest {
            integrity_protection_max_data_rate: [0xff, 0xff],
        },
    );
    sm.ies.set(gsm::iei::PDU_SESSION_TYPE, vec![1]).unwrap();
    let mut ul = GmmMessage::new(GmmBody::UlNasTransport {
        payload_container_type: 1,
        payload_container: sm.encode().unwrap(),
    });
    ul.ies.set(iei::PDU_SESSION_ID, vec![psi]).unwrap();
    ul.ies.set(iei::REQUEST_TYPE, vec![1]).unwrap();
    ul.ies.set(iei::S_NSSAI, SNssai::new(1, None).encode()).unwrap();
    ul.ies.set(iei::DNN, b"\x08internet".to_vec()).unwrap();
    ul
}

/// PDU SESSION RESOURCE SETUP RESPONSE with the gNB's tunnel.
fn setup_response(amf_ue_ngap_id: u64, psi: u8) -> NGAP_PDU {
    let transfer = PDUSessionResourceSetupResponseTransfer {
        dl_qos_flow_per_tnl_information: QosFlowPerTNLInformation {
            up_transport_layer_information: UPTransportLayerInformation::GTPTunnel(GTPTunnel {
                transport_layer_address: TransportLayerAddress(BitVec::from_slice(&GNB_N3.octets())),
                gtp_teid: GTP_TEID(GNB_TEID.to_be_bytes().to_vec()),
                ie_extensions: None,
            }),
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
    use PDUSessionResourceSetupResponseProtocolIEs_EntryValue as V;
    let item = PDUSessionResourceSetupItemSURes {
        pdu_session_id: PDUSessionID(psi),
        pdu_session_resource_setup_response_transfer:
            PDUSessionResourceSetupItemSUResPDUSessionResourceSetupResponseTransfer(encode_value(&transfer).unwrap()),
        ie_extensions: None,
    };
    let ies = ies!(PDUSessionResourceSetupResponseProtocolIEs, PDUSessionResourceSetupResponseProtocolIEs_Entry, V;
        (ID_AMF_UE_NGAP_ID, IGNORE, Id_AMF_UE_NGAP_ID(AMF_UE_NGAP_ID(amf_ue_ngap_id))),
        (ID_RAN_UE_NGAP_ID, IGNORE, Id_RAN_UE_NGAP_ID(RAN_UE_NGAP_ID(RAN_ID))),
        (ID_PDU_SESSION_RESOURCE_SETUP_LIST_SU_RES, IGNORE, Id_PDUSessionResourceSetupListSURes(PDUSessionResourceSetupListSURes(vec![item]))),
    );
    NGAP_PDU::SuccessfulOutcome(SuccessfulOutcome {
        procedure_code: ProcedureCode(ID_PDU_SESSION_RESOURCE_SETUP),
        criticality: Criticality(Criticality::REJECT),
        value: SuccessfulOutcomeValue::Id_PDUSessionResourceSetup(PDUSessionResourceSetupResponse {
            protocol_i_es: ies,
        }),
    })
}

async fn until(what: &str, mut done: impl FnMut() -> bool) {
    for _ in 0..200 {
        if done() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("timed out waiting for {what}");
}

#[tokio::test]
async fn establish_and_release_on_deregistration() {
    let core = Core::start_with_smf().await;
    let upf = core.upf.as_ref().unwrap();
    let smf = core.smf.as_ref().unwrap();
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, accept) = register(&mut gnb, &mut ue).await;

    let request = ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &establishment_request(1));
    gnb.uplink_nas(amf_id, RAN_ID, request).await;

    // The gNB gets PDU SESSION RESOURCE SETUP REQUEST.
    let NGAP_PDU::InitiatingMessage(InitiatingMessage {
        value: InitiatingMessageValue::Id_PDUSessionResourceSetup(setup),
        ..
    }) = gnb.recv().await
    else {
        panic!("expected a PDU session resource setup request")
    };
    use PDUSessionResourceSetupRequestProtocolIEs_EntryValue as S;
    let items = find_ie!(setup.protocol_i_es, S::Id_PDUSessionResourceSetupListSUReq).unwrap();
    let item = &items.0[0];
    assert_eq!(item.pdu_session_id.0, 1);
    assert_eq!(item.s_nssai.sst.0, vec![1]);

    // Its NAS-PDU: DL NAS TRANSPORT with the PDU SESSION ESTABLISHMENT ACCEPT.
    let dl = ue.read(&item.pdu_session_nas_pdu.as_ref().unwrap().0);
    let GmmBody::DlNasTransport { payload_container, .. } = &dl.body else {
        panic!("{dl:?}")
    };
    assert_eq!(dl.ies.get(iei::PDU_SESSION_ID), Some(&[1u8][..]));
    let accept_sm = GsmMessage::decode(payload_container).unwrap();
    assert!(
        matches!(
            accept_sm.body,
            GsmBody::EstablishmentAccept {
                pdu_session_type: 1,
                ssc_mode: 1,
                ..
            }
        ),
        "{accept_sm:?}"
    );
    assert_eq!(accept_sm.ies.get(gsm::iei::PDU_ADDRESS), Some(&[1, 10, 45, 0, 2][..]));

    // Its transfer: the UPF's tunnel, as the simulated UPF chose it.
    let transfer: PDUSessionResourceSetupRequestTransfer =
        decode_value(&item.pdu_session_resource_setup_request_transfer.0).unwrap();
    use PDUSessionResourceSetupRequestTransferProtocolIEs_EntryValue as T;
    let Some(UPTransportLayerInformation::GTPTunnel(tunnel)) =
        find_ie!(transfer.protocol_i_es, T::Id_UL_NGU_UP_TNLInformation)
    else {
        panic!()
    };
    assert_eq!(tunnel.transport_layer_address.0.clone().into_vec(), UPF_N3.octets());
    let established = upf.received(m::SESSION_ESTABLISHMENT_REQUEST);
    assert_eq!(established.len(), 1);
    assert_eq!(smf.session_count(), 1);

    // The gNB's tunnel reaches the UPF.
    gnb.send(setup_response(amf_id, 1)).await;
    until("the PFCP session modification", || {
        !upf.received(m::SESSION_MODIFICATION_REQUEST).is_empty()
    })
    .await;
    let modification = &upf.received(m::SESSION_MODIFICATION_REQUEST)[0];
    let far = modification.ie(t::UPDATE_FAR).unwrap();
    assert_eq!(
        read_apply_action(far.child(t::APPLY_ACTION).unwrap()).unwrap(),
        0x02,
        "FORW"
    );
    let ohc = far
        .child(t::UPDATE_FORWARDING_PARAMETERS)
        .and_then(|p| p.child(t::OUTER_HEADER_CREATION))
        .unwrap();
    assert_eq!(
        OuterHeaderCreation::from_ie(ohc).unwrap(),
        OuterHeaderCreation {
            teid: GNB_TEID,
            ipv4: GNB_N3
        }
    );

    // Deregistration releases the session at the SMF, which deletes it on the UPF.
    let guti = MobileIdentity::decode(accept.ies.get(iei::GUTI).unwrap()).unwrap();
    let dereg = GmmMessage::new(GmmBody::DeregistrationRequestUeOriginating {
        deregistration_type: 0x01,
        ngksi: Ngksi { mapped: false, ksi: 0 },
        mobile_identity: guti,
    });
    let nas = ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &dereg);
    gnb.uplink_nas(amf_id, RAN_ID, nas).await;
    let dl = gnb.downlink().await;
    assert!(matches!(
        ue.read(&dl.nas).body,
        GmmBody::DeregistrationAcceptUeOriginating
    ));
    until("the PFCP session deletion", || {
        !upf.received(m::SESSION_DELETION_REQUEST).is_empty()
    })
    .await;
    assert_eq!(smf.session_count(), 0);
}

#[tokio::test]
async fn unknown_dnn_is_rejected() {
    let core = Core::start_with_smf().await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;
    let mut request = establishment_request(2);
    request.ies.set(iei::DNN, b"\x03ims".to_vec()).unwrap();
    let nas = ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &request);
    gnb.uplink_nas(amf_id, RAN_ID, nas).await;
    // The SMF's reject reaches the UE: cause #27, missing or unknown DNN.
    let dl = gnb.downlink().await;
    let back = ue.read(&dl.nas);
    let GmmBody::DlNasTransport { payload_container, .. } = &back.body else {
        panic!("{back:?}")
    };
    let reject = GsmMessage::decode(payload_container).unwrap();
    assert_eq!(reject.body, GsmBody::EstablishmentReject { cause: 27 });
    assert_eq!(reject.pdu_session_id, 2);
    assert_eq!(core.smf.as_ref().unwrap().session_count(), 0);
    assert!(
        core.upf
            .as_ref()
            .unwrap()
            .received(m::SESSION_ESTABLISHMENT_REQUEST)
            .is_empty()
    );
}

/// The Session-AMBR, 5QI and ARP come from the UE's subscription, through
/// the UDM, into the accept and the N2 transfer.
#[tokio::test]
async fn session_follows_the_subscription() {
    let core = Core::start_with_profile(corus_udr::provision::Profile {
        session_ambr: "200 Mbps".into(),
        five_qi: 8,
        arp_priority: 5,
        ..default_profile()
    })
    .await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;
    let nas = ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &establishment_request(1));
    gnb.uplink_nas(amf_id, RAN_ID, nas).await;

    let NGAP_PDU::InitiatingMessage(InitiatingMessage {
        value: InitiatingMessageValue::Id_PDUSessionResourceSetup(setup),
        ..
    }) = gnb.recv().await
    else {
        panic!("expected a PDU session resource setup request")
    };
    use PDUSessionResourceSetupRequestProtocolIEs_EntryValue as S;
    let items = find_ie!(setup.protocol_i_es, S::Id_PDUSessionResourceSetupListSUReq).unwrap();
    let item = &items.0[0];

    let dl = ue.read(&item.pdu_session_nas_pdu.as_ref().unwrap().0);
    let GmmBody::DlNasTransport { payload_container, .. } = &dl.body else {
        panic!("{dl:?}")
    };
    let accept = GsmMessage::decode(payload_container).unwrap();
    let GsmBody::EstablishmentAccept { session_ambr, .. } = &accept.body else {
        panic!("{accept:?}")
    };
    // 200 000 kbps does not fit 16 bits: unit 1 Mbps (6), value 200.
    assert_eq!(session_ambr, &[6, 0, 200, 6, 0, 200]);
    // The authorized QoS flow description ends with its 5QI.
    let flows = accept.ies.get(gsm::iei::AUTHORIZED_QOS_FLOW_DESCRIPTIONS).unwrap();
    assert_eq!(flows.last(), Some(&8));

    let transfer: PDUSessionResourceSetupRequestTransfer =
        decode_value(&item.pdu_session_resource_setup_request_transfer.0).unwrap();
    use PDUSessionResourceSetupRequestTransferProtocolIEs_EntryValue as T;
    let ambr = find_ie!(transfer.protocol_i_es, T::Id_PDUSessionAggregateMaximumBitRate).unwrap();
    assert_eq!(ambr.pdu_session_aggregate_maximum_bit_rate_dl.0, 200_000_000);
    assert_eq!(ambr.pdu_session_aggregate_maximum_bit_rate_ul.0, 200_000_000);
    let flows = find_ie!(transfer.protocol_i_es, T::Id_QosFlowSetupRequestList).unwrap();
    let qos = &flows.0[0].qos_flow_level_qos_parameters;
    let QosCharacteristics::NonDynamic5QI(d) = &qos.qos_characteristics else {
        panic!("{qos:?}")
    };
    assert_eq!(d.five_qi.0, 8);
    assert_eq!(qos.allocation_and_retention_priority.priority_level_arp.0, 5);
}

/// A DNN the SMF serves but the UE is not subscribed to: cause #33.
#[tokio::test]
async fn unsubscribed_dnn_is_rejected() {
    let core = Core::start_with_profile(corus_udr::provision::Profile {
        dnns: vec!["ims".into()],
        ..default_profile()
    })
    .await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;
    let nas = ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &establishment_request(3));
    gnb.uplink_nas(amf_id, RAN_ID, nas).await;
    let dl = gnb.downlink().await;
    let back = ue.read(&dl.nas);
    let GmmBody::DlNasTransport { payload_container, .. } = &back.body else {
        panic!("{back:?}")
    };
    let reject = GsmMessage::decode(payload_container).unwrap();
    assert_eq!(reject.body, GsmBody::EstablishmentReject { cause: 33 });
    assert_eq!(core.smf.as_ref().unwrap().session_count(), 0);
    assert!(
        core.upf
            .as_ref()
            .unwrap()
            .received(m::SESSION_ESTABLISHMENT_REQUEST)
            .is_empty()
    );
}
