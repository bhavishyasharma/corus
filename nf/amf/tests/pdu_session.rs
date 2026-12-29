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
use corus_crypto::nas::Direction;
use corus_nas::gmm::{GmmBody, GmmMessage, iei};
use corus_nas::gsm::{self, GsmBody, GsmMessage};
use corus_nas::security::header_type;
use corus_nas::types::{MobileIdentity, Ngksi, SNssai, STmsi};
use corus_ngap::*;
use corus_pfcp::ies::{FTeid, OuterHeaderCreation, apply_action, far_id, pdr_id, read_apply_action};
use corus_pfcp::types::{ie as t, message as m};

const GNB_N3: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 9);
const GNB_TEID: u32 = 0x77;

/// UL NAS TRANSPORT with a PDU SESSION ESTABLISHMENT REQUEST for "internet".
fn establishment_request(psi: u8) -> GmmMessage {
    establishment_request_of(psi, 1)
}

/// [`establishment_request`] in `slice`.
fn establishment_request_in(psi: u8, slice: SNssai) -> GmmMessage {
    establishment_request_with(psi, 1, slice)
}

/// [`establishment_request`] for a PDU session type (TS 24.501 §9.11.4.11).
fn establishment_request_of(psi: u8, pdu_session_type: u8) -> GmmMessage {
    establishment_request_with(psi, pdu_session_type, SNssai::new(1, None))
}

/// [`establishment_request`] for a PDU session type, in `slice`.
fn establishment_request_with(psi: u8, pdu_session_type: u8, slice: SNssai) -> GmmMessage {
    let mut sm = GsmMessage::new(
        psi,
        1,
        GsmBody::EstablishmentRequest {
            integrity_protection_max_data_rate: [0xff, 0xff],
        },
    );
    sm.ies.set(gsm::iei::PDU_SESSION_TYPE, vec![pdu_session_type]).unwrap();
    let mut ul = GmmMessage::new(GmmBody::UlNasTransport {
        payload_container_type: 1,
        payload_container: sm.encode().unwrap(),
    });
    ul.ies.set(iei::PDU_SESSION_ID, vec![psi]).unwrap();
    ul.ies.set(iei::REQUEST_TYPE, vec![1]).unwrap();
    ul.ies.set(iei::S_NSSAI, slice.encode()).unwrap();
    ul.ies.set(iei::DNN, b"\x08internet".to_vec()).unwrap();
    ul
}

/// The gNB's PDU Session Resource Setup Response Transfer: its tunnel.
fn setup_response_transfer(teid: u32) -> Vec<u8> {
    let transfer = PDUSessionResourceSetupResponseTransfer {
        dl_qos_flow_per_tnl_information: QosFlowPerTNLInformation {
            up_transport_layer_information: UPTransportLayerInformation::GTPTunnel(GTPTunnel {
                transport_layer_address: TransportLayerAddress(BitVec::from_slice(&GNB_N3.octets())),
                gtp_teid: GTP_TEID(teid.to_be_bytes().to_vec()),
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
    encode_value(&transfer).unwrap()
}

/// PDU SESSION RESOURCE SETUP RESPONSE with the gNB's tunnel.
fn setup_response(amf_ue_ngap_id: u64, psi: u8) -> NGAP_PDU {
    use PDUSessionResourceSetupResponseProtocolIEs_EntryValue as V;
    let item = PDUSessionResourceSetupItemSURes {
        pdu_session_id: PDUSessionID(psi),
        pdu_session_resource_setup_response_transfer:
            PDUSessionResourceSetupItemSUResPDUSessionResourceSetupResponseTransfer(setup_response_transfer(GNB_TEID)),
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
        OuterHeaderCreation::v4(GNB_TEID, GNB_N3)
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

/// A subscriber whose SUPI is a network specific identifier (TS 23.003
/// §28.7.2) registers with its SUCI, with 5G-AKA and EAP-AKA', and has a PDU
/// session; NAS security shows that both ends derived the keys from its NAI.
#[tokio::test]
async fn a_network_specific_identifier() {
    use corus_udr::provision::{self, Credentials};
    const SUPI: &str = "nai-robot-7@site-5.my-plant.example";
    for eap_aka_prime in [false, true] {
        let core = Core::start_with_smf().await;
        let credentials = Credentials {
            supi: SUPI.into(),
            k: K.into(),
            opc: OPC.into(),
            amf: "8000".into(),
            sqn: "000000000000".into(),
            eap_aka_prime,
            akma: false,
        };
        provision::add(&core.store, &credentials).await.unwrap();
        provision::set_profile(&core.store, SUPI, &default_profile())
            .await
            .unwrap();
        let mut gnb = core.connect().await;
        assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
        let mut ue = Ue::new(0);
        ue.nai = Some(("robot-7", "site-5.my-plant.example"));
        let (amf_id, _) = register(&mut gnb, &mut ue).await;
        let status = corus_udr::store::Key::new(SUPI, "authentication-status");
        let status = core.store.get(&status).await.unwrap();
        assert_eq!(status.unwrap()["success"], true);

        let request = ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &establishment_request(1));
        gnb.uplink_nas(amf_id, RAN_ID, request).await;
        let setup = gnb.recv().await;
        assert!(
            matches!(
                &setup,
                NGAP_PDU::InitiatingMessage(InitiatingMessage {
                    value: InitiatingMessageValue::Id_PDUSessionResourceSetup(_),
                    ..
                })
            ),
            "{setup:?}"
        );
        assert_eq!(core.smf.as_ref().unwrap().session_count(), 1);
    }
}

#[tokio::test]
async fn unknown_dnn_is_rejected() {
    // Subscribed, so the AMF looks for an SMF.
    let core = Core::start_with_profile(corus_udr::provision::Profile {
        dnns: vec!["internet".into(), "ims".into()],
        ..default_profile()
    })
    .await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;
    let mut request = establishment_request(2);
    request.ies.set(iei::DNN, b"\x03ims".to_vec()).unwrap();
    let nas = ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &request);
    gnb.uplink_nas(amf_id, RAN_ID, nas).await;
    // No SMF serves the DNN in the slice (TS 23.501 §6.3.2): the request
    // comes back with #91, DNN not supported in the slice (TS 24.501
    // §5.4.5.2.5).
    let dl = gnb.downlink().await;
    let back = ue.read(&dl.nas);
    let GmmBody::DlNasTransport { payload_container, .. } = &back.body else {
        panic!("{back:?}")
    };
    assert_eq!(back.ies.get(iei::CAUSE), Some(&[91][..]));
    let returned = GsmMessage::decode(payload_container).unwrap();
    assert!(matches!(returned.body, GsmBody::EstablishmentRequest { .. }));
    assert_eq!(returned.pdu_session_id, 2);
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

    // The UPF enforces the Session-AMBR: the QER's MBR, in kbit/s.
    let upf = core.upf.as_ref().unwrap();
    let establishment = upf.received(m::SESSION_ESTABLISHMENT_REQUEST);
    let qer = establishment[0].ie(t::CREATE_QER).unwrap();
    let mbr = corus_pfcp::ies::read_mbr(qer.child(t::MBR).unwrap()).unwrap();
    assert_eq!(mbr, (200_000, 200_000));
}

/// A DNN the SMF serves but the UE is not subscribed to: the AMF returns
/// the request with #91 without asking an SMF (TS 24.501 §5.4.5.2.5).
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
    assert_eq!(back.ies.get(iei::CAUSE), Some(&[91][..]));
    let returned = GsmMessage::decode(payload_container).unwrap();
    assert!(matches!(returned.body, GsmBody::EstablishmentRequest { .. }));
    assert_eq!(core.smf.as_ref().unwrap().session_count(), 0);
    assert!(
        core.upf
            .as_ref()
            .unwrap()
            .received(m::SESSION_ESTABLISHMENT_REQUEST)
            .is_empty()
    );
}

/// The apply action of the last PFCP session modification the UPF received.
fn last_far_action(upf: &FakeUpf) -> Option<u16> {
    let modifications = upf.received(m::SESSION_MODIFICATION_REQUEST);
    let far = modifications.last()?.ie(t::UPDATE_FAR)?;
    read_apply_action(far.child(t::APPLY_ACTION)?).ok()
}

/// SERVICE REQUEST (TS 24.501 §8.2.16) for data on `psi`, with the
/// non-cleartext IEs in a ciphered NAS message container (§4.4.6).
fn service_request(ue: &mut Ue, s_tmsi: STmsi, psi: u8) -> Vec<u8> {
    let body = GmmBody::ServiceRequest {
        ngksi: Ngksi { mapped: false, ksi: 0 },
        service_type: 1,
        s_tmsi: MobileIdentity::STmsi(s_tmsi),
    };
    let bitmap = |psi: u8| {
        let mut v = vec![0u8; 2];
        v[usize::from(psi / 8)] |= 1 << (psi % 8);
        v
    };
    let mut full = GmmMessage::new(body.clone());
    full.ies.set(iei::UPLINK_DATA_STATUS, bitmap(psi)).unwrap();
    full.ies.set(iei::PDU_SESSION_STATUS, bitmap(psi)).unwrap();
    let mut container = full.encode().unwrap();
    let keys = ue.keys.as_ref().unwrap();
    keys.ciphering
        .apply(&keys.k_nas_enc, ue.ul_count, 1, Direction::Uplink, &mut container)
        .unwrap();
    let mut outer = GmmMessage::new(body);
    outer.ies.set(iei::NAS_MESSAGE_CONTAINER, container).unwrap();
    ue.protect(header_type::INTEGRITY_PROTECTED, &outer)
}

/// AN release takes the UE to CM-IDLE with its session kept and downlink
/// buffered; a SERVICE REQUEST brings the user plane back on a new tunnel.
#[tokio::test]
async fn idle_and_service_request() {
    let core = Core::start_with_smf().await;
    let upf = core.upf.as_ref().unwrap();
    let smf = core.smf.as_ref().unwrap();
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, accept) = register(&mut gnb, &mut ue).await;
    let MobileIdentity::Guti(guti) = MobileIdentity::decode(accept.ies.get(iei::GUTI).unwrap()).unwrap() else {
        panic!()
    };
    let request = ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &establishment_request(1));
    gnb.uplink_nas(amf_id, RAN_ID, request).await;
    let NGAP_PDU::InitiatingMessage(InitiatingMessage {
        value: InitiatingMessageValue::Id_PDUSessionResourceSetup(setup),
        ..
    }) = gnb.recv().await
    else {
        panic!("expected a PDU session resource setup request")
    };
    use PDUSessionResourceSetupRequestProtocolIEs_EntryValue as S;
    let items = find_ie!(setup.protocol_i_es, S::Id_PDUSessionResourceSetupListSUReq).unwrap();
    ue.read(&items.0[0].pdu_session_nas_pdu.as_ref().unwrap().0);
    gnb.send(setup_response(amf_id, 1)).await;
    until("the downlink to the gNB", || {
        last_far_action(upf) == Some(apply_action::FORW)
    })
    .await;

    // The gNB releases the UE for inactivity.
    gnb.ue_context_release_request(amf_id, RAN_ID).await;
    gnb.expect_release().await;
    gnb.ue_context_release_complete(amf_id, RAN_ID).await;
    until("buffered downlink", || {
        last_far_action(upf) == Some(apply_action::BUFF | apply_action::NOCP)
    })
    .await;
    assert_eq!(smf.session_count(), 1, "the session outlives the connection");

    // The UE has uplink data: SERVICE REQUEST on a new connection.
    let s_tmsi = STmsi {
        amf_set_id: guti.amf_set_id,
        amf_pointer: guti.amf_pointer,
        tmsi: guti.tmsi,
    };
    let count = ue.ul_count;
    let nas = service_request(&mut ue, s_tmsi, 1);
    gnb.initial_ue_message(RAN_ID + 1, nas).await;

    let NGAP_PDU::InitiatingMessage(InitiatingMessage {
        value: InitiatingMessageValue::Id_InitialContextSetup(ics),
        ..
    }) = gnb.recv().await
    else {
        panic!("expected an initial context setup request")
    };
    use InitialContextSetupRequestProtocolIEs_EntryValue as C;
    let new_id = find_ie!(ics.protocol_i_es, C::Id_AMF_UE_NGAP_ID).unwrap().0;
    assert_ne!(new_id, amf_id);
    // K_gNB from the Service Request's uplink COUNT (TS 33.501 §6.9.2).
    let kgnb = find_ie!(ics.protocol_i_es, C::Id_SecurityKey)
        .unwrap()
        .0
        .clone()
        .into_vec();
    let expected = corus_crypto::kdf::kgnb(&ue.kamf.unwrap(), count);
    assert_eq!(kgnb, expected.to_vec());
    let accept = ue.read(&find_ie!(ics.protocol_i_es, C::Id_NAS_PDU).unwrap().0);
    assert_eq!(accept.body, GmmBody::ServiceAccept);
    assert_eq!(accept.ies.get(iei::PDU_SESSION_STATUS), Some(&[0b10, 0][..]));
    let sessions = find_ie!(ics.protocol_i_es, C::Id_PDUSessionResourceSetupListCxtReq).unwrap();
    assert_eq!(sessions.0.len(), 1);
    assert_eq!(sessions.0[0].pdu_session_id.0, 1);
    let transfer: PDUSessionResourceSetupRequestTransfer =
        decode_value(&sessions.0[0].pdu_session_resource_setup_request_transfer.0).unwrap();
    use PDUSessionResourceSetupRequestTransferProtocolIEs_EntryValue as T;
    let Some(UPTransportLayerInformation::GTPTunnel(tunnel)) =
        find_ie!(transfer.protocol_i_es, T::Id_UL_NGU_UP_TNLInformation)
    else {
        panic!()
    };
    assert_eq!(tunnel.transport_layer_address.0.clone().into_vec(), UPF_N3.octets());

    // The gNB's new tunnel reaches the UPF.
    use InitialContextSetupResponseProtocolIEs_EntryValue as V;
    let item = PDUSessionResourceSetupItemCxtRes {
        pdu_session_id: PDUSessionID(1),
        pdu_session_resource_setup_response_transfer:
            PDUSessionResourceSetupItemCxtResPDUSessionResourceSetupResponseTransfer(setup_response_transfer(0x88)),
        ie_extensions: None,
    };
    let ies = ies!(InitialContextSetupResponseProtocolIEs, InitialContextSetupResponseProtocolIEs_Entry, V;
        (ID_AMF_UE_NGAP_ID, IGNORE, Id_AMF_UE_NGAP_ID(AMF_UE_NGAP_ID(new_id))),
        (ID_RAN_UE_NGAP_ID, IGNORE, Id_RAN_UE_NGAP_ID(RAN_UE_NGAP_ID(RAN_ID + 1))),
        (ID_PDU_SESSION_RESOURCE_SETUP_LIST_CXT_RES, IGNORE, Id_PDUSessionResourceSetupListCxtRes(PDUSessionResourceSetupListCxtRes(vec![item]))),
    );
    gnb.send(NGAP_PDU::SuccessfulOutcome(SuccessfulOutcome {
        procedure_code: ProcedureCode(ID_INITIAL_CONTEXT_SETUP),
        criticality: Criticality(Criticality::REJECT),
        value: SuccessfulOutcomeValue::Id_InitialContextSetup(InitialContextSetupResponse { protocol_i_es: ies }),
    }))
    .await;
    until("downlink on the new tunnel", || {
        let modifications = upf.received(m::SESSION_MODIFICATION_REQUEST);
        let Some(far) = modifications.last().and_then(|m| m.ie(t::UPDATE_FAR)) else {
            return false;
        };
        far.child(t::UPDATE_FORWARDING_PARAMETERS)
            .and_then(|f| f.child(t::OUTER_HEADER_CREATION))
            .and_then(|o| OuterHeaderCreation::from_ie(o).ok())
            .is_some_and(|o| o.teid == 0x88)
    })
    .await;

    // Connected again: NAS flows on the new connection.
    let dereg = GmmMessage::new(GmmBody::DeregistrationRequestUeOriginating {
        deregistration_type: 0x09,
        ngksi: Ngksi { mapped: false, ksi: 0 },
        mobile_identity: MobileIdentity::Guti(guti),
    });
    let nas = ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &dereg);
    gnb.uplink_nas(new_id, RAN_ID + 1, nas).await;
    gnb.expect_release().await;
    until("the session released", || smf.session_count() == 0).await;
}

/// A SERVICE REQUEST with a 5G-TMSI the AMF does not know: #9, so the UE
/// registers again.
#[tokio::test]
async fn service_request_from_an_unknown_ue() {
    let core = Core::start_with_smf().await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let request = GmmMessage::new(GmmBody::ServiceRequest {
        ngksi: Ngksi { mapped: false, ksi: 0 },
        service_type: 1,
        s_tmsi: MobileIdentity::STmsi(STmsi {
            amf_set_id: 1,
            amf_pointer: 0,
            tmsi: 0x1234_5678,
        }),
    });
    gnb.initial_ue_message(RAN_ID, request.encode().unwrap()).await;
    let dl = gnb.downlink().await;
    let reject = GmmMessage::decode(&dl.nas).unwrap();
    assert_eq!(reject.body, GmmBody::ServiceReject { cause: 9 });
    gnb.expect_release().await;
}

/// Register, set up PDU session 1 with the gNB, and release the UE to
/// CM-IDLE. Returns its 5G-GUTI.
async fn idle_with_session(gnb: &mut Gnb, ue: &mut Ue, upf: &FakeUpf) -> corus_nas::types::Guti {
    let (amf_id, accept) = register(gnb, ue).await;
    let MobileIdentity::Guti(guti) = MobileIdentity::decode(accept.ies.get(iei::GUTI).unwrap()).unwrap() else {
        panic!()
    };
    let request = ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &establishment_request(1));
    gnb.uplink_nas(amf_id, RAN_ID, request).await;
    let NGAP_PDU::InitiatingMessage(InitiatingMessage {
        value: InitiatingMessageValue::Id_PDUSessionResourceSetup(setup),
        ..
    }) = gnb.recv().await
    else {
        panic!("expected a PDU session resource setup request")
    };
    use PDUSessionResourceSetupRequestProtocolIEs_EntryValue as S;
    let items = find_ie!(setup.protocol_i_es, S::Id_PDUSessionResourceSetupListSUReq).unwrap();
    ue.read(&items.0[0].pdu_session_nas_pdu.as_ref().unwrap().0);
    gnb.send(setup_response(amf_id, 1)).await;
    until("the downlink to the gNB", || {
        last_far_action(upf) == Some(apply_action::FORW)
    })
    .await;
    gnb.ue_context_release_request(amf_id, RAN_ID).await;
    gnb.expect_release().await;
    gnb.ue_context_release_complete(amf_id, RAN_ID).await;
    until("buffered downlink", || {
        last_far_action(upf) == Some(apply_action::BUFF | apply_action::NOCP)
    })
    .await;
    guti
}

/// The gNB lost the session's tunnel (a GTP-U Error Indication the UPF
/// reports): the SMF deactivates the user plane, so the UPF buffers and
/// notifies. A report for another tunnel changes nothing.
#[tokio::test]
async fn error_indication_deactivates_the_user_plane() {
    let core = Core::start_with_smf().await;
    let upf = core.upf.as_ref().unwrap();
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;
    let request = ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &establishment_request(1));
    gnb.uplink_nas(amf_id, RAN_ID, request).await;
    let _setup = gnb.recv().await;
    gnb.send(setup_response(amf_id, 1)).await;
    until("the downlink to the gNB", || {
        last_far_action(upf) == Some(apply_action::FORW)
    })
    .await;

    upf.report_error_indication(GNB_N3, GNB_TEID + 1).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        last_far_action(upf),
        Some(apply_action::FORW),
        "not the session's tunnel"
    );

    upf.report_error_indication(GNB_N3, GNB_TEID).await;
    until("buffered downlink", || {
        last_far_action(upf) == Some(apply_action::BUFF | apply_action::NOCP)
    })
    .await;
}

/// Downlink data for a UE in CM-IDLE: the UPF reports it, the SMF asks the
/// AMF to reach the UE, the AMF pages it, and the UE's Service Request
/// (mobile terminated services) sets the session's user plane up again.
#[tokio::test]
async fn paging_on_downlink_data() {
    let core = Core::start_with_smf().await;
    let upf = core.upf.as_ref().unwrap();
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let guti = idle_with_session(&mut gnb, &mut ue, upf).await;

    upf.report_downlink_data().await;
    let NGAP_PDU::InitiatingMessage(InitiatingMessage {
        value: InitiatingMessageValue::Id_Paging(paging),
        ..
    }) = gnb.recv().await
    else {
        panic!("expected paging")
    };
    use PagingProtocolIEs_EntryValue as P;
    let Some(UEPagingIdentity::FiveG_S_TMSI(s_tmsi)) = find_ie!(paging.protocol_i_es, P::Id_UEPagingIdentity) else {
        panic!()
    };
    assert_eq!(s_tmsi.five_g_tmsi.0, guti.tmsi.to_be_bytes().to_vec());
    let tais = find_ie!(paging.protocol_i_es, P::Id_TAIListForPaging).unwrap();
    assert!(!tais.0.is_empty());
    until("the SMF's answer to the report", || {
        !upf.received(m::SESSION_REPORT_RESPONSE).is_empty()
    })
    .await;

    // The UE answers the paging.
    let request = GmmMessage::new(GmmBody::ServiceRequest {
        ngksi: Ngksi { mapped: false, ksi: 0 },
        service_type: 2,
        s_tmsi: MobileIdentity::STmsi(STmsi {
            amf_set_id: guti.amf_set_id,
            amf_pointer: guti.amf_pointer,
            tmsi: guti.tmsi,
        }),
    });
    let nas = ue.protect(header_type::INTEGRITY_PROTECTED, &request);
    gnb.initial_ue_message(RAN_ID + 1, nas).await;
    let NGAP_PDU::InitiatingMessage(InitiatingMessage {
        value: InitiatingMessageValue::Id_InitialContextSetup(ics),
        ..
    }) = gnb.recv().await
    else {
        panic!("expected an initial context setup request")
    };
    use InitialContextSetupRequestProtocolIEs_EntryValue as C;
    let accept = ue.read(&find_ie!(ics.protocol_i_es, C::Id_NAS_PDU).unwrap().0);
    assert_eq!(accept.body, GmmBody::ServiceAccept);
    let sessions = find_ie!(ics.protocol_i_es, C::Id_PDUSessionResourceSetupListCxtReq).unwrap();
    assert_eq!(sessions.0[0].pdu_session_id.0, 1);
}

/// Downlink data for one of two sessions: the paged UE's Service Request
/// sets up that session's user plane, not the other's (TS 23.502
/// §4.2.3.3).
#[tokio::test]
async fn paging_sets_up_only_the_session_with_downlink_data() {
    let core = Core::start_with_smf().await;
    let upf = core.upf.as_ref().unwrap();
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, accept) = register(&mut gnb, &mut ue).await;
    let MobileIdentity::Guti(guti) = MobileIdentity::decode(accept.ies.get(iei::GUTI).unwrap()).unwrap() else {
        panic!()
    };
    for psi in [1, 2] {
        let request = ue.protect(
            header_type::INTEGRITY_PROTECTED_AND_CIPHERED,
            &establishment_request(psi),
        );
        gnb.uplink_nas(amf_id, RAN_ID, request).await;
        let NGAP_PDU::InitiatingMessage(InitiatingMessage {
            value: InitiatingMessageValue::Id_PDUSessionResourceSetup(setup),
            ..
        }) = gnb.recv().await
        else {
            panic!("expected a PDU session resource setup request")
        };
        use PDUSessionResourceSetupRequestProtocolIEs_EntryValue as S;
        let items = find_ie!(setup.protocol_i_es, S::Id_PDUSessionResourceSetupListSUReq).unwrap();
        ue.read(&items.0[0].pdu_session_nas_pdu.as_ref().unwrap().0);
        gnb.send(setup_response(amf_id, psi)).await;
        until("the downlink to the gNB", || {
            last_far_action(upf) == Some(apply_action::FORW)
        })
        .await;
    }
    gnb.ue_context_release_request(amf_id, RAN_ID).await;
    gnb.expect_release().await;
    gnb.ue_context_release_complete(amf_id, RAN_ID).await;
    until("buffered downlink", || {
        last_far_action(upf) == Some(apply_action::BUFF | apply_action::NOCP)
    })
    .await;

    // Downlink data for the last session, 2.
    upf.report_downlink_data().await;
    let NGAP_PDU::InitiatingMessage(InitiatingMessage {
        value: InitiatingMessageValue::Id_Paging(_),
        ..
    }) = gnb.recv().await
    else {
        panic!("expected paging")
    };
    let request = GmmMessage::new(GmmBody::ServiceRequest {
        ngksi: Ngksi { mapped: false, ksi: 0 },
        service_type: 2,
        s_tmsi: MobileIdentity::STmsi(STmsi {
            amf_set_id: guti.amf_set_id,
            amf_pointer: guti.amf_pointer,
            tmsi: guti.tmsi,
        }),
    });
    let nas = ue.protect(header_type::INTEGRITY_PROTECTED, &request);
    gnb.initial_ue_message(RAN_ID + 1, nas).await;
    let NGAP_PDU::InitiatingMessage(InitiatingMessage {
        value: InitiatingMessageValue::Id_InitialContextSetup(ics),
        ..
    }) = gnb.recv().await
    else {
        panic!("expected an initial context setup request")
    };
    use InitialContextSetupRequestProtocolIEs_EntryValue as C;
    let sessions = find_ie!(ics.protocol_i_es, C::Id_PDUSessionResourceSetupListCxtReq).unwrap();
    let psis: Vec<u8> = sessions.0.iter().map(|s| s.pdu_session_id.0).collect();
    assert_eq!(psis, vec![2]);
}

/// REGISTRATION REQUEST for an update (TS 24.501 §8.2.6) with the UE's
/// 5G-GUTI, integrity protected, the non-cleartext IEs in a ciphered NAS
/// message container (§4.4.6).
fn registration_update(
    ue: &mut Ue,
    guti: &corus_nas::types::Guti,
    kind: u8,
    follow_on_request: bool,
    session_status: &[u8],
    uplink_data: Option<&[u8]>,
) -> Vec<u8> {
    use corus_nas::gmm::RegistrationType;
    let body = GmmBody::RegistrationRequest {
        registration_type: RegistrationType {
            follow_on_request,
            kind,
        },
        ngksi: Ngksi { mapped: false, ksi: 0 },
        mobile_identity: MobileIdentity::Guti(guti.clone()),
    };
    let capability = ue_security_capability().encode();
    let mut full = GmmMessage::new(body.clone());
    full.ies.set(iei::UE_SECURITY_CAPABILITY, capability.clone()).unwrap();
    full.ies.set(iei::PDU_SESSION_STATUS, session_status.to_vec()).unwrap();
    if let Some(status) = uplink_data {
        full.ies.set(iei::UPLINK_DATA_STATUS, status.to_vec()).unwrap();
    }
    let mut container = full.encode().unwrap();
    let keys = ue.keys.as_ref().unwrap();
    keys.ciphering
        .apply(&keys.k_nas_enc, ue.ul_count, 1, Direction::Uplink, &mut container)
        .unwrap();
    let mut outer = GmmMessage::new(body);
    outer.ies.set(iei::UE_SECURITY_CAPABILITY, capability).unwrap();
    outer.ies.set(iei::NAS_MESSAGE_CONTAINER, container).unwrap();
    ue.protect(header_type::INTEGRITY_PROTECTED, &outer)
}

const PERIODIC: u8 = 3;
const MOBILITY: u8 = 2;
const SESSION_1: [u8; 2] = [0b10, 0];

/// A periodic registration update from CM-IDLE: the AMF keeps the UE's
/// context and session, accepts with a new 5G-GUTI (TS 33.501 §6.12.3),
/// waits for REGISTRATION COMPLETE, and releases the connection; a later
/// Service Request with the new 5G-GUTI finds the UE.
#[tokio::test]
async fn periodic_registration_update_keeps_the_context() {
    let core = Core::start_with_smf().await;
    let upf = core.upf.as_ref().unwrap();
    let smf = core.smf.as_ref().unwrap();
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let guti = idle_with_session(&mut gnb, &mut ue, upf).await;

    let nas = registration_update(&mut ue, &guti, PERIODIC, false, &SESSION_1, None);
    gnb.initial_ue_message(RAN_ID + 1, nas).await;
    let dl = gnb.downlink().await;
    assert!(
        dl.kgnb.is_none(),
        "nothing to set up: the accept goes in downlink NAS transport"
    );
    let accept = ue.read(&dl.nas);
    assert!(matches!(accept.body, GmmBody::RegistrationAccept { .. }), "{accept:?}");
    let MobileIdentity::Guti(guti) = MobileIdentity::decode(accept.ies.get(iei::GUTI).unwrap()).unwrap() else {
        panic!()
    };
    assert_eq!(accept.ies.get(iei::PDU_SESSION_STATUS), Some(&SESSION_1[..]));
    assert!(accept.ies.get(iei::T3512).is_some());
    assert!(accept.ies.get(iei::TAI_LIST).is_some());
    // Not released before the UE confirms its new 5G-GUTI.
    assert!(
        tokio::time::timeout(Duration::from_millis(200), gnb.from_amf.recv())
            .await
            .is_err()
    );
    send_protected(
        &gnb,
        &mut ue,
        dl.amf_ue_ngap_id,
        RAN_ID + 1,
        GmmBody::RegistrationComplete,
    )
    .await;
    gnb.expect_release().await;
    gnb.ue_context_release_complete(dl.amf_ue_ngap_id, RAN_ID + 1).await;
    assert_eq!(smf.session_count(), 1);
    assert_eq!(last_far_action(upf), Some(apply_action::BUFF | apply_action::NOCP));

    // Still known: a Service Request brings the session back.
    let s_tmsi = STmsi {
        amf_set_id: guti.amf_set_id,
        amf_pointer: guti.amf_pointer,
        tmsi: guti.tmsi,
    };
    let nas = service_request(&mut ue, s_tmsi, 1);
    gnb.initial_ue_message(RAN_ID + 2, nas).await;
    let ics = gnb.downlink().await;
    assert!(ics.kgnb.is_some());
    assert_eq!(ue.read(&ics.nas).body, GmmBody::ServiceAccept);
}

/// A mobility registration update with uplink data: the accept goes in an
/// INITIAL CONTEXT SETUP REQUEST with the session's user plane, and K_gNB
/// from the request's uplink COUNT.
#[tokio::test]
async fn mobility_registration_update_with_uplink_data() {
    let core = Core::start_with_smf().await;
    let upf = core.upf.as_ref().unwrap();
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let guti = idle_with_session(&mut gnb, &mut ue, upf).await;

    let count = ue.ul_count;
    let nas = registration_update(&mut ue, &guti, MOBILITY, false, &SESSION_1, Some(&SESSION_1));
    gnb.initial_ue_message(RAN_ID + 1, nas).await;
    let NGAP_PDU::InitiatingMessage(InitiatingMessage {
        value: InitiatingMessageValue::Id_InitialContextSetup(ics),
        ..
    }) = gnb.recv().await
    else {
        panic!("expected an initial context setup request")
    };
    use InitialContextSetupRequestProtocolIEs_EntryValue as C;
    let kgnb = find_ie!(ics.protocol_i_es, C::Id_SecurityKey)
        .unwrap()
        .0
        .clone()
        .into_vec();
    assert_eq!(kgnb, corus_crypto::kdf::kgnb(&ue.kamf.unwrap(), count).to_vec());
    let accept = ue.read(&find_ie!(ics.protocol_i_es, C::Id_NAS_PDU).unwrap().0);
    assert!(matches!(accept.body, GmmBody::RegistrationAccept { .. }), "{accept:?}");
    assert_eq!(accept.ies.get(iei::PDU_SESSION_STATUS), Some(&SESSION_1[..]));
    assert_eq!(
        accept.ies.get(iei::PDU_SESSION_REACTIVATION_RESULT),
        None,
        "the session was set up"
    );
    let sessions = find_ie!(ics.protocol_i_es, C::Id_PDUSessionResourceSetupListCxtReq).unwrap();
    assert_eq!(sessions.0.len(), 1);
    assert_eq!(sessions.0[0].pdu_session_id.0, 1);
}

/// A registration update without a session the AMF has: the AMF releases it
/// at the SMF and tells the UE it has none.
#[tokio::test]
async fn registration_update_releases_sessions_the_ue_lost() {
    let core = Core::start_with_smf().await;
    let upf = core.upf.as_ref().unwrap();
    let smf = core.smf.as_ref().unwrap();
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let guti = idle_with_session(&mut gnb, &mut ue, upf).await;

    let nas = registration_update(&mut ue, &guti, PERIODIC, false, &[0, 0], None);
    gnb.initial_ue_message(RAN_ID + 1, nas).await;
    let dl = gnb.downlink().await;
    let accept = ue.read(&dl.nas);
    assert_eq!(accept.ies.get(iei::PDU_SESSION_STATUS), Some(&[0u8, 0][..]));
    send_protected(
        &gnb,
        &mut ue,
        dl.amf_ue_ngap_id,
        RAN_ID + 1,
        GmmBody::RegistrationComplete,
    )
    .await;
    gnb.expect_release().await;
    until("the session released", || smf.session_count() == 0).await;
}

/// A registration update that does not verify (here, unprotected): the AMF
/// authenticates the UE again in place, and keeps its session.
#[tokio::test]
async fn unverified_registration_update_authenticates_again() {
    let core = Core::start_with_smf().await;
    let upf = core.upf.as_ref().unwrap();
    let smf = core.smf.as_ref().unwrap();
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let guti = idle_with_session(&mut gnb, &mut ue, upf).await;

    let mut request = GmmMessage::new(GmmBody::RegistrationRequest {
        registration_type: corus_nas::gmm::RegistrationType {
            follow_on_request: false,
            kind: PERIODIC,
        },
        ngksi: Ngksi::NO_KEY,
        mobile_identity: MobileIdentity::Guti(guti.clone()),
    });
    request
        .ies
        .set(iei::UE_SECURITY_CAPABILITY, ue_security_capability().encode())
        .unwrap();
    gnb.initial_ue_message(RAN_ID + 1, request.encode().unwrap()).await;

    let dl = gnb.downlink().await;
    let id = dl.amf_ue_ngap_id;
    let auth = ue.read(&dl.nas);
    let GmmBody::AuthenticationRequest { ngksi, .. } = &auth.body else {
        panic!("expected an authentication request, got {auth:?}")
    };
    assert_eq!(ngksi.ksi, 1, "a key set the UE is not using (TS 24.501 §5.4.1.3.2)");
    let answer = ue.authenticate(&auth);
    gnb.uplink_nas(id, RAN_ID + 1, answer.encode().unwrap()).await;
    // A new NAS security context: COUNTs start again.
    (ue.ul_count, ue.dl_count) = (0, 0);
    let smc = ue.read(&gnb.downlink().await.nas);
    let GmmBody::SecurityModeCommand { ngksi, .. } = &smc.body else {
        panic!("expected a security mode command, got {smc:?}")
    };
    assert_eq!(ngksi.ksi, 1);
    let mut full = request.clone();
    full.ies.set(iei::PDU_SESSION_STATUS, SESSION_1.to_vec()).unwrap();
    let mut complete = GmmMessage::new(GmmBody::SecurityModeComplete);
    complete
        .ies
        .set(iei::NAS_MESSAGE_CONTAINER, full.encode().unwrap())
        .unwrap();
    let nas = ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED_NEW_CONTEXT, &complete);
    gnb.uplink_nas(id, RAN_ID + 1, nas).await;

    let accept = ue.read(&gnb.downlink().await.nas);
    assert!(matches!(accept.body, GmmBody::RegistrationAccept { .. }), "{accept:?}");
    assert_eq!(accept.ies.get(iei::PDU_SESSION_STATUS), Some(&SESSION_1[..]));
    send_protected(&gnb, &mut ue, id, RAN_ID + 1, GmmBody::RegistrationComplete).await;
    gnb.expect_release().await;
    assert_eq!(smf.session_count(), 1);
}

/// A registration update with a 5G-GUTI this AMF does not know: handled as
/// a new registration, which asks for the UE's identity.
#[tokio::test]
async fn registration_update_from_an_unknown_ue() {
    let core = Core::start_with_smf().await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (_, accept) = register(&mut gnb, &mut ue).await;
    let MobileIdentity::Guti(mut guti) = MobileIdentity::decode(accept.ies.get(iei::GUTI).unwrap()).unwrap() else {
        panic!()
    };
    guti.tmsi ^= 0xffff;
    let request = GmmMessage::new(GmmBody::RegistrationRequest {
        registration_type: corus_nas::gmm::RegistrationType {
            follow_on_request: false,
            kind: MOBILITY,
        },
        ngksi: Ngksi::NO_KEY,
        mobile_identity: MobileIdentity::Guti(guti),
    });
    gnb.initial_ue_message(RAN_ID + 1, request.encode().unwrap()).await;
    let identity = GmmMessage::decode(&gnb.downlink().await.nas).unwrap();
    assert!(
        matches!(identity.body, GmmBody::IdentityRequest { identity_type: 1 }),
        "{identity:?}"
    );
}

/// A mobility registration update in CM-CONNECTED (as after a handover):
/// accepted in downlink NAS transport, with the connection kept.
#[tokio::test]
async fn registration_update_in_cm_connected() {
    let core = Core::start_with_smf().await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, accept) = register(&mut gnb, &mut ue).await;
    let MobileIdentity::Guti(guti) = MobileIdentity::decode(accept.ies.get(iei::GUTI).unwrap()).unwrap() else {
        panic!()
    };
    let mut request = GmmMessage::new(GmmBody::RegistrationRequest {
        registration_type: corus_nas::gmm::RegistrationType {
            follow_on_request: false,
            kind: MOBILITY,
        },
        ngksi: Ngksi { mapped: false, ksi: 0 },
        mobile_identity: MobileIdentity::Guti(guti),
    });
    request.ies.set(iei::PDU_SESSION_STATUS, vec![0, 0]).unwrap();
    let nas = ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &request);
    gnb.uplink_nas(amf_id, RAN_ID, nas).await;
    let dl = gnb.downlink().await;
    assert_eq!(dl.amf_ue_ngap_id, amf_id, "on the same connection");
    let accept = ue.read(&dl.nas);
    assert!(matches!(accept.body, GmmBody::RegistrationAccept { .. }), "{accept:?}");
    assert_eq!(accept.ies.get(iei::PDU_SESSION_STATUS), Some(&[0u8, 0][..]));
}

/// DEREGISTRATION REQUEST from CM-IDLE, the initial NAS message of a new
/// connection: routed to the UE by its 5G-GUTI, which releases its sessions.
#[tokio::test]
async fn deregistration_from_cm_idle() {
    let core = Core::start_with_smf().await;
    let upf = core.upf.as_ref().unwrap();
    let smf = core.smf.as_ref().unwrap();
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let guti = idle_with_session(&mut gnb, &mut ue, upf).await;

    let dereg = GmmMessage::new(GmmBody::DeregistrationRequestUeOriginating {
        deregistration_type: 0x01,
        ngksi: Ngksi { mapped: false, ksi: 0 },
        mobile_identity: MobileIdentity::Guti(guti),
    });
    let nas = ue.protect(header_type::INTEGRITY_PROTECTED, &dereg);
    gnb.initial_ue_message(RAN_ID + 1, nas).await;
    let accept = ue.read(&gnb.downlink().await.nas);
    assert_eq!(accept.body, GmmBody::DeregistrationAcceptUeOriginating);
    gnb.expect_release().await;
    until("the session released", || smf.session_count() == 0).await;
}

/// SERVICE REQUEST in CM-CONNECTED (TS 24.501 §5.6.1.1): after an update
/// that left the session's user plane down, the UE asks for it. Signalling
/// only gets a SERVICE ACCEPT; with uplink data, the accept comes in the
/// PDU SESSION RESOURCE SETUP REQUEST for the session.
#[tokio::test]
async fn service_request_in_cm_connected() {
    let core = Core::start_with_smf().await;
    let upf = core.upf.as_ref().unwrap();
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let guti = idle_with_session(&mut gnb, &mut ue, upf).await;

    // Connected again, the session's user plane still down.
    let nas = registration_update(&mut ue, &guti, PERIODIC, true, &SESSION_1, None);
    gnb.initial_ue_message(RAN_ID + 1, nas).await;
    let ics = gnb.downlink().await;
    assert!(ics.kgnb.is_some(), "follow-on request: initial context setup");
    let amf_id = ics.amf_ue_ngap_id;
    ue.read(&ics.nas);
    gnb.initial_context_setup_response(amf_id, RAN_ID + 1).await;

    let s_tmsi = MobileIdentity::STmsi(STmsi {
        amf_set_id: guti.amf_set_id,
        amf_pointer: guti.amf_pointer,
        tmsi: guti.tmsi,
    });
    let request = |service_type: u8, uplink_data: Option<&[u8]>| {
        let mut m = GmmMessage::new(GmmBody::ServiceRequest {
            ngksi: Ngksi { mapped: false, ksi: 0 },
            service_type,
            s_tmsi: s_tmsi.clone(),
        });
        m.ies.set(iei::PDU_SESSION_STATUS, SESSION_1.to_vec()).unwrap();
        if let Some(status) = uplink_data {
            m.ies.set(iei::UPLINK_DATA_STATUS, status.to_vec()).unwrap();
        }
        m
    };

    // Signalling: the accept alone.
    let nas = ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &request(0, None));
    gnb.uplink_nas(amf_id, RAN_ID + 1, nas).await;
    let dl = gnb.downlink().await;
    let accept = ue.read(&dl.nas);
    assert_eq!(accept.body, GmmBody::ServiceAccept);
    assert_eq!(accept.ies.get(iei::PDU_SESSION_STATUS), Some(&SESSION_1[..]));

    // Uplink data on session 1.
    let nas = ue.protect(
        header_type::INTEGRITY_PROTECTED_AND_CIPHERED,
        &request(1, Some(&SESSION_1)),
    );
    gnb.uplink_nas(amf_id, RAN_ID + 1, nas).await;
    let NGAP_PDU::InitiatingMessage(InitiatingMessage {
        value: InitiatingMessageValue::Id_PDUSessionResourceSetup(setup),
        ..
    }) = gnb.recv().await
    else {
        panic!("expected a PDU session resource setup request")
    };
    use PDUSessionResourceSetupRequestProtocolIEs_EntryValue as S;
    let accept = ue.read(&find_ie!(setup.protocol_i_es, S::Id_NAS_PDU).unwrap().0);
    assert_eq!(accept.body, GmmBody::ServiceAccept);
    assert_eq!(accept.ies.get(iei::PDU_SESSION_REACTIVATION_RESULT), None);
    let items = find_ie!(setup.protocol_i_es, S::Id_PDUSessionResourceSetupListSUReq).unwrap();
    assert_eq!(items.0.len(), 1);
    assert_eq!(items.0[0].pdu_session_id.0, 1);
    assert!(items.0[0].pdu_session_nas_pdu.is_none());

    gnb.send(setup_response(amf_id, 1)).await;
    until("downlink on the gNB's tunnel", || {
        let modifications = upf.received(m::SESSION_MODIFICATION_REQUEST);
        let Some(far) = modifications.last().and_then(|m| m.ie(t::UPDATE_FAR)) else {
            return false;
        };
        far.child(t::UPDATE_FORWARDING_PARAMETERS)
            .and_then(|f| f.child(t::OUTER_HEADER_CREATION))
            .and_then(|o| OuterHeaderCreation::from_ie(o).ok())
            .is_some_and(|o| o.teid == GNB_TEID)
    })
    .await;
}

/// With a PCF: the AMF opens an AM policy association at registration (its
/// RFSP index goes to the gNB), the SMF an SM policy association for the
/// session (its Session-AMBR goes to the UPF, its 5QI to the gNB), and both
/// end when the UE deregisters. The PCF's rules match the subscriber
/// category in the UE's policy data, read from the UDR it discovers.
#[tokio::test]
async fn policy_from_the_pcf() {
    let core = Core::start_with_pcf(
        r#"
        [[sm-policies]]
        subscriber-category = "gold"
        dnn = "internet"
        max-session-ambr-downlink = "100 Mbps"
        5qi = 8
        [[am-policies]]
        subscriber-category = "gold"
        rfsp = 3
        "#,
    )
    .await;
    let pcf = core.pcf.as_ref().unwrap();
    let upf = core.upf.as_ref().unwrap();
    let smf = core.smf.as_ref().unwrap();
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, accept) = register(&mut gnb, &mut ue).await;
    let MobileIdentity::Guti(guti) = MobileIdentity::decode(accept.ies.get(iei::GUTI).unwrap()).unwrap() else {
        panic!()
    };
    assert_eq!(pcf.am_policies.count(), 1);
    assert_eq!(gnb.last_rfsp, Some(3), "the RFSP index in the initial context setup");

    let request = ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &establishment_request(1));
    gnb.uplink_nas(amf_id, RAN_ID, request).await;
    let NGAP_PDU::InitiatingMessage(InitiatingMessage {
        value: InitiatingMessageValue::Id_PDUSessionResourceSetup(setup),
        ..
    }) = gnb.recv().await
    else {
        panic!("expected a PDU session resource setup request")
    };
    assert_eq!(pcf.sm_policies.count(), 1);
    use PDUSessionResourceSetupRequestProtocolIEs_EntryValue as S;
    let items = find_ie!(setup.protocol_i_es, S::Id_PDUSessionResourceSetupListSUReq).unwrap();
    let transfer: PDUSessionResourceSetupRequestTransfer =
        decode_value(&items.0[0].pdu_session_resource_setup_request_transfer.0).unwrap();
    use PDUSessionResourceSetupRequestTransferProtocolIEs_EntryValue as T;
    let flows = find_ie!(transfer.protocol_i_es, T::Id_QosFlowSetupRequestList).unwrap();
    let QosCharacteristics::NonDynamic5QI(qos) = &flows.0[0].qos_flow_level_qos_parameters.qos_characteristics else {
        panic!()
    };
    assert_eq!(qos.five_qi.0, 8, "the PCF's 5QI");
    let ambr = find_ie!(transfer.protocol_i_es, T::Id_PDUSessionAggregateMaximumBitRate).unwrap();
    assert_eq!(ambr.pdu_session_aggregate_maximum_bit_rate_dl.0, 100_000_000);
    let establishment = upf.received(m::SESSION_ESTABLISHMENT_REQUEST);
    let mbr = establishment[0].ie(t::CREATE_QER).unwrap().child(t::MBR).unwrap();
    assert_eq!(
        corus_pfcp::ies::read_mbr(mbr).unwrap().1,
        100_000,
        "the UPF limits the downlink to the PCF's Session-AMBR (kbit/s)"
    );

    let dereg = GmmMessage::new(GmmBody::DeregistrationRequestUeOriginating {
        deregistration_type: 0x09,
        ngksi: Ngksi { mapped: false, ksi: 0 },
        mobile_identity: MobileIdentity::Guti(guti),
    });
    let nas = ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &dereg);
    gnb.uplink_nas(amf_id, RAN_ID, nas).await;
    gnb.expect_release().await;
    gnb.ue_context_release_complete(amf_id, RAN_ID).await;
    until("the session released", || smf.session_count() == 0).await;
    until("the policy associations deleted", || {
        pcf.sm_policies.count() == 0 && pcf.am_policies.count() == 0
    })
    .await;
}

/// PDU SESSION RESOURCE MODIFY RESPONSE for one session.
fn modify_response(amf_ue_ngap_id: u64, psi: u8) -> NGAP_PDU {
    use PDUSessionResourceModifyResponseProtocolIEs_EntryValue as V;
    let transfer = PDUSessionResourceModifyResponseTransfer {
        dl_ngu_up_tnl_information: None,
        ul_ngu_up_tnl_information: None,
        qos_flow_add_or_modify_response_list: None,
        additional_dl_qos_flow_per_tnl_information: None,
        qos_flow_failed_to_add_or_modify_list: None,
        ie_extensions: None,
    };
    let item = PDUSessionResourceModifyItemModRes {
        pdu_session_id: PDUSessionID(psi),
        pdu_session_resource_modify_response_transfer:
            PDUSessionResourceModifyItemModResPDUSessionResourceModifyResponseTransfer(encode_value(&transfer).unwrap()),
        ie_extensions: None,
    };
    let ies = ies!(PDUSessionResourceModifyResponseProtocolIEs, PDUSessionResourceModifyResponseProtocolIEs_Entry, V;
        (ID_AMF_UE_NGAP_ID, IGNORE, Id_AMF_UE_NGAP_ID(AMF_UE_NGAP_ID(amf_ue_ngap_id))),
        (ID_RAN_UE_NGAP_ID, IGNORE, Id_RAN_UE_NGAP_ID(RAN_UE_NGAP_ID(RAN_ID))),
        (ID_PDU_SESSION_RESOURCE_MODIFY_LIST_MOD_RES, IGNORE, Id_PDUSessionResourceModifyListModRes(PDUSessionResourceModifyListModRes(vec![item]))),
    );
    NGAP_PDU::SuccessfulOutcome(SuccessfulOutcome {
        procedure_code: ProcedureCode(ID_PDU_SESSION_RESOURCE_MODIFY),
        criticality: Criticality(Criticality::REJECT),
        value: SuccessfulOutcomeValue::Id_PDUSessionResourceModify(PDUSessionResourceModifyResponse {
            protocol_i_es: ies,
        }),
    })
}

/// The 5GSM message in a DL NAS TRANSPORT.
fn gsm_in(ue: &mut Ue, nas: &[u8]) -> GsmMessage {
    let GmmBody::DlNasTransport { payload_container, .. } = ue.read(nas).body else {
        panic!("expected DL NAS TRANSPORT")
    };
    GsmMessage::decode(&payload_container).unwrap()
}

/// The operator changes the UE's policy data while it has a session: the
/// UDR notifies the PCF, which decides again and notifies the AMF (a new
/// RFSP index, to the gNB in UE CONTEXT MODIFICATION REQUEST) and the SMF
/// (a new Session-AMBR and 5QI, and a PCC rule gone: to the UPF, and to
/// the UE and gNB in a network-requested PDU session modification, TS
/// 23.502 §4.3.3.2). The PCC rule's QoS flow was set up with the session.
#[tokio::test]
async fn policy_update_from_the_pcf() {
    let core = Core::start_with_pcf(
        r#"
        [[sm-policies]]
        subscriber-category = "gold"
        max-session-ambr-downlink = "100 Mbps"
        5qi = 8
        [[am-policies]]
        subscriber-category = "gold"
        rfsp = 3
        [[am-policies]]
        rfsp = 5
        [[pcc-rules]]
        id = "voice"
        subscriber-category = "gold"
        precedence = 10
        flows = ["permit out 17 from 10.201.0.2 5000 to assigned"]
        5qi = 1
        max-bitrate-uplink = "128 Kbps"
        max-bitrate-downlink = "128 Kbps"
        guaranteed-bitrate-uplink = "64 Kbps"
        guaranteed-bitrate-downlink = "64 Kbps"
        "#,
    )
    .await;
    let upf = core.upf.as_ref().unwrap();
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;
    assert_eq!(gnb.last_rfsp, Some(3));

    let request = ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &establishment_request(1));
    gnb.uplink_nas(amf_id, RAN_ID, request).await;
    let NGAP_PDU::InitiatingMessage(InitiatingMessage {
        value: InitiatingMessageValue::Id_PDUSessionResourceSetup(setup),
        ..
    }) = gnb.recv().await
    else {
        panic!("expected a PDU session resource setup request")
    };
    use PDUSessionResourceSetupRequestProtocolIEs_EntryValue as S;
    let items = find_ie!(setup.protocol_i_es, S::Id_PDUSessionResourceSetupListSUReq).unwrap();
    let accept = gsm_in(&mut ue, &items.0[0].pdu_session_nas_pdu.as_ref().unwrap().0);
    let GsmBody::EstablishmentAccept { qos_rules, .. } = &accept.body else {
        panic!("expected the accept")
    };
    // The default rule (ID 1, QFI 1) and the voice rule (ID 2, QFI 2).
    assert_eq!(&qos_rules[..3], &[0x01, 0x00, 0x06]);
    assert_eq!(qos_rules[9], 0x02, "the voice rule's ID");
    assert_eq!(*qos_rules.last().unwrap(), 0x02, "the voice rule's QFI");
    let flows = accept.ies.get(gsm::iei::AUTHORIZED_QOS_FLOW_DESCRIPTIONS).unwrap();
    assert_eq!(&flows[6..9], &[0x02, 0x20, 0x45], "QFI 2 created, with 5 parameters");
    let transfer: PDUSessionResourceSetupRequestTransfer =
        decode_value(&items.0[0].pdu_session_resource_setup_request_transfer.0).unwrap();
    use PDUSessionResourceSetupRequestTransferProtocolIEs_EntryValue as ST;
    let setup_flows = find_ie!(transfer.protocol_i_es, ST::Id_QosFlowSetupRequestList).unwrap();
    assert_eq!(setup_flows.0.len(), 2);
    let gbr = setup_flows.0[1]
        .qos_flow_level_qos_parameters
        .gbr_qos_information
        .as_ref()
        .unwrap();
    assert_eq!(gbr.guaranteed_flow_bit_rate_dl.0, 64_000);
    let establishment = &upf.received(m::SESSION_ESTABLISHMENT_REQUEST)[0];
    assert_eq!(
        establishment.all(t::CREATE_PDR).count(),
        4,
        "the session's two and the voice rule's two"
    );
    assert_eq!(establishment.all(t::CREATE_QER).count(), 2);
    gnb.send(setup_response(amf_id, 1)).await;
    until("the user plane up", || {
        !upf.received(m::SESSION_MODIFICATION_REQUEST).is_empty()
    })
    .await;

    // The operator moves the UE from gold to silver.
    let profile = default_profile();
    corus_udr::provision::set_policy(&core.store, SUPI, &profile.slices, &profile.dnns, &["silver".into()])
        .await
        .unwrap();

    let (mut rfsp, mut modify) = (None, None);
    while rfsp.is_none() || modify.is_none() {
        match gnb.recv().await {
            NGAP_PDU::InitiatingMessage(InitiatingMessage {
                value: InitiatingMessageValue::Id_UEContextModification(m),
                ..
            }) => {
                use UEContextModificationRequestProtocolIEs_EntryValue as V;
                rfsp = find_ie!(m.protocol_i_es, V::Id_IndexToRFSP).map(|r| r.0);
            }
            NGAP_PDU::InitiatingMessage(InitiatingMessage {
                value: InitiatingMessageValue::Id_PDUSessionResourceModify(m),
                ..
            }) => {
                use PDUSessionResourceModifyRequestProtocolIEs_EntryValue as V;
                let items = find_ie!(m.protocol_i_es, V::Id_PDUSessionResourceModifyListModReq).unwrap();
                modify = Some(items.0[0].clone());
            }
            other => panic!("unexpected {other:?}"),
        }
    }
    assert_eq!(rfsp, Some(5), "the RFSP index of a UE that is not gold");
    let item = modify.unwrap();
    assert_eq!(item.pdu_session_id.0, 1);
    let transfer: PDUSessionResourceModifyRequestTransfer =
        decode_value(&item.pdu_session_resource_modify_request_transfer.0).unwrap();
    use PDUSessionResourceModifyRequestTransferProtocolIEs_EntryValue as T;
    let ambr = find_ie!(transfer.protocol_i_es, T::Id_PDUSessionAggregateMaximumBitRate).unwrap();
    assert_eq!(
        ambr.pdu_session_aggregate_maximum_bit_rate_dl.0, 1_000_000_000,
        "the subscribed Session-AMBR, no longer limited"
    );
    let flows = find_ie!(transfer.protocol_i_es, T::Id_QosFlowAddOrModifyRequestList).unwrap();
    let QosCharacteristics::NonDynamic5QI(qos) = &flows.0[0]
        .qos_flow_level_qos_parameters
        .as_ref()
        .unwrap()
        .qos_characteristics
    else {
        panic!()
    };
    assert_eq!(qos.five_qi.0, 9, "the subscribed 5QI");
    let released = find_ie!(transfer.protocol_i_es, T::Id_QosFlowToReleaseList).unwrap();
    assert_eq!(released.0[0].qos_flow_identifier.0, 2, "the voice flow released");
    let command = gsm_in(&mut ue, &item.nas_pdu.unwrap().0);
    assert_eq!(command.body, GsmBody::ModificationCommand);
    assert!(command.ies.get(gsm::iei::SESSION_AMBR).is_some());
    assert_eq!(
        command.ies.get(gsm::iei::AUTHORIZED_QOS_RULES),
        Some(&[0x02, 0x00, 0x01, 0x40][..]),
        "the voice rule deleted"
    );
    let flows = command.ies.get(gsm::iei::AUTHORIZED_QOS_FLOW_DESCRIPTIONS).unwrap();
    assert!(flows.ends_with(&[0x02, 0x40, 0x00]), "QFI 2 deleted: {flows:02x?}");
    until("the voice PDRs removed from the UPF", || {
        upf.received(m::SESSION_MODIFICATION_REQUEST)
            .iter()
            .any(|r| r.all(t::REMOVE_PDR).count() == 2 && r.all(t::REMOVE_QER).count() == 1)
    })
    .await;

    // The UPF limits the session to the new Session-AMBR.
    until("the new MBR on the UPF", || {
        upf.received(m::SESSION_MODIFICATION_REQUEST)
            .iter()
            .filter_map(|r| r.ie(t::UPDATE_QER))
            .filter_map(|q| q.child(t::MBR))
            .any(|mbr| corus_pfcp::ies::read_mbr(mbr).unwrap() == (1_000_000, 1_000_000))
    })
    .await;

    // The gNB and the UE complete the modification.
    gnb.send(modify_response(amf_id, 1)).await;
    let complete = GsmMessage::new(1, 0, GsmBody::ModificationComplete);
    let mut ul = GmmMessage::new(GmmBody::UlNasTransport {
        payload_container_type: 1,
        payload_container: complete.encode().unwrap(),
    });
    ul.ies.set(iei::PDU_SESSION_ID, vec![1]).unwrap();
    let nas = ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &ul);
    gnb.uplink_nas(amf_id, RAN_ID, nas).await;
    // Nothing comes back: no 5GMM STATUS, no payload returned.
    assert!(
        tokio::time::timeout(Duration::from_millis(300), gnb.recv())
            .await
            .is_err()
    );
}

// ---- UE contexts kept in the UDSF ---------------------------------------

/// The AMF's Records of UE contexts in the UDSF.
async fn kept(core: &Core) -> Vec<(String, corus_udsf::store::Record)> {
    let realm = format!(
        "amf-set-{:02x}-{:03x}",
        core.amf.config.guami.region_id, core.amf.config.guami.set_id
    );
    core.udsf
        .as_ref()
        .unwrap()
        .store
        .search(&realm, "ue-contexts", None, chrono::Utc::now())
        .await
        .unwrap()
}

async fn until_kept(core: &Core, what: &str, done: impl Fn(&[(String, corus_udsf::store::Record)]) -> bool) {
    for _ in 0..250 {
        if done(&kept(core).await) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("timed out waiting for {what}");
}

/// The AMF Pointer of the AMF that takes over in the tests below.
const OTHER_POINTER: u8 = 2;

/// Another AMF of the set: another AMF Pointer and NF Instance ID.
fn another_amf_of_the_set(c: &mut corus_amf::Config) {
    c.guami.pointer = OTHER_POINTER;
    c.nrf.as_mut().unwrap().nf_instance_id = Some(uuid::Uuid::new_v4());
}

/// The AMF the UE was registered with goes; another of the set (another
/// AMF Pointer) restores it when a mobility registration update comes with
/// the first AMF's 5G-GUTI (TS 23.501 §5.21.2.1): without asking for its
/// identity or authenticating it, with its session, and with a 5G-GUTI of
/// its own. The UDM and the SMF have the new AMF, and so does the UE's
/// Record.
#[tokio::test]
async fn another_amf_of_the_set_takes_the_ue_over() {
    let mut core = Core::start_with_udsf().await;
    let upf = core.upf.take().unwrap();
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let guti = idle_with_session(&mut gnb, &mut ue, &upf).await;
    until_kept(&core, "the UE context in CM-IDLE", |records| records.len() == 1).await;

    core.restart_amf_with(another_amf_of_the_set).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let nas = registration_update(&mut ue, &guti, MOBILITY, false, &SESSION_1, None);
    gnb.initial_ue_message(RAN_ID + 1, nas).await;
    let dl = gnb.downlink().await;
    let accept = ue.read(&dl.nas);
    assert!(matches!(accept.body, GmmBody::RegistrationAccept { .. }), "{accept:?}");
    assert_eq!(accept.ies.get(iei::PDU_SESSION_STATUS), Some(&SESSION_1[..]));
    let MobileIdentity::Guti(new) = MobileIdentity::decode(accept.ies.get(iei::GUTI).unwrap()).unwrap() else {
        panic!()
    };
    assert_eq!(new.amf_pointer, OTHER_POINTER);
    send_protected(
        &gnb,
        &mut ue,
        dl.amf_ue_ngap_id,
        RAN_ID + 1,
        GmmBody::RegistrationComplete,
    )
    .await;
    gnb.expect_release().await;
    gnb.ue_context_release_complete(dl.amf_ue_ngap_id, RAN_ID + 1).await;

    let id = core.amf.nf_instance_id.to_string();
    let smf = core.smf.clone().unwrap();
    until("the SMF has the new AMF", || smf.session_amfs() == [id.clone()]).await;
    let registration = core
        .store
        .get(&corus_udr::store::Key::new(SUPI, "context-amf-3gpp-access"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(registration["amfInstanceId"], id);
    until_kept(&core, "the Record saved by the new AMF", |records| {
        records.len() == 1 && {
            let amf = &records[0].1.blocks.iter().find(|b| b.id == "amf").unwrap().body;
            serde_json::from_slice::<serde_json::Value>(amf).unwrap()["pointer"] == OTHER_POINTER
                && records[0].1.meta.tags["stmsi"] == [format!("{OTHER_POINTER:02x}{:08x}", new.tmsi)]
        }
    })
    .await;

    // Its own UE now: a Service Request with the new 5G-GUTI finds it.
    let nas = service_request(&mut ue, s_tmsi(&new), 1);
    gnb.initial_ue_message(RAN_ID + 2, nas).await;
    let ics = gnb.downlink().await;
    assert_eq!(ue.read(&ics.nas).body, GmmBody::ServiceAccept);
}

/// A Service Request with the 5G-S-TMSI another AMF of the set assigned:
/// this AMF takes the UE over, sets up its session, and gives it a 5G-GUTI
/// of its own in a CONFIGURATION UPDATE COMMAND.
#[tokio::test]
async fn a_service_request_to_another_amf_of_the_set() {
    let mut core = Core::start_with_udsf().await;
    let upf = core.upf.take().unwrap();
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let guti = idle_with_session(&mut gnb, &mut ue, &upf).await;
    until_kept(&core, "the UE context in CM-IDLE", |records| records.len() == 1).await;

    core.restart_amf_with(another_amf_of_the_set).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let nas = service_request(&mut ue, s_tmsi(&guti), 1);
    gnb.initial_ue_message(RAN_ID + 1, nas).await;
    let ics = gnb.downlink().await;
    assert!(ics.kgnb.is_some());
    assert_eq!(ue.read(&ics.nas).body, GmmBody::ServiceAccept);
    gnb.initial_context_setup_response(ics.amf_ue_ngap_id, RAN_ID + 1).await;
    let command = ue.read(&gnb.downlink().await.nas);
    assert_eq!(command.body, GmmBody::ConfigurationUpdateCommand, "{command:?}");
    let MobileIdentity::Guti(new) = MobileIdentity::decode(command.ies.get(iei::GUTI).unwrap()).unwrap() else {
        panic!()
    };
    assert_eq!(new.amf_pointer, OTHER_POINTER);
    let smf = core.smf.clone().unwrap();
    let id = core.amf.nf_instance_id.to_string();
    until("the SMF has the new AMF", || smf.session_amfs() == [id.clone()]).await;
}

/// A Service Request with a 5G-S-TMSI of another AMF Set: not a UE this
/// AMF can know, so it registers again (#9).
#[tokio::test]
async fn a_service_request_from_another_amf_set_is_rejected() {
    let core = Core::start_with_udsf().await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, accept) = register(&mut gnb, &mut ue).await;
    let MobileIdentity::Guti(guti) = MobileIdentity::decode(accept.ies.get(iei::GUTI).unwrap()).unwrap() else {
        panic!()
    };
    gnb.ue_context_release_request(amf_id, RAN_ID).await;
    gnb.expect_release().await;
    gnb.ue_context_release_complete(amf_id, RAN_ID).await;
    let mut other = s_tmsi(&guti);
    other.amf_set_id ^= 1;
    let nas = service_request(&mut ue, other, 0);
    gnb.initial_ue_message(RAN_ID + 1, nas).await;
    let reject = ue.read(&gnb.downlink().await.nas);
    assert_eq!(reject.body, GmmBody::ServiceReject { cause: 9 });
}

// ---- AMF change across AMF Sets (ADR 0022 §2) ------------------------

/// The AMF Set ID of the new AMF in the tests below.
const OTHER_SET: u16 = 2;

/// A UE registered with one AMF, in CM-IDLE with a session, and an AMF of
/// another set with a gNB of its own.
async fn two_amf_sets(core: &mut Core) -> (Ue, corus_nas::types::Guti, OtherAmf, Gnb) {
    let upf = core.upf.take().unwrap();
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let guti = idle_with_session(&mut gnb, &mut ue, &upf).await;
    core.upf = Some(upf);
    let b = core.another_amf(|c| c.guami.set_id = OTHER_SET).await;
    let mut gnb_b = b.connect_gnb("gnb-b", 0x10).await;
    assert!(is_ng_setup_response(&gnb_b.ng_setup("001", "01").await));
    (ue, guti, b, gnb_b)
}

/// A mobility registration update at an AMF of another set, with the
/// first AMF's 5G-GUTI: the new AMF has the UE's context from the old one
/// (UEContextTransfer), so it neither asks for the UE's identity nor
/// authenticates it, keeps its session, and registers it with a 5G-GUTI
/// of its own. The SMF and the UDM have the new AMF; the old one, told
/// (RegistrationStatusUpdate), drops the UE without releasing its session.
#[tokio::test]
async fn a_ue_context_is_transferred_from_another_amf_set() {
    let mut core = Core::start_with_smf().await;
    let (mut ue, guti, b, mut gnb_b) = two_amf_sets(&mut core).await;

    let nas = registration_update(&mut ue, &guti, MOBILITY, false, &SESSION_1, None);
    gnb_b.initial_ue_message(RAN_ID + 1, nas).await;
    let dl = gnb_b.downlink().await;
    let accept = ue.read(&dl.nas);
    assert!(matches!(accept.body, GmmBody::RegistrationAccept { .. }), "{accept:?}");
    assert_eq!(accept.ies.get(iei::PDU_SESSION_STATUS), Some(&SESSION_1[..]));
    let MobileIdentity::Guti(new) = MobileIdentity::decode(accept.ies.get(iei::GUTI).unwrap()).unwrap() else {
        panic!()
    };
    assert_eq!(new.amf_set_id, OTHER_SET);
    if dl.kgnb.is_some() {
        gnb_b
            .initial_context_setup_response(dl.amf_ue_ngap_id, RAN_ID + 1)
            .await;
    }
    send_protected(
        &gnb_b,
        &mut ue,
        dl.amf_ue_ngap_id,
        RAN_ID + 1,
        GmmBody::RegistrationComplete,
    )
    .await;

    let id = b.amf.nf_instance_id.to_string();
    let smf = core.smf.clone().unwrap();
    until("the SMF has the new AMF", || smf.session_amfs() == [id.clone()]).await;
    until("the old AMF dropped the UE", || core.amf.registered_count() == 0).await;
    assert_eq!(smf.session_count(), 1, "the session is kept");
    let registration = core
        .store
        .get(&corus_udr::store::Key::new(SUPI, "context-amf-3gpp-access"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(registration["amfInstanceId"], id);
}

/// A registration update whose integrity the old AMF cannot verify: no
/// context is transferred, the new AMF asks for the UE's identity, and the
/// old AMF keeps the UE.
#[tokio::test]
async fn a_forged_registration_gets_no_context() {
    let mut core = Core::start_with_smf().await;
    let (mut ue, guti, _b, mut gnb_b) = two_amf_sets(&mut core).await;

    let mut nas = registration_update(&mut ue, &guti, MOBILITY, false, &SESSION_1, None);
    // The MAC: octets 2 to 5 of the security protected message.
    nas[3] ^= 0xff;
    gnb_b.initial_ue_message(RAN_ID + 1, nas).await;
    let request = ue.read(&gnb_b.downlink().await.nas);
    assert!(matches!(request.body, GmmBody::IdentityRequest { .. }), "{request:?}");
    assert_eq!(core.amf.registered_count(), 1, "the old AMF keeps the UE");
}

// ---- The UDM's notification after an AMF change (F3d) ------------------

/// The AMFs with an SDM subscription for the test subscriber.
async fn sdm_subscribers(core: &Core) -> Vec<String> {
    let client = corus_sbi::client::SbiClient::new().unwrap();
    let udr = corus_sbi::nrf::NrfClient::new(client.clone(), &core.nrf.api_root)
        .discover_api_root("UDR", "UDM", "nudr-dr")
        .await
        .unwrap()
        .unwrap();
    let url = format!("{udr}/nudr-dr/v2/subscription-data/subs-to-notify?ue-id={SUPI}");
    let found = client.get::<serde_json::Value>(&url).await;
    let list = found.ok().and_then(|r| r.body).unwrap_or_default();
    list.as_array()
        .into_iter()
        .flatten()
        .filter(|s| {
            let callback = s["sdmSubscription"]["callbackReference"].as_str();
            callback.is_some_and(|c| c.contains("/namf-callback/"))
        })
        .filter_map(|s| Some(s["sdmSubscription"]["nfInstanceId"].as_str()?.to_string()))
        .collect()
}

/// The AMF Pointer in the UE's only Record.
fn record_pointer(records: &[(String, corus_udsf::store::Record)]) -> Option<u64> {
    let [(_, record)] = records else { return None };
    let amf = &record.blocks.iter().find(|b| b.id == "amf")?.body;
    serde_json::from_slice::<serde_json::Value>(amf).ok()?["pointer"].as_u64()
}

/// Another AMF of the set takes the UE over while the old one still has it.
/// Told by the UDM, the old one drops it and leaves its Record, SDM
/// subscription and session to the new one. Told the same (the notification
/// goes to any AMF of the set), the new one keeps it, and so does the old
/// one, which no longer has it.
#[tokio::test]
async fn the_old_amf_of_the_set_leaves_the_ue_to_the_new_one() {
    let mut core = Core::start_with_udsf().await;
    let upf = core.upf.take().unwrap();
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let guti = idle_with_session(&mut gnb, &mut ue, &upf).await;
    until_kept(&core, "the UE context in CM-IDLE", |records| records.len() == 1).await;
    let b = core.another_amf(|c| c.guami.pointer = OTHER_POINTER).await;
    let mut gnb_b = b.connect_gnb("gnb-b", 0x10).await;
    assert!(is_ng_setup_response(&gnb_b.ng_setup("001", "01").await));
    let nas = service_request(&mut ue, s_tmsi(&guti), 1);
    gnb_b.initial_ue_message(RAN_ID + 1, nas).await;
    let ics = gnb_b.downlink().await;
    assert_eq!(ue.read(&ics.nas).body, GmmBody::ServiceAccept);
    let new = u64::from(OTHER_POINTER);
    until_kept(&core, "the new AMF's Record", |r| record_pointer(r) == Some(new)).await;
    // The UDM tells it (UDM D4).
    until("the old AMF dropped the UE", || core.amf.registered_count() == 0).await;
    for amf in [&core.amf, &b.amf] {
        dereg_notify(amf, "UE_REGISTRATION_AREA_CHANGE", "3GPP_ACCESS").await;
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(core.amf.registered_count(), 0, "not restored");
    assert_eq!(b.amf.registered_count(), 1, "the new AMF keeps the UE");
    assert_eq!(record_pointer(&kept(&core).await), Some(new));
    assert_eq!(core.smf.as_ref().unwrap().session_count(), 1);
    assert_eq!(sdm_subscribers(&core).await, [b.amf.nf_instance_id.to_string()]);
}

/// The UE registers afresh, with its SUCI, at an AMF of another set, which
/// so has no context from the old one: the UDM tells the old AMF (UDM D4),
/// which drops the UE and releases its session.
#[tokio::test]
async fn the_udm_tells_the_old_amf_of_an_initial_registration() {
    let mut core = Core::start_with_smf().await;
    let (_, _, b, mut gnb_b) = two_amf_sets(&mut core).await;
    let smf = core.smf.clone().unwrap();
    assert_eq!((core.amf.registered_count(), smf.session_count()), (1, 1));

    register(&mut gnb_b, &mut Ue::new(0)).await;
    until("the old AMF dropped the UE", || core.amf.registered_count() == 0).await;
    until("its session released", || smf.session_count() == 0).await;
    assert_eq!(b.amf.registered_count(), 1);
    let key = corus_udr::store::Key::new(SUPI, "context-amf-3gpp-access");
    let registration = core.store.get(&key).await.unwrap().unwrap();
    assert_eq!(registration["amfInstanceId"], b.amf.nf_instance_id.to_string());
    assert!(registration.get("purgeFlag").is_none(), "not purged by the old AMF");
    assert_eq!(sdm_subscribers(&core).await, [b.amf.nf_instance_id.to_string()]);
}

/// An AMF that restarted is told that an AMF of another set serves a UE it
/// has only the Record of: the Record and its SDM subscription go. The
/// session goes too if the UE registered afresh there; if it moved, it
/// stays.
#[tokio::test]
async fn a_kept_ue_that_left_the_set_is_dropped() {
    for (reason, sessions) in [("UE_REGISTRATION_AREA_CHANGE", 1), ("UE_INITIAL_REGISTRATION", 0)] {
        let mut core = Core::start_with_udsf().await;
        let upf = core.upf.take().unwrap();
        let mut gnb = core.connect().await;
        assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
        let mut ue = Ue::new(0);
        idle_with_session(&mut gnb, &mut ue, &upf).await;
        until_kept(&core, "the UE context in CM-IDLE", |records| records.len() == 1).await;
        core.restart_amf().await;
        assert_eq!(sdm_subscribers(&core).await.len(), 1);

        registered_with_another_amf(&core, &uuid::Uuid::new_v4().to_string(), "010080").await;
        dereg_notify(&core.amf, reason, "3GPP_ACCESS").await;
        until_kept(&core, "the Record deleted", |records| records.is_empty()).await;
        until("the UE dropped", || core.amf.registered_count() == 0).await;
        for _ in 0..100 {
            if sdm_subscribers(&core).await.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(sdm_subscribers(&core).await.is_empty(), "{reason}");
        assert_eq!(core.smf.as_ref().unwrap().session_count(), sessions, "{reason}");
    }
}

/// The UDM's notification overtakes the new AMF's word that it took the UE
/// (RegistrationStatusUpdate): the old AMF waits for it, and so does not
/// release the session that went with the UE.
#[tokio::test]
async fn the_notification_waits_for_the_transfer_status() {
    let mut core = Core::start_with_smf().await;
    let upf = core.upf.take().unwrap();
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let guti = idle_with_session(&mut gnb, &mut ue, &upf).await;

    let request = registration_update(&mut ue, &guti, MOBILITY, false, &SESSION_1, None);
    let context = format!("{}/namf-comm/v1/ue-contexts/{SUPI}", core.amf.sbi_api_root());
    let client = corus_sbi::client::SbiClient::new().unwrap();
    let data = serde_json::json!({
        "accessType": "3GPP_ACCESS",
        "reason": "MOBI_REG",
        "regRequest": { "n1MessageClass": "5GMM", "n1MessageContent": { "contentId": "r" } },
    });
    let part = corus_sbi::multipart::Part::new("r", corus_sbi::multipart::NAS, request);
    client
        .send_multipart::<_, serde_json::Value>(http::Method::POST, &format!("{context}/transfer"), &data, &[part])
        .await
        .expect("the UE's context");

    registered_with_another_amf(&core, &uuid::Uuid::new_v4().to_string(), "010080").await;
    dereg_notify(&core.amf, "UE_INITIAL_REGISTRATION", "3GPP_ACCESS").await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(core.amf.registered_count(), 1, "the UE is not dropped yet");

    let status = serde_json::json!({ "transferStatus": "TRANSFERRED" });
    let done = client
        .post::<_, serde_json::Value>(&format!("{context}/transfer-update"), &status)
        .await
        .unwrap();
    assert_eq!(done.body.unwrap()["regStatusTransferComplete"], true);
    until("the old AMF dropped the UE", || core.amf.registered_count() == 0).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(core.smf.as_ref().unwrap().session_count(), 1, "the session is kept");
}

fn s_tmsi(guti: &corus_nas::types::Guti) -> STmsi {
    STmsi {
        amf_set_id: guti.amf_set_id,
        amf_pointer: guti.amf_pointer,
        tmsi: guti.tmsi,
    }
}

/// A UE in CM-IDLE outlives the AMF AMF that registered it: a new one
/// restores its context from the UDSF when its SERVICE REQUEST comes, with
/// its NAS security context and PDU session, and deletes it when the UE
/// deregisters.
#[tokio::test]
async fn an_idle_ue_survives_its_amf() {
    let mut core = Core::start_with_udsf().await;
    let upf = core.upf.take().unwrap();
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let guti = idle_with_session(&mut gnb, &mut ue, &upf).await;
    until_kept(&core, "the UE context in CM-IDLE", |records| {
        records.len() == 1 && {
            let amf = &records[0].1.blocks.iter().find(|b| b.id == "amf").unwrap().body;
            serde_json::from_slice::<serde_json::Value>(amf).unwrap()["connected"] == false
        }
    })
    .await;
    let (id, record) = &kept(&core).await[0];
    assert_eq!(id, SUPI);
    assert_eq!(record.meta.tags["tmsi"], [format!("{:08x}", guti.tmsi)]);
    // The UeContext block is TS 29.518's.
    let context = &record.blocks.iter().find(|b| b.id == "ueContext").unwrap().body;
    let context: corus_sbi_models::UeContext = serde_json::from_slice(context).unwrap();
    assert_eq!(context.session_context_list.len(), 1);
    assert!(context.seaf_data.is_some());

    core.restart_amf().await;
    assert_eq!(core.amf.ue_count(), 0);
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));

    let count = ue.ul_count;
    let nas = service_request(&mut ue, s_tmsi(&guti), 1);
    gnb.initial_ue_message(RAN_ID + 1, nas).await;
    let NGAP_PDU::InitiatingMessage(InitiatingMessage {
        value: InitiatingMessageValue::Id_InitialContextSetup(ics),
        ..
    }) = gnb.recv().await
    else {
        panic!("expected an initial context setup request")
    };
    use InitialContextSetupRequestProtocolIEs_EntryValue as C;
    let new_id = find_ie!(ics.protocol_i_es, C::Id_AMF_UE_NGAP_ID).unwrap().0;
    let kgnb = find_ie!(ics.protocol_i_es, C::Id_SecurityKey)
        .unwrap()
        .0
        .clone()
        .into_vec();
    assert_eq!(kgnb, corus_crypto::kdf::kgnb(&ue.kamf.unwrap(), count).to_vec());
    let accept = ue.read(&find_ie!(ics.protocol_i_es, C::Id_NAS_PDU).unwrap().0);
    assert_eq!(accept.body, GmmBody::ServiceAccept);
    let sessions = find_ie!(ics.protocol_i_es, C::Id_PDUSessionResourceSetupListCxtReq).unwrap();
    assert_eq!(sessions.0[0].pdu_session_id.0, 1);
    gnb.initial_context_setup_response(new_id, RAN_ID + 1).await;

    let dereg = GmmMessage::new(GmmBody::DeregistrationRequestUeOriginating {
        deregistration_type: 0x09,
        ngksi: Ngksi { mapped: false, ksi: 0 },
        mobile_identity: MobileIdentity::Guti(guti),
    });
    let nas = ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &dereg);
    gnb.uplink_nas(new_id, RAN_ID + 1, nas).await;
    gnb.expect_release().await;
    let smf = core.smf.clone().unwrap();
    until("the session released", || smf.session_count() == 0).await;
    until_kept(&core, "the UE context deleted", |records| records.is_empty()).await;
}

/// The UE's radio capability, as the gNB indicated it, is kept with its
/// context in CM-IDLE (TS 23.502 §5.4.4.1), outlives its AMF, and
/// goes to the gNB in the INITIAL CONTEXT SETUP REQUEST of its next
/// connection.
#[tokio::test]
async fn the_radio_capability_is_kept() {
    let mut core = Core::start_with_udsf().await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, accept) = register(&mut gnb, &mut ue).await;
    let MobileIdentity::Guti(guti) = MobileIdentity::decode(accept.ies.get(iei::GUTI).unwrap()).unwrap() else {
        panic!()
    };
    gnb.send(radio_capability_info_indication(amf_id, RAN_ID)).await;
    gnb.ue_context_release_request(amf_id, RAN_ID).await;
    gnb.expect_release().await;
    gnb.ue_context_release_complete(amf_id, RAN_ID).await;
    until_kept(
        &core,
        "the UE context in CM-IDLE, with its radio capability",
        |records| {
            records.len() == 1 && {
                let amf = &records[0].1.blocks.iter().find(|b| b.id == "amf").unwrap().body;
                let amf: serde_json::Value = serde_json::from_slice(amf).unwrap();
                amf["connected"] == false && amf["radioCapability"]["nr"] == "010203"
            }
        },
    )
    .await;

    core.restart_amf().await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let request = GmmMessage::new(GmmBody::ServiceRequest {
        ngksi: Ngksi { mapped: false, ksi: 0 },
        service_type: 0,
        s_tmsi: MobileIdentity::STmsi(s_tmsi(&guti)),
    });
    let nas = ue.protect(header_type::INTEGRITY_PROTECTED, &request);
    gnb.initial_ue_message(RAN_ID + 1, nas).await;
    let NGAP_PDU::InitiatingMessage(InitiatingMessage {
        value: InitiatingMessageValue::Id_InitialContextSetup(ics),
        ..
    }) = gnb.recv().await
    else {
        panic!("expected an initial context setup request")
    };
    use InitialContextSetupRequestProtocolIEs_EntryValue as C;
    assert_eq!(
        find_ie!(ics.protocol_i_es, C::Id_UERadioCapability),
        Some(&UERadioCapability(vec![1, 2, 3]))
    );
    let paging = find_ie!(ics.protocol_i_es, C::Id_UERadioCapabilityForPaging).unwrap();
    assert_eq!(
        paging.ue_radio_capability_for_paging_of_nr,
        Some(UERadioCapabilityForPagingOfNR(vec![4, 5]))
    );
}

/// Downlink data for a UE whose AMF restarted: the SMF's N1N2 message
/// transfer names its SUPI, and the restarted AMF restores it and pages it.
#[tokio::test]
async fn a_kept_ue_is_paged_by_the_next_amf() {
    let mut core = Core::start_with_udsf().await;
    let upf = core.upf.take().unwrap();
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let guti = idle_with_session(&mut gnb, &mut ue, &upf).await;
    until_kept(&core, "the UE context", |records| records.len() == 1).await;

    core.restart_amf().await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    upf.report_downlink_data().await;
    let NGAP_PDU::InitiatingMessage(InitiatingMessage {
        value: InitiatingMessageValue::Id_Paging(paging),
        ..
    }) = gnb.recv().await
    else {
        panic!("expected paging")
    };
    use PagingProtocolIEs_EntryValue as P;
    let Some(UEPagingIdentity::FiveG_S_TMSI(paged)) = find_ie!(paging.protocol_i_es, P::Id_UEPagingIdentity) else {
        panic!()
    };
    assert_eq!(paged.five_g_tmsi.0, guti.tmsi.to_be_bytes().to_vec());
}

/// A kept UE context that nobody restored expires at the UDSF, which sends
/// it to the AMF: the UE is implicitly deregistered, its session released.
#[tokio::test]
async fn an_expired_ue_context_deregisters_the_ue() {
    let mut core = Core::start_with_udsf().await;
    let upf = core.upf.take().unwrap();
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    idle_with_session(&mut gnb, &mut ue, &upf).await;
    until_kept(&core, "the UE context", |records| records.len() == 1).await;
    core.restart_amf().await;

    // As the UDSF does when the Record's TTL passes: delete it and send it
    // to its callbackReference, at the AMF.
    let realm = format!(
        "amf-set-{:02x}-{:03x}",
        core.amf.config.guami.region_id, core.amf.config.guami.set_id
    );
    let key = corus_udsf::store::Key {
        realm,
        storage: "ue-contexts".into(),
        id: SUPI.into(),
    };
    let udsf = core.udsf.clone().unwrap();
    let record = udsf
        .store
        .delete(&key, &Default::default(), chrono::Utc::now())
        .await
        .unwrap()
        .unwrap();
    let callback = record.meta.callback_reference.clone().unwrap().to_string();
    let path = callback.split_once("/namf-callback").unwrap().1;
    let nrf = core.amf.config.nrf.clone().unwrap();
    let root = corus_sbi::nrf::NrfClient::new(corus_sbi::client::SbiClient::new().unwrap(), &nrf.api_root)
        .instance_api_root(&core.amf.nf_instance_id.to_string(), "namf-comm")
        .await
        .unwrap()
        .unwrap();
    let mut parts = vec![corus_sbi::multipart::Part::new(
        "meta",
        "application/json",
        serde_json::to_vec(&record.meta).unwrap(),
    )];
    for b in &record.blocks {
        parts.push(corus_sbi::multipart::Part::new(
            b.id.clone(),
            &b.content_type,
            b.body.clone(),
        ));
    }
    let (content_type, body) = corus_sbi::multipart::encode_mixed(&parts);
    let (status, _, _) = corus_sbi::client::SbiClient::new()
        .unwrap()
        .send_raw(
            http::Method::POST,
            &format!("{root}/namf-callback{path}"),
            Some((&content_type, body)),
            &[],
        )
        .await
        .unwrap();
    assert_eq!(status, http::StatusCode::NO_CONTENT);
    let smf = core.smf.clone().unwrap();
    until("the session released", || smf.session_count() == 0).await;
}

/// Establish PDU session `psi` and bring its user plane up.
async fn active_session(gnb: &mut Gnb, ue: &mut Ue, amf_id: u64, upf: &FakeUpf, psi: u8) {
    let request = ue.protect(
        header_type::INTEGRITY_PROTECTED_AND_CIPHERED,
        &establishment_request(psi),
    );
    gnb.uplink_nas(amf_id, RAN_ID, request).await;
    let NGAP_PDU::InitiatingMessage(InitiatingMessage {
        value: InitiatingMessageValue::Id_PDUSessionResourceSetup(setup),
        ..
    }) = gnb.recv().await
    else {
        panic!("expected a PDU session resource setup request")
    };
    use PDUSessionResourceSetupRequestProtocolIEs_EntryValue as S;
    let items = find_ie!(setup.protocol_i_es, S::Id_PDUSessionResourceSetupListSUReq).unwrap();
    let _accept = ue.read(&items.0[0].pdu_session_nas_pdu.as_ref().unwrap().0);
    let before = upf.received(m::SESSION_MODIFICATION_REQUEST).len();
    gnb.send(setup_response(amf_id, psi)).await;
    until("the user plane up", || {
        upf.received(m::SESSION_MODIFICATION_REQUEST).len() > before
    })
    .await;
}

/// The network releases the session: PDU SESSION RESOURCE RELEASE COMMAND
/// with the PDU SESSION RELEASE COMMAND, whose 5GSM cause is returned.
async fn expect_session_release(gnb: &mut Gnb, ue: &mut Ue) -> u8 {
    let NGAP_PDU::InitiatingMessage(InitiatingMessage {
        value: InitiatingMessageValue::Id_PDUSessionResourceRelease(release),
        ..
    }) = gnb.recv().await
    else {
        panic!("expected a PDU session resource release command")
    };
    use PDUSessionResourceReleaseCommandProtocolIEs_EntryValue as R;
    let nas = find_ie!(release.protocol_i_es, R::Id_NAS_PDU).unwrap();
    let GmmBody::DlNasTransport { payload_container, .. } = ue.read(&nas.0).body else {
        panic!("expected DL NAS TRANSPORT")
    };
    match GsmMessage::decode(&payload_container).unwrap().body {
        GsmBody::ReleaseCommand { cause } => cause,
        other => panic!("expected a release command, got {other:?}"),
    }
}

/// The UE's PDU SESSION RELEASE COMPLETE.
async fn release_complete(gnb: &Gnb, ue: &mut Ue, amf_id: u64, psi: u8) {
    let complete = GsmMessage::new(psi, 0, GsmBody::ReleaseComplete);
    let mut ul = GmmMessage::new(GmmBody::UlNasTransport {
        payload_container_type: 1,
        payload_container: complete.encode().unwrap(),
    });
    ul.ies.set(iei::PDU_SESSION_ID, vec![psi]).unwrap();
    let nas = ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &ul);
    gnb.uplink_nas(amf_id, RAN_ID, nas).await;
}

/// A UPF that restarts and sets up the association again has lost its
/// sessions (TS 23.527 §4.4.2): the SMF releases them with cause #39
/// (reactivation requested), without PFCP deletions.
#[tokio::test]
async fn sessions_released_when_the_upf_restarts() {
    let core = Core::start_with_smf().await;
    let (upf, smf) = (core.upf.as_ref().unwrap(), core.smf.as_ref().unwrap());
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;
    active_session(&mut gnb, &mut ue, amf_id, upf, 1).await;

    upf.restart(true).await;
    assert_eq!(expect_session_release(&mut gnb, &mut ue).await, 39);
    release_complete(&gnb, &mut ue, amf_id, 1).await;
    until("the session released", || smf.session_count() == 0).await;
    assert!(upf.received(m::SESSION_DELETION_REQUEST).is_empty());
    assert!(smf.n4(0).is_associated());
}

/// A restart seen in a Heartbeat Response: the sessions are released and
/// the SMF sets up the association again.
#[tokio::test]
async fn upf_restart_seen_by_heartbeat() {
    let core = Core::start_with_smf().await;
    let (upf, smf) = (core.upf.as_ref().unwrap(), core.smf.as_ref().unwrap());
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;
    active_session(&mut gnb, &mut ue, amf_id, upf, 1).await;

    upf.restart(false).await;
    assert_eq!(expect_session_release(&mut gnb, &mut ue).await, 39);
    until("a new association", || {
        upf.received(m::ASSOCIATION_SETUP_REQUEST).len() == 2
    })
    .await;
    release_complete(&gnb, &mut ue, amf_id, 1).await;
    until("the session released", || smf.session_count() == 0).await;
    assert!(upf.received(m::SESSION_DELETION_REQUEST).is_empty());
}

/// The session's 5GSM answer: the reject cause, or `None` for an accept.
async fn establishment_answer(gnb: &mut Gnb, ue: &mut Ue, amf_id: u64, psi: u8) -> Option<u8> {
    establishment_answer_in(gnb, ue, amf_id, psi, SNssai::new(1, None))
        .await
        .err()
}

/// The session's 5GSM answer in `slice`: the accept's PDU address, or the
/// reject cause.
async fn establishment_answer_in(
    gnb: &mut Gnb,
    ue: &mut Ue,
    amf_id: u64,
    psi: u8,
    slice: SNssai,
) -> Result<Vec<u8>, u8> {
    establishment_answer_to(gnb, ue, amf_id, establishment_request_in(psi, slice)).await
}

/// The 5GSM answer to `request`: the accept's PDU address, or the reject
/// cause.
async fn establishment_answer_to(gnb: &mut Gnb, ue: &mut Ue, amf_id: u64, request: GmmMessage) -> Result<Vec<u8>, u8> {
    let nas = ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &request);
    gnb.uplink_nas(amf_id, RAN_ID, nas).await;
    let nas = match gnb.recv().await {
        NGAP_PDU::InitiatingMessage(InitiatingMessage {
            value: InitiatingMessageValue::Id_PDUSessionResourceSetup(setup),
            ..
        }) => {
            use PDUSessionResourceSetupRequestProtocolIEs_EntryValue as S;
            let items = find_ie!(setup.protocol_i_es, S::Id_PDUSessionResourceSetupListSUReq).unwrap();
            items.0[0].pdu_session_nas_pdu.as_ref().unwrap().0.clone()
        }
        NGAP_PDU::InitiatingMessage(InitiatingMessage {
            value: InitiatingMessageValue::Id_DownlinkNASTransport(dl),
            ..
        }) => {
            use DownlinkNASTransportProtocolIEs_EntryValue as D;
            find_ie!(dl.protocol_i_es, D::Id_NAS_PDU).unwrap().0.clone()
        }
        other => panic!("{other:?}"),
    };
    let GmmBody::DlNasTransport { payload_container, .. } = ue.read(&nas).body else {
        panic!("expected DL NAS TRANSPORT")
    };
    let m = GsmMessage::decode(&payload_container).unwrap();
    match m.body {
        GsmBody::EstablishmentAccept { .. } => Ok(m.ies.get(gsm::iei::PDU_ADDRESS).unwrap().to_vec()),
        GsmBody::EstablishmentReject { cause } => Err(cause),
        other => panic!("{other:?}"),
    }
}

/// Without the UDM, the subscription cannot be checked: the session is
/// rejected (#38), unless the DNN's settings may stand in for it.
#[tokio::test]
async fn no_udm_no_session() {
    let core = Core::start_with_smf_config(|c| c.udm_api_root = Some("http://127.0.0.1:1".into())).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;
    assert_eq!(establishment_answer(&mut gnb, &mut ue, amf_id, 1).await, Some(38));
    assert_eq!(core.smf.as_ref().unwrap().session_count(), 0);

    let core = Core::start_with_smf_config(|c| {
        c.udm_api_root = Some("http://127.0.0.1:1".into());
        c.dnns[0].local_subscription = true;
    })
    .await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;
    assert_eq!(establishment_answer(&mut gnb, &mut ue, amf_id, 1).await, None);
}

/// A DNN is served only in the slices it is configured for: no SMF serves
/// slice 1:000001 ("internet" only in slice 1), so the AMF selects none and
/// returns the request, not forwarded (#90, TS 24.501 §5.4.5.2.5).
#[tokio::test]
async fn dnn_only_in_its_slices() {
    let core = Core::start_with_smf().await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;
    let other = SNssai::new(1, Some([0, 0, 1]));
    let nas = ue.protect(
        header_type::INTEGRITY_PROTECTED_AND_CIPHERED,
        &establishment_request_in(1, other),
    );
    gnb.uplink_nas(amf_id, RAN_ID, nas).await;
    let back = ue.read(&gnb.downlink().await.nas);
    assert!(matches!(back.body, GmmBody::DlNasTransport { .. }), "{back:?}");
    assert_eq!(back.ies.get(iei::CAUSE), Some(&[90][..]));
    assert_eq!(core.smf.as_ref().unwrap().session_count(), 0);
}

/// One DNN in two slices with the same pool: one address each, not the
/// same one twice.
#[tokio::test]
async fn one_pool_for_a_dnn_in_two_slices() {
    let core = Core::start_with_smf_config(|c| {
        let mut other = c.dnns[0].clone();
        other.sd = Some("000001".into());
        c.dnns.push(other);
    })
    .await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;
    let a = establishment_answer_in(&mut gnb, &mut ue, amf_id, 1, SNssai::new(1, None)).await;
    let b = establishment_answer_in(&mut gnb, &mut ue, amf_id, 2, SNssai::new(1, Some([0, 0, 1]))).await;
    assert_eq!(a, Ok(vec![1, 10, 45, 0, 2]));
    assert_eq!(b, Ok(vec![1, 10, 45, 0, 3]));
}

/// A new establishment for a PDU session ID the SMF still has: the old SM
/// context goes (its PFCP session deleted, its address free again) and the
/// new one takes its place.
#[tokio::test]
async fn new_establishment_replaces_the_old_context() {
    let core = Core::start_with_smf().await;
    let (upf, smf) = (core.upf.as_ref().unwrap(), core.smf.as_ref().unwrap());
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;
    active_session(&mut gnb, &mut ue, amf_id, upf, 1).await;

    let again = establishment_answer_in(&mut gnb, &mut ue, amf_id, 1, SNssai::new(1, None)).await;
    assert_eq!(again, Ok(vec![1, 10, 45, 0, 2]), "the old address, free again");
    assert_eq!(upf.received(m::SESSION_DELETION_REQUEST).len(), 1);
    assert_eq!(upf.received(m::SESSION_ESTABLISHMENT_REQUEST).len(), 2);
    assert_eq!(smf.session_count(), 1);
}

/// The network releases the session of a UE in CM-IDLE (here because the
/// UPF restarted): with the skip indicator the AMF does not page; the SMF
/// releases the session and notifies the AMF (SMContextStatusNotify), so
/// the UE's next SERVICE ACCEPT shows the session gone.
#[tokio::test]
async fn idle_session_released_by_the_network() {
    let core = Core::start_with_smf().await;
    let (upf, smf) = (core.upf.as_ref().unwrap(), core.smf.as_ref().unwrap());
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let guti = idle_with_session(&mut gnb, &mut ue, upf).await;

    upf.restart(true).await;
    until("the session released", || smf.session_count() == 0).await;
    assert!(
        tokio::time::timeout(Duration::from_millis(300), gnb.recv())
            .await
            .is_err(),
        "no paging"
    );

    gnb.initial_ue_message(RAN_ID + 1, service_request(&mut ue, s_tmsi(&guti), 1))
        .await;
    let nas = match gnb.recv().await {
        NGAP_PDU::InitiatingMessage(InitiatingMessage {
            value: InitiatingMessageValue::Id_InitialContextSetup(ics),
            ..
        }) => {
            use InitialContextSetupRequestProtocolIEs_EntryValue as C;
            assert!(find_ie!(ics.protocol_i_es, C::Id_PDUSessionResourceSetupListCxtReq).is_none());
            find_ie!(ics.protocol_i_es, C::Id_NAS_PDU).unwrap().0.clone()
        }
        NGAP_PDU::InitiatingMessage(InitiatingMessage {
            value: InitiatingMessageValue::Id_DownlinkNASTransport(dl),
            ..
        }) => {
            use DownlinkNASTransportProtocolIEs_EntryValue as D;
            find_ie!(dl.protocol_i_es, D::Id_NAS_PDU).unwrap().0.clone()
        }
        other => panic!("{other:?}"),
    };
    let accept = ue.read(&nas);
    assert_eq!(accept.body, GmmBody::ServiceAccept);
    assert_eq!(accept.ies.get(iei::PDU_SESSION_STATUS), Some(&[0u8, 0][..]));
}

/// The user plane security policy reaches the gNB: here the DNN requires
/// integrity protection, which the UE does at its full rate.
#[tokio::test]
async fn up_security_policy_to_the_gnb() {
    let core = Core::start_with_smf_config(|c| {
        c.dnns[0].up_integrity = corus_smf::security::Protection::Required;
        c.dnns[0].up_confidentiality = corus_smf::security::Protection::NotNeeded;
    })
    .await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;
    let request = ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &establishment_request(1));
    gnb.uplink_nas(amf_id, RAN_ID, request).await;
    let NGAP_PDU::InitiatingMessage(InitiatingMessage {
        value: InitiatingMessageValue::Id_PDUSessionResourceSetup(setup),
        ..
    }) = gnb.recv().await
    else {
        panic!("expected a PDU session resource setup request")
    };
    use PDUSessionResourceSetupRequestProtocolIEs_EntryValue as S;
    let items = find_ie!(setup.protocol_i_es, S::Id_PDUSessionResourceSetupListSUReq).unwrap();
    let transfer: PDUSessionResourceSetupRequestTransfer =
        decode_value(&items.0[0].pdu_session_resource_setup_request_transfer.0).unwrap();
    use PDUSessionResourceSetupRequestTransferProtocolIEs_EntryValue as T;
    let indication = find_ie!(transfer.protocol_i_es, T::Id_SecurityIndication).unwrap();
    assert_eq!(
        indication.integrity_protection_indication.0,
        IntegrityProtectionIndication::REQUIRED
    );
    assert_eq!(
        indication.confidentiality_protection_indication.0,
        ConfidentialityProtectionIndication::NOT_NEEDED
    );
    assert_eq!(
        indication.maximum_integrity_protected_data_rate_ul,
        Some(MaximumIntegrityProtectedDataRate(
            MaximumIntegrityProtectedDataRate::MAXIMUM_UE_RATE
        ))
    );
}

/// The gNB lost the session's tunnel (an Error Indication, which the UPF
/// reports): the SMF buffers the downlink, and the next downlink data sets
/// the user plane up again through the AMF. A report for another tunnel
/// changes nothing.
#[tokio::test]
async fn error_indication_restores_the_user_plane() {
    let core = Core::start_with_smf().await;
    let upf = core.upf.as_ref().unwrap();
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;
    active_session(&mut gnb, &mut ue, amf_id, upf, 1).await;
    let modifications = upf.received(m::SESSION_MODIFICATION_REQUEST).len();

    upf.report_error_indication(GNB_N3, GNB_TEID + 1).await;
    until("the SMF's answer", || {
        upf.received(m::SESSION_REPORT_RESPONSE).len() == 1
    })
    .await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        upf.received(m::SESSION_MODIFICATION_REQUEST).len(),
        modifications,
        "another tunnel"
    );

    upf.report_error_indication(GNB_N3, GNB_TEID).await;
    until("buffered downlink", || {
        last_far_action(upf) == Some(apply_action::BUFF | apply_action::NOCP)
    })
    .await;
    upf.report_downlink_data().await;
    let NGAP_PDU::InitiatingMessage(InitiatingMessage {
        value: InitiatingMessageValue::Id_PDUSessionResourceSetup(setup),
        ..
    }) = gnb.recv().await
    else {
        panic!("expected a PDU session resource setup request")
    };
    use PDUSessionResourceSetupRequestProtocolIEs_EntryValue as S;
    let items = find_ie!(setup.protocol_i_es, S::Id_PDUSessionResourceSetupListSUReq).unwrap();
    assert_eq!(items.0[0].pdu_session_id.0, 1);
}

/// The 5GSM answer to an establishment request of this PDU session type:
/// the accept (its 5GSM cause), or the reject cause.
async fn answer_for_type(gnb: &mut Gnb, ue: &mut Ue, amf_id: u64, psi: u8, ty: u8) -> Result<Option<u8>, u8> {
    let mut sm = GsmMessage::new(
        psi,
        1,
        GsmBody::EstablishmentRequest {
            integrity_protection_max_data_rate: [0xff, 0xff],
        },
    );
    sm.ies.set(gsm::iei::PDU_SESSION_TYPE, vec![ty]).unwrap();
    let mut ul = GmmMessage::new(GmmBody::UlNasTransport {
        payload_container_type: 1,
        payload_container: sm.encode().unwrap(),
    });
    ul.ies.set(iei::PDU_SESSION_ID, vec![psi]).unwrap();
    ul.ies.set(iei::REQUEST_TYPE, vec![1]).unwrap();
    ul.ies.set(iei::S_NSSAI, SNssai::new(1, None).encode()).unwrap();
    ul.ies.set(iei::DNN, b"\x08internet".to_vec()).unwrap();
    gnb.uplink_nas(
        amf_id,
        RAN_ID,
        ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &ul),
    )
    .await;
    let nas = match gnb.recv().await {
        NGAP_PDU::InitiatingMessage(InitiatingMessage {
            value: InitiatingMessageValue::Id_PDUSessionResourceSetup(setup),
            ..
        }) => {
            use PDUSessionResourceSetupRequestProtocolIEs_EntryValue as S;
            let items = find_ie!(setup.protocol_i_es, S::Id_PDUSessionResourceSetupListSUReq).unwrap();
            items.0[0].pdu_session_nas_pdu.as_ref().unwrap().0.clone()
        }
        NGAP_PDU::InitiatingMessage(InitiatingMessage {
            value: InitiatingMessageValue::Id_DownlinkNASTransport(dl),
            ..
        }) => {
            use DownlinkNASTransportProtocolIEs_EntryValue as D;
            find_ie!(dl.protocol_i_es, D::Id_NAS_PDU).unwrap().0.clone()
        }
        other => panic!("{other:?}"),
    };
    let GmmBody::DlNasTransport { payload_container, .. } = ue.read(&nas).body else {
        panic!("expected DL NAS TRANSPORT")
    };
    let m = GsmMessage::decode(&payload_container).unwrap();
    match m.body {
        GsmBody::EstablishmentAccept { pdu_session_type, .. } => {
            assert_eq!(pdu_session_type, 1, "IPv4");
            Ok(m.ies.get(gsm::iei::CAUSE).map(|c| c[0]))
        }
        GsmBody::EstablishmentReject { cause } => Err(cause),
        other => panic!("{other:?}"),
    }
}

/// A DNN with IPv4 addresses only: IPv4v6 is accepted as IPv4 with #50,
/// IPv6 rejected with #50 (TS 24.501 §6.4.1.3).
#[tokio::test]
async fn ipv4_only_sessions() {
    let core = Core::start_with_smf_tweak(Box::new(|c: &mut corus_smf::Config| c.dnns[0].ipv6_pool = None)).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;
    assert_eq!(answer_for_type(&mut gnb, &mut ue, amf_id, 1, 3).await, Ok(Some(50)));
    assert_eq!(answer_for_type(&mut gnb, &mut ue, amf_id, 2, 2).await, Err(50));
    assert_eq!(core.smf.as_ref().unwrap().session_count(), 1);
}

/// The UE's PDU SESSION MODIFICATION REQUEST for session 1, with `ies`.
async fn modification_request(gnb: &Gnb, ue: &mut Ue, amf_id: u64, pti: u8, ies: &[(u8, Vec<u8>)]) {
    let mut sm = GsmMessage::new(1, pti, GsmBody::ModificationRequest);
    for (iei, value) in ies {
        sm.ies.set(*iei, value.clone()).unwrap();
    }
    let mut ul = GmmMessage::new(GmmBody::UlNasTransport {
        payload_container_type: 1,
        payload_container: sm.encode().unwrap(),
    });
    ul.ies.set(iei::PDU_SESSION_ID, vec![1]).unwrap();
    gnb.uplink_nas(
        amf_id,
        RAN_ID,
        ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &ul),
    )
    .await;
}

/// UE-requested PDU session modification: capabilities are accepted with a
/// MODIFICATION COMMAND carrying the request's PTI; requested QoS is
/// rejected (#32) without a PCF to ask.
#[tokio::test]
async fn ue_requested_modification() {
    let core = Core::start_with_smf().await;
    let upf = core.upf.as_ref().unwrap();
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;
    active_session(&mut gnb, &mut ue, amf_id, upf, 1).await;

    // 5GSM capability, and the maximum number of packet filters.
    modification_request(
        &gnb,
        &mut ue,
        amf_id,
        7,
        &[(0x28, vec![0x00]), (0x55, vec![0x00, 0x40])],
    )
    .await;
    let answer = gsm_in(&mut ue, &gnb.downlink().await.nas);
    assert_eq!(answer.body, GsmBody::ModificationCommand);
    assert_eq!(answer.pti, 7);

    // A requested QoS rule (create, one match-all filter, QFI 1).
    let rule = vec![0x05, 0x00, 0x06, 0x21, 0x31, 0x01, 0x01, 0x10, 0x01];
    modification_request(&gnb, &mut ue, amf_id, 8, &[(0x7a, rule)]).await;
    let answer = gsm_in(&mut ue, &gnb.downlink().await.nas);
    assert_eq!(answer.body, GsmBody::ModificationReject { cause: 32 });
    assert_eq!(answer.pti, 8);
}

/// A 5GSM message for session 1, from the UE.
async fn gsm_up(gnb: &Gnb, ue: &mut Ue, amf_id: u64, sm: GsmMessage) {
    let mut ul = GmmMessage::new(GmmBody::UlNasTransport {
        payload_container_type: 1,
        payload_container: sm.encode().unwrap(),
    });
    ul.ies.set(iei::PDU_SESSION_ID, vec![sm.pdu_session_id]).unwrap();
    gnb.uplink_nas(
        amf_id,
        RAN_ID,
        ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &ul),
    )
    .await;
}

/// 5GSM STATUS (TS 24.501 §7.4, §6.5.3): an unexpected message gets #98;
/// the UE's STATUS #43 (no such session) releases the session.
#[tokio::test]
async fn gsm_status() {
    let core = Core::start_with_smf().await;
    let (upf, smf) = (core.upf.as_ref().unwrap(), core.smf.as_ref().unwrap());
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;
    active_session(&mut gnb, &mut ue, amf_id, upf, 1).await;

    gsm_up(
        &gnb,
        &mut ue,
        amf_id,
        GsmMessage::new(1, 5, GsmBody::ReleaseCommand { cause: 36 }),
    )
    .await;
    let answer = gsm_in(&mut ue, &gnb.downlink().await.nas);
    assert_eq!(answer.body, GsmBody::Status { cause: 98 });
    assert_eq!(answer.pti, 5);

    gsm_up(
        &gnb,
        &mut ue,
        amf_id,
        GsmMessage::new(1, 0, GsmBody::Status { cause: 43 }),
    )
    .await;
    until("the session released", || smf.session_count() == 0).await;
    until("the PFCP session deleted", || {
        !upf.received(m::SESSION_DELETION_REQUEST).is_empty()
    })
    .await;
}

/// T3592 (TS 24.501 §6.3.3.5): a PDU SESSION RELEASE COMMAND the UE does
/// not answer is sent again four times, then the session is released here.
#[tokio::test]
async fn release_command_sent_again_then_given_up() {
    let core = Core::start_with_smf_config(|c| c.t3592 = 1).await;
    let (upf, smf) = (core.upf.as_ref().unwrap(), core.smf.as_ref().unwrap());
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;
    active_session(&mut gnb, &mut ue, amf_id, upf, 1).await;

    upf.restart(true).await;
    assert_eq!(expect_session_release(&mut gnb, &mut ue).await, 39);
    for _ in 0..4 {
        let again = gsm_in(&mut ue, &gnb.downlink().await.nas);
        assert_eq!(again.body, GsmBody::ReleaseCommand { cause: 39 });
    }
    assert_eq!(smf.session_count(), 1, "until the last T3592 expires");
    for _ in 0..300 {
        if smf.session_count() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(smf.session_count(), 0);
}

/// UE-requested release (TS 23.502 §4.3.4.2): the PFCP session goes before
/// the RELEASE COMMAND, and once only.
#[tokio::test]
async fn ue_requested_release_frees_the_user_plane_first() {
    let core = Core::start_with_smf().await;
    let (upf, smf) = (core.upf.as_ref().unwrap(), core.smf.as_ref().unwrap());
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;
    active_session(&mut gnb, &mut ue, amf_id, upf, 1).await;

    gsm_up(&gnb, &mut ue, amf_id, GsmMessage::new(1, 3, GsmBody::ReleaseRequest)).await;
    assert_eq!(expect_session_release(&mut gnb, &mut ue).await, 36);
    assert_eq!(upf.received(m::SESSION_DELETION_REQUEST).len(), 1, "before the command");
    release_complete(&gnb, &mut ue, amf_id, 1).await;
    until("the session released", || smf.session_count() == 0).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(upf.received(m::SESSION_DELETION_REQUEST).len(), 1);
}

/// PDU SESSION RESOURCE SETUP RESPONSE with the gNB's tunnel, and the QoS
/// flows `failed` it could not set up.
fn setup_response_failing(amf_ue_ngap_id: u64, psi: u8, failed: &[u8]) -> NGAP_PDU {
    let mut transfer: PDUSessionResourceSetupResponseTransfer =
        decode_value(&setup_response_transfer(GNB_TEID)).unwrap();
    transfer.qos_flow_failed_to_setup_list = Some(QosFlowListWithCause(
        failed
            .iter()
            .map(|q| QosFlowWithCauseItem {
                qos_flow_identifier: QosFlowIdentifier(*q),
                cause: Cause::RadioNetwork(CauseRadioNetwork(CauseRadioNetwork::UNSPECIFIED)),
                ie_extensions: None,
            })
            .collect(),
    ));
    let NGAP_PDU::SuccessfulOutcome(mut outcome) = setup_response(amf_ue_ngap_id, psi) else {
        unreachable!()
    };
    let SuccessfulOutcomeValue::Id_PDUSessionResourceSetup(response) = &mut outcome.value else {
        unreachable!()
    };
    for ie in &mut response.protocol_i_es.0 {
        if let PDUSessionResourceSetupResponseProtocolIEs_EntryValue::Id_PDUSessionResourceSetupListSURes(list) =
            &mut ie.value
        {
            list.0[0].pdu_session_resource_setup_response_transfer =
                PDUSessionResourceSetupItemSUResPDUSessionResourceSetupResponseTransfer(
                    encode_value(&transfer).unwrap(),
                );
        }
    }
    NGAP_PDU::SuccessfulOutcome(outcome)
}

/// A QoS flow the gNB could not set up (TS 23.502 §4.3.2.2.1): its PCC
/// rule goes from the UPF and, by a MODIFICATION COMMAND, from the UE.
#[tokio::test]
async fn qos_flows_the_gnb_failed_are_removed() {
    let core = Core::start_with_pcf(
        r#"
        [[sm-policies]]
        subscriber-category = "gold"
        5qi = 8
        [[pcc-rules]]
        id = "voice"
        subscriber-category = "gold"
        precedence = 10
        flows = ["permit out 17 from 10.201.0.2 5000 to assigned"]
        5qi = 1
        max-bitrate-uplink = "128 Kbps"
        max-bitrate-downlink = "128 Kbps"
        guaranteed-bitrate-uplink = "64 Kbps"
        guaranteed-bitrate-downlink = "64 Kbps"
        "#,
    )
    .await;
    let upf = core.upf.as_ref().unwrap();
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;
    let request = ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &establishment_request(1));
    gnb.uplink_nas(amf_id, RAN_ID, request).await;
    let NGAP_PDU::InitiatingMessage(InitiatingMessage {
        value: InitiatingMessageValue::Id_PDUSessionResourceSetup(setup),
        ..
    }) = gnb.recv().await
    else {
        panic!("expected a PDU session resource setup request")
    };
    use PDUSessionResourceSetupRequestProtocolIEs_EntryValue as S;
    let items = find_ie!(setup.protocol_i_es, S::Id_PDUSessionResourceSetupListSUReq).unwrap();
    let accept = gsm_in(&mut ue, &items.0[0].pdu_session_nas_pdu.as_ref().unwrap().0);
    assert!(matches!(accept.body, GsmBody::EstablishmentAccept { .. }));

    gnb.send(setup_response_failing(amf_id, 1, &[2])).await;
    let command = gsm_in(&mut ue, &gnb.downlink().await.nas);
    assert_eq!(command.body, GsmBody::ModificationCommand);
    let rules = command.ies.get(gsm::iei::AUTHORIZED_QOS_RULES).unwrap();
    assert_eq!(rules[3] >> 5, 0b010, "the voice rule deleted");
    let flows = command.ies.get(gsm::iei::AUTHORIZED_QOS_FLOW_DESCRIPTIONS).unwrap();
    assert_eq!(flows, [2, 0b010 << 5, 0], "QFI 2 deleted");
    until("the voice PDRs gone from the UPF", || {
        upf.received(m::SESSION_MODIFICATION_REQUEST)
            .iter()
            .any(|r| r.ie(t::REMOVE_PDR).is_some() && r.ie(t::REMOVE_QER).is_some())
    })
    .await;
}

/// A GTP tunnel at the gNB's N3 address.
fn gnb_tunnel(teid: u32) -> UPTransportLayerInformation {
    UPTransportLayerInformation::GTPTunnel(GTPTunnel {
        transport_layer_address: TransportLayerAddress(BitVec::from_slice(&GNB_N3.octets())),
        gtp_teid: GTP_TEID(teid.to_be_bytes().to_vec()),
        ie_extensions: None,
    })
}

/// gNB-initiated modification (TS 23.502 §4.3.3.2): a new downlink tunnel
/// reaches the UPF, and the SMF's confirm the gNB.
#[tokio::test]
async fn modify_indication_from_the_gnb() {
    let core = Core::start_with_smf().await;
    let upf = core.upf.as_ref().unwrap();
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;
    active_session(&mut gnb, &mut ue, amf_id, upf, 1).await;

    let transfer = PDUSessionResourceModifyIndicationTransfer {
        dl_qos_flow_per_tnl_information: QosFlowPerTNLInformation {
            up_transport_layer_information: gnb_tunnel(GNB_TEID + 5),
            associated_qos_flow_list: AssociatedQosFlowList(vec![AssociatedQosFlowItem {
                qos_flow_identifier: QosFlowIdentifier(1),
                qos_flow_mapping_indication: None,
                ie_extensions: None,
            }]),
            ie_extensions: None,
        },
        additional_dl_qos_flow_per_tnl_information: None,
        ie_extensions: None,
    };
    use PDUSessionResourceModifyIndicationProtocolIEs_EntryValue as I;
    let item = PDUSessionResourceModifyItemModInd {
        pdu_session_id: PDUSessionID(1),
        pdu_session_resource_modify_indication_transfer:
            PDUSessionResourceModifyItemModIndPDUSessionResourceModifyIndicationTransfer(
                encode_value(&transfer).unwrap(),
            ),
        ie_extensions: None,
    };
    let ies = ies!(PDUSessionResourceModifyIndicationProtocolIEs, PDUSessionResourceModifyIndicationProtocolIEs_Entry, I;
        (ID_AMF_UE_NGAP_ID, REJECT, Id_AMF_UE_NGAP_ID(AMF_UE_NGAP_ID(amf_id))),
        (ID_RAN_UE_NGAP_ID, REJECT, Id_RAN_UE_NGAP_ID(RAN_UE_NGAP_ID(RAN_ID))),
        (ID_PDU_SESSION_RESOURCE_MODIFY_LIST_MOD_IND, REJECT, Id_PDUSessionResourceModifyListModInd(PDUSessionResourceModifyListModInd(vec![item]))),
    );
    gnb.send(initiating(
        ID_PDU_SESSION_RESOURCE_MODIFY_INDICATION,
        InitiatingMessageValue::Id_PDUSessionResourceModifyIndication(PDUSessionResourceModifyIndication {
            protocol_i_es: ies,
        }),
    ))
    .await;

    let NGAP_PDU::SuccessfulOutcome(SuccessfulOutcome {
        value: SuccessfulOutcomeValue::Id_PDUSessionResourceModifyIndication(confirm),
        ..
    }) = gnb.recv().await
    else {
        panic!("expected a PDU session resource modify confirm")
    };
    use PDUSessionResourceModifyConfirmProtocolIEs_EntryValue as C;
    let items = find_ie!(confirm.protocol_i_es, C::Id_PDUSessionResourceModifyListModCfm).unwrap();
    let transfer: PDUSessionResourceModifyConfirmTransfer =
        decode_value(&items.0[0].pdu_session_resource_modify_confirm_transfer.0).unwrap();
    assert_eq!(transfer.qos_flow_modify_confirm_list.0[0].qos_flow_identifier.0, 1);
    let far = upf.received(m::SESSION_MODIFICATION_REQUEST).last().unwrap().clone();
    let ohc = far
        .ie(t::UPDATE_FAR)
        .and_then(|f| f.child(t::UPDATE_FORWARDING_PARAMETERS))
        .and_then(|p| p.child(t::OUTER_HEADER_CREATION))
        .unwrap();
    assert_eq!(OuterHeaderCreation::from_ie(ohc).unwrap().teid, GNB_TEID + 5);
}

/// PDU SESSION RESOURCE NOTIFY for session 1: flows released, or the
/// session's resources released.
fn notify(amf_id: u64, released_flows: &[u8], session_released: bool) -> NGAP_PDU {
    use PDUSessionResourceNotifyProtocolIEs_EntryValue as N;
    let mut ies = ies!(PDUSessionResourceNotifyProtocolIEs, PDUSessionResourceNotifyProtocolIEs_Entry, N;
        (ID_AMF_UE_NGAP_ID, REJECT, Id_AMF_UE_NGAP_ID(AMF_UE_NGAP_ID(amf_id))),
        (ID_RAN_UE_NGAP_ID, REJECT, Id_RAN_UE_NGAP_ID(RAN_UE_NGAP_ID(RAN_ID))),
    );
    let cause = || Cause::RadioNetwork(CauseRadioNetwork(CauseRadioNetwork::UNSPECIFIED));
    if session_released {
        let transfer = PDUSessionResourceNotifyReleasedTransfer {
            cause: cause(),
            ie_extensions: None,
        };
        ies.0.push(PDUSessionResourceNotifyProtocolIEs_Entry {
            id: ProtocolIE_ID(ID_PDU_SESSION_RESOURCE_RELEASED_LIST_NOT),
            criticality: Criticality(Criticality::IGNORE),
            value: N::Id_PDUSessionResourceReleasedListNot(PDUSessionResourceReleasedListNot(vec![
                PDUSessionResourceReleasedItemNot {
                    pdu_session_id: PDUSessionID(1),
                    pdu_session_resource_notify_released_transfer:
                        PDUSessionResourceReleasedItemNotPDUSessionResourceNotifyReleasedTransfer(
                            encode_value(&transfer).unwrap(),
                        ),
                    ie_extensions: None,
                },
            ])),
        });
    } else {
        let transfer = PDUSessionResourceNotifyTransfer {
            qos_flow_notify_list: None,
            qos_flow_released_list: Some(QosFlowListWithCause(
                released_flows
                    .iter()
                    .map(|q| QosFlowWithCauseItem {
                        qos_flow_identifier: QosFlowIdentifier(*q),
                        cause: cause(),
                        ie_extensions: None,
                    })
                    .collect(),
            )),
            ie_extensions: None,
        };
        ies.0.push(PDUSessionResourceNotifyProtocolIEs_Entry {
            id: ProtocolIE_ID(ID_PDU_SESSION_RESOURCE_NOTIFY_LIST),
            criticality: Criticality(Criticality::REJECT),
            value: N::Id_PDUSessionResourceNotifyList(PDUSessionResourceNotifyList(vec![
                PDUSessionResourceNotifyItem {
                    pdu_session_id: PDUSessionID(1),
                    pdu_session_resource_notify_transfer: PDUSessionResourceNotifyItemPDUSessionResourceNotifyTransfer(
                        encode_value(&transfer).unwrap(),
                    ),
                    ie_extensions: None,
                },
            ])),
        });
    }
    initiating(
        ID_PDU_SESSION_RESOURCE_NOTIFY,
        InitiatingMessageValue::Id_PDUSessionResourceNotify(PDUSessionResourceNotify { protocol_i_es: ies }),
    )
}

/// The gNB released the session's resources (PDU SESSION RESOURCE NOTIFY):
/// the SMF releases the session towards the UE.
#[tokio::test]
async fn session_released_by_the_gnb() {
    let core = Core::start_with_smf().await;
    let upf = core.upf.as_ref().unwrap();
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;
    active_session(&mut gnb, &mut ue, amf_id, upf, 1).await;

    gnb.send(notify(amf_id, &[], true)).await;
    let command = gsm_in(&mut ue, &gnb.downlink().await.nas);
    assert_eq!(command.body, GsmBody::ReleaseCommand { cause: 36 });
}

/// The gNB released a QoS flow (PDU SESSION RESOURCE NOTIFY): its PCC rule
/// goes, from the UPF and the UE.
#[tokio::test]
async fn qos_flow_released_by_the_gnb() {
    let core = Core::start_with_pcf(
        r#"
        [[sm-policies]]
        subscriber-category = "gold"
        5qi = 8
        [[pcc-rules]]
        id = "voice"
        subscriber-category = "gold"
        precedence = 10
        flows = ["permit out 17 from 10.201.0.2 5000 to assigned"]
        5qi = 1
        max-bitrate-uplink = "128 Kbps"
        max-bitrate-downlink = "128 Kbps"
        guaranteed-bitrate-uplink = "64 Kbps"
        guaranteed-bitrate-downlink = "64 Kbps"
        "#,
    )
    .await;
    let upf = core.upf.as_ref().unwrap();
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;
    active_session(&mut gnb, &mut ue, amf_id, upf, 1).await;

    gnb.send(notify(amf_id, &[2], false)).await;
    let command = gsm_in(&mut ue, &gnb.downlink().await.nas);
    assert_eq!(command.body, GsmBody::ModificationCommand);
    let flows = command.ies.get(gsm::iei::AUTHORIZED_QOS_FLOW_DESCRIPTIONS).unwrap();
    assert_eq!(flows, [2, 0b010 << 5, 0], "QFI 2 deleted");
}

/// PDU SESSION RESOURCE SETUP RESPONSE whose transfer puts QoS flows `qfis`
/// on an additional downlink tunnel (dual connectivity) with `teid`.
fn setup_response_dual(amf_ue_ngap_id: u64, psi: u8, teid: u32, qfis: &[u8]) -> NGAP_PDU {
    let mut transfer: PDUSessionResourceSetupResponseTransfer =
        decode_value(&setup_response_transfer(GNB_TEID)).unwrap();
    transfer.additional_dl_qos_flow_per_tnl_information =
        Some(QosFlowPerTNLInformationList(vec![QosFlowPerTNLInformationItem {
            qos_flow_per_tnl_information: QosFlowPerTNLInformation {
                up_transport_layer_information: gnb_tunnel(teid),
                associated_qos_flow_list: AssociatedQosFlowList(
                    qfis.iter()
                        .map(|q| AssociatedQosFlowItem {
                            qos_flow_identifier: QosFlowIdentifier(*q),
                            qos_flow_mapping_indication: None,
                            ie_extensions: None,
                        })
                        .collect(),
                ),
                ie_extensions: None,
            },
            ie_extensions: None,
        }]));
    let NGAP_PDU::SuccessfulOutcome(mut outcome) = setup_response(amf_ue_ngap_id, psi) else {
        unreachable!()
    };
    let SuccessfulOutcomeValue::Id_PDUSessionResourceSetup(response) = &mut outcome.value else {
        unreachable!()
    };
    for ie in &mut response.protocol_i_es.0 {
        if let PDUSessionResourceSetupResponseProtocolIEs_EntryValue::Id_PDUSessionResourceSetupListSURes(list) =
            &mut ie.value
        {
            list.0[0].pdu_session_resource_setup_response_transfer =
                PDUSessionResourceSetupItemSUResPDUSessionResourceSetupResponseTransfer(
                    encode_value(&transfer).unwrap(),
                );
        }
    }
    NGAP_PDU::SuccessfulOutcome(outcome)
}

/// Whether the UPF got an Update PDR pointing a PDR at FAR `far`.
fn pdr_to_far(upf: &FakeUpf, far: u64) -> bool {
    upf.received(m::SESSION_MODIFICATION_REQUEST).iter().any(|r| {
        r.all(t::UPDATE_PDR)
            .any(|p| p.child(t::FAR_ID).and_then(|f| corus_pfcp::ies::read_uint(f).ok()) == Some(far))
    })
}

/// Dual connectivity (TS 38.413 §9.3.4.2): the voice flow on an additional
/// tunnel gets its own FAR, which goes when the user plane does.
#[tokio::test]
async fn additional_downlink_tunnel() {
    let core = Core::start_with_pcf(
        r#"
        [[sm-policies]]
        subscriber-category = "gold"
        5qi = 8
        [[pcc-rules]]
        id = "voice"
        subscriber-category = "gold"
        precedence = 10
        flows = ["permit out 17 from 10.201.0.2 5000 to assigned"]
        5qi = 1
        max-bitrate-uplink = "128 Kbps"
        max-bitrate-downlink = "128 Kbps"
        guaranteed-bitrate-uplink = "64 Kbps"
        guaranteed-bitrate-downlink = "64 Kbps"
        "#,
    )
    .await;
    let upf = core.upf.as_ref().unwrap();
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;
    let request = ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &establishment_request(1));
    gnb.uplink_nas(amf_id, RAN_ID, request).await;
    let NGAP_PDU::InitiatingMessage(InitiatingMessage {
        value: InitiatingMessageValue::Id_PDUSessionResourceSetup(setup),
        ..
    }) = gnb.recv().await
    else {
        panic!("expected a PDU session resource setup request")
    };
    use PDUSessionResourceSetupRequestProtocolIEs_EntryValue as S;
    let items = find_ie!(setup.protocol_i_es, S::Id_PDUSessionResourceSetupListSUReq).unwrap();
    gsm_in(&mut ue, &items.0[0].pdu_session_nas_pdu.as_ref().unwrap().0);

    gnb.send(setup_response_dual(amf_id, 1, GNB_TEID + 9, &[2])).await;
    until("a FAR for the additional tunnel", || {
        upf.received(m::SESSION_MODIFICATION_REQUEST).iter().any(|r| {
            r.all(t::CREATE_FAR).any(|f| {
                f.child(t::FORWARDING_PARAMETERS)
                    .and_then(|p| p.child(t::OUTER_HEADER_CREATION))
                    .and_then(|o| OuterHeaderCreation::from_ie(o).ok())
                    .is_some_and(|o| o.teid == GNB_TEID + 9)
            })
        })
    })
    .await;
    assert!(pdr_to_far(upf, 10), "the voice flow's downlink PDR on FAR 10");
    assert!(!pdr_to_far(upf, 2));

    // AN release: the PDR back on FAR 2, FAR 10 removed.
    gnb.ue_context_release_request(amf_id, RAN_ID).await;
    gnb.expect_release().await;
    gnb.ue_context_release_complete(amf_id, RAN_ID).await;
    until("the additional FAR removed", || {
        upf.received(m::SESSION_MODIFICATION_REQUEST)
            .iter()
            .any(|r| r.ie(t::REMOVE_FAR).is_some())
    })
    .await;
    assert!(pdr_to_far(upf, 2));
}

// ---- SM policy (TS 29.512), against a fake PCF ---------------------------

/// A decision: the session rule, and a GBR voice rule with QoS notification
/// control.
fn voice_decision() -> serde_json::Value {
    serde_json::json!({
        "sessRules": { "s1": {
            "sessRuleId": "s1",
            "authSessAmbr": { "uplink": "100 Mbps", "downlink": "100 Mbps" },
            "authDefQos": { "5qi": 9, "arp": { "priorityLevel": 8, "preemptCap": "MAY_PREEMPT", "preemptVuln": "PREEMPTABLE" } },
        } },
        "pccRules": { "voice": {
            "pccRuleId": "voice",
            "flowInfos": [{ "flowDescription": "permit out 17 from 10.201.0.2 5000 to assigned", "flowDirection": "BIDIRECTIONAL" }],
            "precedence": 10,
            "refQosData": ["qos-voice"],
        } },
        "qosDecs": { "qos-voice": {
            "qosId": "qos-voice", "5qi": 1, "arp": { "priorityLevel": 2 }, "qnc": true,
            "maxbrUl": "128 Kbps", "maxbrDl": "128 Kbps", "gbrUl": "64 Kbps", "gbrDl": "64 Kbps",
        } },
    })
}

/// A session decision only.
fn plain_decision() -> serde_json::Value {
    let mut d = voice_decision();
    d.as_object_mut().unwrap().remove("pccRules");
    d.as_object_mut().unwrap().remove("qosDecs");
    d
}

/// The gNB's next PDU SESSION RESOURCE MODIFY REQUEST: its item.
async fn modify_request_item(gnb: &mut Gnb) -> PDUSessionResourceModifyItemModReq {
    loop {
        if let NGAP_PDU::InitiatingMessage(InitiatingMessage {
            value: InitiatingMessageValue::Id_PDUSessionResourceModify(m),
            ..
        }) = gnb.recv().await
        {
            use PDUSessionResourceModifyRequestProtocolIEs_EntryValue as V;
            let items = find_ie!(m.protocol_i_es, V::Id_PDUSessionResourceModifyListModReq).unwrap();
            return items.0[0].clone();
        }
    }
}

/// PDU SESSION RESOURCE NOTIFY: GBR QoS flow `qfi` is (not) fulfilled.
fn notify_gbr(amf_id: u64, qfi: u8, fulfilled: bool) -> NGAP_PDU {
    use PDUSessionResourceNotifyProtocolIEs_EntryValue as N;
    let mut ies = ies!(PDUSessionResourceNotifyProtocolIEs, PDUSessionResourceNotifyProtocolIEs_Entry, N;
        (ID_AMF_UE_NGAP_ID, REJECT, Id_AMF_UE_NGAP_ID(AMF_UE_NGAP_ID(amf_id))),
        (ID_RAN_UE_NGAP_ID, REJECT, Id_RAN_UE_NGAP_ID(RAN_UE_NGAP_ID(RAN_ID))),
    );
    let transfer = PDUSessionResourceNotifyTransfer {
        qos_flow_notify_list: Some(QosFlowNotifyList(vec![QosFlowNotifyItem {
            qos_flow_identifier: QosFlowIdentifier(qfi),
            notification_cause: NotificationCause(if fulfilled {
                NotificationCause::FULFILLED
            } else {
                NotificationCause::NOT_FULFILLED
            }),
            ie_extensions: None,
        }])),
        qos_flow_released_list: None,
        ie_extensions: None,
    };
    ies.0.push(PDUSessionResourceNotifyProtocolIEs_Entry {
        id: ProtocolIE_ID(ID_PDU_SESSION_RESOURCE_NOTIFY_LIST),
        criticality: Criticality(Criticality::REJECT),
        value: N::Id_PDUSessionResourceNotifyList(PDUSessionResourceNotifyList(vec![PDUSessionResourceNotifyItem {
            pdu_session_id: PDUSessionID(1),
            pdu_session_resource_notify_transfer: PDUSessionResourceNotifyItemPDUSessionResourceNotifyTransfer(
                encode_value(&transfer).unwrap(),
            ),
            ie_extensions: None,
        }])),
    });
    initiating(
        ID_PDU_SESSION_RESOURCE_NOTIFY,
        InitiatingMessageValue::Id_PDUSessionResourceNotify(PDUSessionResourceNotify { protocol_i_es: ies }),
    )
}

/// The PCF ends the association (TS 29.512 §4.2.3.3): the SMF releases
/// the session (#36), and deletes the association as it ends.
#[tokio::test]
async fn pcf_terminates_the_association() {
    let pcf = FakePcf::start(plain_decision()).await;
    let core = Core::start_with_fake_pcf(&pcf).await;
    let upf = core.upf.as_ref().unwrap();
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;
    active_session(&mut gnb, &mut ue, amf_id, upf, 1).await;

    let (status, _) = pcf
        .notify(
            "terminate",
            serde_json::json!({ "resourceUri": "x", "cause": "UNSPECIFIED" }),
        )
        .await;
    assert_eq!(status, 204);
    assert_eq!(expect_session_release(&mut gnb, &mut ue).await, 36);
    release_complete(&gnb, &mut ue, amf_id, 1).await;
    until("the association deleted", || pcf.deleted() == 1).await;
    let (status, _) = pcf
        .notify(
            "terminate",
            serde_json::json!({ "resourceUri": "x", "cause": "UNSPECIFIED" }),
        )
        .await;
    assert_eq!(status, 404, "no such session any more");
}

/// UpdateNotify (TS 29.512 §4.2.3.2): the SMF answers with what it could
/// not enforce, and enforces the rest.
#[tokio::test]
async fn update_notify_reports_rules_not_enforced() {
    let pcf = FakePcf::start(plain_decision()).await;
    let core = Core::start_with_fake_pcf(&pcf).await;
    let upf = core.upf.as_ref().unwrap();
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;
    active_session(&mut gnb, &mut ue, amf_id, upf, 1).await;

    let mut decision = voice_decision();
    decision["pccRules"]["orphan"] = serde_json::json!({
        "pccRuleId": "orphan",
        "flowInfos": [{ "flowDescription": "permit out 6 from any to assigned" }],
        "precedence": 30,
        "refQosData": ["missing"],
    });
    let (status, body) = pcf.update_notify(decision).await;
    assert_eq!(status, 200);
    assert_eq!(
        body.unwrap(),
        serde_json::json!([{
            "failureCause": "PCC_RULE_EVENT",
            "ruleReports": [{ "pccRuleIds": ["orphan"], "ruleStatus": "INACTIVE", "failureCode": "NO_QOS_FLOW_BOUND" }],
        }])
    );
    // The voice rule is enforced, and the gNB asked to notify for its flow.
    let item = modify_request_item(&mut gnb).await;
    let transfer: PDUSessionResourceModifyRequestTransfer =
        decode_value(&item.pdu_session_resource_modify_request_transfer.0).unwrap();
    use PDUSessionResourceModifyRequestTransferProtocolIEs_EntryValue as T;
    let flows = find_ie!(transfer.protocol_i_es, T::Id_QosFlowAddOrModifyRequestList).unwrap();
    let voice = flows.0.iter().find(|f| f.qos_flow_identifier.0 == 2).unwrap();
    let gbr = voice
        .qos_flow_level_qos_parameters
        .as_ref()
        .unwrap()
        .gbr_qos_information
        .as_ref()
        .unwrap();
    assert!(gbr.notification_control.is_some());
    // Nothing more to say: 204.
    let (status, _) = pcf.update_notify(serde_json::json!({ "sessRules": {} })).await;
    assert_eq!(status, 204);
}

/// Revalidation (RE_TIMEOUT): at the decision's `revalidationTime` the SMF
/// asks the PCF again, and enforces what it answers.
#[tokio::test]
async fn revalidation_asks_the_pcf_again() {
    let mut decision = plain_decision();
    decision["policyCtrlReqTriggers"] = serde_json::json!(["RE_TIMEOUT"]);
    let at = chrono::Utc::now() + chrono::Duration::milliseconds(1500);
    decision["revalidationTime"] = serde_json::json!(at.to_rfc3339());
    let pcf = FakePcf::start(decision).await;
    pcf.answer_updates(voice_decision());
    let core = Core::start_with_fake_pcf(&pcf).await;
    let upf = core.upf.as_ref().unwrap();
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;
    active_session(&mut gnb, &mut ue, amf_id, upf, 1).await;

    pcf.update_where(|u| u["repPolicyCtrlReqTriggers"] == serde_json::json!(["RE_TIMEOUT"]))
        .await;
    let item = modify_request_item(&mut gnb).await;
    let command = gsm_in(&mut ue, &item.nas_pdu.unwrap().0);
    assert_eq!(command.body, GsmBody::ModificationCommand);
    let flows = command.ies.get(gsm::iei::AUTHORIZED_QOS_FLOW_DESCRIPTIONS).unwrap();
    assert_eq!(&flows[..3], &[0x02, 0x20, 0x45], "the voice flow created");
}

/// The UE rejects a network-requested modification (M5): the voice rule it
/// was to get goes from the UPF and the gNB, and the PCF hears it failed.
#[tokio::test]
async fn rejected_modification_is_undone() {
    let pcf = FakePcf::start(plain_decision()).await;
    let core = Core::start_with_fake_pcf(&pcf).await;
    let upf = core.upf.as_ref().unwrap();
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;
    active_session(&mut gnb, &mut ue, amf_id, upf, 1).await;

    let (status, _) = pcf.update_notify(voice_decision()).await;
    assert_eq!(status, 204);
    let item = modify_request_item(&mut gnb).await;
    let command = gsm_in(&mut ue, &item.nas_pdu.unwrap().0);
    assert_eq!(command.body, GsmBody::ModificationCommand);
    until("the voice PDRs at the UPF", || {
        upf.received(m::SESSION_MODIFICATION_REQUEST)
            .iter()
            .any(|r| r.all(t::CREATE_PDR).count() == 2)
    })
    .await;
    gnb.send(modify_response(amf_id, 1)).await;
    let reject = GsmMessage::new(1, command.pti, GsmBody::ModificationCommandReject { cause: 26 });
    gsm_up(&gnb, &mut ue, amf_id, reject).await;

    // The gNB releases the voice flow again, without a NAS message.
    let item = modify_request_item(&mut gnb).await;
    assert!(item.nas_pdu.is_none());
    let transfer: PDUSessionResourceModifyRequestTransfer =
        decode_value(&item.pdu_session_resource_modify_request_transfer.0).unwrap();
    use PDUSessionResourceModifyRequestTransferProtocolIEs_EntryValue as T;
    let released = find_ie!(transfer.protocol_i_es, T::Id_QosFlowToReleaseList).unwrap();
    assert_eq!(released.0[0].qos_flow_identifier.0, 2);
    until("the voice PDRs gone from the UPF", || {
        upf.received(m::SESSION_MODIFICATION_REQUEST)
            .iter()
            .any(|r| r.all(t::REMOVE_PDR).count() == 2 && r.all(t::REMOVE_QER).count() == 1)
    })
    .await;
    let update = pcf.update_where(|u| u.get("ruleReports").is_some()).await;
    assert_eq!(
        update["ruleReports"],
        serde_json::json!([{ "pccRuleIds": ["voice"], "ruleStatus": "INACTIVE", "failureCode": "RES_ALLO_FAIL" }])
    );
}

/// A flow the gNB could not set up: the PCF hears its rule failed. One it
/// asked to hear about once allocated (SUCC_RES_ALLO) is reported when the
/// user plane is up; GBR not guaranteed is reported (QOS_NOTIF).
#[tokio::test]
async fn allocation_and_qos_notification_reported() {
    let mut decision = voice_decision();
    decision["pccRules"]["video"] = serde_json::json!({
        "pccRuleId": "video",
        "flowInfos": [{ "flowDescription": "permit out 17 from 10.201.0.3 6000 to assigned" }],
        "precedence": 20,
        "refQosData": ["qos-video"],
    });
    decision["qosDecs"]["qos-video"] = serde_json::json!({ "qosId": "qos-video", "5qi": 7 });
    decision["policyCtrlReqTriggers"] = serde_json::json!(["SUCC_RES_ALLO", "QOS_NOTIF"]);
    decision["lastReqRuleData"] =
        serde_json::json!([{ "refPccRuleIds": ["voice", "video"], "reqData": ["SUCC_RES_ALLO"] }]);
    let pcf = FakePcf::start(decision).await;
    let core = Core::start_with_fake_pcf(&pcf).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;
    let request = ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &establishment_request(1));
    gnb.uplink_nas(amf_id, RAN_ID, request).await;
    let NGAP_PDU::InitiatingMessage(InitiatingMessage {
        value: InitiatingMessageValue::Id_PDUSessionResourceSetup(setup),
        ..
    }) = gnb.recv().await
    else {
        panic!("expected a PDU session resource setup request")
    };
    use PDUSessionResourceSetupRequestProtocolIEs_EntryValue as S;
    let items = find_ie!(setup.protocol_i_es, S::Id_PDUSessionResourceSetupListSUReq).unwrap();
    let _accept = gsm_in(&mut ue, &items.0[0].pdu_session_nas_pdu.as_ref().unwrap().0);
    // The default flow's ARP may pre-empt and be pre-empted.
    let transfer: PDUSessionResourceSetupRequestTransfer =
        decode_value(&items.0[0].pdu_session_resource_setup_request_transfer.0).unwrap();
    use PDUSessionResourceSetupRequestTransferProtocolIEs_EntryValue as ST;
    let flows = find_ie!(transfer.protocol_i_es, ST::Id_QosFlowSetupRequestList).unwrap();
    let arp = &flows.0[0]
        .qos_flow_level_qos_parameters
        .allocation_and_retention_priority;
    assert_eq!(
        arp.pre_emption_capability.0,
        Pre_emptionCapability::MAY_TRIGGER_PRE_EMPTION
    );
    assert_eq!(arp.pre_emption_vulnerability.0, Pre_emptionVulnerability::PRE_EMPTABLE);

    // QFI 2 is video, 3 voice (by QoS data ID); the gNB cannot set up
    // video.
    gnb.send(setup_response_failing(amf_id, 1, &[2])).await;
    let failed = pcf
        .update_where(|u| u["ruleReports"][0]["ruleStatus"] == "INACTIVE")
        .await;
    assert_eq!(failed["ruleReports"][0]["pccRuleIds"], serde_json::json!(["video"]));
    // The UE takes the video rule's removal; voice is in place.
    let command = gsm_in(&mut ue, &gnb.downlink().await.nas);
    assert_eq!(command.body, GsmBody::ModificationCommand);
    gsm_up(
        &gnb,
        &mut ue,
        amf_id,
        GsmMessage::new(1, command.pti, GsmBody::ModificationComplete),
    )
    .await;
    let allocated = pcf
        .update_where(|u| u["repPolicyCtrlReqTriggers"] == serde_json::json!(["SUCC_RES_ALLO"]))
        .await;
    assert_eq!(
        allocated["ruleReports"],
        serde_json::json!([{ "pccRuleIds": ["voice"], "ruleStatus": "ACTIVE" }])
    );

    gnb.send(notify_gbr(amf_id, 3, false)).await;
    let notified = pcf
        .update_where(|u| u["repPolicyCtrlReqTriggers"] == serde_json::json!(["QOS_NOTIF"]))
        .await;
    assert_eq!(
        notified["qncReports"],
        serde_json::json!([{ "refPccRuleIds": ["voice"], "notifType": "NOT_GUARANTEED" }])
    );
}

/// Gating (traffic control data's `flowStatus`): a disabled rule's PDRs
/// point at the QER whose gates are closed; enabled again, they do not.
/// A rule whose condition data does not hold yet waits for its time.
#[tokio::test]
async fn gating_and_conditions() {
    let mut decision = voice_decision();
    decision["pccRules"]["voice"]["refTcData"] = serde_json::json!(["tc-voice"]);
    decision["traffContDecs"] = serde_json::json!({ "tc-voice": { "tcId": "tc-voice", "flowStatus": "DISABLED" } });
    let start = chrono::Utc::now() + chrono::Duration::milliseconds(1500);
    decision["conds"] = serde_json::json!({ "c1": { "condId": "c1", "activationTime": start.to_rfc3339() } });
    decision["pccRules"]["later"] = serde_json::json!({
        "pccRuleId": "later",
        "flowInfos": [{ "flowDescription": "permit out 6 from 10.201.0.9 to assigned", "flowDirection": "DOWNLINK" }],
        "precedence": 40,
        "refQosData": ["qos-later"],
        "refCondData": "c1",
    });
    decision["qosDecs"]["qos-later"] = serde_json::json!({ "qosId": "qos-later", "5qi": 8 });
    let pcf = FakePcf::start(decision).await;
    let core = Core::start_with_fake_pcf(&pcf).await;
    let upf = core.upf.as_ref().unwrap();
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;
    active_session(&mut gnb, &mut ue, amf_id, upf, 1).await;

    let establishment = &upf.received(m::SESSION_ESTABLISHMENT_REQUEST)[0];
    let closed = establishment
        .all(t::CREATE_QER)
        .find(|q| q.child(t::QER_ID).and_then(|i| corus_pfcp::ies::read_uint(i).ok()) == Some(2))
        .expect("the closed QER");
    assert_eq!(closed.child(t::GATE_STATUS).unwrap().octets(), Some(&[0b0101][..]));
    let voice_pdrs: Vec<_> = establishment
        .all(t::CREATE_PDR)
        .filter(|p| p.child(t::PRECEDENCE).and_then(|v| corus_pfcp::ies::read_uint(v).ok()) == Some(10))
        .collect();
    assert_eq!(voice_pdrs.len(), 2);
    for p in voice_pdrs {
        let ids: Vec<u64> = p
            .all(t::QER_ID)
            .filter_map(|q| corus_pfcp::ies::read_uint(q).ok())
            .collect();
        assert!(ids.contains(&2), "gated: {ids:?}");
    }
    assert_eq!(establishment.all(t::CREATE_PDR).count(), 4, "not the later rule yet");

    // Its time comes: its PDR is created, and the UE told.
    until("the later rule at the UPF", || {
        upf.received(m::SESSION_MODIFICATION_REQUEST).iter().any(|r| {
            r.all(t::CREATE_PDR)
                .any(|p| p.child(t::PRECEDENCE).and_then(|v| corus_pfcp::ies::read_uint(v).ok()) == Some(40))
        })
    })
    .await;
    let item = modify_request_item(&mut gnb).await;
    assert!(item.nas_pdu.is_some());

    // The gate opens: the voice PDRs again, without the closed QER, which
    // goes.
    let (status, _) = pcf
        .update_notify(
            serde_json::json!({ "traffContDecs": { "tc-voice": { "tcId": "tc-voice", "flowStatus": "ENABLED" } } }),
        )
        .await;
    assert_eq!(status, 204);
    until("the closed QER removed", || {
        upf.received(m::SESSION_MODIFICATION_REQUEST).iter().any(|r| {
            r.all(t::REMOVE_QER)
                .any(|q| q.child(t::QER_ID).and_then(|i| corus_pfcp::ies::read_uint(i).ok()) == Some(2))
        })
    })
    .await;
}

// ---- Converged charging (TS 32.255, TS 32.291), against a fake CHF -------

use corus_smf::config::FailureHandling;

/// URR 1 of the last Session Modification that updates it.
fn last_urr_update(upf: &FakeUpf) -> Option<corus_pfcp::Ie> {
    upf.received(m::SESSION_MODIFICATION_REQUEST)
        .iter()
        .rev()
        .find_map(|r| r.ie(t::UPDATE_URR).cloned())
}

fn urr_threshold(urr: &corus_pfcp::Ie) -> Option<u64> {
    urr.child(t::VOLUME_THRESHOLD)
        .and_then(|v| corus_pfcp::ies::Volume::from_ie(v).ok())
        .and_then(|v| v.total)
}

fn urr_triggers(urr: &corus_pfcp::Ie) -> u32 {
    corus_pfcp::ies::read_triggers(urr.child(t::REPORTING_TRIGGERS).unwrap()).unwrap()
}

/// Quota management (TS 32.255): the grant's threshold goes to the UPF
/// (VOLTH), counted again after each report; reached, the SMF asks for more
/// (QUOTA_THRESHOLD) while traffic goes on. At the validity time the SMF
/// takes the usage so far (Query URR) and asks again (VALIDITY_TIME).
#[tokio::test]
async fn quota_threshold_and_validity_time() {
    let chf = FakeChf::start(
        Some(volume_grant(10_000, Some(2_000), None)),
        Some(volume_grant(20_000, None, Some(1))),
    )
    .await;
    let core = Core::start_with_fake_chf(&chf, None, FailureHandling::Continue).await;
    let upf = core.upf.as_ref().unwrap();
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;
    active_session(&mut gnb, &mut ue, amf_id, upf, 1).await;

    let establishment = &upf.received(m::SESSION_ESTABLISHMENT_REQUEST)[0];
    // The quota is the default rating group's, on URR 2 (ADR 0017).
    let urr = establishment
        .all(t::CREATE_URR)
        .find(|u| u.child(t::URR_ID) == Some(&corus_pfcp::ies::urr_id(2)))
        .unwrap();
    assert_eq!(urr_threshold(urr), Some(8_000), "the quota less its threshold");
    assert_ne!(urr_triggers(urr) & corus_pfcp::ies::report_trigger::VOLTH, 0);
    let create = chf.request_where(|op, _| op == "create").await;
    assert!(
        create["notifyUri"]
            .as_str()
            .unwrap()
            .contains("/nsmf-callback/v1/charging-notify/")
    );
    assert!(create["chargingId"].as_u64().is_some());

    // A periodic report of 3000: reported; 5000 to go to the threshold.
    upf.report_usage(1_000, 2_000, false).await;
    chf.update_for("TIME_LIMIT").await;
    until("the threshold re-armed", || {
        last_urr_update(upf).is_some_and(|u| urr_threshold(&u) == Some(5_000))
    })
    .await;

    // The threshold: more quota asked for, and put on the UPF without one.
    upf.report_usage_for(2_000, 3_000, corus_pfcp::ies::report_trigger::VOLTH)
        .await;
    let update = chf.update_for("QUOTA_THRESHOLD").await;
    assert!(update["multipleUnitUsage"][0].get("requestedUnit").is_some());
    until("the new quota on the UPF", || {
        last_urr_update(upf).is_some_and(|u| {
            u.child(t::VOLUME_QUOTA)
                .and_then(|q| corus_pfcp::ies::read_volume_quota(q).ok().flatten())
                == Some(20_000)
                && urr_triggers(&u) & corus_pfcp::ies::report_trigger::VOLTH == 0
        })
    })
    .await;

    // Its validity is a second: the usage so far, asked for again.
    let update = chf.update_for("VALIDITY_TIME").await;
    let used = &update["multipleUnitUsage"][0]["usedUnitContainer"][0];
    assert_eq!(
        (used["uplinkVolume"].as_u64(), used["downlinkVolume"].as_u64()),
        (Some(300), Some(700))
    );
    assert!(update["multipleUnitUsage"][0].get("requestedUnit").is_some());
    assert!(
        !upf.received(m::SESSION_MODIFICATION_REQUEST)
            .iter()
            .all(|r| r.ie(t::QUERY_URR).is_none())
    );
}

/// The CHF's notifications (TS 32.291): re-authorisation has the SMF
/// report and ask again; abort ends the session, without a release to the
/// CHF.
#[tokio::test]
async fn charging_reauthorization_and_abort() {
    let chf = FakeChf::start(
        Some(volume_grant(10_000, None, None)),
        Some(volume_grant(10_000, None, None)),
    )
    .await;
    let core = Core::start_with_fake_chf(&chf, None, FailureHandling::Continue).await;
    let upf = core.upf.as_ref().unwrap();
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;
    active_session(&mut gnb, &mut ue, amf_id, upf, 1).await;

    assert_eq!(chf.notify("REAUTHORIZATION").await, 204);
    let update = chf.update_for("FORCED_REAUTHORISATION").await;
    assert!(update["multipleUnitUsage"][0].get("requestedUnit").is_some());

    assert_eq!(chf.notify("ABORT_CHARGING").await, 204);
    assert_eq!(expect_session_release(&mut gnb, &mut ue).await, 36);
    release_complete(&gnb, &mut ue, amf_id, 1).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(chf.requests().iter().all(|(op, _)| op != "release"));
}

/// Failure handling (TS 32.290): with RETRY_AND_TERMINATE a CHF that fails
/// is asked twice, and the session refused.
#[tokio::test]
async fn charging_failure_retry_and_terminate() {
    let chf = FakeChf::start(None, None).await;
    let core = Core::start_with_fake_chf(&chf, None, FailureHandling::RetryAndTerminate).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;
    assert_eq!(establishment_answer(&mut gnb, &mut ue, amf_id, 1).await, Some(26));
    assert_eq!(chf.requests().iter().filter(|(op, _)| op == "create").count(), 2);
}

/// With TERMINATE, a CHF that fails on an update ends the session; with
/// CONTINUE (the default) a failing CHF at the start leaves the session
/// uncharged.
#[tokio::test]
async fn charging_failure_terminate_on_update() {
    let chf = FakeChf::start(Some(volume_grant(10_000, None, None)), None).await;
    let core = Core::start_with_fake_chf(&chf, None, FailureHandling::Terminate).await;
    let upf = core.upf.as_ref().unwrap();
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;
    active_session(&mut gnb, &mut ue, amf_id, upf, 1).await;
    upf.report_usage(100, 100, false).await;
    assert_eq!(expect_session_release(&mut gnb, &mut ue).await, 36);
}

/// A charging condition change (TS 32.255): when the PCF changes the
/// Session-AMBR, the usage so far is reported with SESSION_AMBR_CHANGE.
#[tokio::test]
async fn charging_condition_change() {
    let chf = FakeChf::start(Some(serde_json::json!({})), Some(serde_json::json!({}))).await;
    let pcf = FakePcf::start(plain_decision()).await;
    let core = Core::start_with_fake_chf(&chf, Some(&pcf), FailureHandling::Continue).await;
    let upf = core.upf.as_ref().unwrap();
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;
    active_session(&mut gnb, &mut ue, amf_id, upf, 1).await;

    let (status, _) = pcf
        .update_notify(serde_json::json!({ "sessRules": { "s1": {
            "sessRuleId": "s1",
            "authSessAmbr": { "uplink": "50 Mbps", "downlink": "50 Mbps" },
        } } }))
        .await;
    assert_eq!(status, 204);
    let update = chf.update_for("SESSION_AMBR_CHANGE").await;
    let unit = &update["multipleUnitUsage"][0];
    assert!(unit.get("requestedUnit").is_none());
    assert_eq!(unit["usedUnitContainer"][0]["totalVolume"].as_u64(), Some(1_000));
}

/// The UE's provisioned session management data in the UDR's store.
async fn sm_data(core: &Core) -> serde_json::Value {
    use corus_subscriber_store::{Key, resource::SM_DATA};
    core.store.get(&Key::new(SUPI, SM_DATA)).await.unwrap().unwrap()
}

/// Change the "internet" DNN configuration of the UE's provisioned session
/// management data, as a provisioning tool would.
async fn change_internet(core: &Core, change: impl Fn(&mut serde_json::Value)) {
    use corus_subscriber_store::{Key, resource::SM_DATA};
    let mut data = sm_data(core).await;
    for entry in data.as_array_mut().unwrap() {
        if let Some(c) = entry["dnnConfigurations"].get_mut("internet") {
            change(c);
        }
    }
    core.store.put(&Key::new(SUPI, SM_DATA), data).await.unwrap();
}

/// The SMF's registration at the UDM for PDU session `psi`, as the UDR
/// keeps it.
async fn smf_registration(core: &Core, psi: u8) -> Option<serde_json::Value> {
    use corus_subscriber_store::{Key, resource::CONTEXT_SMF_REGISTRATION};
    let key = Key::new(SUPI, CONTEXT_SMF_REGISTRATION).with_key(psi.to_string());
    core.store.get(&key).await.unwrap()
}

async fn until_registered(core: &Core, psi: u8, registered: bool) {
    for _ in 0..300 {
        if smf_registration(core, psi).await.is_some() == registered {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("timed out waiting for the SMF registration to be {registered}");
}

/// The last Session-AMBR the UPF was given in a modification, in kbit/s.
fn last_ambr(upf: &FakeUpf) -> Option<(u64, u64)> {
    upf.received(m::SESSION_MODIFICATION_REQUEST)
        .iter()
        .rev()
        .find_map(|r| {
            let qer = r.ie(t::UPDATE_QER)?;
            corus_pfcp::ies::read_mbr(qer.child(t::MBR)?).ok()
        })
}

/// The SMF registers at the UDM for the session, and subscribes to its
/// subscription data: a new Session-AMBR there (without a PCF) is the
/// session's, at the UPF and the gNB.
#[tokio::test]
async fn subscription_change_applied() {
    let core = Core::start_with_smf().await;
    let upf = core.upf.as_ref().unwrap();
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;
    active_session(&mut gnb, &mut ue, amf_id, upf, 1).await;
    until_registered(&core, 1, true).await;
    let registration = smf_registration(&core, 1).await.unwrap();
    assert_eq!(registration["pduSessionId"], 1);
    assert_eq!(registration["dnn"], "internet");
    assert_eq!(registration["plmnId"], serde_json::json!({ "mcc": "001", "mnc": "01" }));
    assert_eq!(
        registration["smfInstanceId"],
        core.smf.as_ref().unwrap().nf_instance_id.to_string()
    );
    let smf = core.smf.as_ref().unwrap();
    until("the SDM subscription", || smf.sdm_subscription_count() == 1).await;

    change_internet(&core, |c| {
        c["sessionAmbr"] = serde_json::json!({ "uplink": "300 Mbps", "downlink": "300 Mbps" });
    })
    .await;
    until("the new Session-AMBR at the UPF", || {
        last_ambr(upf) == Some((300_000, 300_000))
    })
    .await;
    let item = modify_request_item(&mut gnb).await;
    let transfer: PDUSessionResourceModifyRequestTransfer =
        decode_value(&item.pdu_session_resource_modify_request_transfer.0).unwrap();
    use PDUSessionResourceModifyRequestTransferProtocolIEs_EntryValue as T;
    let ambr = find_ie!(transfer.protocol_i_es, T::Id_PDUSessionAggregateMaximumBitRate).unwrap();
    assert_eq!(ambr.pdu_session_aggregate_maximum_bit_rate_dl.0, 300_000_000);
}

/// A DNN no longer subscribed: the session is released, and the SMF
/// deregisters at the UDM.
#[tokio::test]
async fn subscription_withdrawn_releases_the_session() {
    use corus_subscriber_store::{Key, resource::SM_DATA};
    let core = Core::start_with_smf().await;
    let (upf, smf) = (core.upf.as_ref().unwrap(), core.smf.as_ref().unwrap());
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;
    active_session(&mut gnb, &mut ue, amf_id, upf, 1).await;
    until_registered(&core, 1, true).await;
    until("the SDM subscription", || smf.sdm_subscription_count() == 1).await;

    let mut data = sm_data(&core).await;
    for entry in data.as_array_mut().unwrap() {
        entry["dnnConfigurations"].as_object_mut().unwrap().remove("internet");
    }
    core.store.put(&Key::new(SUPI, SM_DATA), data).await.unwrap();
    assert_eq!(expect_session_release(&mut gnb, &mut ue).await, 36);
    release_complete(&gnb, &mut ue, amf_id, 1).await;
    until("the session released", || smf.session_count() == 0).await;
    until_registered(&core, 1, false).await;
}

/// Posts a `DeregistrationData` to the `deregCallbackUri` the SMF
/// registered for PDU session 1, as the UDM would.
async fn deregister_session_1(
    core: &Core,
    data: serde_json::Value,
) -> Result<http::StatusCode, corus_sbi::client::ClientError> {
    let registration = registered_at_udm(core, 1).await;
    let callback = registration["deregCallbackUri"].as_str().expect("a deregCallbackUri");
    corus_sbi::client::SbiClient::new()
        .unwrap()
        .post::<_, serde_json::Value>(callback, &data)
        .await
        .map(|r| r.status)
}

/// Another SMF has the PDU session now (TS 29.503 §5.3.2.3.2): this one
/// releases it alone. The AMF is not told, so it keeps its context for the
/// PDU session, and the other SMF's registration at the UDM stays.
#[tokio::test]
async fn session_taken_by_another_smf_released_silently() {
    use corus_subscriber_store::{Key, resource::CONTEXT_SMF_REGISTRATION};
    for reason in ["DUPLICATE_PDU_SESSION", "SMF_CONTEXT_TRANSFERRED"] {
        let core = Core::start_with_smf().await;
        let (upf, smf) = (core.upf.as_ref().unwrap(), core.smf.as_ref().unwrap());
        let mut gnb = core.connect().await;
        assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
        let mut ue = Ue::new(0);
        let guti = idle_with_session(&mut gnb, &mut ue, upf).await;
        let mut registration = registered_at_udm(&core, 1).await;
        until("the SDM subscription", || smf.sdm_subscription_count() == 1).await;

        // Refused: no reason, or another PDU session's.
        for wrong in [
            serde_json::json!({ "pduSessionId": 1 }),
            serde_json::json!({ "deregReason": reason, "pduSessionId": 2 }),
        ] {
            assert!(deregister_session_1(&core, wrong).await.is_err());
        }
        assert_eq!(smf.session_count(), 1);

        // The other SMF's registration, with this one's callback left in it
        // for the helper.
        let other = "11111111-2222-4333-8444-555555555555";
        registration["smfInstanceId"] = serde_json::json!(other);
        let key = Key::new(SUPI, CONTEXT_SMF_REGISTRATION).with_key("1");
        core.store.put(&key, registration).await.unwrap();
        let told = serde_json::json!({ "deregReason": reason, "pduSessionId": 1, "newSmfInstanceId": other });
        assert_eq!(
            deregister_session_1(&core, told).await.unwrap(),
            http::StatusCode::NO_CONTENT
        );
        until("the PFCP session deleted", || {
            !upf.received(m::SESSION_DELETION_REQUEST).is_empty()
        })
        .await;
        until("the SDM subscription ended", || smf.sdm_subscription_count() == 0).await;
        assert_eq!(smf.session_count(), 0);
        // Long enough for a wrong notification or deregistration to land.
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(smf_registration(&core, 1).await.unwrap()["smfInstanceId"], other);

        // The AMF still has the PDU session, and the UE was sent nothing.
        let nas = registration_update(&mut ue, &guti, PERIODIC, false, &SESSION_1, None);
        gnb.initial_ue_message(RAN_ID + 1, nas).await;
        let accept = ue.read(&gnb.downlink().await.nas);
        assert_eq!(
            accept.ies.get(iei::PDU_SESSION_STATUS),
            Some(&SESSION_1[..]),
            "{reason}"
        );
    }
}

/// The same through the UDM: another SMF registers there for the PDU
/// session, the UDM tells this one (UDM D7), and it releases the session.
#[tokio::test]
async fn another_smf_registers_for_the_session_at_the_udm() {
    let core = Core::start_with_smf().await;
    let (upf, smf) = (core.upf.as_ref().unwrap(), core.smf.as_ref().unwrap());
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    idle_with_session(&mut gnb, &mut ue, upf).await;
    let mut registration = registered_at_udm(&core, 1).await;
    let other = "11111111-2222-4333-8444-555555555555";
    registration["smfInstanceId"] = serde_json::json!(other);
    registration.as_object_mut().unwrap().remove("deregCallbackUri");

    let client = corus_sbi::client::SbiClient::new().unwrap();
    let nrf = corus_sbi::nrf::NrfClient::new(client.clone(), &core.nrf.api_root);
    let udm = nrf.discover_api_root("UDM", "SMF", "nudm-uecm").await.unwrap().unwrap();
    let url = format!("{udm}/nudm-uecm/v1/{SUPI}/registrations/smf-registrations/1");
    client.put::<_, serde_json::Value>(&url, &registration).await.unwrap();
    until("the PFCP session deleted", || {
        !upf.received(m::SESSION_DELETION_REQUEST).is_empty()
    })
    .await;
    until("the session released", || smf.session_count() == 0).await;
    // Long enough for a wrong deregistration to land.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(smf_registration(&core, 1).await.unwrap()["smfInstanceId"], other);
}

/// The UDM wants the PDU session reactivated: the network releases it with
/// #39, and the SMF deregisters. For another reason, with #36.
#[tokio::test]
async fn deregistration_by_the_udm_releases_the_session() {
    for (reason, cause) in [
        ("PDU_SESSION_REACTIVATION_REQUIRED", 39),
        ("SUBSCRIPTION_WITHDRAWN", 36),
    ] {
        let core = Core::start_with_smf().await;
        let (upf, smf) = (core.upf.as_ref().unwrap(), core.smf.as_ref().unwrap());
        let mut gnb = core.connect().await;
        assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
        let mut ue = Ue::new(0);
        let (amf_id, _) = register(&mut gnb, &mut ue).await;
        active_session(&mut gnb, &mut ue, amf_id, upf, 1).await;
        let told = serde_json::json!({ "deregReason": reason });
        assert_eq!(
            deregister_session_1(&core, told).await.unwrap(),
            http::StatusCode::NO_CONTENT
        );
        assert_eq!(expect_session_release(&mut gnb, &mut ue).await, cause, "{reason}");
        release_complete(&gnb, &mut ue, amf_id, 1).await;
        until("the session released", || smf.session_count() == 0).await;
        until_registered(&core, 1, false).await;
    }
}

/// With a PCF, a change of the subscription is the PCF's to act on: it is
/// reported with the triggers the PCF armed (SE_AMBR_CH, DEF_QOS_CH).
#[tokio::test]
async fn subscription_change_reported_to_the_pcf() {
    let mut decision = plain_decision();
    decision["policyCtrlReqTriggers"] = serde_json::json!(["SE_AMBR_CH", "DEF_QOS_CH"]);
    let pcf = FakePcf::start(decision).await;
    let core = Core::start_with_fake_pcf(&pcf).await;
    let upf = core.upf.as_ref().unwrap();
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;
    active_session(&mut gnb, &mut ue, amf_id, upf, 1).await;
    until_registered(&core, 1, true).await;
    let smf = core.smf.as_ref().unwrap();
    until("the SDM subscription", || smf.sdm_subscription_count() == 1).await;

    change_internet(&core, |c| {
        c["sessionAmbr"] = serde_json::json!({ "uplink": "300 Mbps", "downlink": "300 Mbps" });
    })
    .await;
    let update = pcf
        .update_where(|u| u["repPolicyCtrlReqTriggers"] == serde_json::json!(["SE_AMBR_CH"]))
        .await;
    assert_eq!(
        corus_sbi::bitrate::parse(update["subsSessAmbr"]["downlink"].as_str().unwrap()),
        Some(300_000_000)
    );
    assert!(update.get("subsDefQos").is_none());

    change_internet(&core, |c| c["5gQosProfile"]["5qi"] = serde_json::json!(6)).await;
    let update = pcf
        .update_where(|u| u["repPolicyCtrlReqTriggers"] == serde_json::json!(["DEF_QOS_CH"]))
        .await;
    assert_eq!(update["subsDefQos"]["5qi"], 6);
}

/// The rest of the subscription: the PDU session types and SSC modes
/// allowed (the default mode when the UE's is not), and a static address.
#[tokio::test]
async fn session_types_ssc_modes_and_static_address() {
    let core = Core::start_with_smf().await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;

    change_internet(&core, |c| {
        c["pduSessionTypes"] = serde_json::json!({ "defaultSessionType": "IPV6", "allowedSessionTypes": ["IPV6"] });
    })
    .await;
    assert_eq!(establishment_answer(&mut gnb, &mut ue, amf_id, 1).await, Some(51));

    change_internet(&core, |c| {
        c["pduSessionTypes"] = serde_json::json!({ "defaultSessionType": "IPV4V6" });
        c["sscModes"] = serde_json::json!({ "defaultSscMode": "SSC_MODE_2", "allowedSscModes": ["SSC_MODE_3"] });
    })
    .await;
    // SSC mode 1 not subscribed: the subscription's default instead (ADR
    // 0018), not a reject.
    assert_eq!(establishment_answer(&mut gnb, &mut ue, amf_id, 2).await, None);

    change_internet(&core, |c| {
        c["sscModes"] = serde_json::json!({ "defaultSscMode": "SSC_MODE_1" });
        c["staticIpAddress"] = serde_json::json!([{ "ipv4Addr": "10.45.7.7" }]);
    })
    .await;
    let address = establishment_answer_in(&mut gnb, &mut ue, amf_id, 3, SNssai::new(1, None)).await;
    assert_eq!(address, Ok(vec![1, 10, 45, 7, 7]));
    assert_eq!(core.smf.as_ref().unwrap().session_count(), 2);

    // A static IPv6 prefix too (F1b): the UPF gets it as the UE's /64.
    change_internet(&core, |c| {
        c["staticIpAddress"] = serde_json::json!([{ "ipv4Addr": "10.45.7.8" }, { "ipv6Prefix": "2001:db8:7:7::/64" }]);
    })
    .await;
    let address = establishment_answer_to(&mut gnb, &mut ue, amf_id, establishment_request_of(4, 3)).await;
    assert_eq!(address.map(|a| a[9..].to_vec()), Ok(vec![10, 45, 7, 8]));
    let upf = core.upf.as_ref().unwrap();
    let establishment = upf.received(m::SESSION_ESTABLISHMENT_REQUEST).pop().unwrap();
    let ue_ip = establishment
        .all(t::CREATE_PDR)
        .find_map(|p| p.child(t::PDI)?.child(t::UE_IP_ADDRESS).cloned())
        .and_then(|u| corus_pfcp::ies::UeIp::from_ie(&u).ok())
        .unwrap();
    assert_eq!(ue_ip.ipv6, Some("2001:db8:7:7::".parse().unwrap()));
}

/// Several UPFs (TS 23.501 §6.3.3): a session goes to a UPF that serves
/// the UE's tracking area, with an address from the UPF's own pool; of
/// those that serve it alike, to the least loaded; and a UPF that is lost
/// takes only its own sessions with it.
#[tokio::test]
async fn upf_selection() {
    let (second, third) = (FakeUpf::start().await, FakeUpf::start().await);
    let (a2, a3) = (second.addr, third.addr);
    let core = Core::start_with_smf_tweak(Box::new(move |c: &mut corus_smf::Config| {
        // The first UPF serves another tracking area than the gNB's
        // (000001); the others any, the second with its own pool.
        c.upfs[0].tacs = vec!["000099".into()];
        c.upfs.push(corus_smf::config::UpfConfig {
            n4: a2,
            pools: [("internet".to_string(), "10.47.0.0/24".to_string())].into(),
            ..Default::default()
        });
        c.upfs.push(corus_smf::config::UpfConfig {
            n4: a3,
            ..Default::default()
        });
    }))
    .await;
    let (first, smf) = (core.upf.as_ref().unwrap(), core.smf.as_ref().unwrap());
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;

    let address = establishment_answer_in(&mut gnb, &mut ue, amf_id, 1, SNssai::new(1, None)).await;
    assert_eq!(address, Ok(vec![1, 10, 47, 0, 2]), "the second UPF's pool");
    assert_eq!(second.received(m::SESSION_ESTABLISHMENT_REQUEST).len(), 1);
    let address = establishment_answer_in(&mut gnb, &mut ue, amf_id, 2, SNssai::new(1, None)).await;
    assert_eq!(address, Ok(vec![1, 10, 45, 0, 2]), "the DNN's pool");
    assert_eq!(
        third.received(m::SESSION_ESTABLISHMENT_REQUEST).len(),
        1,
        "the less loaded"
    );
    assert!(first.received(m::SESSION_ESTABLISHMENT_REQUEST).is_empty());
    assert_eq!((smf.sessions_on(1), smf.sessions_on(2)), (1, 1));

    // The third UPF restarts: its session is released, not the other.
    third.restart(true).await;
    // Its user plane was never set up: the command goes in NAS alone.
    let dl = gnb.downlink().await;
    let GmmBody::DlNasTransport { payload_container, .. } = ue.read(&dl.nas).body else {
        panic!("expected DL NAS TRANSPORT")
    };
    let command = GsmMessage::decode(&payload_container).unwrap();
    assert_eq!(
        (command.pdu_session_id, command.body),
        (2, GsmBody::ReleaseCommand { cause: 39 })
    );
    release_complete(&gnb, &mut ue, amf_id, 2).await;
    until("the third UPF's session released", || smf.session_count() == 1).await;
    assert_eq!(smf.sessions_on(1), 1);
}

/// An intermediate UPF (ADR 0016): no UPF for the DNN serves the UE's
/// tracking area, so the anchor is one that serves the DNN elsewhere and a
/// UPF serving the area is put in front of it. The gNB's tunnel goes to the
/// intermediate UPF, which tunnels the uplink to the anchor's F-TEID over
/// N9; the anchor's downlink goes to the intermediate UPF's N9 F-TEID; the
/// release deletes both PFCP sessions.
#[tokio::test]
async fn intermediate_upf_at_establishment() {
    let edge = FakeUpf::start().await;
    let a2 = edge.addr;
    let core = Core::start_with_smf_tweak(Box::new(move |c: &mut corus_smf::Config| {
        // The anchor serves another tracking area than the gNB's (000001);
        // the second UPF serves the gNB's, but not the DNN.
        c.upfs[0].tacs = vec!["000099".into()];
        c.upfs.push(corus_smf::config::UpfConfig {
            n4: a2,
            dnns: vec!["edge-only".into()],
            tacs: vec!["000001".into()],
            ..Default::default()
        });
    }))
    .await;
    let (anchor, smf) = (core.upf.as_ref().unwrap(), core.smf.as_ref().unwrap());
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;
    let request = ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &establishment_request(1));
    gnb.uplink_nas(amf_id, RAN_ID, request).await;
    let NGAP_PDU::InitiatingMessage(InitiatingMessage {
        value: InitiatingMessageValue::Id_PDUSessionResourceSetup(setup),
        ..
    }) = gnb.recv().await
    else {
        panic!("expected a PDU session resource setup request")
    };

    // Two PFCP sessions: the anchor's, then the intermediate UPF's.
    let at_anchor = anchor.received(m::SESSION_ESTABLISHMENT_REQUEST);
    let at_edge = edge.received(m::SESSION_ESTABLISHMENT_REQUEST);
    assert_eq!((at_anchor.len(), at_edge.len()), (1, 1));
    let teid_of = |r: &corus_pfcp::Message, pdr: u16| -> u32 {
        let created = r
            .all(t::CREATED_PDR)
            .find(|p| p.child(t::PDR_ID) == Some(&pdr_id(pdr)))
            .unwrap();
        match FTeid::from_ie(created.child(t::F_TEID).unwrap()).unwrap() {
            FTeid::Assigned { teid, .. } => teid,
            other => panic!("{other:?}"),
        }
    };
    let responses = |upf: &FakeUpf| upf.responses(m::SESSION_ESTABLISHMENT_RESPONSE);
    let (anchor_n3, edge_n3, edge_n9) = (
        teid_of(&responses(anchor)[0], 1),
        teid_of(&responses(&edge)[0], 1),
        teid_of(&responses(&edge)[0], 2),
    );
    // The edge's uplink goes on to the anchor's F-TEID.
    let uplink_far = at_edge[0]
        .all(t::CREATE_FAR)
        .find(|f| f.child(t::FAR_ID) == Some(&far_id(1)))
        .unwrap();
    let ohc = uplink_far
        .child(t::FORWARDING_PARAMETERS)
        .and_then(|p| p.child(t::OUTER_HEADER_CREATION))
        .unwrap();
    assert_eq!(
        OuterHeaderCreation::from_ie(ohc).unwrap(),
        OuterHeaderCreation::v4(anchor_n3, UPF_N3)
    );
    // The anchor's downlink goes to the edge's N9 F-TEID.
    until("the anchor's downlink to the edge", || {
        anchor.received(m::SESSION_MODIFICATION_REQUEST).iter().any(|r| {
            r.ie(t::UPDATE_FAR)
                .and_then(|f| f.child(t::UPDATE_FORWARDING_PARAMETERS))
                .and_then(|p| p.child(t::OUTER_HEADER_CREATION))
                .is_some_and(|o| OuterHeaderCreation::from_ie(o).unwrap() == OuterHeaderCreation::v4(edge_n9, UPF_N3))
        })
    })
    .await;
    // The gNB sends the uplink to the edge.
    use PDUSessionResourceSetupRequestProtocolIEs_EntryValue as S;
    let items = find_ie!(setup.protocol_i_es, S::Id_PDUSessionResourceSetupListSUReq).unwrap();
    let transfer: PDUSessionResourceSetupRequestTransfer =
        decode_value(&items.0[0].pdu_session_resource_setup_request_transfer.0).unwrap();
    use PDUSessionResourceSetupRequestTransferProtocolIEs_EntryValue as T;
    let Some(UPTransportLayerInformation::GTPTunnel(tunnel)) =
        find_ie!(transfer.protocol_i_es, T::Id_UL_NGU_UP_TNLInformation)
    else {
        panic!()
    };
    assert_eq!(tunnel.gtp_teid.0, edge_n3.to_be_bytes().to_vec());

    // The gNB's tunnel goes to the edge, not the anchor.
    let _accept = ue.read(&items.0[0].pdu_session_nas_pdu.as_ref().unwrap().0);
    let before = anchor.received(m::SESSION_MODIFICATION_REQUEST).len();
    gnb.send(setup_response(amf_id, 1)).await;
    until("the edge's downlink to the gNB", || {
        last_far_action(&edge) == Some(apply_action::FORW)
    })
    .await;
    assert_eq!(anchor.received(m::SESSION_MODIFICATION_REQUEST).len(), before);
    assert_eq!((smf.sessions_on(0), smf.sessions_on(1)), (1, 1));

    // The UE releases the session: both PFCP sessions go.
    let release = GsmMessage::new(1, 5, GsmBody::ReleaseRequest);
    let mut ul = GmmMessage::new(GmmBody::UlNasTransport {
        payload_container_type: 1,
        payload_container: release.encode().unwrap(),
    });
    ul.ies.set(iei::PDU_SESSION_ID, vec![1]).unwrap();
    gnb.uplink_nas(
        amf_id,
        RAN_ID,
        ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &ul),
    )
    .await;
    until("both PFCP sessions deleted", || {
        !anchor.received(m::SESSION_DELETION_REQUEST).is_empty()
            && !edge.received(m::SESSION_DELETION_REQUEST).is_empty()
    })
    .await;
}

/// Behind an intermediate UPF, the UE's CM-IDLE buffers there; its
/// downlink data report pages the UE. A lost intermediate UPF releases the
/// session, and the anchor's PFCP session is deleted.
#[tokio::test]
async fn intermediate_upf_buffers_pages_and_is_lost() {
    let edge = FakeUpf::start().await;
    let a2 = edge.addr;
    let core = Core::start_with_smf_tweak(Box::new(move |c: &mut corus_smf::Config| {
        c.upfs[0].tacs = vec!["000099".into()];
        c.upfs.push(corus_smf::config::UpfConfig {
            n4: a2,
            dnns: vec!["edge-only".into()],
            tacs: vec!["000001".into()],
            ..Default::default()
        });
    }))
    .await;
    let (anchor, smf) = (core.upf.as_ref().unwrap(), core.smf.as_ref().unwrap());
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    idle_with_session(&mut gnb, &mut ue, &edge).await;
    assert!(
        anchor.received(m::SESSION_MODIFICATION_REQUEST).iter().all(|r| r
            .ie(t::UPDATE_FAR)
            .and_then(|f| f.child(t::APPLY_ACTION))
            .is_none_or(|a| read_apply_action(a).unwrap() == apply_action::FORW)),
        "the anchor keeps forwarding to the edge"
    );

    edge.report_downlink_data().await;
    let NGAP_PDU::InitiatingMessage(InitiatingMessage {
        value: InitiatingMessageValue::Id_Paging(_),
        ..
    }) = gnb.recv().await
    else {
        panic!("expected paging")
    };

    // The intermediate UPF restarts: the session is released.
    edge.restart(true).await;
    until("the session released", || smf.session_count() == 0).await;
    assert_eq!(anchor.received(m::SESSION_DELETION_REQUEST).len(), 1);
    assert!(edge.received(m::SESSION_DELETION_REQUEST).is_empty());
}

/// The SMF's SM contexts, as its UDSF Records keep them.
async fn kept_sm_contexts(core: &Core, nf_instance_id: uuid::Uuid) -> Vec<serde_json::Value> {
    core.udsf
        .as_ref()
        .unwrap()
        .store
        .search(
            &format!("smf-{nf_instance_id}"),
            "sm-contexts",
            None,
            chrono::Utc::now(),
        )
        .await
        .unwrap()
        .into_iter()
        .filter_map(|(_, r)| serde_json::from_slice(&r.blocks.first()?.body).ok())
        .collect()
}

/// SM contexts kept in the UDSF survive the SMF (TS 23.527): another SMF
/// with the same NF instance ID restores them and asks the UPF to keep
/// their PFCP sessions.
#[tokio::test]
async fn sm_contexts_survive_an_smf_restart() {
    let id = uuid::Uuid::new_v4();
    let core = Core::start_with_udsf_and(Box::new(move |c: &mut corus_smf::Config| {
        c.nrf.as_mut().unwrap().nf_instance_id = Some(id);
    }))
    .await;
    let upf = core.upf.as_ref().unwrap();
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;
    active_session(&mut gnb, &mut ue, amf_id, upf, 1).await;
    for _ in 0..250 {
        if kept_sm_contexts(&core, id)
            .await
            .iter()
            .any(|c| c["gnb_n3"].is_object())
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let kept = kept_sm_contexts(&core, id).await;
    assert_eq!(kept.len(), 1, "{kept:?}");
    assert_eq!(kept[0]["supi"], SUPI);
    assert!(kept[0]["gnb_n3"].is_object(), "the user plane is up: {kept:?}");

    // Another SMF instance like it (as after a restart).
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (smf, _serving) = corus_smf::start(l, core.smf_config.clone().unwrap()).await.unwrap();
    assert!(smf.n4(0).wait_associated(Duration::from_secs(5)).await);
    assert_eq!(smf.session_count(), 1);
    let setups = upf.received(m::ASSOCIATION_SETUP_REQUEST);
    assert!(
        setups.last().unwrap().ie(t::SESSION_RETENTION_INFORMATION).is_some(),
        "the UPF is asked to keep the sessions"
    );
    assert!(
        setups[0].ie(t::SESSION_RETENTION_INFORMATION).is_none(),
        "not at a first start"
    );
}

/// Nsmf_EventExposure: where the UE has its session (serving PLMN, access
/// type, RAT type) reported at once, the QoS flows allocated and
/// deallocated, and the downlink data buffered for a UE in CM-IDLE, then
/// transmitted once the UE answers the paging.
#[tokio::test]
async fn session_access_flow_and_delivery_events() {
    use serde_json::json;
    let core = Core::start_with_smf().await;
    let upf = core.upf.as_ref().unwrap();
    let subscriptions = format!(
        "{}/nsmf-event-exposure/v1/subscriptions",
        core.smf_api.as_ref().unwrap()
    );
    let client = corus_sbi::client::SbiClient::new().unwrap();
    let (notify, mut notifications) = notification_sink().await;
    client
        .post::<_, serde_json::Value>(
            &subscriptions,
            &json!({
                "anyUeInd": true,
                "notifId": "flows",
                "notifUri": notify,
                "eventSubs": [
                    { "event": "QFI_ALLOC" },
                    { "event": "QFI_DEALLOCATION" },
                    { "event": "DDDS", "dddStati": ["BUFFERED", "TRANSMITTED"] },
                ],
            }),
        )
        .await
        .unwrap();

    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let guti = idle_with_session(&mut gnb, &mut ue, upf).await;
    let n = next_notification(&mut notifications).await;
    let reports = n["eventNotifs"].as_array().unwrap();
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0]["event"], "QFI_ALLOC");
    assert_eq!(reports[0]["qfi"], 1);
    assert_eq!(reports[0]["pduSeId"], 1);

    // Where the UE has the session, at once.
    let created = client
        .post::<_, serde_json::Value>(
            &subscriptions,
            &json!({
                "supi": SUPI,
                "immeRep": true,
                "notifId": "access",
                "notifUri": notify,
                "eventSubs": [{ "event": "PLMN_CH" }, { "event": "AC_TY_CH" }, { "event": "RAT_TY_CH" }],
            }),
        )
        .await
        .unwrap()
        .body
        .unwrap();
    let immediate = created["eventNotifs"].as_array().unwrap();
    assert_eq!(immediate.len(), 3);
    assert_eq!(immediate[0]["event"], "PLMN_CH");
    assert_eq!(immediate[0]["plmnId"], json!({ "mcc": "001", "mnc": "01" }));
    assert_eq!(immediate[1]["event"], "AC_TY_CH");
    assert_eq!(immediate[1]["accType"], "3GPP_ACCESS");
    assert_eq!(immediate[2]["event"], "RAT_TY_CH");
    assert_eq!(immediate[2]["ratType"], "NR");

    // Downlink data for the idle UE is buffered: reported once, however
    // often the UPF reports it.
    upf.report_downlink_data().await;
    let n = next_notification(&mut notifications).await;
    assert_eq!(n["notifId"], "flows");
    assert_eq!(n["eventNotifs"][0]["event"], "DDDS");
    assert_eq!(n["eventNotifs"][0]["dddStatus"], "BUFFERED");
    // For the default QoS flow.
    assert_eq!(n["eventNotifs"][0]["qfi"], 1);
    let NGAP_PDU::InitiatingMessage(InitiatingMessage {
        value: InitiatingMessageValue::Id_Paging(_),
        ..
    }) = gnb.recv().await
    else {
        panic!("expected paging")
    };

    // The UE answers the paging; its user plane is back, and the data goes.
    let request = GmmMessage::new(GmmBody::ServiceRequest {
        ngksi: Ngksi { mapped: false, ksi: 0 },
        service_type: 2,
        s_tmsi: MobileIdentity::STmsi(STmsi {
            amf_set_id: guti.amf_set_id,
            amf_pointer: guti.amf_pointer,
            tmsi: guti.tmsi,
        }),
    });
    let nas = ue.protect(header_type::INTEGRITY_PROTECTED, &request);
    gnb.initial_ue_message(RAN_ID + 1, nas).await;
    let NGAP_PDU::InitiatingMessage(InitiatingMessage {
        value: InitiatingMessageValue::Id_InitialContextSetup(ics),
        ..
    }) = gnb.recv().await
    else {
        panic!("expected an initial context setup request")
    };
    use InitialContextSetupRequestProtocolIEs_EntryValue as C;
    let new_id = find_ie!(ics.protocol_i_es, C::Id_AMF_UE_NGAP_ID).unwrap().0;
    use InitialContextSetupResponseProtocolIEs_EntryValue as V;
    let item = PDUSessionResourceSetupItemCxtRes {
        pdu_session_id: PDUSessionID(1),
        pdu_session_resource_setup_response_transfer:
            PDUSessionResourceSetupItemCxtResPDUSessionResourceSetupResponseTransfer(setup_response_transfer(0x88)),
        ie_extensions: None,
    };
    let ies = ies!(InitialContextSetupResponseProtocolIEs, InitialContextSetupResponseProtocolIEs_Entry, V;
        (ID_AMF_UE_NGAP_ID, IGNORE, Id_AMF_UE_NGAP_ID(AMF_UE_NGAP_ID(new_id))),
        (ID_RAN_UE_NGAP_ID, IGNORE, Id_RAN_UE_NGAP_ID(RAN_UE_NGAP_ID(RAN_ID + 1))),
        (ID_PDU_SESSION_RESOURCE_SETUP_LIST_CXT_RES, IGNORE, Id_PDUSessionResourceSetupListCxtRes(PDUSessionResourceSetupListCxtRes(vec![item]))),
    );
    gnb.send(NGAP_PDU::SuccessfulOutcome(SuccessfulOutcome {
        procedure_code: ProcedureCode(ID_INITIAL_CONTEXT_SETUP),
        criticality: Criticality(Criticality::REJECT),
        value: SuccessfulOutcomeValue::Id_InitialContextSetup(InitialContextSetupResponse { protocol_i_es: ies }),
    }))
    .await;
    let n = next_notification(&mut notifications).await;
    assert_eq!(n["eventNotifs"][0]["event"], "DDDS");
    assert_eq!(n["eventNotifs"][0]["dddStatus"], "TRANSMITTED");
    // Paged: a new 5G-GUTI.
    new_guti_command(&mut gnb, &mut ue).await;
    send_protected(&gnb, &mut ue, new_id, RAN_ID + 1, GmmBody::ConfigurationUpdateComplete).await;

    // Released: its QoS flow is deallocated.
    upf.restart(true).await;
    assert_eq!(expect_session_release(&mut gnb, &mut ue).await, 39);
    release_complete(&gnb, &mut ue, new_id, 1).await;
    let n = next_notification(&mut notifications).await;
    assert_eq!(n["notifId"], "flows");
    assert_eq!(n["eventNotifs"][0]["event"], "QFI_DEALLOCATION");
    assert_eq!(n["eventNotifs"][0]["qfi"], 1);
}

/// Nsmf_EventExposure (TS 29.508): sessions established and released are
/// reported to the subscriptions that cover them, the sessions there are
/// in the response when asked for, and subscriptions are read, replaced
/// and deleted.
#[tokio::test]
async fn session_events_exposed() {
    use serde_json::json;
    let core = Core::start_with_smf().await;
    let (upf, smf) = (core.upf.as_ref().unwrap(), core.smf.as_ref().unwrap());
    let subscriptions = format!(
        "{}/nsmf-event-exposure/v1/subscriptions",
        core.smf_api.as_ref().unwrap()
    );
    let client = corus_sbi::client::SbiClient::new().unwrap();
    let status = |e: corus_sbi::client::ClientError| match e {
        corus_sbi::client::ClientError::Problem(p) => p.status,
        other => panic!("{other}"),
    };
    let (notify, mut notifications) = notification_sink().await;

    // Unsupported events, malformed group IDs and subscriptions to no UE
    // are refused.
    for body in [
        json!({ "anyUeInd": true, "notifId": "x", "notifUri": notify, "eventSubs": [{ "event": "SATB_CH" }] }),
        json!({ "groupId": "g", "notifId": "x", "notifUri": notify, "eventSubs": [{ "event": "PDU_SES_EST" }] }),
        json!({ "notifId": "x", "notifUri": notify, "eventSubs": [{ "event": "PDU_SES_EST" }] }),
    ] {
        let e = client
            .post::<_, serde_json::Value>(&subscriptions, &body)
            .await
            .unwrap_err();
        assert_eq!(status(e), http::StatusCode::BAD_REQUEST);
    }

    let response = client
        .post::<_, serde_json::Value>(
            &subscriptions,
            &json!({
                "anyUeInd": true,
                "dnn": "internet",
                "notifId": "any",
                "notifUri": notify,
                "eventSubs": [{ "event": "PDU_SES_EST" }, { "event": "PDU_SES_REL" }, { "event": "UE_IP_CH" }],
            }),
        )
        .await
        .unwrap();
    assert_eq!(response.status, http::StatusCode::CREATED);
    let location = response.headers[http::header::LOCATION].to_str().unwrap().to_string();
    let created = response.body.unwrap();
    assert!(location.ends_with(created["subId"].as_str().unwrap()));
    assert!(created.get("eventNotifs").is_none());
    assert_eq!(smf.event_subscription_count(), 1);

    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;
    active_session(&mut gnb, &mut ue, amf_id, upf, 1).await;

    let n = next_notification(&mut notifications).await;
    assert_eq!(n["notifId"], "any");
    let reports = n["eventNotifs"].as_array().unwrap();
    assert_eq!(reports.len(), 2);
    let established = &reports[0];
    assert_eq!(established["event"], "PDU_SES_EST");
    assert_eq!(established["supi"], SUPI);
    assert_eq!(established["pduSeId"], 1);
    assert_eq!(established["dnn"], "internet");
    assert_eq!(established["pduSessType"], "IPV4");
    let address = established["ipv4Addr"].as_str().unwrap().to_string();
    assert!(established["timeStamp"].is_string());
    assert_eq!(reports[1]["event"], "UE_IP_CH");
    assert_eq!(reports[1]["adIpv4Addr"], address);

    // A subscription for the UE, with the sessions it has now.
    let response = client
        .post::<_, serde_json::Value>(
            &subscriptions,
            &json!({
                "supi": SUPI,
                "immeRep": true,
                "notifId": "one",
                "notifUri": notify,
                "eventSubs": [{ "event": "PDU_SES_EST" }],
            }),
        )
        .await
        .unwrap();
    let one = response.headers[http::header::LOCATION].to_str().unwrap().to_string();
    let created = response.body.unwrap();
    let immediate = created["eventNotifs"].as_array().unwrap();
    assert_eq!(immediate.len(), 1);
    assert_eq!(immediate[0]["ipv4Addr"], address);
    let read = client.get::<serde_json::Value>(&one).await.unwrap().body.unwrap();
    assert_eq!(read["supi"], SUPI);
    // Replaced: it now wants the release.
    let replaced = client
        .put::<_, serde_json::Value>(
            &one,
            &json!({
                "supi": SUPI,
                "notifId": "one",
                "notifUri": notify,
                "eventSubs": [{ "event": "PDU_SES_REL" }],
            }),
        )
        .await
        .unwrap()
        .body
        .unwrap();
    assert_eq!(replaced["eventSubs"][0]["event"], "PDU_SES_REL");

    upf.restart(true).await;
    assert_eq!(expect_session_release(&mut gnb, &mut ue).await, 39);
    release_complete(&gnb, &mut ue, amf_id, 1).await;
    let mut seen = std::collections::HashMap::new();
    for _ in 0..2 {
        let n = next_notification(&mut notifications).await;
        seen.insert(n["notifId"].as_str().unwrap().to_string(), n["eventNotifs"].clone());
    }
    assert_eq!(seen["one"][0]["event"], "PDU_SES_REL");
    assert_eq!(seen["one"].as_array().unwrap().len(), 1);
    assert_eq!(seen["any"][0]["event"], "PDU_SES_REL");
    assert_eq!(seen["any"][1]["reIpv4Addr"], address);

    client.delete::<serde_json::Value>(&location).await.unwrap();
    client.delete::<serde_json::Value>(&one).await.unwrap();
    assert_eq!(smf.event_subscription_count(), 0);
    let e = client.get::<serde_json::Value>(&one).await.unwrap_err();
    assert_eq!(status(e), http::StatusCode::NOT_FOUND);
}

/// A session to an LADN asked for out of the LADN's service area (the UE is
/// in tracking area 1, the LADN in 2): cause #46.
#[tokio::test]
async fn ladn_session_refused_out_of_the_area() {
    let core = Core::start_with_ladn("internet", vec![2]).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;
    let nas = ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &establishment_request(1));
    gnb.uplink_nas(amf_id, RAN_ID, nas).await;
    let dl = gnb.downlink().await;
    let back = ue.read(&dl.nas);
    let GmmBody::DlNasTransport { payload_container, .. } = &back.body else {
        panic!("{back:?}")
    };
    let reject = GsmMessage::decode(payload_container).unwrap();
    assert_eq!(reject.body, GsmBody::EstablishmentReject { cause: 46 });
    assert_eq!(core.smf.as_ref().unwrap().session_count(), 0);
}

/// An emergency session (TS 23.501 §5.16.4): the UE asks for one with no
/// DNN, and gets the SMF's emergency DNN though it is not subscribed to it;
/// the SMF registers at the UDM for emergency services and does not follow
/// the subscription. The emergency DNN is not for other sessions (#27).
#[tokio::test]
async fn emergency_session() {
    let core = Core::start_with_tweaks(
        Box::new(|c| c.emergency.supported = true),
        Box::new(|c| {
            c.dnns.push(corus_smf::config::DnnConfig {
                dnn: "sos".into(),
                pool: "10.46.0.0/16".into(),
                emergency: true,
                ..Default::default()
            });
        }),
    )
    .await;
    let smf = core.smf.as_ref().unwrap();
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;

    // The emergency DNN in an initial request: not subscribed, so the AMF
    // returns it with #91.
    let mut sos = establishment_request(2);
    sos.ies.set(iei::DNN, b"\x03sos".to_vec()).unwrap();
    let nas = ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &sos);
    gnb.uplink_nas(amf_id, RAN_ID, nas).await;
    let back = ue.read(&gnb.downlink().await.nas);
    assert!(matches!(back.body, GmmBody::DlNasTransport { .. }), "{back:?}");
    assert_eq!(back.ies.get(iei::CAUSE), Some(&[91][..]));

    let mut request = establishment_request(1);
    request.ies.set(iei::REQUEST_TYPE, vec![3]).unwrap();
    request.ies.remove(iei::DNN);
    let address = establishment_answer_to(&mut gnb, &mut ue, amf_id, request)
        .await
        .unwrap();
    assert_eq!(&address[1..3], &[10, 46], "an address of the emergency DNN");
    assert_eq!(smf.session_count(), 1);
    until_registered(&core, 1, true).await;
    let registration = smf_registration(&core, 1).await.unwrap();
    assert_eq!(registration["dnn"], "sos");
    assert_eq!(registration["emergencyServices"], true);
    assert_eq!(smf.sdm_subscription_count(), 0);
}

/// The gNB cannot set up the session (TS 38.413 §8.2.1): the UE may have
/// got the ACCEPT, so the SMF releases the session with it (#26) rather
/// than forgetting it, and both the SMF and the AMF keep it until the UE
/// completes the release.
#[tokio::test]
async fn session_released_when_the_gnb_cannot_set_it_up() {
    let core = Core::start_with_smf().await;
    let (upf, smf) = (core.upf.as_ref().unwrap(), core.smf.as_ref().unwrap());
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;
    let nas = ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &establishment_request(1));
    gnb.uplink_nas(amf_id, RAN_ID, nas).await;
    let NGAP_PDU::InitiatingMessage(InitiatingMessage {
        value: InitiatingMessageValue::Id_PDUSessionResourceSetup(_),
        ..
    }) = gnb.recv().await
    else {
        panic!("expected a PDU session resource setup request")
    };

    use PDUSessionResourceSetupResponseProtocolIEs_EntryValue as V;
    let unsuccessful = PDUSessionResourceSetupUnsuccessfulTransfer {
        cause: corus_ngap::Cause::RadioNetwork(CauseRadioNetwork(CauseRadioNetwork::RADIO_RESOURCES_NOT_AVAILABLE)),
        criticality_diagnostics: None,
        ie_extensions: None,
    };
    let item = PDUSessionResourceFailedToSetupItemSURes {
        pdu_session_id: PDUSessionID(1),
        pdu_session_resource_setup_unsuccessful_transfer:
            PDUSessionResourceFailedToSetupItemSUResPDUSessionResourceSetupUnsuccessfulTransfer(
                encode_value(&unsuccessful).unwrap(),
            ),
        ie_extensions: None,
    };
    let ies = ies!(PDUSessionResourceSetupResponseProtocolIEs, PDUSessionResourceSetupResponseProtocolIEs_Entry, V;
        (ID_AMF_UE_NGAP_ID, IGNORE, Id_AMF_UE_NGAP_ID(AMF_UE_NGAP_ID(amf_id))),
        (ID_RAN_UE_NGAP_ID, IGNORE, Id_RAN_UE_NGAP_ID(RAN_UE_NGAP_ID(RAN_ID))),
        (ID_PDU_SESSION_RESOURCE_FAILED_TO_SETUP_LIST_SU_RES, IGNORE, Id_PDUSessionResourceFailedToSetupListSURes(PDUSessionResourceFailedToSetupListSURes(vec![item]))),
    );
    gnb.send(NGAP_PDU::SuccessfulOutcome(SuccessfulOutcome {
        procedure_code: ProcedureCode(ID_PDU_SESSION_RESOURCE_SETUP),
        criticality: Criticality(Criticality::REJECT),
        value: SuccessfulOutcomeValue::Id_PDUSessionResourceSetup(PDUSessionResourceSetupResponse {
            protocol_i_es: ies,
        }),
    }))
    .await;

    // The release command, as NAS alone: there are no resources at the gNB.
    let dl = gnb.downlink().await;
    let GmmBody::DlNasTransport { payload_container, .. } = ue.read(&dl.nas).body else {
        panic!("expected DL NAS TRANSPORT")
    };
    assert_eq!(
        GsmMessage::decode(&payload_container).unwrap().body,
        GsmBody::ReleaseCommand { cause: 26 }
    );
    assert_eq!(smf.session_count(), 1, "kept until the UE answers");
    release_complete(&gnb, &mut ue, amf_id, 1).await;
    until("the session released", || smf.session_count() == 0).await;
    assert_eq!(upf.received(m::SESSION_DELETION_REQUEST).len(), 1);
}

/// A requested QoS rule creating a rule (ID 0) for UDP to 10.1.2.3 port
/// 5060, both ways, precedence 10, and its flow (QFI 0) with `five_qi`.
fn requested_qos(five_qi: u8) -> Vec<(u8, Vec<u8>)> {
    let contents = [0x10, 10, 1, 2, 3, 255, 255, 255, 255, 0x30, 17, 0x50, 0x13, 0xc4];
    let mut body = vec![0b001 << 5 | 1, 0x31, contents.len() as u8];
    body.extend_from_slice(&contents);
    body.extend_from_slice(&[10, 0]);
    let mut rule = vec![0, 0, body.len() as u8];
    rule.extend(body);
    let flow = vec![0, 0b001 << 5, 0x40 | 1, 0x01, 1, five_qi];
    vec![(0x7a, rule), (0x79, flow)]
}

/// QoS the UE asks for goes to the PCF (RES_MO_RE): what it grants comes
/// back in a MODIFICATION COMMAND with the request's PTI, what it does not
/// in a MODIFICATION REJECT; the UE can delete the rule it got.
#[tokio::test]
async fn ue_requested_qos_from_the_pcf() {
    let core = Core::start_with_pcf(
        r#"
        [ue-requests]
        5qis = [7]
        "#,
    )
    .await;
    let upf = core.upf.as_ref().unwrap();
    // QoS flows reported as they come and go (Nsmf_EventExposure).
    let (notify, mut notifications) = notification_sink().await;
    corus_sbi::client::SbiClient::new()
        .unwrap()
        .post::<_, serde_json::Value>(
            &format!(
                "{}/nsmf-event-exposure/v1/subscriptions",
                core.smf_api.as_ref().unwrap()
            ),
            &serde_json::json!({
                "anyUeInd": true,
                "notifId": "flows",
                "notifUri": notify,
                "eventSubs": [{ "event": "QFI_ALLOC" }, { "event": "QFI_DEALLOCATION" }],
            }),
        )
        .await
        .unwrap();
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;
    active_session(&mut gnb, &mut ue, amf_id, upf, 1).await;
    let n = next_notification(&mut notifications).await;
    assert_eq!(n["eventNotifs"][0]["qfi"], 1, "the default QoS flow");

    // 5QI 7: granted.
    modification_request(&gnb, &mut ue, amf_id, 9, &requested_qos(7)).await;
    let item = modify_request_item(&mut gnb).await;
    let command = gsm_in(&mut ue, &item.nas_pdu.unwrap().0);
    assert_eq!(command.body, GsmBody::ModificationCommand);
    assert_eq!(command.pti, 9);
    let rules = command.ies.get(gsm::iei::AUTHORIZED_QOS_RULES).unwrap().to_vec();
    assert_eq!(rules[3] >> 5, 0b001, "a rule created");
    let rule_id = rules[0];
    let flows = command.ies.get(gsm::iei::AUTHORIZED_QOS_FLOW_DESCRIPTIONS).unwrap();
    assert_eq!(&flows[3..6], &[0x01, 1, 7], "its flow has 5QI 7");
    let qfi = flows[0] & 0x3f;
    let n = next_notification(&mut notifications).await;
    assert_eq!(n["eventNotifs"][0]["event"], "QFI_ALLOC");
    assert_eq!(n["eventNotifs"][0]["qfi"], qfi);
    until("the rule's PDRs at the UPF", || {
        upf.received(m::SESSION_MODIFICATION_REQUEST)
            .iter()
            .any(|r| r.ie(t::CREATE_PDR).is_some())
    })
    .await;
    gnb.send(modify_response(amf_id, 1)).await;
    gsm_up(
        &gnb,
        &mut ue,
        amf_id,
        GsmMessage::new(1, 9, GsmBody::ModificationComplete),
    )
    .await;

    // 5QI 8 is not for the UE to ask: refused.
    modification_request(&gnb, &mut ue, amf_id, 10, &requested_qos(8)).await;
    let answer = gsm_in(&mut ue, &gnb.downlink().await.nas);
    assert_eq!(answer.body, GsmBody::ModificationReject { cause: 31 });
    assert_eq!(answer.pti, 10);

    // The UE deletes the rule it got.
    let delete = vec![rule_id, 0, 1, 0b010 << 5];
    modification_request(&gnb, &mut ue, amf_id, 11, &[(0x7a, delete)]).await;
    let item = modify_request_item(&mut gnb).await;
    let command = gsm_in(&mut ue, &item.nas_pdu.unwrap().0);
    assert_eq!(command.pti, 11);
    let rules = command.ies.get(gsm::iei::AUTHORIZED_QOS_RULES).unwrap();
    assert_eq!((rules[0], rules[3] >> 5), (rule_id, 0b010), "the rule deleted");
    let n = next_notification(&mut notifications).await;
    assert_eq!(n["eventNotifs"][0]["event"], "QFI_DEALLOCATION");
    assert_eq!(n["eventNotifs"][0]["qfi"], qfi);
}

/// A requested QoS rule (TS 24.501 §9.11.4.13): rule `id`, operation `op`,
/// packet filters (ID and contents; for deleting filters, IDs alone),
/// then precedence and QFI if given.
fn requested_rule(id: u8, op: u8, filters: &[(u8, &[u8])], tail: &[u8]) -> Vec<u8> {
    let mut body = vec![op << 5 | filters.len() as u8];
    for (fid, contents) in filters {
        if op == 0b101 {
            body.push(*fid);
        } else {
            body.push(0x30 | fid);
            body.push(contents.len() as u8);
            body.extend_from_slice(contents);
        }
    }
    body.extend_from_slice(tail);
    let mut rule = vec![id, 0, body.len() as u8];
    rule.extend(body);
    rule
}

/// The UE changes the QoS it asked for, through the PCF: a packet filter
/// added, then one deleted; its flow's 5QI changed by a flow description
/// alone; and two operations in one request, answered in one command.
#[tokio::test]
async fn ue_modifies_the_qos_it_asked_for() {
    let core = Core::start_with_pcf(
        r#"
        [ue-requests]
        5qis = [7, 9]
        "#,
    )
    .await;
    let upf = core.upf.as_ref().unwrap();
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;
    active_session(&mut gnb, &mut ue, amf_id, upf, 1).await;
    let ask = async |ue: &mut Ue, gnb: &mut Gnb, pti: u8, ies: &[(u8, Vec<u8>)]| -> GsmMessage {
        modification_request(gnb, ue, amf_id, pti, ies).await;
        let item = modify_request_item(gnb).await;
        let command = gsm_in(ue, &item.nas_pdu.unwrap().0);
        assert_eq!(command.body, GsmBody::ModificationCommand);
        assert_eq!(command.pti, pti);
        gnb.send(modify_response(amf_id, 1)).await;
        gsm_up(gnb, ue, amf_id, GsmMessage::new(1, pti, GsmBody::ModificationComplete)).await;
        command
    };

    // A rule for 5QI 7, with one packet filter.
    let command = ask(&mut ue, &mut gnb, 9, &requested_qos(7)).await;
    let rules = command.ies.get(gsm::iei::AUTHORIZED_QOS_RULES).unwrap().to_vec();
    let rule_id = rules[0];
    let qfi = command.ies.get(gsm::iei::AUTHORIZED_QOS_FLOW_DESCRIPTIONS).unwrap()[0] & 0x3f;

    // Another packet filter: the rule is replaced, with both.
    let second: &[u8] = &[0x10, 10, 1, 2, 4, 255, 255, 255, 255, 0x30, 17, 0x50, 0x13, 0xc5];
    let add = requested_rule(rule_id, 0b011, &[(2, second)], &[10, qfi]);
    let command = ask(&mut ue, &mut gnb, 10, &[(0x7a, add)]).await;
    let rules = command.ies.get(gsm::iei::AUTHORIZED_QOS_RULES).unwrap();
    assert_eq!(rules[0], rule_id);
    assert_eq!((rules[3] >> 5, rules[3] & 0x0f), (0b100, 2), "replaced, two filters");

    // The first filter deleted: the second is left.
    let delete = requested_rule(rule_id, 0b101, &[(1, &[])], &[10, qfi]);
    let command = ask(&mut ue, &mut gnb, 11, &[(0x7a, delete)]).await;
    let rules = command.ies.get(gsm::iei::AUTHORIZED_QOS_RULES).unwrap();
    assert_eq!(rules[3] & 0x0f, 1, "one filter left");
    assert!(rules.windows(second.len()).any(|w| w == second), "the second one");

    // All its filters deleted: refused at once (#44).
    let all = requested_rule(rule_id, 0b101, &[(1, &[])], &[10, qfi]);
    modification_request(&gnb, &mut ue, amf_id, 12, &[(0x7a, all)]).await;
    let answer = gsm_in(&mut ue, &gnb.downlink().await.nas);
    assert_eq!(answer.body, GsmBody::ModificationReject { cause: 44 });

    // The flow alone, to 5QI 9.
    let flow = vec![qfi, 0b011 << 5, 0x40 | 1, 0x01, 1, 9];
    let command = ask(&mut ue, &mut gnb, 13, &[(0x79, flow)]).await;
    let flows = command.ies.get(gsm::iei::AUTHORIZED_QOS_FLOW_DESCRIPTIONS).unwrap();
    assert!(flows.windows(3).any(|w| w == [0x01, 1, 9]), "5QI 9: {flows:02x?}");

    // Two operations, one command: a new precedence for the rule, and a
    // new rule.
    let keep = requested_rule(rule_id, 0b110, &[], &[20, qfi]);
    let mut ies = requested_qos(7);
    let mut both = keep;
    both.extend(&ies[0].1);
    ies[0].1 = both;
    let command = ask(&mut ue, &mut gnb, 14, &ies).await;
    let rules = command.ies.get(gsm::iei::AUTHORIZED_QOS_RULES).unwrap();
    let mut ids = Vec::new();
    let mut b = rules;
    while b.len() >= 3 {
        ids.push(b[0]);
        let n = usize::from(u16::from_be_bytes([b[1], b[2]]));
        b = &b[3 + n..];
    }
    assert_eq!(ids.len(), 2, "both in one command: {ids:?}");
    assert!(ids.contains(&rule_id));
}

/// A DN-AAA over RADIUS: it asks the UE one challenge after its identity,
/// and accepts the answer `expected` (with EAP-Success and a Framed-IP
/// Address), or rejects anything else (EAP-Failure). It records each
/// request's User-Name and State.
async fn fake_dn_aaa(
    secret: &'static [u8],
    expected: Vec<u8>,
) -> (
    std::net::SocketAddr,
    std::sync::Arc<std::sync::Mutex<Vec<(Vec<u8>, Option<Vec<u8>>)>>>,
) {
    use corus_smf::radius::{Packet, attr};
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let log = seen.clone();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        loop {
            let (n, from) = socket.recv_from(&mut buf).await.unwrap();
            let request = Packet::decode(&buf[..n]).unwrap();
            let eap = request.joined(attr::EAP_MESSAGE).unwrap();
            log.lock().unwrap().push((
                request.joined(attr::USER_NAME).unwrap_or_default(),
                request.joined(attr::STATE),
            ));
            let (code, attributes) = if eap.get(4) == Some(&1) {
                // The identity: a challenge (EAP-MD5, type 4).
                (
                    11,
                    vec![
                        (attr::EAP_MESSAGE, vec![1, 2, 0, 7, 4, 1, 0x42]),
                        (attr::STATE, b"s1".to_vec()),
                    ],
                )
            } else if eap == expected {
                (
                    2,
                    vec![
                        (attr::EAP_MESSAGE, vec![3, 2, 0, 4]),
                        (attr::FRAMED_IP_ADDRESS, vec![10, 45, 0, 99]),
                    ],
                )
            } else {
                (3, vec![(attr::EAP_MESSAGE, vec![4, 2, 0, 4])])
            };
            let answer = Packet {
                code,
                id: request.id,
                authenticator: [0; 16],
                attributes,
            }
            .answer(request.authenticator, secret);
            socket.send_to(&answer, from).await.unwrap();
        }
    });
    (addr, seen)
}

/// Core with the DNN `internet` authenticated by the DN-AAA at `server`.
async fn core_with_dn_aaa(server: std::net::SocketAddr) -> Core {
    core_with_dn_aaa_and(server, |_| {}).await
}

/// [`core_with_dn_aaa`], the SMF's configuration then changed by `tweak`.
async fn core_with_dn_aaa_and(
    server: std::net::SocketAddr,
    tweak: impl FnOnce(&mut corus_smf::Config) + Send + 'static,
) -> Core {
    Core::start_with_smf_tweak(Box::new(move |c: &mut corus_smf::Config| {
        c.dnns[0].dn_aaa = Some(corus_smf::config::DnAaaConfig {
            server,
            secret: "radius-secret".into(),
            timeout_ms: 500,
            accounting: None,
        });
        tweak(c);
    }))
    .await
}

/// A RADIUS accounting server (RFC 2866) that answers every request and
/// passes it on.
async fn fake_accounting(
    secret: &'static [u8],
) -> (
    std::net::SocketAddr,
    tokio::sync::mpsc::UnboundedReceiver<corus_smf::radius::Packet>,
) {
    use corus_smf::radius::Packet;
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        loop {
            let (n, from) = socket.recv_from(&mut buf).await.unwrap();
            let request = Packet::decode(&buf[..n]).unwrap();
            assert_eq!(request.code, 4, "Accounting-Request");
            assert_eq!(request.authenticator, request.request_authenticator(secret));
            let answer = Packet {
                code: 5,
                id: request.id,
                authenticator: [0; 16],
                attributes: Vec::new(),
            }
            .answer(request.authenticator, secret);
            socket.send_to(&answer, from).await.unwrap();
            let _ = tx.send(request);
        }
    });
    (addr, rx)
}

/// A PDU SESSION ESTABLISHMENT REQUEST for session 1 with the SM PDU DN
/// request container: the DN-specific identity `identity`.
fn establishment_request_with_identity(identity: &[u8]) -> GmmMessage {
    let mut sm = GsmMessage::new(
        1,
        1,
        GsmBody::EstablishmentRequest {
            integrity_protection_max_data_rate: [0xff, 0xff],
        },
    );
    sm.ies.set(gsm::iei::PDU_SESSION_TYPE, vec![1]).unwrap();
    sm.ies
        .set(gsm::iei::SM_PDU_DN_REQUEST_CONTAINER, identity.to_vec())
        .unwrap();
    let mut ul = establishment_request(1);
    let GmmBody::UlNasTransport { payload_container, .. } = &mut ul.body else {
        unreachable!()
    };
    *payload_container = sm.encode().unwrap();
    ul
}

/// The PDU SESSION AUTHENTICATION COMMAND's EAP message, from a DL NAS
/// TRANSPORT.
async fn authentication_command(gnb: &mut Gnb, ue: &mut Ue) -> Vec<u8> {
    let m = gsm_in(ue, &gnb.downlink().await.nas);
    assert_eq!(m.pti, 0, "network initiated");
    match m.body {
        GsmBody::AuthenticationCommand { eap } => eap,
        other => panic!("expected a PDU session authentication command, got {other:?}"),
    }
}

async fn authentication_complete(gnb: &Gnb, ue: &mut Ue, amf_id: u64, eap: Vec<u8>) {
    gsm_up(
        gnb,
        ue,
        amf_id,
        GsmMessage::new(1, 0, GsmBody::AuthenticationComplete { eap }),
    )
    .await;
}

/// Secondary authentication (TS 23.502 §4.3.2.3): the SMF asks the UE for
/// its EAP identity, relays the DN-AAA's challenge and the UE's answer, and
/// on Access-Accept sets the session up, with the EAP-Success in the
/// accept and the DN-AAA's address for the UE.
#[tokio::test]
async fn secondary_authentication_accepted() {
    let answer = vec![2, 2, 0, 7, 4, 1, 0x99];
    let (server, seen) = fake_dn_aaa(b"radius-secret", answer.clone()).await;
    let core = core_with_dn_aaa(server).await;
    let smf = core.smf.as_ref().unwrap();
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;
    let request = ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &establishment_request(1));
    gnb.uplink_nas(amf_id, RAN_ID, request).await;

    assert_eq!(
        authentication_command(&mut gnb, &mut ue).await,
        [1, 1, 0, 5, 1],
        "EAP-Request/Identity"
    );
    assert_eq!(smf.session_count(), 0, "not set up before it is authenticated");
    authentication_complete(&gnb, &mut ue, amf_id, b"\x02\x01\x00\x09\x01user".to_vec()).await;
    assert_eq!(
        authentication_command(&mut gnb, &mut ue).await,
        [1, 2, 0, 7, 4, 1, 0x42]
    );
    authentication_complete(&gnb, &mut ue, amf_id, answer).await;

    let NGAP_PDU::InitiatingMessage(InitiatingMessage {
        value: InitiatingMessageValue::Id_PDUSessionResourceSetup(setup),
        ..
    }) = gnb.recv().await
    else {
        panic!("expected a PDU session resource setup request")
    };
    use PDUSessionResourceSetupRequestProtocolIEs_EntryValue as S;
    let items = find_ie!(setup.protocol_i_es, S::Id_PDUSessionResourceSetupListSUReq).unwrap();
    let accept = gsm_in(&mut ue, &items.0[0].pdu_session_nas_pdu.as_ref().unwrap().0);
    assert!(matches!(accept.body, GsmBody::EstablishmentAccept { .. }));
    assert_eq!(accept.pti, 1);
    assert_eq!(
        accept.ies.get(gsm::iei::EAP_MESSAGE).unwrap(),
        [3, 2, 0, 4],
        "EAP-Success"
    );
    assert_eq!(accept.ies.get(gsm::iei::PDU_ADDRESS).unwrap(), [1, 10, 45, 0, 99]);
    assert_eq!(smf.session_count(), 1);
    assert_eq!(smf.authenticating_count(), 0);
    let seen = seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 2);
    assert_eq!(seen[0], (b"user".to_vec(), None));
    assert_eq!(seen[1], (b"user".to_vec(), Some(b"s1".to_vec())), "the State sent back");
}

/// The rest of secondary authentication: the DN-specific identity in the
/// UE's request stands for its EAP identity; the command is sent again when
/// T3590 expires; the session is accounted to the DN-AAA (Start, Stop) and
/// released by its Disconnect-Request, which must authenticate and name a
/// session.
#[tokio::test]
async fn secondary_authentication_identity_accounting_and_disconnect() {
    use corus_smf::radius::{Packet, attr};
    let answer = vec![2, 2, 0, 7, 4, 1, 0x99];
    let (server, seen) = fake_dn_aaa(b"radius-secret", answer.clone()).await;
    let (accounting, mut accounted) = fake_accounting(b"radius-secret").await;
    let das = {
        let s = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        s.local_addr().unwrap()
    };
    let core = core_with_dn_aaa_and(server, move |c| {
        c.dnns[0].dn_aaa.as_mut().unwrap().accounting = Some(accounting);
        c.radius_disconnect = Some(das);
        c.t3590 = 1;
    })
    .await;
    let smf = core.smf.as_ref().unwrap();
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;
    let request = ue.protect(
        header_type::INTEGRITY_PROTECTED_AND_CIPHERED,
        &establishment_request_with_identity(b"dn-user"),
    );
    gnb.uplink_nas(amf_id, RAN_ID, request).await;

    // No identity request: the DN-AAA's challenge comes first, and again
    // when T3590 expires.
    let challenge = [1, 2, 0, 7, 4, 1, 0x42];
    assert_eq!(authentication_command(&mut gnb, &mut ue).await, challenge);
    assert_eq!(authentication_command(&mut gnb, &mut ue).await, challenge, "sent again");
    assert_eq!(seen.lock().unwrap()[0].0, b"dn-user");
    authentication_complete(&gnb, &mut ue, amf_id, answer).await;
    let NGAP_PDU::InitiatingMessage(InitiatingMessage {
        value: InitiatingMessageValue::Id_PDUSessionResourceSetup(_),
        ..
    }) = gnb.recv().await
    else {
        panic!("expected a PDU session resource setup request")
    };
    gnb.send(setup_response(amf_id, 1)).await;

    let start = tokio::time::timeout(Duration::from_secs(5), accounted.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(start.joined(attr::ACCT_STATUS_TYPE).unwrap(), 1u32.to_be_bytes());
    assert_eq!(start.joined(attr::USER_NAME).unwrap(), b"dn-user");
    assert_eq!(start.joined(attr::FRAMED_IP_ADDRESS).unwrap(), [10, 45, 0, 99]);
    let session_id = start.joined(attr::ACCT_SESSION_ID).unwrap();

    // Disconnect-Requests, from the DN-AAA's address.
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket.connect(das).await.unwrap();
    let disconnect = async |secret: &[u8], id: u8, attributes: Vec<(u8, Vec<u8>)>| -> Option<Packet> {
        let mut request = Packet {
            code: 40,
            id,
            authenticator: [0; 16],
            attributes,
        };
        request.authenticator = request.request_authenticator(secret);
        socket.send(&request.encode()).await.unwrap();
        let mut buf = vec![0u8; 4096];
        let n = tokio::time::timeout(Duration::from_millis(500), socket.recv(&mut buf))
            .await
            .ok()?
            .unwrap();
        Some(Packet::decode(&buf[..n]).unwrap())
    };
    let named = vec![(attr::ACCT_SESSION_ID, session_id.clone())];
    assert!(
        disconnect(b"wrong", 1, named.clone()).await.is_none(),
        "not authentic: ignored"
    );
    let nak = disconnect(b"radius-secret", 2, vec![(attr::ACCT_SESSION_ID, b"none".to_vec())])
        .await
        .unwrap();
    assert_eq!(nak.code, 42);
    assert_eq!(nak.joined(attr::ERROR_CAUSE).unwrap(), 503u32.to_be_bytes());
    let ack = disconnect(b"radius-secret", 3, named).await.unwrap();
    assert_eq!((ack.code, ack.id), (41, 3));

    assert_eq!(expect_session_release(&mut gnb, &mut ue).await, 29);
    release_complete(&gnb, &mut ue, amf_id, 1).await;
    let stop = tokio::time::timeout(Duration::from_secs(5), accounted.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stop.joined(attr::ACCT_STATUS_TYPE).unwrap(), 2u32.to_be_bytes());
    assert_eq!(stop.joined(attr::ACCT_SESSION_ID).unwrap(), session_id);
    assert!(stop.joined(attr::ACCT_INPUT_OCTETS).is_some());
    assert!(stop.joined(attr::ACCT_SESSION_TIME).is_some());
    until("the session released", || smf.session_count() == 0).await;
}

/// A UE that never answers the authentication command: sent again four
/// times, then the session is rejected (#29).
#[tokio::test]
async fn secondary_authentication_unanswered() {
    let (server, _) = fake_dn_aaa(b"radius-secret", vec![2, 2, 0, 7, 4, 1, 0x99]).await;
    let core = core_with_dn_aaa_and(server, |c| c.t3590 = 1).await;
    let smf = core.smf.as_ref().unwrap();
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;
    let request = ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &establishment_request(1));
    gnb.uplink_nas(amf_id, RAN_ID, request).await;
    for _ in 0..5 {
        assert_eq!(authentication_command(&mut gnb, &mut ue).await, [1, 1, 0, 5, 1]);
    }
    let reject = gsm_in(&mut ue, &gnb.downlink().await.nas);
    assert_eq!(reject.body, GsmBody::EstablishmentReject { cause: 29 });
    assert_eq!(smf.authenticating_count(), 0);
}

/// The DN-AAA rejects the UE: PDU SESSION ESTABLISHMENT REJECT #29 with
/// the EAP-Failure, and no session.
#[tokio::test]
async fn secondary_authentication_rejected() {
    let (server, _) = fake_dn_aaa(b"radius-secret", vec![2, 2, 0, 7, 4, 1, 0x99]).await;
    let core = core_with_dn_aaa(server).await;
    let smf = core.smf.as_ref().unwrap();
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;
    let request = ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &establishment_request(1));
    gnb.uplink_nas(amf_id, RAN_ID, request).await;
    authentication_command(&mut gnb, &mut ue).await;
    authentication_complete(&gnb, &mut ue, amf_id, b"\x02\x01\x00\x09\x01user".to_vec()).await;
    authentication_command(&mut gnb, &mut ue).await;
    authentication_complete(&gnb, &mut ue, amf_id, vec![2, 2, 0, 7, 4, 1, 0x00]).await;

    let reject = gsm_in(&mut ue, &gnb.downlink().await.nas);
    assert_eq!(reject.body, GsmBody::EstablishmentReject { cause: 29 });
    assert_eq!(reject.pti, 1);
    assert_eq!(
        reject.ies.get(gsm::iei::EAP_MESSAGE).unwrap(),
        [4, 2, 0, 4],
        "EAP-Failure"
    );
    assert_eq!(smf.session_count(), 0);
    assert_eq!(smf.authenticating_count(), 0);
}

/// IPv4v6 and IPv6 sessions (ADR 0007): the type the UE asks for, its PDU
/// address (the interface identifier, then the IPv4 address), the gNB told
/// the type, and the UPF the UE's /64.
#[tokio::test]
async fn ipv6_sessions() {
    let core = Core::start_with_smf().await;
    let upf = core.upf.as_ref().unwrap();
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;
    for (psi, asked, ngap_type) in [(1, 3, PDUSessionType::IPV4V6), (2, 2, PDUSessionType::IPV6)] {
        let request = ue.protect(
            header_type::INTEGRITY_PROTECTED_AND_CIPHERED,
            &establishment_request_of(psi, asked),
        );
        gnb.uplink_nas(amf_id, RAN_ID, request).await;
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
        let GsmBody::EstablishmentAccept { pdu_session_type, .. } = accept.body else {
            panic!("{accept:?}")
        };
        assert_eq!(pdu_session_type, asked);
        let address = accept.ies.get(gsm::iei::PDU_ADDRESS).unwrap();
        assert_eq!(address[0], asked);
        match asked {
            3 => assert_eq!(address.len(), 1 + 8 + 4, "identifier and IPv4 address"),
            _ => assert_eq!(address.len(), 1 + 8, "the identifier"),
        }
        assert!(accept.ies.get(gsm::iei::CAUSE).is_none(), "as asked");
        let transfer: PDUSessionResourceSetupRequestTransfer =
            decode_value(&item.pdu_session_resource_setup_request_transfer.0).unwrap();
        use PDUSessionResourceSetupRequestTransferProtocolIEs_EntryValue as T;
        let session_type = find_ie!(transfer.protocol_i_es, T::Id_PDUSessionType).unwrap();
        assert_eq!(session_type.0, ngap_type);
    }
    // The UPF got the /64s: UE IP Addresses with IPv6.
    let v6 = upf
        .received(m::SESSION_ESTABLISHMENT_REQUEST)
        .iter()
        .flat_map(|r| r.all(t::CREATE_PDR).cloned().collect::<Vec<_>>())
        .filter_map(|p| p.child(t::PDI).and_then(|pdi| pdi.child(t::UE_IP_ADDRESS)).cloned())
        .filter_map(|u| corus_pfcp::ies::UeIp::from_ie(&u).ok())
        .filter(|u| u.ipv6.is_some())
        .count();
    assert!(v6 >= 4, "uplink and downlink PDRs of both sessions: {v6}");
    // With the user plane up, the SMF sends the UE a Router Advertisement
    // with its /64, through the UPF's PDR for packets from the CP function.
    let (_port, upf_gtpu) = upf_gtpu().await;
    gnb.send(setup_response(amf_id, 2)).await;
    let mut buf = [0u8; 2048];
    let (n, _) = tokio::time::timeout(Duration::from_secs(5), upf_gtpu.recv_from(&mut buf))
        .await
        .expect("a router advertisement")
        .unwrap();
    let pdu = corus_gtpu::parse_g_pdu(&buf[..n]).unwrap();
    assert_eq!(pdu.teid, UPF_CP_TEID);
    let ra = pdu.payload;
    assert_eq!((ra[0] >> 4, ra[6], ra[7]), (6, 58, 255), "ICMPv6, hop limit 255");
    assert_eq!(ra[40], 134, "a Router Advertisement");
    let prefix = std::net::Ipv6Addr::from(<[u8; 16]>::try_from(&ra[72..88]).unwrap());
    assert_eq!(prefix.segments()[..2], [0xfd00, 0x45], "the DNN's prefixes: {prefix}");

    // The UE's Router Solicitations go to the SMF (PDR 5, its FAR 5 to the
    // CP function), which answers with another advertisement.
    let request = upf.received(m::SESSION_ESTABLISHMENT_REQUEST).pop().unwrap();
    let rs_far = request
        .all(t::CREATE_FAR)
        .find(|f| f.child(t::FAR_ID) == Some(&corus_pfcp::ies::far_id(5)))
        .expect("FAR 5")
        .clone();
    let outer = OuterHeaderCreation::from_ie(
        rs_far
            .child(t::FORWARDING_PARAMETERS)
            .and_then(|p| p.child(t::OUTER_HEADER_CREATION))
            .unwrap(),
    )
    .unwrap();
    let rs_pdr = request
        .all(t::CREATE_PDR)
        .find(|p| p.child(t::PDR_ID) == Some(&corus_pfcp::ies::pdr_id(5)))
        .expect("PDR 5");
    let filter = rs_pdr.child(t::PDI).and_then(|p| p.child(t::SDF_FILTER)).unwrap();
    assert_eq!(
        corus_pfcp::ies::read_sdf_filter(filter).unwrap().as_deref(),
        Some("permit out 58 from ff02::2 to assigned")
    );
    let smf = core.smf.as_ref().unwrap();
    assert_eq!(
        outer.ipv4,
        smf.gtpu_address().map(|a| match a.ip() {
            std::net::IpAddr::V4(a) => a,
            _ => panic!("IPv4"),
        })
    );
    let mut rs = vec![0x60, 0, 0, 0, 0, 8, 58, 255];
    rs.extend_from_slice(&"fe80::2".parse::<std::net::Ipv6Addr>().unwrap().octets());
    rs.extend_from_slice(&"ff02::2".parse::<std::net::Ipv6Addr>().unwrap().octets());
    rs.extend_from_slice(&[133, 0, 0, 0, 0, 0, 0, 0]);
    let from_upf = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    from_upf
        .send_to(
            &corus_gtpu::uplink_g_pdu(outer.teid, 1, &rs),
            smf.gtpu_address().unwrap(),
        )
        .await
        .unwrap();
    let (n, _) = tokio::time::timeout(Duration::from_secs(5), upf_gtpu.recv_from(&mut buf))
        .await
        .expect("a solicited router advertisement")
        .unwrap();
    let pdu = corus_gtpu::parse_g_pdu(&buf[..n]).unwrap();
    assert_eq!((pdu.teid, pdu.payload[40]), (UPF_CP_TEID, 134));
}

/// The UPF's GTP-U port, where the SMF sends what goes to UEs: tests that
/// take it take it in turn.
static UPF_GTPU: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn upf_gtpu() -> (tokio::sync::MutexGuard<'static, ()>, tokio::net::UdpSocket) {
    let turn = UPF_GTPU.lock().await;
    let socket = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, corus_gtpu::PORT))
        .await
        .unwrap();
    (turn, socket)
}

/// IPv6 prefix delegation (F1b): the UE's DHCPv6 messages go to the SMF
/// (PDR 8, through the Router Solicitations' FAR). Asked, the SMF
/// delegates a /56 of the DNN's delegation pool, routes it to the session
/// at the UPF (a Framed-IPv6-Route on PDR 2) and tells the PCF
/// (UE_IP_CH); a Request gets the same prefix; given back, the route goes.
#[tokio::test]
async fn ipv6_prefix_delegation() {
    use corus_smf::dhcpv6::{self, message};
    use serde_json::json;
    let pcf = FakePcf::start(json!({})).await;
    let root = pcf.root.clone();
    let core = Core::start_with_smf_tweak(Box::new(move |c: &mut corus_smf::Config| {
        c.pcf_api_root = Some(root);
        c.dnns[0].ipv6_delegation_pool = Some("fd00:46::/48".into());
        c.dnns[0].dns6 = vec!["fd00::53".parse().unwrap()];
    }))
    .await;
    let (upf, smf) = (core.upf.as_ref().unwrap(), core.smf.as_ref().unwrap());
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;
    let request = ue.protect(
        header_type::INTEGRITY_PROTECTED_AND_CIPHERED,
        &establishment_request_of(1, 2),
    );
    gnb.uplink_nas(amf_id, RAN_ID, request).await;
    let _setup = gnb.recv().await;
    let (_port, upf_gtpu) = upf_gtpu().await;
    gnb.send(setup_response(amf_id, 1)).await;
    let mut buf = [0u8; 2048];
    let mut from_smf = async || {
        let (n, _) = tokio::time::timeout(Duration::from_secs(5), upf_gtpu.recv_from(&mut buf))
            .await
            .expect("a packet for the UE")
            .unwrap();
        corus_gtpu::parse_g_pdu(&buf[..n]).unwrap().payload.to_vec()
    };
    assert_eq!(from_smf().await[40], 134, "the router advertisement first");

    // PDR 8: the UE's DHCPv6 messages, to the SMF through FAR 5.
    let establishment = upf.received(m::SESSION_ESTABLISHMENT_REQUEST).pop().unwrap();
    let pdr = establishment
        .all(t::CREATE_PDR)
        .find(|p| p.child(t::PDR_ID) == Some(&corus_pfcp::ies::pdr_id(8)))
        .expect("PDR 8");
    let filter = pdr.child(t::PDI).and_then(|p| p.child(t::SDF_FILTER)).unwrap();
    assert_eq!(
        corus_pfcp::ies::read_sdf_filter(filter).unwrap().as_deref(),
        Some("permit out 17 from ff02::1:2 547 to assigned")
    );
    assert_eq!(pdr.child(t::FAR_ID), Some(&corus_pfcp::ies::far_id(5)));
    let far = establishment
        .all(t::CREATE_FAR)
        .find(|f| f.child(t::FAR_ID) == Some(&corus_pfcp::ies::far_id(5)))
        .unwrap();
    let smf_teid = OuterHeaderCreation::from_ie(
        far.child(t::FORWARDING_PARAMETERS)
            .and_then(|p| p.child(t::OUTER_HEADER_CREATION))
            .unwrap(),
    )
    .unwrap()
    .teid;
    let to_smf = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client: std::net::Ipv6Addr = "fe80::2".parse().unwrap();
    let send = async |kind: u8, options: &[(u16, Vec<u8>)]| {
        let packet = dhcpv6::client_packet(client, kind, options);
        to_smf
            .send_to(
                &corus_gtpu::uplink_g_pdu(smf_teid, 1, &packet),
                smf.gtpu_address().unwrap(),
            )
            .await
            .unwrap();
    };
    let routes = || -> Vec<String> {
        upf.received(m::SESSION_MODIFICATION_REQUEST)
            .iter()
            .flat_map(|r| r.all(t::UPDATE_PDR).cloned().collect::<Vec<_>>())
            .filter(|p| p.child(t::PDR_ID) == Some(&corus_pfcp::ies::pdr_id(2)))
            .map(|p| {
                let pdi = p.child(t::PDI).unwrap();
                pdi.all(t::FRAMED_IPV6_ROUTE)
                    .map(|r| corus_pfcp::ies::FramedRoute::from_ie(r).unwrap().to_string())
                    .collect::<Vec<_>>()
                    .join(",")
            })
            .collect()
    };

    // Solicit: a /56 advertised, routed to the session, told the PCF.
    let ue_duid = dhcpv6::client_id_option(&[0, 3, 0, 1, 2, 0, 0, 0, 0, 1]);
    send(message::SOLICIT, &[ue_duid.clone(), dhcpv6::ia_pd_option(1)]).await;
    let (kind, prefixes, _) = dhcpv6::delegated_in(&from_smf().await);
    assert_eq!(kind, message::ADVERTISE);
    let expected: std::net::Ipv6Addr = "fd00:46:0:100::".parse().unwrap();
    assert_eq!(prefixes, [(expected, 56)]);
    assert_eq!(routes(), ["fd00:46:0:100::/56"]);
    let update = pcf
        .update_where(|u| u["repPolicyCtrlReqTriggers"][0] == "UE_IP_CH")
        .await;
    assert_eq!(update["addIpv6AddrPrefixes"], "fd00:46:0:100::/56");

    // Request (to this server): the same prefix, nothing more at the UPF.
    let server = dhcpv6::server_duid(&smf.nf_instance_id);
    let named = [
        ue_duid.clone(),
        dhcpv6::server_id_option(&server),
        dhcpv6::ia_pd_option(1),
    ];
    send(message::REQUEST, &named).await;
    let (kind, prefixes, _) = dhcpv6::delegated_in(&from_smf().await);
    assert_eq!((kind, prefixes), (message::REPLY, vec![(expected, 56)]));
    assert_eq!(routes().len(), 1);

    // Release: the route goes, and the PCF hears.
    send(message::RELEASE, &named).await;
    assert_eq!(dhcpv6::delegated_in(&from_smf().await).0, message::REPLY);
    assert_eq!(routes().last().map(String::as_str), Some(""));
    let update = pcf.update_where(|u| u.get("addRelIpv6AddrPrefixes").is_some()).await;
    assert_eq!(update["addRelIpv6AddrPrefixes"], "fd00:46:0:100::/56");
}

/// Local breakout at an uplink classifier (ADR 0016): the PCF routes the
/// voice rule's traffic to a DNAI only a second UPF reaches. That UPF is
/// put in front of the anchor: the gNB sends to it, the rule's uplink goes
/// out to N6 there (the rest on to the anchor), and its downlink from N6
/// goes to the gNB, with the session's and the flow's QERs; what breaks
/// out is measured there and charged. UP_PATH_CH is reported. The route gone, the
/// classifier goes: the gNB is told the anchor's tunnel, and the anchor's
/// downlink goes straight to the gNB.
#[tokio::test]
async fn uplink_classifier_for_a_dnai() {
    use serde_json::json;
    let mut decision = voice_decision();
    decision["pccRules"]["voice"]["refTcData"] = json!(["tc-edge"]);
    decision["traffContDecs"] = json!({ "tc-edge": { "tcId": "tc-edge", "routeToLocs": [{ "dnai": "edge-dc" }] } });
    let pcf = FakePcf::start(decision).await;
    let chf = FakeChf::start(
        Some(volume_grant(1_000_000, None, None)),
        Some(volume_grant(1_000_000, None, None)),
    )
    .await;
    let edge = FakeUpf::start().await;
    let (root, chf_root, a2) = (pcf.root.clone(), chf.root.clone(), edge.addr);
    let core = Core::start_with_smf_tweak(Box::new(move |c: &mut corus_smf::Config| {
        c.pcf_api_root = Some(root);
        c.chf_api_root = Some(chf_root);
        c.upfs.push(corus_smf::config::UpfConfig {
            n4: a2,
            tacs: vec!["000001".into()],
            dnais: vec!["edge-dc".into()],
            ..Default::default()
        });
    }))
    .await;
    let anchor = core.upf.as_ref().unwrap();
    let client = corus_sbi::client::SbiClient::new().unwrap();
    let (notify, mut notifications) = notification_sink().await;
    client
        .post::<_, serde_json::Value>(
            &format!(
                "{}/nsmf-event-exposure/v1/subscriptions",
                core.smf_api.as_ref().unwrap()
            ),
            &json!({
                "anyUeInd": true,
                "notifId": "path",
                "notifUri": notify,
                "eventSubs": [{ "event": "UP_PATH_CH" }],
            }),
        )
        .await
        .unwrap();
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;
    let request = ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &establishment_request(1));
    gnb.uplink_nas(amf_id, RAN_ID, request).await;
    let NGAP_PDU::InitiatingMessage(InitiatingMessage {
        value: InitiatingMessageValue::Id_PDUSessionResourceSetup(setup),
        ..
    }) = gnb.recv().await
    else {
        panic!("expected a PDU session resource setup request")
    };
    let chosen = |upf: &FakeUpf, pdr: u16| -> u32 {
        let response = &upf.responses(m::SESSION_ESTABLISHMENT_RESPONSE)[0];
        let created = response
            .all(t::CREATED_PDR)
            .find(|p| p.child(t::PDR_ID) == Some(&pdr_id(pdr)))
            .unwrap();
        match FTeid::from_ie(created.child(t::F_TEID).unwrap()).unwrap() {
            FTeid::Assigned { teid, .. } => teid,
            other => panic!("{other:?}"),
        }
    };
    let (anchor_n3, edge_n3, edge_n9) = (chosen(anchor, 1), chosen(&edge, 1), chosen(&edge, 2));

    // The classifier: the voice rule's uplink on the edge's N3 F-TEID out
    // to N6 there, its downlink from N6 to the gNB (FAR 2).
    let breakout = edge
        .received(m::SESSION_MODIFICATION_REQUEST)
        .into_iter()
        .find(|r| r.all(t::CREATE_PDR).count() > 0)
        .expect("the breakout rules");
    let pdrs: Vec<_> = breakout.all(t::CREATE_PDR).collect();
    assert_eq!(pdrs.len(), 3, "the rule's uplink and downlink, the rest from N6");
    let far_of = |p: &corus_pfcp::Ie| p.child(t::FAR_ID).and_then(|f| corus_pfcp::ies::read_uint(f).ok());
    let ids =
        |p: &corus_pfcp::Ie, ty| -> Vec<u64> { p.all(ty).filter_map(|i| corus_pfcp::ies::read_uint(i).ok()).collect() };
    assert_eq!(pdrs.iter().filter(|p| far_of(p) == Some(2)).count(), 2);
    let uplink = pdrs.iter().find(|p| far_of(p) != Some(2)).unwrap();
    assert!(uplink.child(t::PDI).unwrap().child(t::SDF_FILTER).is_some());
    // Usage and QoS there: URR 1 (the total) and URR 2 (the default
    // rating group's, ADR 0017) on every PDR; QER 1 (the Session-AMBR,
    // the default QFI) and the voice flow's QER (its QFI and bit rates).
    for p in &pdrs {
        assert_eq!(ids(p, t::URR_ID), vec![1, 2]);
        assert!(ids(p, t::QER_ID).contains(&1));
    }
    assert_eq!(ids(uplink, t::QER_ID).len(), 2, "the session's and the flow's");
    let qers: Vec<_> = breakout.all(t::CREATE_QER).collect();
    assert_eq!(qers.len(), 2);
    let flow_qer = qers.iter().find(|q| ids(q, t::QER_ID) != vec![1]).unwrap();
    assert!(flow_qer.child(t::GBR).is_some() && flow_qer.child(t::MBR).is_some());
    assert!(breakout.ie(t::CREATE_URR).is_some());
    let n6 = breakout.ie(t::CREATE_FAR).unwrap();
    assert!(
        n6.child(t::FORWARDING_PARAMETERS)
            .unwrap()
            .child(t::OUTER_HEADER_CREATION)
            .is_none(),
        "out to N6, untunnelled"
    );
    // The gNB sends to the classifier; the anchor's downlink goes to it.
    use PDUSessionResourceSetupRequestProtocolIEs_EntryValue as S;
    let items = find_ie!(setup.protocol_i_es, S::Id_PDUSessionResourceSetupListSUReq).unwrap();
    let transfer: PDUSessionResourceSetupRequestTransfer =
        decode_value(&items.0[0].pdu_session_resource_setup_request_transfer.0).unwrap();
    use PDUSessionResourceSetupRequestTransferProtocolIEs_EntryValue as T;
    let Some(UPTransportLayerInformation::GTPTunnel(tunnel)) =
        find_ie!(transfer.protocol_i_es, T::Id_UL_NGU_UP_TNLInformation)
    else {
        panic!()
    };
    assert_eq!(tunnel.gtp_teid.0, edge_n3.to_be_bytes().to_vec());
    let anchor_downlink_to = |teid: u32| {
        anchor.received(m::SESSION_MODIFICATION_REQUEST).iter().any(|r| {
            r.ie(t::UPDATE_FAR)
                .and_then(|f| f.child(t::UPDATE_FORWARDING_PARAMETERS))
                .and_then(|p| p.child(t::OUTER_HEADER_CREATION))
                .is_some_and(|o| OuterHeaderCreation::from_ie(o).unwrap().teid == teid)
        })
    };
    assert!(anchor_downlink_to(edge_n9));
    let n = next_notification(&mut notifications).await;
    assert_eq!(n["eventNotifs"][0]["event"], "UP_PATH_CH");
    assert_eq!(n["eventNotifs"][0]["targetDnai"], "edge-dc");
    assert!(n["eventNotifs"][0].get("sourceDnai").is_none());

    let _accept = ue.read(&items.0[0].pdu_session_nas_pdu.as_ref().unwrap().0);
    gnb.send(setup_response(amf_id, 1)).await;
    until("the classifier's downlink to the gNB", || {
        last_far_action(&edge) == Some(apply_action::FORW)
    })
    .await;

    // What breaks out is counted, and charged.
    edge.report_usage(400, 600, false).await;
    let update = chf.update_for("TIME_LIMIT").await;
    let used = &update["multipleUnitUsage"][0]["usedUnitContainer"][0];
    assert_eq!(
        (used["uplinkVolume"].as_u64(), used["downlinkVolume"].as_u64()),
        (Some(400), Some(600))
    );

    // The route goes: so does the classifier.
    let (status, _) = pcf
        .update_notify(json!({ "traffContDecs": { "tc-edge": { "tcId": "tc-edge" } } }))
        .await;
    assert_eq!(status, 204);
    let gnb_told = loop {
        let item = modify_request_item(&mut gnb).await;
        let transfer: PDUSessionResourceModifyRequestTransfer =
            decode_value(&item.pdu_session_resource_modify_request_transfer.0).unwrap();
        use PDUSessionResourceModifyRequestTransferProtocolIEs_EntryValue as V;
        if let Some(list) = find_ie!(transfer.protocol_i_es, V::Id_UL_NGU_UP_TNLModifyList) {
            break list.0[0].clone();
        }
    };
    let UPTransportLayerInformation::GTPTunnel(tunnel) = gnb_told.ul_ngu_up_tnl_information else {
        panic!()
    };
    assert_eq!(
        tunnel.gtp_teid.0,
        anchor_n3.to_be_bytes().to_vec(),
        "the anchor's tunnel"
    );
    let n = next_notification(&mut notifications).await;
    assert_eq!(n["eventNotifs"][0]["sourceDnai"], "edge-dc");
    assert!(n["eventNotifs"][0].get("targetDnai").is_none());
    until("the classifier's session deleted", || {
        !edge.received(m::SESSION_DELETION_REQUEST).is_empty()
    })
    .await;
}

/// A route to a DNAI no UPF reaches: the rule stays at the anchor, and the
/// PCF hears it is not routed (DNAI_STEERING_ERROR).
#[tokio::test]
async fn unreachable_dnai_is_reported() {
    use serde_json::json;
    let mut decision = voice_decision();
    decision["pccRules"]["voice"]["refTcData"] = json!(["tc-edge"]);
    decision["traffContDecs"] = json!({ "tc-edge": { "tcId": "tc-edge", "routeToLocs": [{ "dnai": "nowhere" }] } });
    let pcf = FakePcf::start(decision).await;
    let core = Core::start_with_fake_pcf(&pcf).await;
    let upf = core.upf.as_ref().unwrap();
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;
    active_session(&mut gnb, &mut ue, amf_id, upf, 1).await;
    let reported = pcf.update_where(|u| u["ruleReports"].is_array()).await;
    assert_eq!(reported["ruleReports"][0]["pccRuleIds"], json!(["voice"]));
    assert_eq!(reported["ruleReports"][0]["failureCode"], "DNAI_STEERING_ERROR");
}

/// Rating groups (ADR 0017): the voice rule's charging data puts it under
/// rating group 10, reported per service. Its PDRs get a charging URR of
/// their own (URR 3), the rest of the traffic the default rating group's
/// (URR 2), and the CHF hears the usage per rating group, the voice
/// rule's with its service. The rule gone, so is its URR.
#[tokio::test]
async fn usage_per_rating_group() {
    use serde_json::json;
    let mut decision = voice_decision();
    decision["pccRules"]["voice"]["refChgData"] = json!(["chg-voice"]);
    decision["chgDecs"] = json!({ "chg-voice": {
        "chgId": "chg-voice", "ratingGroup": 10, "serviceId": 7,
        "reportingLevel": "SER_ID_LEVEL", "offline": true,
    } });
    let pcf = FakePcf::start(decision).await;
    let chf = FakeChf::start(
        Some(volume_grant(1_000_000, None, None)),
        Some(volume_grant(1_000_000, None, None)),
    )
    .await;
    let core = Core::start_with_fake_chf(&chf, Some(&pcf), FailureHandling::Continue).await;
    let upf = core.upf.as_ref().unwrap();
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;
    active_session(&mut gnb, &mut ue, amf_id, upf, 1).await;

    let establishment = &upf.received(m::SESSION_ESTABLISHMENT_REQUEST)[0];
    let ids = |p: &corus_pfcp::Ie| -> Vec<u64> {
        p.all(t::URR_ID)
            .filter_map(|i| corus_pfcp::ies::read_uint(i).ok())
            .collect()
    };
    let urrs: Vec<u64> = establishment.all(t::CREATE_URR).flat_map(&ids).collect();
    assert_eq!(
        urrs,
        [1, 2, 3],
        "the total, the default rating group's, the voice rule's"
    );
    for pdr in establishment.all(t::CREATE_PDR) {
        let filtered = pdr.child(t::PDI).and_then(|p| p.child(t::SDF_FILTER)).is_some();
        assert_eq!(ids(pdr), if filtered { [1, 3] } else { [1, 2] });
    }

    // A report: the default rating group's, and the voice rule's.
    upf.report_urrs(
        &[(1, 1_500, 3_500), (2, 1_000, 2_000), (3, 500, 1_500)],
        corus_pfcp::ies::report_trigger::PERIO,
    )
    .await;
    let update = chf.update_for("TIME_LIMIT").await;
    let units = update["multipleUnitUsage"].as_array().unwrap();
    assert_eq!(units.len(), 2);
    assert_eq!(units[0]["ratingGroup"], 1);
    assert_eq!(units[0]["usedUnitContainer"][0]["totalVolume"], 3_000);
    assert!(units[0]["usedUnitContainer"][0].get("serviceId").is_none());
    assert_eq!(units[1]["ratingGroup"], 10);
    let voice = &units[1]["usedUnitContainer"][0];
    assert_eq!(voice["serviceId"], 7);
    assert_eq!(
        (voice["uplinkVolume"].as_u64(), voice["downlinkVolume"].as_u64()),
        (Some(500), Some(1_500))
    );

    // The rule gone: its URR too.
    let (status, _) = pcf.update_notify(json!({ "pccRules": { "voice": null } })).await;
    assert_eq!(status, 204);
    until("URR 3 removed", || {
        upf.received(m::SESSION_MODIFICATION_REQUEST).iter().any(|r| {
            r.all(t::REMOVE_URR)
                .any(|u| u.child(t::URR_ID) == Some(&corus_pfcp::ies::urr_id(3)))
        })
    })
    .await;
}

/// The volume quotas set on URR `urr`, in order: at establishment and
/// after.
fn quotas_on(upf: &FakeUpf, urr: u32) -> Vec<u64> {
    let id = corus_pfcp::ies::urr_id(urr);
    let read = |u: &corus_pfcp::Ie| {
        (u.child(t::URR_ID) == Some(&id))
            .then(|| u.child(t::VOLUME_QUOTA))
            .flatten()
            .and_then(|q| corus_pfcp::ies::read_volume_quota(q).ok().flatten())
    };
    let created = upf
        .received(m::SESSION_ESTABLISHMENT_REQUEST)
        .into_iter()
        .flat_map(|r| r.all(t::CREATE_URR).filter_map(read).collect::<Vec<_>>());
    let updated = upf
        .received(m::SESSION_MODIFICATION_REQUEST)
        .into_iter()
        .flat_map(|r| r.all(t::UPDATE_URR).filter_map(read).collect::<Vec<_>>());
    created.chain(updated).collect()
}

/// Online charging per rating group (ADR 0017): the voice rule's online
/// rating group 10 has a quota of its own on its URR, beside the default
/// rating group's. Its quota used up concerns it alone: only its usage
/// goes, the default rating group's waits for the next report. Granted
/// nothing more, its traffic stops (a zero quota) and the session goes
/// on; a re-authorisation asks for both again.
#[tokio::test]
async fn online_quota_per_rating_group() {
    use serde_json::json;
    let mut decision = voice_decision();
    decision["pccRules"]["voice"]["refChgData"] = json!(["chg-voice"]);
    decision["chgDecs"] = json!({ "chg-voice": { "chgId": "chg-voice", "ratingGroup": 10, "online": true } });
    let pcf = FakePcf::start(decision).await;
    let chf = FakeChf::start(
        Some(json!({ "multipleUnitInformation": [
            { "ratingGroup": 1, "grantedUnit": { "totalVolume": 10_000 } },
            { "ratingGroup": 10, "grantedUnit": { "totalVolume": 5_000 } },
        ] })),
        Some(json!({ "multipleUnitInformation": [
            { "ratingGroup": 10, "grantedUnit": { "totalVolume": 7_000 } },
        ] })),
    )
    .await;
    let core = Core::start_with_fake_chf(&chf, Some(&pcf), FailureHandling::Continue).await;
    let (upf, smf) = (core.upf.as_ref().unwrap(), core.smf.as_ref().unwrap());
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;
    active_session(&mut gnb, &mut ue, amf_id, upf, 1).await;

    // Units asked for both; each grant on its rating group's URR.
    let create = chf.request_where(|op, _| op == "create").await;
    let asked: Vec<_> = create["multipleUnitUsage"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|u| u.get("requestedUnit").is_some())
        .map(|u| u["ratingGroup"].as_u64().unwrap())
        .collect();
    assert_eq!(asked, [1, 10]);
    assert_eq!(quotas_on(upf, 2), [10_000]);
    assert_eq!(quotas_on(upf, 3), [5_000]);

    // Rating group 10's quota used up: it alone is reported and asked for.
    upf.report_urrs(
        &[(1, 2_000, 5_000), (2, 1_000, 1_000), (3, 1_000, 4_000)],
        corus_pfcp::ies::report_trigger::VOLQU,
    )
    .await;
    let update = chf.update_for("QUOTA_EXHAUSTED").await;
    let units = update["multipleUnitUsage"].as_array().unwrap();
    assert_eq!(units.len(), 1, "rating group 10 alone: {units:?}");
    assert_eq!(units[0]["ratingGroup"], 10);
    assert!(units[0].get("requestedUnit").is_some());
    assert_eq!(units[0]["usedUnitContainer"][0]["totalVolume"], 5_000);
    until("its new quota", || quotas_on(upf, 3).len() == 2).await;
    assert_eq!(quotas_on(upf, 3)[1], 7_000);
    assert_eq!(quotas_on(upf, 2), [10_000], "the default rating group's untouched");

    // The next periodic report carries the default rating group's held
    // usage too.
    upf.report_urrs(&[(1, 500, 500), (2, 500, 500)], corus_pfcp::ies::report_trigger::PERIO)
        .await;
    let update = chf.update_for("TIME_LIMIT").await;
    let units = update["multipleUnitUsage"].as_array().unwrap();
    assert_eq!(units[0]["ratingGroup"], 1);
    assert_eq!(units[0]["usedUnitContainer"][0]["totalVolume"], 3_000);
    assert!(units.iter().all(|u| u.get("requestedUnit").is_none()));

    // Nothing more for rating group 10: a zero quota, the session goes on.
    chf.answer_updates(Some(json!({ "multipleUnitInformation": [
        { "ratingGroup": 10, "resultCode": "QUOTA_LIMIT_REACHED" },
    ] })));
    upf.report_urrs(&[(1, 0, 7_000), (3, 0, 7_000)], corus_pfcp::ies::report_trigger::VOLQU)
        .await;
    until("rating group 10 stopped", || quotas_on(upf, 3).len() == 3).await;
    assert_eq!(quotas_on(upf, 3)[2], 0);
    assert_eq!(smf.session_count(), 1, "the session goes on");

    // A re-authorisation asks for both again.
    chf.answer_updates(Some(json!({ "multipleUnitInformation": [
        { "ratingGroup": 1, "grantedUnit": { "totalVolume": 20_000 } },
        { "ratingGroup": 10, "grantedUnit": { "totalVolume": 3_000 } },
    ] })));
    assert_eq!(chf.notify("REAUTHORIZATION").await, http::StatusCode::NO_CONTENT);
    let update = chf.update_for("FORCED_REAUTHORISATION").await;
    let asked: Vec<_> = update["multipleUnitUsage"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|u| u.get("requestedUnit").is_some())
        .map(|u| u["ratingGroup"].as_u64().unwrap())
        .collect();
    assert_eq!(asked, [1, 10]);
    until("both granted again", || {
        quotas_on(upf, 2).last() == Some(&20_000) && quotas_on(upf, 3).last() == Some(&3_000)
    })
    .await;
}

/// A URR's 4-octet IE `ty`, if there.
fn urr_uint(urr: &corus_pfcp::Ie, ty: u16) -> Option<u64> {
    urr.child(ty).and_then(|v| corus_pfcp::ies::read_uint(v).ok())
}

/// Time-based charging (H6b): a grant of time, with a time threshold and
/// a quota holding time, goes to the URR (Time Quota, Time Threshold,
/// Quota Holding Time) and the URR measures duration; the time used goes
/// to the CHF. At the holding time the quota goes back (QHT) and the UPF
/// is asked to report when traffic starts again (START); then units are
/// asked for again.
#[tokio::test]
async fn time_quota_and_quota_holding_time() {
    use corus_pfcp::ies::report_trigger as rt;
    use serde_json::json;
    let chf = FakeChf::start(
        Some(json!({ "multipleUnitInformation": [
            { "ratingGroup": 1, "grantedUnit": { "time": 600, "totalVolume": 50_000 },
              "timeQuotaThreshold": 60, "quotaHoldingTime": 30 },
        ] })),
        Some(json!({})),
    )
    .await;
    let core = Core::start_with_fake_chf(&chf, None, FailureHandling::Continue).await;
    let upf = core.upf.as_ref().unwrap();
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;
    active_session(&mut gnb, &mut ue, amf_id, upf, 1).await;

    let establishment = &upf.received(m::SESSION_ESTABLISHMENT_REQUEST)[0];
    let urr = created_urr(establishment, 2).expect("the default rating group's URR");
    assert_eq!(urr_uint(&urr, t::TIME_QUOTA), Some(600));
    assert_eq!(
        urr_uint(&urr, t::TIME_THRESHOLD),
        Some(540),
        "60 s before the quota's end"
    );
    assert_eq!(urr_uint(&urr, t::QUOTA_HOLDING_TIME), Some(30));
    let triggers = urr_triggers(&urr);
    for trigger in [rt::TIMQU, rt::TIMTH, rt::QUHTI, rt::VOLQU] {
        assert_ne!(triggers & trigger, 0, "{trigger:#x}");
    }
    assert_eq!(triggers & rt::START, 0);
    let method = urr.child(t::MEASUREMENT_METHOD).and_then(|m| m.octets()).unwrap()[0];
    assert_ne!(
        method & corus_pfcp::ies::MEASUREMENT_METHOD_DURAT,
        0,
        "duration measured"
    );

    // The time used goes to the CHF.
    upf.report_measured(&[
        (1, 1_000, 2_000, None, rt::PERIO),
        (2, 1_000, 2_000, Some(100), rt::PERIO),
    ])
    .await;
    let update = chf.update_for("TIME_LIMIT").await;
    let container = &update["multipleUnitUsage"][0]["usedUnitContainer"][0];
    assert_eq!(
        (container["totalVolume"].as_u64(), container["time"].as_u64()),
        (Some(3_000), Some(100))
    );

    // No traffic for the holding time: the quota goes back.
    upf.report_measured(&[(1, 0, 0, None, rt::QUHTI), (2, 0, 0, Some(0), rt::QUHTI)])
        .await;
    let update = chf.update_for("QHT").await;
    let units = update["multipleUnitUsage"].as_array().unwrap();
    assert_eq!(units[0]["ratingGroup"], 1);
    assert!(
        units.iter().all(|u| u.get("requestedUnit").is_none()),
        "nothing asked for"
    );
    until("URR 2 waits for traffic", || {
        last_update_of(upf, 2).is_some_and(|u| urr_triggers(&u) & rt::START != 0)
    })
    .await;

    // Traffic again: units asked for, and granted on URR 2.
    chf.answer_updates(Some(json!({ "multipleUnitInformation": [
        { "ratingGroup": 1, "grantedUnit": { "time": 300 } },
    ] })));
    upf.report_measured(&[(1, 100, 0, None, rt::START), (2, 100, 0, Some(1), rt::START)])
        .await;
    let asked = chf
        .request_where(|op, b| {
            op == "update"
                && b["multipleUnitUsage"]
                    .as_array()
                    .is_some_and(|u| u.iter().any(|u| u.get("requestedUnit").is_some()))
        })
        .await;
    assert_eq!(asked["multipleUnitUsage"][0]["ratingGroup"], 1);
    until("the new time quota", || {
        last_update_of(upf, 2).is_some_and(|u| urr_uint(&u, t::TIME_QUOTA) == Some(300))
    })
    .await;
}

/// Usage monitoring by time (H6b): the key's time threshold and
/// inactivity time go to its URR (TIMTH, Time Threshold, Inactivity
/// Detection Time); reached, the time used goes to the PCF.
#[tokio::test]
async fn usage_monitoring_by_time() {
    use corus_pfcp::ies::report_trigger as rt;
    use serde_json::json;
    let mut decision = voice_decision();
    decision["policyCtrlReqTriggers"] = json!(["US_RE"]);
    decision["sessRules"]["s1"]["refUmData"] = json!("um-session");
    decision["umDecs"] = json!({
        "um-session": { "umId": "um-session", "timeThreshold": 3_600, "inactivityTime": 20 },
    });
    let pcf = FakePcf::start(decision).await;
    let core = Core::start_with_fake_pcf(&pcf).await;
    let upf = core.upf.as_ref().unwrap();
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;
    active_session(&mut gnb, &mut ue, amf_id, upf, 1).await;

    let establishment = &upf.received(m::SESSION_ESTABLISHMENT_REQUEST)[0];
    let urr = created_urr(establishment, 3).expect("the session's monitoring URR");
    assert_eq!(urr_triggers(&urr), rt::TIMTH, "by time alone");
    assert_eq!(urr_uint(&urr, t::TIME_THRESHOLD), Some(3_600));
    assert_eq!(urr_uint(&urr, t::INACTIVITY_DETECTION_TIME), Some(20));
    assert!(urr.child(t::VOLUME_THRESHOLD).is_none());

    upf.report_measured(&[
        (1, 1_000, 1_000, None, rt::TIMTH),
        (3, 1_000, 1_000, Some(3_600), rt::TIMTH),
    ])
    .await;
    let update = pcf.update_where(|u| u["repPolicyCtrlReqTriggers"][0] == "US_RE").await;
    let report = &update["accuUsageReports"][0];
    assert_eq!(report["refUmIds"], "um-session");
    assert_eq!(
        (report["timeUsage"].as_u64(), report["volUsage"].as_u64()),
        (Some(3_600), Some(2_000))
    );
}

/// The URR `id` of a PFCP message's Create URRs, if there.
fn created_urr(message: &corus_pfcp::Message, id: u32) -> Option<corus_pfcp::Ie> {
    message
        .all(t::CREATE_URR)
        .find(|u| u.child(t::URR_ID) == Some(&corus_pfcp::ies::urr_id(id)))
        .cloned()
}

/// The last Update URR for URR `id` the UPF got.
fn last_update_of(upf: &FakeUpf, id: u32) -> Option<corus_pfcp::Ie> {
    upf.received(m::SESSION_MODIFICATION_REQUEST)
        .iter()
        .flat_map(|r| r.all(t::UPDATE_URR).cloned().collect::<Vec<_>>())
        .rfind(|u| u.child(t::URR_ID) == Some(&corus_pfcp::ies::urr_id(id)))
}

/// Usage monitoring (ADR 0017): a session-level key (its session rule's
/// `refUmData`, the voice rule left out) and the voice rule's own key get
/// monitoring URRs on their PDRs, with their thresholds. The session's
/// threshold reached, its usage goes to the PCF (US_RE) and the key is
/// disarmed, until the PCF provides it again. The PCF asks for the voice
/// key's usage now; and when the voice rule goes, so does its key, with its
/// last usage.
#[tokio::test]
async fn usage_monitoring_reports_to_the_pcf() {
    use serde_json::json;
    let mut decision = voice_decision();
    decision["policyCtrlReqTriggers"] = json!(["US_RE"]);
    decision["sessRules"]["s1"]["refUmData"] = json!("um-session");
    decision["pccRules"]["voice"]["refUmData"] = json!(["um-voice"]);
    decision["umDecs"] = json!({
        "um-session": { "umId": "um-session", "volumeThreshold": 10_000, "exUsagePccRuleIds": ["voice"] },
        "um-voice": { "umId": "um-voice", "volumeThresholdUplink": 2_000 },
    });
    let pcf = FakePcf::start(decision).await;
    let core = Core::start_with_fake_pcf(&pcf).await;
    let upf = core.upf.as_ref().unwrap();
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;
    active_session(&mut gnb, &mut ue, amf_id, upf, 1).await;

    // URR 3 the session's key, on the default PDRs; URR 4 the voice
    // rule's, on its PDRs, which the session's key leaves out.
    let establishment = &upf.received(m::SESSION_ESTABLISHMENT_REQUEST)[0];
    let session_urr = created_urr(establishment, 3).expect("the session's monitoring URR");
    assert_eq!(urr_threshold(&session_urr), Some(10_000));
    assert_ne!(urr_triggers(&session_urr) & corus_pfcp::ies::report_trigger::VOLTH, 0);
    assert_eq!(urr_triggers(&session_urr) & corus_pfcp::ies::report_trigger::PERIO, 0);
    let voice_urr = created_urr(establishment, 4).expect("the voice rule's monitoring URR");
    let uplink = voice_urr
        .child(t::VOLUME_THRESHOLD)
        .and_then(|v| corus_pfcp::ies::Volume::from_ie(v).ok())
        .and_then(|v| v.uplink);
    assert_eq!(uplink, Some(2_000));
    let ids = |p: &corus_pfcp::Ie| -> Vec<u64> {
        p.all(t::URR_ID)
            .filter_map(|i| corus_pfcp::ies::read_uint(i).ok())
            .collect()
    };
    for pdr in establishment.all(t::CREATE_PDR) {
        let mut urrs = ids(pdr);
        urrs.sort_unstable();
        let filtered = pdr.child(t::PDI).and_then(|p| p.child(t::SDF_FILTER)).is_some();
        assert_eq!(urrs, if filtered { [1, 2, 4] } else { [1, 2, 3] });
    }

    // Below the threshold: nothing. Then reached: reported, disarmed, and
    // armed again by the PCF's answer.
    pcf.answer_updates(json!({ "umDecs": { "um-session": { "umId": "um-session", "volumeThreshold": 20_000 } } }));
    upf.report_urrs(
        &[(1, 1_000, 5_000), (3, 1_000, 5_000)],
        corus_pfcp::ies::report_trigger::PERIO,
    )
    .await;
    upf.report_urrs(
        &[(1, 1_000, 4_000), (3, 1_000, 4_000)],
        corus_pfcp::ies::report_trigger::VOLTH,
    )
    .await;
    let update = pcf.update_where(|u| u["repPolicyCtrlReqTriggers"][0] == "US_RE").await;
    let report = &update["accuUsageReports"][0];
    assert_eq!(report["refUmIds"], "um-session");
    assert_eq!(
        (report["volUsage"].as_u64(), report["volUsageUplink"].as_u64()),
        (Some(11_000), Some(2_000))
    );
    assert_eq!(update["accuUsageReports"].as_array().unwrap().len(), 1);
    until("armed again with the new threshold", || {
        last_update_of(upf, 3).is_some_and(|u| urr_threshold(&u) == Some(20_000))
    })
    .await;
    assert!(
        upf.received(m::SESSION_MODIFICATION_REQUEST).iter().any(|r| {
            r.all(t::UPDATE_URR)
                .any(|u| u.child(t::URR_ID) == Some(&corus_pfcp::ies::urr_id(3)) && urr_triggers(u) == 0)
        }),
        "disarmed once reported"
    );

    // The PCF asks for the voice key's usage now: taken, and reported.
    let (status, _) = pcf
        .update_notify(json!({ "lastReqUsageData": { "refUmIds": ["um-voice"] } }))
        .await;
    assert_eq!(status, 204);
    let update = pcf
        .update_where(|u| u["accuUsageReports"][0]["refUmIds"] == "um-voice")
        .await;
    assert_eq!(
        update["accuUsageReports"][0]["volUsage"], 1_000,
        "the UPF's answer to the query"
    );

    // The voice rule goes, and its key: URR 4 removed, its last usage
    // reported.
    let (status, _) = pcf.update_notify(json!({ "pccRules": { "voice": null } })).await;
    assert_eq!(status, 204);
    until("URR 4 removed", || {
        upf.received(m::SESSION_MODIFICATION_REQUEST).iter().any(|r| {
            r.all(t::REMOVE_URR)
                .any(|u| u.child(t::URR_ID) == Some(&corus_pfcp::ies::urr_id(4)))
        })
    })
    .await;
    until("the voice key's last report", || {
        pcf.updates()
            .iter()
            .filter(|u| u["accuUsageReports"][0]["refUmIds"] == "um-voice")
            .count()
            == 2
    })
    .await;
}

/// Nsmf_EventExposure: the UPF serving the session, its user plane going
/// up and down (with the gNB's cause for the release, COMM_FAIL), and
/// downlink data discarded when paging gets no answer (the AMF's N1N2
/// transfer failure notification).
#[tokio::test]
async fn up_status_comm_failure_and_discarded_data() {
    use serde_json::json;
    let core = Core::start_with_amf_tweak(Box::new(|c| c.timers.t3513 = 1)).await;
    let upf = core.upf.as_ref().unwrap();
    let subscriptions = format!(
        "{}/nsmf-event-exposure/v1/subscriptions",
        core.smf_api.as_ref().unwrap()
    );
    let client = corus_sbi::client::SbiClient::new().unwrap();
    let (notify, mut notifications) = notification_sink().await;
    client
        .post::<_, serde_json::Value>(
            &subscriptions,
            &json!({
                "anyUeInd": true,
                "notifId": "up",
                "notifUri": notify,
                "eventSubs": [
                    { "event": "UPF_INFO" },
                    { "event": "UP_STATUS_INFO" },
                    { "event": "COMM_FAIL" },
                    { "event": "DDDS" },
                ],
            }),
        )
        .await
        .unwrap();

    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    idle_with_session(&mut gnb, &mut ue, upf).await;

    // Established on the UPF.
    let n = next_notification(&mut notifications).await;
    let report = &n["eventNotifs"][0];
    assert_eq!(report["event"], "UPF_INFO");
    assert_eq!(report["upfInfo"]["upfId"], "127.0.0.1");
    assert_eq!(report["upfInfo"]["upfAddr"]["ipAddr"]["ipv4Addr"], "127.0.0.1");
    // Its user plane up.
    let n = next_notification(&mut notifications).await;
    let report = &n["eventNotifs"][0];
    assert_eq!(report["event"], "UP_STATUS_INFO");
    assert_eq!(report["pduSessInfos"][0]["pduSessId"], 1);
    assert_eq!(report["pduSessInfos"][0]["sessInfo"]["pduSessStatus"], "ACTIVATED");
    // Then down: the gNB released the UE for its inactivity.
    let n = next_notification(&mut notifications).await;
    let reports = n["eventNotifs"].as_array().unwrap();
    assert_eq!(reports.len(), 2);
    assert_eq!(reports[0]["event"], "UP_STATUS_INFO");
    assert_eq!(
        reports[0]["pduSessInfos"][0]["sessInfo"]["pduSessStatus"],
        "DEACTIVATED"
    );
    assert_eq!(reports[1]["event"], "COMM_FAIL");
    assert_eq!(
        reports[1]["commFailure"]["ranReleaseCode"],
        json!({ "group": 0, "value": CauseRadioNetwork::USER_INACTIVITY })
    );

    // Where things stand, at once.
    let created = client
        .post::<_, serde_json::Value>(
            &subscriptions,
            &json!({
                "supi": SUPI,
                "immeRep": true,
                "notifId": "now",
                "notifUri": notify,
                "eventSubs": [{ "event": "UP_STATUS_INFO" }, { "event": "UPF_INFO" }],
            }),
        )
        .await
        .unwrap()
        .body
        .unwrap();
    let immediate = created["eventNotifs"].as_array().unwrap();
    assert_eq!(immediate.len(), 2);
    assert_eq!(
        immediate[0]["pduSessInfos"][0]["sessInfo"]["pduSessStatus"],
        "DEACTIVATED"
    );
    assert_eq!(immediate[1]["upfInfo"]["upfId"], "127.0.0.1");

    // Downlink data: buffered, and the UE paged; no answer, so the data
    // is discarded and the UPF buffers anew.
    upf.report_downlink_data().await;
    let n = next_notification(&mut notifications).await;
    assert_eq!(n["eventNotifs"][0]["dddStatus"], "BUFFERED");
    let n = tokio::time::timeout(Duration::from_secs(10), notifications.recv())
        .await
        .expect("discarded in time")
        .unwrap();
    assert_eq!(n["eventNotifs"][0]["event"], "DDDS");
    assert_eq!(n["eventNotifs"][0]["dddStatus"], "DISCARDED");
    assert_eq!(n["eventNotifs"][0]["qfi"], 1);
    let actions: Vec<u16> = upf
        .received(m::SESSION_MODIFICATION_REQUEST)
        .iter()
        .filter_map(|r| r.ie(t::UPDATE_FAR)?.child(t::APPLY_ACTION))
        .filter_map(|a| read_apply_action(a).ok())
        .collect();
    assert_eq!(
        &actions[actions.len() - 2..],
        &[apply_action::DROP, apply_action::BUFF | apply_action::NOCP]
    );

    // Downlink data again: buffered again.
    upf.report_downlink_data().await;
    let n = next_notification(&mut notifications).await;
    assert_eq!(n["eventNotifs"][0]["dddStatus"], "BUFFERED");
}

/// QoS monitoring (ADR 0008): the voice rule's QoS monitoring data
/// (`refQosMon`) goes to the UPF as SRR 1 on the voice flow; what the UPF
/// measures goes to the PCF (QOS_MONITORING, only what was asked) and to
/// QOS_MON subscribers. Changed to have a `notifyUri`, the SRR is updated
/// and the measurements go there instead of the PCF; removed, the SRR goes.
#[tokio::test]
async fn qos_monitoring_reported() {
    use corus_pfcp::ies::{QosMeasurement, QosMonitoringControl, requested_qos as rq};
    use serde_json::json;
    let mut decision = voice_decision();
    decision["policyCtrlReqTriggers"] = json!(["QOS_MONITORING"]);
    decision["pccRules"]["voice"]["refQosMon"] = json!(["qm-voice"]);
    decision["qosMonDecs"] = json!({ "qm-voice": {
        "qmId": "qm-voice",
        "reqQosMonParams": ["DOWNLINK", "UPLINK", "DOWNLINK_DATA_RATE"],
        "repFreqs": ["PERIODIC"],
        "repPeriod": 10,
    } });
    let pcf = FakePcf::start(decision).await;
    let core = Core::start_with_fake_pcf(&pcf).await;
    let upf = core.upf.as_ref().unwrap();
    let (subscribed, mut subscriber) = notification_sink().await;
    let (direct, mut directly) = notification_sink().await;
    let client = corus_sbi::client::SbiClient::new().unwrap();
    client
        .post::<_, serde_json::Value>(
            &format!(
                "{}/nsmf-event-exposure/v1/subscriptions",
                core.smf_api.as_ref().unwrap()
            ),
            &json!({
                "anyUeInd": true,
                "notifId": "qos",
                "notifUri": subscribed,
                "eventSubs": [{ "event": "QOS_MON" }],
            }),
        )
        .await
        .unwrap();
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;
    active_session(&mut gnb, &mut ue, amf_id, upf, 1).await;

    let establishment = &upf.received(m::SESSION_ESTABLISHMENT_REQUEST)[0];
    let srr = establishment.ie(t::CREATE_SRR).expect("SRR 1");
    assert_eq!(srr.child(t::SRR_ID), Some(&corus_pfcp::ies::srr_id(1)));
    let control =
        QosMonitoringControl::from_ie(srr.child(t::QOS_MONITORING_PER_QOS_FLOW_CONTROL_INFORMATION).unwrap()).unwrap();
    assert_eq!(control.qfis, vec![2], "the voice flow");
    assert_eq!(control.requested, rq::DLPD | rq::ULPD | rq::DLDR);
    assert!(control.periodic && !control.event_triggered);
    assert_eq!(control.measurement_period, Some(10));

    let measured = QosMeasurement {
        dl_delay: Some(12),
        ul_delay: Some(8),
        rt_delay: Some(20),
        dl_rate: Some(64),
        ..Default::default()
    };
    upf.report_qos_monitoring(2, measured).await;
    let update = pcf
        .update_where(|u| u["repPolicyCtrlReqTriggers"][0] == "QOS_MONITORING")
        .await;
    assert_eq!(
        update["qosMonReports"],
        json!([{ "refPccRuleIds": ["voice"], "dlDelays": [12], "ulDelays": [8], "dlDataRate": "64 Kbps" }]),
        "only what was asked for"
    );
    let n = next_notification(&mut subscriber).await;
    assert_eq!(n["notifId"], "qos");
    let report = &n["eventNotifs"][0];
    assert_eq!(report["event"], "QOS_MON");
    assert_eq!((report["qfi"].as_u64(), &report["dlDelays"]), (Some(2), &json!([12])));
    assert!(report.get("rtDelays").is_none());

    // To the AF straight, and round trip only, on a threshold.
    let (status, _) = pcf
        .update_notify(json!({ "qosMonDecs": { "qm-voice": {
            "qmId": "qm-voice",
            "reqQosMonParams": ["ROUND_TRIP"],
            "repFreqs": ["EVENT_TRIGGERED"],
            "repThreshRp": 50,
            "notifyUri": direct,
            "notifyCorreId": "af-1",
        } } }))
        .await;
    assert_eq!(status, 204);
    let update_srr = || {
        upf.received(m::SESSION_MODIFICATION_REQUEST)
            .iter()
            .find_map(|r| r.ie(t::UPDATE_SRR).cloned())
    };
    until("SRR 1 updated", || update_srr().is_some()).await;
    let updated = update_srr().unwrap();
    let control = QosMonitoringControl::from_ie(
        updated
            .child(t::QOS_MONITORING_PER_QOS_FLOW_CONTROL_INFORMATION)
            .unwrap(),
    )
    .unwrap();
    assert_eq!((control.qfis, control.requested), (vec![2], rq::RPPD));
    assert!(control.event_triggered && !control.periodic);
    assert_eq!(control.delay_thresholds, (None, None, Some(50)));

    upf.report_qos_monitoring(2, measured).await;
    let n = next_notification(&mut directly).await;
    assert_eq!(n["notifId"], "af-1");
    let report = &n["eventNotifs"][0];
    assert_eq!(report["event"], "QOS_MON");
    assert_eq!(report["rtDelays"], json!([20]));
    assert!(report.get("dlDelays").is_none());
    assert_eq!(
        next_notification(&mut subscriber).await["eventNotifs"][0]["rtDelays"],
        json!([20])
    );

    let (status, _) = pcf.update_notify(json!({ "qosMonDecs": { "qm-voice": null } })).await;
    assert_eq!(status, 204);
    until("SRR 1 removed", || {
        upf.received(m::SESSION_MODIFICATION_REQUEST)
            .iter()
            .any(|r| r.ie(t::REMOVE_SRR).is_some())
    })
    .await;
    let reports = pcf
        .updates()
        .iter()
        .filter(|u| u["repPolicyCtrlReqTriggers"][0] == "QOS_MONITORING")
        .count();
    assert_eq!(reports, 1, "the second report went to the AF, not the PCF");
}

/// Early UP path change notification and the AF's acknowledgement (ADR
/// 0016): a route's traffic control data asks the SMF to tell the AF
/// before and after the path changes (`upPathChgEvent`, EARLY_LATE, with
/// `afAckInd`), and UP_PATH_CH subscribers can ask for both too. At
/// establishment there is only the late one. The AF refusing, the path
/// stays and the PCF hears the rule is not routed; the AF accepting, the
/// path changes and the late notification follows.
#[tokio::test]
async fn up_path_change_early_and_acknowledged() {
    use serde_json::json;
    let (to_af, mut af) = notification_sink().await;
    let (subscribed, mut subscriber) = notification_sink().await;
    let tc = |routed: bool| {
        let mut tc = json!({ "tcId": "tc-edge", "upPathChgEvent": {
            "notificationUri": to_af, "notifCorreId": "af-path", "dnaiChgType": "EARLY_LATE", "afAckInd": true,
        } });
        if routed {
            tc["routeToLocs"] = json!([{ "dnai": "edge-dc" }]);
        }
        tc
    };
    let mut decision = voice_decision();
    decision["pccRules"]["voice"]["refTcData"] = json!(["tc-edge"]);
    decision["traffContDecs"] = json!({ "tc-edge": tc(true) });
    let pcf = FakePcf::start(decision).await;
    let edge = FakeUpf::start().await;
    let (root, a2) = (pcf.root.clone(), edge.addr);
    let core = Core::start_with_smf_tweak(Box::new(move |c: &mut corus_smf::Config| {
        c.pcf_api_root = Some(root);
        c.upfs.push(corus_smf::config::UpfConfig {
            n4: a2,
            tacs: vec!["000001".into()],
            dnais: vec!["edge-dc".into()],
            ..Default::default()
        });
    }))
    .await;
    let client = corus_sbi::client::SbiClient::new().unwrap();
    client
        .post::<_, serde_json::Value>(
            &format!(
                "{}/nsmf-event-exposure/v1/subscriptions",
                core.smf_api.as_ref().unwrap()
            ),
            &json!({
                "anyUeInd": true,
                "notifId": "path",
                "notifUri": subscribed,
                "eventSubs": [{ "event": "UP_PATH_CH", "dnaiChgType": "EARLY_LATE" }],
            }),
        )
        .await
        .unwrap();
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;
    active_session(&mut gnb, &mut ue, amf_id, &edge, 1).await;

    // At establishment: late only, without an acknowledgement.
    let n = next_notification(&mut af).await;
    assert_eq!(n["notifId"], "af-path");
    assert!(n.get("ackUri").is_none());
    let report = &n["eventNotifs"][0];
    assert_eq!(
        (&report["event"], &report["dnaiChgType"], &report["targetDnai"]),
        (&json!("UP_PATH_CH"), &json!("LATE"), &json!("edge-dc"))
    );
    let n = next_notification(&mut subscriber).await;
    assert_eq!(n["eventNotifs"][0]["dnaiChgType"], "LATE");

    // The route goes; the AF refuses.
    let ((status, body), ()) = tokio::join!(
        pcf.update_notify(json!({ "traffContDecs": { "tc-edge": tc(false) } })),
        acknowledge_early(&client, "RELOC_NO_ALLOWED", &mut af),
    );
    assert_eq!(status, 200);
    let report = &body.unwrap()[0]["ruleReports"][0];
    assert_eq!(
        (&report["pccRuleIds"], &report["failureCode"]),
        (&json!(["voice"]), &json!("DNAI_STEERING_ERROR"))
    );
    assert_eq!(
        next_notification(&mut subscriber).await["eventNotifs"][0]["dnaiChgType"],
        "EARLY"
    );
    assert!(edge.received(m::SESSION_DELETION_REQUEST).is_empty(), "the path stays");

    // Routed again (no change: no notification); then gone, and accepted.
    let (status, _) = pcf
        .update_notify(json!({ "traffContDecs": { "tc-edge": tc(true) } }))
        .await;
    assert_eq!(status, 204);
    let ((status, _), ()) = tokio::join!(
        pcf.update_notify(json!({ "traffContDecs": { "tc-edge": tc(false) } })),
        acknowledge_early(&client, "SUCCESS", &mut af),
    );
    assert_eq!(status, 204);
    assert_eq!(
        next_notification(&mut subscriber).await["eventNotifs"][0]["dnaiChgType"],
        "EARLY"
    );
    let n = next_notification(&mut af).await;
    let report = &n["eventNotifs"][0];
    assert_eq!(
        (&report["dnaiChgType"], &report["sourceDnai"]),
        (&json!("LATE"), &json!("edge-dc"))
    );
    assert_eq!(
        next_notification(&mut subscriber).await["eventNotifs"][0]["dnaiChgType"],
        "LATE"
    );
    until("the classifier's session deleted", || {
        !edge.received(m::SESSION_DELETION_REQUEST).is_empty()
    })
    .await;
}

/// The AF's side of an early UP path change notification (the route to
/// DNAI edge-dc going): acknowledged with `status`.
async fn acknowledge_early(
    client: &corus_sbi::client::SbiClient,
    status: &str,
    af: &mut tokio::sync::mpsc::UnboundedReceiver<serde_json::Value>,
) {
    use serde_json::json;
    let n = next_notification(af).await;
    let report = &n["eventNotifs"][0];
    assert_eq!(
        (&report["dnaiChgType"], &report["sourceDnai"]),
        (&json!("EARLY"), &json!("edge-dc"))
    );
    assert!(report.get("targetDnai").is_none());
    let ack = n["ackUri"].as_str().expect("an ackUri");
    client
        .post::<_, serde_json::Value>(
            ack,
            &json!({ "notifId": "af-path", "ackResult": { "afStatus": status } }),
        )
        .await
        .unwrap();
}

/// The outcome of installing traffic routing (TRAFF_ROUTE_REQ_OUTCOME,
/// ADR 0016): to the AF the traffic control data names (`outcomeEvent`)
/// and to subscribers, the flows not routed (`failedTrafficFlows`: no UPF
/// reaches the DNAI), then, routed to a DNAI the edge serves, the flows
/// routed (`succTrafficFlows`). The same outcome is not told twice.
#[tokio::test]
async fn traffic_routing_outcome() {
    use serde_json::json;
    let (to_af, mut af) = notification_sink().await;
    let (subscribed, mut subscriber) = notification_sink().await;
    let tc = |dnai: &str| {
        json!({ "tcId": "tc-edge", "routeToLocs": [{ "dnai": dnai }],
            "outcomeEvent": { "notificationUri": to_af, "notifCorreId": "af-route" } })
    };
    let mut decision = voice_decision();
    decision["pccRules"]["voice"]["refTcData"] = json!(["tc-edge"]);
    decision["traffContDecs"] = json!({ "tc-edge": tc("nowhere") });
    let pcf = FakePcf::start(decision).await;
    let edge = FakeUpf::start().await;
    let (root, a2) = (pcf.root.clone(), edge.addr);
    let core = Core::start_with_smf_tweak(Box::new(move |c: &mut corus_smf::Config| {
        c.pcf_api_root = Some(root);
        c.upfs.push(corus_smf::config::UpfConfig {
            n4: a2,
            tacs: vec!["000001".into()],
            dnais: vec!["edge-dc".into()],
            ..Default::default()
        });
    }))
    .await;
    let client = corus_sbi::client::SbiClient::new().unwrap();
    client
        .post::<_, serde_json::Value>(
            &format!(
                "{}/nsmf-event-exposure/v1/subscriptions",
                core.smf_api.as_ref().unwrap()
            ),
            &json!({
                "anyUeInd": true,
                "notifId": "route",
                "notifUri": subscribed,
                "eventSubs": [{ "event": "TRAFF_ROUTE_REQ_OUTCOME" }],
            }),
        )
        .await
        .unwrap();
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;
    active_session(&mut gnb, &mut ue, amf_id, core.upf.as_ref().unwrap(), 1).await;

    let flow = "permit out 17 from 10.201.0.2 5000 to assigned";
    let n = next_notification(&mut af).await;
    assert_eq!(n["notifId"], "af-route");
    let report = &n["eventNotifs"][0];
    assert_eq!(report["event"], "TRAFF_ROUTE_REQ_OUTCOME");
    assert_eq!(report["traffRouteReqOutcome"], json!({ "failedTrafficFlows": [flow] }));
    let n = next_notification(&mut subscriber).await;
    assert_eq!(
        n["eventNotifs"][0]["traffRouteReqOutcome"],
        json!({ "failedTrafficFlows": [flow] })
    );

    let (status, _) = pcf
        .update_notify(json!({ "traffContDecs": { "tc-edge": tc("edge-dc") } }))
        .await;
    assert_eq!(status, 204);
    let n = next_notification(&mut af).await;
    assert_eq!(
        n["eventNotifs"][0]["traffRouteReqOutcome"],
        json!({ "succTrafficFlows": [flow] })
    );
    let n = next_notification(&mut subscriber).await;
    assert_eq!(
        n["eventNotifs"][0]["traffRouteReqOutcome"],
        json!({ "succTrafficFlows": [flow] })
    );
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(af.try_recv().is_err(), "told once");
}

/// QOS_FLOW_CHANGE: a PCC rule the PCF adds moves its traffic from the
/// default QoS flow to its own; removed, its traffic goes back. Reported
/// with the new `qfi`, the rule's `appId` and `flowDescs`, to the
/// subscriptions naming its flows or its application, and to no other.
#[tokio::test]
async fn qos_flow_change_reported() {
    use serde_json::json;
    let pcf = FakePcf::start(plain_decision()).await;
    let core = Core::start_with_fake_pcf(&pcf).await;
    let upf = core.upf.as_ref().unwrap();
    let (by_flow, mut flow_notifications) = notification_sink().await;
    let (by_other_app, mut other_notifications) = notification_sink().await;
    let client = corus_sbi::client::SbiClient::new().unwrap();
    let subscriptions = format!(
        "{}/nsmf-event-exposure/v1/subscriptions",
        core.smf_api.as_ref().unwrap()
    );
    for (uri, sub) in [
        (
            &by_flow,
            json!({ "event": "QOS_FLOW_CHANGE", "flowDescs": ["permit out 17 from 10.201.0.2 5000 to assigned"] }),
        ),
        (
            &by_other_app,
            json!({ "event": "QOS_FLOW_CHANGE", "appIds": ["video"] }),
        ),
    ] {
        client
            .post::<_, serde_json::Value>(
                &subscriptions,
                &json!({ "anyUeInd": true, "notifId": "flows", "notifUri": uri, "eventSubs": [sub] }),
            )
            .await
            .unwrap();
    }
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;
    active_session(&mut gnb, &mut ue, amf_id, upf, 1).await;

    let mut decision = voice_decision();
    decision["pccRules"]["voice"]["appId"] = json!("voice-app");
    let (status, _) = pcf.update_notify(decision).await;
    assert_eq!(status, 204);
    let n = next_notification(&mut flow_notifications).await;
    let report = &n["eventNotifs"][0];
    assert_eq!(report["event"], "QOS_FLOW_CHANGE");
    assert_eq!(
        (report["qfi"].as_u64(), &report["appId"]),
        (Some(2), &json!("voice-app"))
    );
    assert_eq!(
        report["flowDescs"],
        json!(["permit out 17 from 10.201.0.2 5000 to assigned"])
    );

    let (status, _) = pcf
        .update_notify(json!({ "pccRules": { "voice": null }, "qosDecs": { "qos-voice": null } }))
        .await;
    assert_eq!(status, 204);
    let n = next_notification(&mut flow_notifications).await;
    assert_eq!(n["eventNotifs"][0]["qfi"], 1, "back on the default flow");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(other_notifications.try_recv().is_err(), "not its application");
}

/// SIGNALLING_INFO: the 5GSM messages the UE sends for its session (the
/// PDU SESSION ESTABLISHMENT REQUEST once the session is established,
/// then a PDU SESSION RELEASE REQUEST), each with when it came and the
/// session's DNN and S-NSSAI.
#[tokio::test]
async fn signalling_info_reported() {
    use serde_json::json;
    let core = Core::start_with_smf().await;
    let upf = core.upf.as_ref().unwrap();
    let (uri, mut notifications) = notification_sink().await;
    corus_sbi::client::SbiClient::new()
        .unwrap()
        .post::<_, serde_json::Value>(
            &format!("{}/nsmf-event-exposure/v1/subscriptions", core.smf_api.as_ref().unwrap()),
            &json!({ "anyUeInd": true, "notifId": "nas", "notifUri": uri, "eventSubs": [{ "event": "SIGNALLING_INFO" }] }),
        )
        .await
        .unwrap();
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;
    active_session(&mut gnb, &mut ue, amf_id, upf, 1).await;

    let n = next_notification(&mut notifications).await;
    let report = &n["eventNotifs"][0];
    assert_eq!(report["event"], "SIGNALLING_INFO");
    assert_eq!(report["smNasFromUe"]["smNasType"], "PDU SESSION ESTABLISHMENT REQUEST");
    assert!(report["smNasFromUe"]["timeStamp"].is_string());
    assert_eq!(report["dnns"], json!(["internet"]));
    assert!(report["snssais"][0]["sst"].is_number());

    gsm_up(&gnb, &mut ue, amf_id, GsmMessage::new(1, 3, GsmBody::ReleaseRequest)).await;
    let n = next_notification(&mut notifications).await;
    assert_eq!(
        n["eventNotifs"][0]["smNasFromUe"]["smNasType"],
        "PDU SESSION RELEASE REQUEST"
    );
}

/// DISPERSION: reported periodically (a subscription without PERIODIC
/// and a repPeriod is refused); each period, per PDU session, the
/// traffic the UPFs reported in it and the UPFs that carried it
/// (`dataVolInfoData`) and, with `transacDispInd`, its transactions
/// (`transacInfos`).
#[tokio::test]
async fn dispersion_reported_each_period() {
    use serde_json::json;
    let core = Core::start_with_smf().await;
    let upf = core.upf.as_ref().unwrap();
    let (uri, mut notifications) = notification_sink().await;
    let client = corus_sbi::client::SbiClient::new().unwrap();
    let subscriptions = format!(
        "{}/nsmf-event-exposure/v1/subscriptions",
        core.smf_api.as_ref().unwrap()
    );
    let mut body = json!({
        "anyUeInd": true, "notifId": "disp", "notifUri": uri,
        "eventSubs": [{ "event": "DISPERSION", "transacDispInd": true }],
    });
    let refused = client.post::<_, serde_json::Value>(&subscriptions, &body).await;
    assert!(refused.is_err(), "not periodic");
    body["notifMethod"] = json!("PERIODIC");
    body["repPeriod"] = json!(1);
    client
        .post::<_, serde_json::Value>(&subscriptions, &body)
        .await
        .unwrap();

    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;
    active_session(&mut gnb, &mut ue, amf_id, upf, 1).await;
    upf.report_usage(400, 600, false).await;

    let n = next_notification(&mut notifications).await;
    assert_eq!(n["notifId"], "disp");
    let report = &n["eventNotifs"][0];
    assert_eq!(
        (&report["event"], report["pduSeId"].as_u64()),
        (&json!("DISPERSION"), Some(1))
    );
    let volume = &report["dataVolInfoData"][0];
    assert_eq!(
        (
            volume["dataVol"]["uplinkVolume"].as_u64(),
            volume["dataVol"]["downlinkVolume"].as_u64()
        ),
        (Some(400), Some(600))
    );
    assert!(volume["dataVol"]["startTimeStamp"].is_string() && volume["dataVol"]["endTimeStamp"].is_string());
    assert_eq!(volume["upfIds"][0]["upfId"], "127.0.0.1");
    assert_eq!(report["transacInfos"][0]["transacMetrics"], json!(["PDU_SES_EST"]));
    assert_eq!(report["transacInfos"][0]["transaction"], 1);
    assert!(report["transacInfos"][0]["snssai"]["sst"].is_number());
}

/// An SMF that creates each SM context and records the AMF's requests to
/// it: the create and each update, as their JSON.
async fn recording_smf() -> (String, std::sync::Arc<std::sync::Mutex<Vec<serde_json::Value>>>) {
    use axum::response::IntoResponse;
    use corus_sbi::multipart::Multipart;
    use http::{StatusCode, header};
    use std::sync::{Arc, Mutex};
    let seen = Arc::new(Mutex::new(Vec::new()));
    let (l, root) = listener().await;
    let (created, modified) = (seen.clone(), seen.clone());
    let context = format!("{root}/nsmf-pdusession/v1/sm-contexts/1");
    let app = axum::Router::new()
        .route(
            "/nsmf-pdusession/v1/sm-contexts",
            axum::routing::post(move |Multipart { json, .. }: Multipart<serde_json::Value>| {
                created.lock().unwrap().push(json);
                let context = context.clone();
                async move { (StatusCode::CREATED, [(header::LOCATION, context)]).into_response() }
            }),
        )
        .route(
            "/nsmf-pdusession/v1/sm-contexts/{id}/modify",
            axum::routing::post(move |Multipart { json, .. }: Multipart<serde_json::Value>| {
                modified.lock().unwrap().push(json);
                async { StatusCode::NO_CONTENT }
            }),
        );
    tokio::spawn(async move { axum::serve(l, app).await });
    (root, seen)
}

/// The SMF hears where the UE is (`ueLocation`) and its time zone
/// (`ueTimeZone`, TS 29.502 §6.1.6.2) at creation, with each activation of
/// the user plane (TS 23.502 §4.2.3.2), and after a mobility registration
/// update for a session it does not activate.
#[tokio::test]
async fn the_smf_hears_the_ues_location() {
    let (smf, seen) = recording_smf().await;
    let core = Core::start_with_amf_tweak(Box::new(move |c| {
        c.smf.api_root = Some(smf);
        c.time_zone = Some("+05:30".into());
    }))
    .await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, accept) = register(&mut gnb, &mut ue).await;
    let MobileIdentity::Guti(guti) = MobileIdentity::decode(accept.ies.get(iei::GUTI).unwrap()).unwrap() else {
        panic!()
    };
    let located =
        |v: &serde_json::Value| v["ueLocation"]["nrLocation"]["tai"]["tac"] == "000001" && v["ueTimeZone"] == "+05:30";
    let request = ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &establishment_request(1));
    gnb.uplink_nas(amf_id, RAN_ID, request).await;
    until("the SM context created", || seen.lock().unwrap().len() == 1).await;
    assert!(located(&seen.lock().unwrap()[0]), "{:?}", seen.lock().unwrap()[0]);

    gnb.ue_context_release_request(amf_id, RAN_ID).await;
    gnb.expect_release().await;
    gnb.ue_context_release_complete(amf_id, RAN_ID).await;
    until("the user plane deactivated", || seen.lock().unwrap().len() == 2).await;

    // A mobility registration update, nothing to send: the location alone.
    let nas = registration_update(&mut ue, &guti, MOBILITY, false, &SESSION_1, None);
    gnb.initial_ue_message(RAN_ID + 1, nas).await;
    let dl = gnb.downlink().await;
    let accept = ue.read(&dl.nas);
    assert!(matches!(accept.body, GmmBody::RegistrationAccept { .. }), "{accept:?}");
    until("the location reported", || seen.lock().unwrap().len() == 3).await;
    let update = seen.lock().unwrap()[2].clone();
    assert!(located(&update), "{update:?}");
    assert!(update.get("upCnxState").is_none(), "{update:?}");
    send_protected(
        &gnb,
        &mut ue,
        dl.amf_ue_ngap_id,
        RAN_ID + 1,
        GmmBody::RegistrationComplete,
    )
    .await;
    gnb.expect_release().await;
    gnb.ue_context_release_complete(dl.amf_ue_ngap_id, RAN_ID + 1).await;

    // A service request with uplink data: the activation says where.
    let MobileIdentity::Guti(guti) = MobileIdentity::decode(accept.ies.get(iei::GUTI).unwrap()).unwrap() else {
        panic!()
    };
    let s_tmsi = STmsi {
        amf_set_id: guti.amf_set_id,
        amf_pointer: guti.amf_pointer,
        tmsi: guti.tmsi,
    };
    gnb.initial_ue_message(RAN_ID + 2, service_request(&mut ue, s_tmsi, 1))
        .await;
    until("the user plane activating", || {
        seen.lock().unwrap().iter().any(|v| v["upCnxState"] == "ACTIVATING")
    })
    .await;
    let activation = seen
        .lock()
        .unwrap()
        .iter()
        .find(|v| v["upCnxState"] == "ACTIVATING")
        .cloned()
        .unwrap();
    assert!(located(&activation), "{activation:?}");
}

/// The gNB's Secondary RAT data usage report, sent as it releases the UE
/// (TS 23.502 §4.2.6), reaches the session's SMF as N2 SM information
/// SECONDARY_RAT_USAGE (TS 23.502 §4.21).
#[tokio::test]
async fn secondary_rat_usage_reaches_the_smf() {
    let (smf, seen) = recording_smf().await;
    let core = Core::start_with_amf_tweak(Box::new(move |c| c.smf.api_root = Some(smf))).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;
    let request = ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &establishment_request(1));
    gnb.uplink_nas(amf_id, RAN_ID, request).await;
    until("the SM context created", || seen.lock().unwrap().len() == 1).await;

    gnb.ue_context_release_request(amf_id, RAN_ID).await;
    gnb.expect_release().await;
    gnb.secondary_rat_data_usage_report(amf_id, RAN_ID, 1, vec![0x00]).await;
    gnb.ue_context_release_complete(amf_id, RAN_ID).await;
    until("the usage reported", || {
        seen.lock()
            .unwrap()
            .iter()
            .any(|v| v["n2SmInfoType"] == "SECONDARY_RAT_USAGE")
    })
    .await;
}

/// [`establishment_request`] of an IPv4v6 session whose extended
/// protocol configuration options ask for P-CSCF addresses, IPv4 and
/// IPv6 (TS 24.008 §10.5.6.3).
fn ims_request(psi: u8) -> GmmMessage {
    let mut ul = establishment_request_of(psi, 3);
    let GmmBody::UlNasTransport { payload_container, .. } = &mut ul.body else {
        unreachable!()
    };
    let mut sm = GsmMessage::decode(payload_container).unwrap();
    sm.ies
        .set(gsm::iei::EXTENDED_PCO, vec![0x80, 0x00, 0x0c, 0, 0x00, 0x01, 0])
        .unwrap();
    *payload_container = sm.encode().unwrap();
    ul
}

/// The PDU SESSION ESTABLISHMENT ACCEPT in a PDU SESSION RESOURCE SETUP
/// REQUEST.
async fn accept_from(gnb: &mut Gnb, ue: &mut Ue) -> GsmMessage {
    let NGAP_PDU::InitiatingMessage(InitiatingMessage {
        value: InitiatingMessageValue::Id_PDUSessionResourceSetup(setup),
        ..
    }) = gnb.recv().await
    else {
        panic!("expected a PDU session resource setup request")
    };
    use PDUSessionResourceSetupRequestProtocolIEs_EntryValue as S;
    let items = find_ie!(setup.protocol_i_es, S::Id_PDUSessionResourceSetupListSUReq).unwrap();
    gsm_in(ue, &items.0[0].pdu_session_nas_pdu.as_ref().unwrap().0)
}

/// The P-CSCF addresses in extended protocol configuration options.
fn p_cscfs(accept: &GsmMessage) -> (Vec<Ipv4Addr>, Vec<std::net::Ipv6Addr>) {
    let epco = accept.ies.get(gsm::iei::EXTENDED_PCO).expect("EPCO");
    let (mut v4, mut v6) = (Vec::new(), Vec::new());
    let mut rest = &epco[1..];
    while let [h, l, len, tail @ ..] = rest {
        let (value, next) = tail.split_at(usize::from(*len));
        match u16::from_be_bytes([*h, *l]) {
            0x000c => v4.push(Ipv4Addr::from(<[u8; 4]>::try_from(value).unwrap())),
            0x0001 => v6.push(std::net::Ipv6Addr::from(<[u8; 16]>::try_from(value).unwrap())),
            _ => {}
        }
        rest = next;
    }
    (v4, v6)
}

/// The SMF finds the DNN's P-CSCFs through the NRF, by the DNNs of their
/// `PcscfInfo`, and gives the UE their Gm addresses (TS 23.501 §6.3.5);
/// while the NRF knows none, the configured ones.
#[tokio::test]
async fn p_cscfs_from_the_nrf() {
    let core = Core::start_with_smf_config(|c| {
        c.dnns[0].p_cscf_discovery = true;
        c.dnns[0].p_cscf = vec![Ipv4Addr::new(10, 0, 0, 99)];
    })
    .await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;

    let request = ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &ims_request(1));
    gnb.uplink_nas(amf_id, RAN_ID, request).await;
    let accept = accept_from(&mut gnb, &mut ue).await;
    assert_eq!(
        p_cscfs(&accept),
        (vec![Ipv4Addr::new(10, 0, 0, 99)], vec![]),
        "configured"
    );

    // P-CSCFs register: one for this DNN, one for another.
    let nrf = corus_sbi::nrf::NrfClient::new(corus_sbi::client::SbiClient::new().unwrap(), &core.nrf.api_root);
    for (dnn, gm4, gm6) in [("internet", "10.0.0.5", "fd00::5"), ("ims", "10.0.0.6", "fd00::6")] {
        let mut profile = corus_sbi::nrf::nf_profile(
            uuid::Uuid::new_v4(),
            "PCSCF",
            "127.0.0.1:5060".parse::<std::net::SocketAddr>().unwrap(),
            &[],
        );
        profile.pcscf_info_list.insert(
            "1".into(),
            serde_json::from_value(
                serde_json::json!({ "dnnList": [dnn], "gmIpv4Addresses": [gm4], "gmIpv6Addresses": [gm6] }),
            )
            .unwrap(),
        );
        nrf.register(&profile).await.unwrap();
    }

    let request = ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &ims_request(2));
    gnb.uplink_nas(amf_id, RAN_ID, request).await;
    let accept = accept_from(&mut gnb, &mut ue).await;
    assert_eq!(
        p_cscfs(&accept),
        (vec![Ipv4Addr::new(10, 0, 0, 5)], vec!["fd00::5".parse().unwrap()]),
        "the internet DNN's P-CSCF, by its Gm addresses"
    );
}

/// A P-CSCF registers itself with the NRF, with the DNN it serves and,
/// as its Gm address, where it listens for SIP; a PDU session on that DNN
/// gets that address.
#[tokio::test]
async fn a_p_cscf_registered_with_the_nrf() {
    let core = Core::start_with_smf_config(|c| c.dnns[0].p_cscf_discovery = true).await;
    let mut config = corus_pcscf::Config {
        nrf: Some(corus_sbi::nrf::NrfConfig {
            api_root: core.nrf.api_root.clone(),
            nf_instance_id: None,
            advertise: None,
            scp: None,
            fqdn: None,
            ..Default::default()
        }),
        pcscf_info: Some(serde_json::from_value(serde_json::json!({ "dnnList": ["internet"] })).unwrap()),
        ..Default::default()
    };
    config.sip.bind = "127.0.0.1:0".parse().unwrap();
    let (endpoint, inbound) = corus_sip::Endpoint::bind(corus_pcscf::endpoint_config(&config))
        .await
        .unwrap();
    let pcscf = corus_pcscf::Pcscf::new(endpoint, config).unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(pcscf.serve(inbound, async {
        let _ = stopped.await;
    }));
    let client = corus_sbi::client::SbiClient::new().unwrap();
    let discovery = format!(
        "{}/nnrf-disc/v1/nf-instances?target-nf-type=PCSCF&requester-nf-type=SMF",
        core.nrf.api_root
    );
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        let found = client.get::<serde_json::Value>(&discovery).await.unwrap();
        if found
            .body
            .is_some_and(|b| b["nfInstances"].as_array().is_some_and(|i| !i.is_empty()))
        {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "the P-CSCF registers");
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }

    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;
    let request = ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &ims_request(1));
    gnb.uplink_nas(amf_id, RAN_ID, request).await;
    let accept = accept_from(&mut gnb, &mut ue).await;
    assert_eq!(p_cscfs(&accept), (vec![Ipv4Addr::LOCALHOST], vec![]));
    drop(stop);
}

/// [`ims_request`] from a UE that supports P-CSCF re-selection (container
/// 0012H, TS 23.380 §5.8.2.2).
fn ims_request_reselecting(psi: u8) -> GmmMessage {
    let mut ul = establishment_request_of(psi, 3);
    let GmmBody::UlNasTransport { payload_container, .. } = &mut ul.body else {
        unreachable!()
    };
    let mut sm = GsmMessage::decode(payload_container).unwrap();
    sm.ies
        .set(
            gsm::iei::EXTENDED_PCO,
            vec![0x80, 0x00, 0x0c, 0, 0x00, 0x01, 0, 0x00, 0x12, 0],
        )
        .unwrap();
    *payload_container = sm.encode().unwrap();
    ul
}

/// Registers P-CSCFs for the DNN "internet" at the NRF: each reached from
/// the IMS core at its first address, by UEs at its Gm addresses.
async fn p_cscfs_at_the_nrf(core: &Core, p_cscfs: &[(&str, &str, &str, u16)]) {
    let nrf = corus_sbi::nrf::NrfClient::new(corus_sbi::client::SbiClient::new().unwrap(), &core.nrf.api_root);
    for (mw, gm4, gm6, priority) in p_cscfs {
        let mut profile = corus_sbi::nrf::nf_profile(
            uuid::Uuid::new_v4(),
            "PCSCF",
            format!("{mw}:5060").parse::<std::net::SocketAddr>().unwrap(),
            &[],
        );
        profile.priority = Some(*priority);
        profile.pcscf_info_list.insert(
            "1".into(),
            serde_json::from_value(
                serde_json::json!({ "dnnList": ["internet"], "gmIpv4Addresses": [gm4], "gmIpv6Addresses": [gm6] }),
            )
            .unwrap(),
        );
        nrf.register(&profile).await.unwrap();
    }
}

/// The SMF's registration at the UDM for PDU session `psi`, once it has
/// one.
async fn registered_at_udm(core: &Core, psi: u8) -> serde_json::Value {
    until_registered(core, psi, true).await;
    smf_registration(core, psi).await.unwrap()
}

/// UDM/HSS based P-CSCF restoration (TS 23.380 §5.8.4.2): the SMF gives
/// the UDM a callback URI for an IMS session; told there that the UE's
/// P-CSCF failed (by its address towards the IMS core), it sends a UE that
/// supports re-selection a new P-CSCF list without it (§5.8.2.2).
#[tokio::test]
async fn p_cscf_restoration_with_a_new_list() {
    let core = Core::start_with_smf_config(|c| c.dnns[0].p_cscf_discovery = true).await;
    p_cscfs_at_the_nrf(
        &core,
        &[
            ("10.1.0.5", "10.0.0.5", "fd00::5", 1),
            ("10.1.0.6", "10.0.0.6", "fd00::6", 2),
        ],
    )
    .await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;
    let request = ue.protect(
        header_type::INTEGRITY_PROTECTED_AND_CIPHERED,
        &ims_request_reselecting(1),
    );
    gnb.uplink_nas(amf_id, RAN_ID, request).await;
    let accept = accept_from(&mut gnb, &mut ue).await;
    assert_eq!(
        p_cscfs(&accept).0,
        vec![Ipv4Addr::new(10, 0, 0, 5), Ipv4Addr::new(10, 0, 0, 6)]
    );

    let registration = registered_at_udm(&core, 1).await;
    let callback = registration["pcscfRestorationCallbackUri"]
        .as_str()
        .expect("a callback URI for an IMS session")
        .to_string();
    let client = corus_sbi::client::SbiClient::new().unwrap();
    let wrong = client
        .post::<_, serde_json::Value>(&callback, &serde_json::json!({ "supi": "imsi-001010000000099" }))
        .await;
    assert!(wrong.is_err(), "another UE's SUPI is refused");
    let told = client
        .post::<_, serde_json::Value>(
            &callback,
            &serde_json::json!({ "supi": SUPI, "failedPcscf": { "ipv4Addrs": ["10.1.0.5"] } }),
        )
        .await
        .unwrap();
    assert_eq!(told.status, http::StatusCode::NO_CONTENT);

    let (kind, command) = next_gsm(&mut gnb, &mut ue).await;
    assert_eq!(kind, "alone");
    assert_eq!(command.body, GsmBody::ModificationCommand);
    assert_eq!(
        p_cscfs(&command),
        (vec![Ipv4Addr::new(10, 0, 0, 6)], vec!["fd00::6".parse().unwrap()]),
        "the other P-CSCF"
    );
}

/// PCF based P-CSCF restoration (TS 23.380 §5.8.5.2): the PCF's decision
/// says `pcscfRestIndication`; a UE that does not support re-selection has
/// its IMS session released for reactivation (§5.8.2.4). A session without
/// P-CSCFs gives the UDM no callback URI.
#[tokio::test]
async fn p_cscf_restoration_by_reactivation() {
    let core = Core::start_with_smf_config(|c| c.dnns[0].p_cscf = vec![Ipv4Addr::new(10, 0, 0, 99)]).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;

    let request = ue.protect(
        header_type::INTEGRITY_PROTECTED_AND_CIPHERED,
        &establishment_request_of(2, 3),
    );
    gnb.uplink_nas(amf_id, RAN_ID, request).await;
    accept_from(&mut gnb, &mut ue).await;
    let plain = registered_at_udm(&core, 2).await;
    assert!(plain.get("pcscfRestorationCallbackUri").is_none(), "{plain}");

    let request = ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &ims_request(1));
    gnb.uplink_nas(amf_id, RAN_ID, request).await;
    accept_from(&mut gnb, &mut ue).await;
    let callback = registered_at_udm(&core, 1).await["pcscfRestorationCallbackUri"]
        .as_str()
        .unwrap()
        .to_string();
    let reference = callback.rsplit('/').next().unwrap();
    let smf = core.smf_api.as_ref().unwrap();
    let told = corus_sbi::client::SbiClient::new()
        .unwrap()
        .post::<_, serde_json::Value>(
            &format!("{smf}/nsmf-callback/v1/sm-policy-notify/{reference}/update"),
            &serde_json::json!({ "resourceUri": "x", "smPolicyDecision": { "pcscfRestIndication": true } }),
        )
        .await
        .unwrap();
    assert_eq!(told.status, http::StatusCode::NO_CONTENT);

    // Alone: the gNB never set the session's resources up here.
    let (_, command) = next_gsm(&mut gnb, &mut ue).await;
    assert_eq!(command.body, GsmBody::ReleaseCommand { cause: 39 });
    assert_eq!(command.pdu_session_id, 1, "the IMS session");
}

/// The PCF of the P-CSCF restoration tests: a policy for the "internet"
/// DNN, where the UE's IMS session is.
const IMS_PCF: &str = r#"
[[sm-policies]]
dnn = "internet"
5qi = 9
"#;

/// The IMS beside a 5GC, over its UDR's store (ADR 0020): an HSS over Ud,
/// an S-CSCF, an I-CSCF, and a P-CSCF that registers with the NRF for the
/// DNN "internet", whose UEs are at 127.0.0.1. With `alternative`, the
/// S-CSCF does PCF based restoration through a second P-CSCF, which finds
/// the UE's PCF at that BSF.
struct Ims {
    scscf: std::net::SocketAddr,
    hss: String,
    pcscf: std::net::SocketAddr,
    pcscf_nf: std::sync::Arc<corus_pcscf::Pcscf>,
    caller: corus_sip::Endpoint,
    _stops: Vec<tokio::sync::oneshot::Sender<()>>,
}

async fn sip_endpoint() -> (corus_sip::Endpoint, tokio::sync::mpsc::Receiver<corus_sip::Inbound>) {
    let mut config = corus_sip::Config::new("127.0.0.1:0".parse().unwrap());
    config.timers.t1 = Duration::from_millis(20);
    corus_sip::Endpoint::bind(config).await.unwrap()
}

fn sip_name(e: &corus_sip::Endpoint) -> String {
    format!("sip:{}", e.local_addr(corus_sip::Transport::Udp).unwrap())
}

impl Ims {
    async fn start(core: &Core, alternative_bsf: Option<&str>) -> Ims {
        let mut stops = Vec::new();
        // The subscriber's IMS data, next to its 5G data.
        corus_subscriber_store::provision::set_ims(
            &core.store,
            SUPI,
            &corus_subscriber_store::provision::Ims {
                mnc: "01".into(),
                ifc_sets: vec![1],
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let ud = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ud_addr = ud.local_addr().unwrap();
        let front_ends = vec![corus_udr::config::FrontEnd {
            name: "cn=hss-1".into(),
            password: "secret".into(),
            id: None,
            notify_uri: None,
        }];
        tokio::spawn(corus_udr::ud::serve(ud, core.store.clone(), front_ends));

        let (s, s_in) = sip_endpoint().await;
        let (i, i_in) = sip_endpoint().await;
        let scscf_name = sip_name(&s);
        let scscf = s.local_addr(corus_sip::Transport::Udp).unwrap();

        // The HSS finds the UDM through the NRF.
        let (l, hss) = listener().await;
        let mut config = corus_hss::Config {
            nrf: Some(core.nrf.clone()),
            ud: corus_hss::config::UdConfig {
                addr: ud_addr,
                name: "cn=hss-1".into(),
                password: "secret".into(),
            },
            ..Default::default()
        };
        config.scscf_selection.scscf_names = vec![scscf_name.clone()];
        tokio::spawn(corus_hss::serve(l, config, stopper(&mut stops)));

        let mut alternative = None;
        if let Some(bsf) = alternative_bsf {
            let mut config = corus_pcscf::Config {
                n5: Some(corus_pcscf::config::N5Config {
                    bind: "127.0.0.1:0".parse().unwrap(),
                    bsf: Some(bsf.to_string()),
                    dnn: Some("internet".into()),
                    ..Default::default()
                }),
                ..Default::default()
            };
            config.sip.trusted = vec!["127.0.0.1".into()];
            let (p, p_in) = sip_endpoint().await;
            config.name = sip_name(&p);
            alternative = Some(config.name.clone());
            let nf = corus_pcscf::Pcscf::new(p, config).unwrap();
            tokio::spawn(nf.serve(p_in, stopper(&mut stops)));
        }

        let mut config = corus_scscf::Config {
            name: scscf_name,
            icscf: Some(sip_name(&i)),
            hss: corus_scscf::config::HssConfig {
                api_root: Some(hss.clone()),
            },
            domains: vec![corus_ims_test::DOMAIN.into()],
            ..Default::default()
        };
        config.sip.trusted = vec!["127.0.0.1".into()];
        config.restoration.alternative_pcscf = alternative;
        let (l, _) = listener().await;
        tokio::spawn(corus_scscf::serve(s, s_in, l, config, stopper(&mut stops)));

        let config = corus_icscf::Config {
            name: sip_name(&i),
            hss: corus_icscf::config::HssConfig {
                api_root: Some(hss.clone()),
            },
            domains: vec![corus_ims_test::DOMAIN.into()],
            ..Default::default()
        };
        let icscf = config.name.clone();
        tokio::spawn(corus_icscf::serve(i, i_in, config, stopper(&mut stops)));

        // The UEs' P-CSCF, which the SMF finds through the NRF.
        let mut config = corus_pcscf::Config {
            icscf: Some(icscf),
            nrf: Some(core.nrf.clone()),
            pcscf_info: Some(serde_json::from_value(serde_json::json!({ "dnnList": ["internet"] })).unwrap()),
            ..Default::default()
        };
        config.sip.trusted = vec!["127.0.0.1".into()];
        let (p, p_in) = sip_endpoint().await;
        config.name = sip_name(&p);
        let pcscf = p.local_addr(corus_sip::Transport::Udp).unwrap();
        let pcscf_nf = corus_pcscf::Pcscf::new(p, config).unwrap();
        tokio::spawn(pcscf_nf.clone().serve(p_in, stopper(&mut stops)));
        let client = corus_sbi::client::SbiClient::new().unwrap();
        let discovery = format!(
            "{}/nnrf-disc/v1/nf-instances?target-nf-type=PCSCF&requester-nf-type=SMF",
            core.nrf.api_root
        );
        for _ in 0..500 {
            let found = client.get::<serde_json::Value>(&discovery).await.unwrap();
            if found
                .body
                .is_some_and(|b| b["nfInstances"].as_array().is_some_and(|i| !i.is_empty()))
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        let (caller, _) = sip_endpoint().await;
        Ims {
            scscf,
            hss,
            pcscf,
            pcscf_nf,
            caller,
            _stops: stops,
        }
    }

    async fn status(&self, impu: &str) -> String {
        let url = format!("{}/nhss-ims-sdm/v1/{impu}/ims-data/registration-status", self.hss);
        let body = corus_sbi::client::SbiClient::new()
            .unwrap()
            .get::<serde_json::Value>(&url)
            .await
            .unwrap()
            .body
            .unwrap();
        body["imsUserStatus"].as_str().unwrap().to_owned()
    }

    /// An INVITE to `impu` from the I-CSCF's side: its final status.
    async fn call(&self, impu: &str) -> u16 {
        let text = format!(
            "INVITE {impu} SIP/2.0\r\nMax-Forwards: 70\r\n\
             From: <sip:caller@{domain}>;tag=c1\r\nTo: <{impu}>\r\nCall-ID: call-{tag}@test\r\n\
             CSeq: 1 INVITE\r\nContact: <sip:caller@127.0.0.1>\r\nContent-Length: 0\r\n\r\n",
            domain = corus_ims_test::DOMAIN,
            tag = uuid::Uuid::new_v4().simple(),
        );
        let corus_sip::Message::Request(invite) = corus_sip::Message::parse_datagram(text.as_bytes()).unwrap() else {
            unreachable!()
        };
        let mut handle = self.caller.send_request(invite, corus_sip::Peer::udp(self.scscf));
        loop {
            match tokio::time::timeout(Duration::from_secs(10), handle.next())
                .await
                .expect("a response")
            {
                Some(corus_sip::ClientEvent::Response(r)) if r.status >= 200 => return r.status,
                Some(corus_sip::ClientEvent::Response(_)) => {}
                other => panic!("no final response: {other:?}"),
            }
        }
    }
}

/// A BSF registered with the core's NRF, once the PCF can find it: its
/// apiRoot.
async fn bsf(core: &Core, stops: &mut Vec<tokio::sync::oneshot::Sender<()>>) -> String {
    let (l, root) = listener().await;
    let config = corus_bsf::Config {
        nrf: Some(core.nrf.clone()),
        ..Default::default()
    };
    tokio::spawn(corus_bsf::serve(l, config, stopper(stops)));
    let nrf = corus_sbi::nrf::NrfClient::new(corus_sbi::client::SbiClient::new().unwrap(), &core.nrf.api_root);
    for _ in 0..500 {
        if nrf
            .discover_api_root("BSF", "PCF", "nbsf-management")
            .await
            .ok()
            .flatten()
            .is_some()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    root
}

/// The UE's IMS PDU session on "internet", at 127.0.0.1 (a static
/// address), where its IMS client is; its P-CSCFs.
async fn ims_session(core: &Core, gnb: &mut Gnb, ue: &mut Ue, request: GmmMessage) -> Vec<Ipv4Addr> {
    change_internet(core, |c| {
        c["staticIpAddress"] = serde_json::json!([{ "ipv4Addr": "127.0.0.1" }]);
    })
    .await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let (amf_id, _) = register(gnb, ue).await;
    let request = ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &request);
    gnb.uplink_nas(amf_id, RAN_ID, request).await;
    let accept = accept_from(gnb, ue).await;
    registered_at_udm(core, 1).await;
    p_cscfs(&accept).0
}

/// UDM/HSS based P-CSCF restoration end to end (TS 23.380 §5.8.4.2): the
/// UE's P-CSCF lost its binding (a restart); a call to the UE gets 404
/// from it; the S-CSCF unregisters the user at the HSS with the
/// restoration indicator; the HSS has the UDM tell the SMF of the IMS
/// session, which sends the UE, which supports re-selection, a new
/// P-CSCF list.
#[tokio::test]
async fn p_cscf_restoration_through_the_hss() {
    let core = Core::start_with_pcf_and_smf(IMS_PCF, Box::new(|c| c.dnns[0].p_cscf_discovery = true)).await;
    let ims = Ims::start(&core, None).await;
    let mut gnb = core.connect().await;
    let mut ue = Ue::new(0);
    let given = ims_session(&core, &mut gnb, &mut ue, ims_request_reselecting(1)).await;
    assert_eq!(given, vec![Ipv4Addr::LOCALHOST], "the P-CSCF from the NRF");

    let subscriber = corus_ims_test::Subscriber::numbered(1);
    assert_eq!(format!("imsi-{}", subscriber.imsi), SUPI);
    let mut sip = corus_ims_test::Ue::new(subscriber.clone(), ims.pcscf).await;
    assert_eq!(sip.register(600_000).await.status, 200);
    assert_eq!(ims.status(&subscriber.impu()).await, "REGISTERED");

    let flow = sip.endpoint.local_addr(corus_sip::Transport::Udp).unwrap();
    assert!(ims.pcscf_nf.registry.remove(flow).is_some());
    assert_eq!(ims.call(&subscriber.impu()).await, 480);

    let (_, command) = next_gsm(&mut gnb, &mut ue).await;
    assert_eq!(command.body, GsmBody::ModificationCommand);
    assert_eq!(command.pdu_session_id, 1);
    assert_eq!(p_cscfs(&command).0, vec![Ipv4Addr::LOCALHOST]);
    assert_eq!(ims.status(&subscriber.impu()).await, "REGISTERED_UNREG_SERVICES");
}

/// PCF based P-CSCF restoration end to end (TS 23.380 §5.8.5.2): the
/// UE's P-CSCF lost its binding; the S-CSCF sends the call to the
/// alternative P-CSCF with the UE's IMSI; that P-CSCF finds the UE's PCF
/// through the BSF by the UE's address and asks it to restore; the PCF
/// tells the SMF, which releases the IMS session of a UE without
/// re-selection support for reactivation (cause #39).
#[tokio::test]
async fn p_cscf_restoration_through_the_pcf() {
    let core = Core::start_with_pcf_and_smf(IMS_PCF, Box::new(|c| c.dnns[0].p_cscf_discovery = true)).await;
    let mut stops = Vec::new();
    let bsf = bsf(&core, &mut stops).await;
    let ims = Ims::start(&core, Some(&bsf)).await;
    let mut gnb = core.connect().await;
    let mut ue = Ue::new(0);
    ims_session(&core, &mut gnb, &mut ue, ims_request(1)).await;

    let subscriber = corus_ims_test::Subscriber::numbered(1);
    let mut sip = corus_ims_test::Ue::new(subscriber.clone(), ims.pcscf).await;
    assert_eq!(sip.register(600_000).await.status, 200);

    let flow = sip.endpoint.local_addr(corus_sip::Transport::Udp).unwrap();
    assert!(ims.pcscf_nf.registry.remove(flow).is_some());
    assert_eq!(ims.call(&subscriber.impu()).await, 480);

    let (_, command) = next_gsm(&mut gnb, &mut ue).await;
    assert_eq!(command.body, GsmBody::ReleaseCommand { cause: 39 });
    assert_eq!(command.pdu_session_id, 1);
    assert_eq!(ims.status(&subscriber.impu()).await, "NOT_REGISTERED");
}
