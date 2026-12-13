//! Converged charging end to end (TS 32.255): the SMF opens a charging
//! session at the CHF with the PDU session, puts the CHF's grant on the UPF
//! as a volume quota, asks for more as the UPF reports it used up, and
//! releases the session when the subscriber's balance is spent. The CHF
//! writes the charging record.

mod common;

use std::net::Ipv4Addr;
use std::time::Duration;

use bitvec::prelude::*;
use common::*;
use corus_nas::gmm::{GmmBody, GmmMessage, iei};
use corus_nas::gsm::{self, GsmBody, GsmMessage};
use corus_nas::security::header_type;
use corus_nas::types::SNssai;
use corus_ngap::*;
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
    for _ in 0..300 {
        if done() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("timed out waiting for {what}");
}

/// The volume quotas the SMF gave the UPF (on URR 2, the default rating
/// group's, ADR 0017), in order.
fn quotas(upf: &FakeUpf) -> Vec<u64> {
    let read = |urr: &corus_pfcp::Ie| {
        urr.child(t::VOLUME_QUOTA)
            .and_then(|q| corus_pfcp::ies::read_volume_quota(q).unwrap())
    };
    let established = upf
        .received(m::SESSION_ESTABLISHMENT_REQUEST)
        .iter()
        .flat_map(|r| r.all(t::CREATE_URR).filter_map(read).collect::<Vec<_>>())
        .collect::<Vec<_>>();
    let updated = upf
        .received(m::SESSION_MODIFICATION_REQUEST)
        .iter()
        .flat_map(|r| r.all(t::UPDATE_URR).filter_map(read).collect::<Vec<_>>())
        .collect::<Vec<_>>();
    established.into_iter().chain(updated).collect()
}

#[tokio::test]
async fn quota_granted_renewed_and_spent() {
    let core = Core::start_with_chf("[online]\ngrant = \"10 MB\"\ndefault-balance = \"25 MB\"").await;
    let (upf, smf, chf) = (
        core.upf.as_ref().unwrap(),
        core.smf.as_ref().unwrap(),
        core.chf.as_ref().unwrap(),
    );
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
    let _accept = ue.read(&items.0[0].pdu_session_nas_pdu.as_ref().unwrap().0);
    assert_eq!(chf.session_count(), 1, "a charging session with the PDU session");
    assert_eq!(quotas(upf), [10_000_000], "the CHF's grant is the URR's volume quota");
    assert_eq!(chf.balance_of(SUPI), Some(15_000_000));
    gnb.send(setup_response(amf_id, 1)).await;
    until("the user plane up", || {
        !upf.received(m::SESSION_MODIFICATION_REQUEST).is_empty()
    })
    .await;

    // The quota used up: the SMF reports it and passes on the next grant.
    upf.report_usage(2_000_000, 8_000_000, true).await;
    until("a new quota on the UPF", || quotas(upf).len() == 2).await;
    assert_eq!(quotas(upf)[1], 10_000_000);
    assert_eq!(chf.balance_of(SUPI), Some(5_000_000));

    // The balance spent: the network releases the session.
    upf.report_usage(0, 15_000_000, true).await;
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
    let command = GsmMessage::decode(&payload_container).unwrap();
    assert!(matches!(command.body, GsmBody::ReleaseCommand { .. }));

    // The UE completes the release; the charging record is written.
    let complete = GsmMessage::new(1, 0, GsmBody::ReleaseComplete);
    let mut ul = GmmMessage::new(GmmBody::UlNasTransport {
        payload_container_type: 1,
        payload_container: complete.encode().unwrap(),
    });
    ul.ies.set(iei::PDU_SESSION_ID, vec![1]).unwrap();
    let nas = ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &ul);
    gnb.uplink_nas(amf_id, RAN_ID, nas).await;
    until("the session released", || smf.session_count() == 0).await;
    until("the charging record", || chf.records().len() == 1).await;
    let record = &chf.records()[0];
    assert_eq!(record["subscriberIdentifier"], SUPI);
    assert_eq!(record["listOfMultipleUnitUsage"][0]["totalVolume"], 25_000_000);
    assert_eq!(chf.balance_of(SUPI), Some(0));
    assert_eq!(chf.session_count(), 0);
}

#[tokio::test]
async fn no_balance_no_session() {
    let core = Core::start_with_chf("[online]\ngrant = \"10 MB\"\ndefault-balance = \"0\"").await;
    let (upf, chf) = (core.upf.as_ref().unwrap(), core.chf.as_ref().unwrap());
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;
    let request = ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &establishment_request(1));
    gnb.uplink_nas(amf_id, RAN_ID, request).await;
    let dl = gnb.downlink().await;
    let GmmBody::DlNasTransport { payload_container, .. } = ue.read(&dl.nas).body else {
        panic!("expected DL NAS TRANSPORT")
    };
    let reject = GsmMessage::decode(&payload_container).unwrap();
    assert!(matches!(reject.body, GsmBody::EstablishmentReject { .. }), "{reject:?}");
    assert!(
        upf.received(m::SESSION_ESTABLISHMENT_REQUEST).is_empty(),
        "no PFCP session"
    );
    until("the charging session closed", || chf.session_count() == 0).await;
}

/// Spending limits: the usage the CHF charges takes the subscriber over its
/// data cap; the PCF, subscribed to the counter, gets the new status and
/// lowers the session's Session-AMBR, which the SMF passes to the UPF and
/// the gNB.
#[tokio::test]
async fn over_the_data_cap_the_session_is_throttled() {
    let pcf = r#"
        [[sm-policies]]
        policy-counter = "data-cap"
        counter-status = "exceeded"
        max-session-ambr-downlink = "1 Mbps"
        "#;
    let chf = "[[policy-counters]]\nid = \"data-cap\"\nlimit = \"5 MB\"";
    let core = Core::start_with_pcf_and_chf(pcf, chf).await;
    let (upf, chf) = (core.upf.as_ref().unwrap(), core.chf.as_ref().unwrap());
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
    let _accept = ue.read(&items.0[0].pdu_session_nas_pdu.as_ref().unwrap().0);
    assert_eq!(chf.subscription_count(), 1, "the PCF follows the data cap");
    gnb.send(setup_response(amf_id, 1)).await;
    until("the user plane up", || {
        !upf.received(m::SESSION_MODIFICATION_REQUEST).is_empty()
    })
    .await;

    // 6 MB used and charged: over the cap.
    upf.report_usage(1_000_000, 5_000_000, false).await;
    let NGAP_PDU::InitiatingMessage(InitiatingMessage {
        value: InitiatingMessageValue::Id_PDUSessionResourceModify(modify),
        ..
    }) = gnb.recv().await
    else {
        panic!("expected a PDU session resource modify request")
    };
    use PDUSessionResourceModifyRequestProtocolIEs_EntryValue as M;
    let items = find_ie!(modify.protocol_i_es, M::Id_PDUSessionResourceModifyListModReq).unwrap();
    let transfer: PDUSessionResourceModifyRequestTransfer =
        decode_value(&items.0[0].pdu_session_resource_modify_request_transfer.0).unwrap();
    use PDUSessionResourceModifyRequestTransferProtocolIEs_EntryValue as T;
    let ambr = find_ie!(transfer.protocol_i_es, T::Id_PDUSessionAggregateMaximumBitRate).unwrap();
    assert_eq!(ambr.pdu_session_aggregate_maximum_bit_rate_dl.0, 1_000_000);
    until("the UPF throttled", || {
        upf.received(m::SESSION_MODIFICATION_REQUEST)
            .iter()
            .filter_map(|r| r.ie(t::UPDATE_QER))
            .filter_map(|q| q.child(t::MBR))
            .any(|mbr| corus_pfcp::ies::read_mbr(mbr).unwrap().1 == 1_000)
    })
    .await;
    // The Session-AMBR change is a charging condition change: the usage
    // since the last report (1000 octets, as the fake UPF answers Query
    // URR) is charged too.
    until("the usage charged", || chf.spent_by(SUPI) == 6_001_000).await;
}
