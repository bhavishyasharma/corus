//! PDU sessions through the AMF, home-routed ones among them: what the UE
//! and the gNB send and get, and what the simulated UPFs are told.

use std::time::Duration;

use corus_nas::gmm::{GmmBody, GmmMessage, iei};
use corus_nas::gsm::{self, GsmBody, GsmMessage};
use corus_nas::security::header_type;
use corus_nas::types::SNssai;
use corus_pfcp::ies::{FTeid, OuterHeaderCreation, read_apply_action};
use corus_pfcp::types::{ie as t, message as m};

use super::*;

pub const GNB_N3: std::net::Ipv4Addr = std::net::Ipv4Addr::new(10, 0, 0, 9);
pub const GNB_TEID: u32 = 0x77;

pub async fn until(what: &str, mut done: impl FnMut() -> bool) {
    for _ in 0..300 {
        if done() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("timed out waiting for {what}");
}

/// UL NAS TRANSPORT with a PDU SESSION ESTABLISHMENT REQUEST for `dnn`.
pub fn establishment_request(psi: u8, dnn: &str) -> GmmMessage {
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
    let mut labels = vec![dnn.len() as u8];
    labels.extend(dnn.as_bytes());
    ul.ies.set(iei::DNN, labels).unwrap();
    ul
}

/// A 5GSM message from the UE.
pub async fn gsm_up(gnb: &Gnb, ue: &mut Ue, amf_id: u64, sm: GsmMessage) {
    let mut ul = GmmMessage::new(GmmBody::UlNasTransport {
        payload_container_type: 1,
        payload_container: sm.encode().unwrap(),
    });
    ul.ies.set(iei::PDU_SESSION_ID, vec![sm.pdu_session_id]).unwrap();
    let nas = ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &ul);
    gnb.uplink_nas(amf_id, RAN_ID, nas).await;
}

/// PDU SESSION RESOURCE SETUP RESPONSE with the gNB's tunnel.
pub fn setup_response(amf_ue_ngap_id: u64, psi: u8) -> NGAP_PDU {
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

/// The F-TEID a UPF chose for a PDR of a session it set up.
pub fn chosen(upf: &FakeUpf, pdr: u16) -> (u32, std::net::Ipv4Addr) {
    let response = &upf.responses(m::SESSION_ESTABLISHMENT_RESPONSE)[0];
    let created = response
        .all(t::CREATED_PDR)
        .find(|c| c.child(t::PDR_ID) == Some(&corus_pfcp::ies::pdr_id(pdr)))
        .unwrap_or_else(|| panic!("PDR {pdr} created"));
    match FTeid::from_ie(created.child(t::F_TEID).unwrap()).unwrap() {
        FTeid::Assigned { teid, ipv4, .. } => (teid, ipv4.unwrap()),
        other => panic!("{other:?}"),
    }
}

/// The outer header a FAR in `far` (a Create or Update FAR) puts on.
pub fn outer_header(far: &corus_pfcp::Ie) -> OuterHeaderCreation {
    let params = far
        .child(t::FORWARDING_PARAMETERS)
        .or_else(|| far.child(t::UPDATE_FORWARDING_PARAMETERS))
        .unwrap();
    OuterHeaderCreation::from_ie(params.child(t::OUTER_HEADER_CREATION).unwrap()).unwrap()
}

/// The SMFs and UPFs of home-routed sessions.
pub struct HomeRouted<'a> {
    pub v_smf: &'a corus_smf::Smf,
    pub v_upf: &'a FakeUpf,
    pub h_smf: &'a corus_smf::Smf,
    pub h_upf: &'a FakeUpf,
}

/// The UE asks for a session for `dnn`: its accept, and the setup request
/// for the gNB.
pub async fn open(
    gnb: &mut Gnb,
    ue: &mut Ue,
    amf_id: u64,
    psi: u8,
    dnn: &str,
) -> (GsmMessage, PDUSessionResourceSetupRequestTransfer) {
    let request = establishment_request(psi, dnn);
    let request = ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &request);
    gnb.uplink_nas(amf_id, RAN_ID, request).await;
    let pdu = gnb.recv().await;
    let NGAP_PDU::InitiatingMessage(InitiatingMessage {
        value: InitiatingMessageValue::Id_PDUSessionResourceSetup(setup),
        ..
    }) = pdu
    else {
        panic!("expected a PDU session resource setup request: {pdu:?}")
    };
    use PDUSessionResourceSetupRequestProtocolIEs_EntryValue as S;
    let items = find_ie!(setup.protocol_i_es, S::Id_PDUSessionResourceSetupListSUReq).unwrap();
    let item = &items.0[0];
    assert_eq!(item.pdu_session_id.0, psi);
    let dl = ue.read(&item.pdu_session_nas_pdu.as_ref().unwrap().0);
    let GmmBody::DlNasTransport { payload_container, .. } = &dl.body else {
        panic!("{dl:?}")
    };
    let accept = GsmMessage::decode(payload_container).unwrap();
    assert!(matches!(accept.body, GsmBody::EstablishmentAccept { .. }), "{accept:?}");
    let transfer = decode_value(&item.pdu_session_resource_setup_request_transfer.0).unwrap();
    (accept, transfer)
}

/// The PDU SESSION RELEASE COMMAND that comes to the UE with the gNB's
/// release command.
pub async fn release_command(gnb: &mut Gnb, ue: &mut Ue) -> GsmMessage {
    let pdu = gnb.recv().await;
    let NGAP_PDU::InitiatingMessage(InitiatingMessage {
        value: InitiatingMessageValue::Id_PDUSessionResourceRelease(release),
        ..
    }) = pdu
    else {
        panic!("expected a PDU session resource release command: {pdu:?}")
    };
    use PDUSessionResourceReleaseCommandProtocolIEs_EntryValue as R;
    let nas = find_ie!(release.protocol_i_es, R::Id_NAS_PDU).unwrap();
    let GmmBody::DlNasTransport { payload_container, .. } = ue.read(&nas.0).body else {
        panic!("expected DL NAS TRANSPORT")
    };
    GsmMessage::decode(&payload_container).unwrap()
}

/// The first session, set up through the AMF: the V-SMF's on the V-UPF, the
/// H-SMF's on the H-UPF, N9 between them, and the gNB's tunnel at the
/// V-UPF.
pub async fn establish(r: &HomeRouted<'_>, gnb: &mut Gnb, ue: &mut Ue, amf_id: u64) {
    let HomeRouted {
        v_smf,
        v_upf,
        h_smf,
        h_upf,
    } = *r;
    let (accept, transfer) = open(gnb, ue, amf_id, 1, "internet").await;
    // The H-SMF's accept, with the address from its pool.
    assert_eq!(accept.ies.get(gsm::iei::PDU_ADDRESS), Some(&[1, 10, 45, 0, 2][..]));

    // The gNB sends uplink to the V-UPF's N3.
    use PDUSessionResourceSetupRequestTransferProtocolIEs_EntryValue as T;
    let Some(UPTransportLayerInformation::GTPTunnel(tunnel)) =
        find_ie!(transfer.protocol_i_es, T::Id_UL_NGU_UP_TNLInformation)
    else {
        panic!()
    };
    let (n3_teid, _) = chosen(v_upf, 1);
    assert_eq!(tunnel.gtp_teid.0, n3_teid.to_be_bytes().to_vec());

    // One session at each SMF and UPF.
    assert_eq!(v_smf.session_count(), 1);
    assert_eq!(h_smf.session_count(), 1);
    assert_eq!(v_upf.received(m::SESSION_ESTABLISHMENT_REQUEST).len(), 1);
    assert_eq!(h_upf.received(m::SESSION_ESTABLISHMENT_REQUEST).len(), 1);

    // N9: the H-UPF sends downlink to the V-UPF's N9 F-TEID, and the V-UPF
    // uplink to the H-UPF's.
    let (v_n9, v_addr) = chosen(v_upf, 2);
    let (h_n9, h_addr) = chosen(h_upf, 1);
    until("the H-UPF's downlink to N9", || {
        h_upf
            .received(m::SESSION_MODIFICATION_REQUEST)
            .iter()
            .flat_map(|m| m.all(t::UPDATE_FAR).cloned().collect::<Vec<_>>())
            .any(|f| {
                f.child(t::UPDATE_FORWARDING_PARAMETERS).is_some()
                    && outer_header(&f) == OuterHeaderCreation::v4(v_n9, v_addr)
            })
    })
    .await;
    let h_modifications = h_upf.received(m::SESSION_MODIFICATION_REQUEST).len();
    let v_uplink = v_upf
        .received(m::SESSION_MODIFICATION_REQUEST)
        .iter()
        .flat_map(|m| m.all(t::UPDATE_FAR).cloned().collect::<Vec<_>>())
        .find(|f| f.child(t::FAR_ID) == Some(&corus_pfcp::ies::far_id(1)))
        .unwrap();
    assert_eq!(
        read_apply_action(v_uplink.child(t::APPLY_ACTION).unwrap()).unwrap(),
        0x02,
        "FORW"
    );
    assert_eq!(outer_header(&v_uplink), OuterHeaderCreation::v4(h_n9, h_addr));

    // The gNB's tunnel reaches the V-UPF, and not the H-UPF.
    let before = v_upf.received(m::SESSION_MODIFICATION_REQUEST).len();
    gnb.send(setup_response(amf_id, 1)).await;
    until("the gNB's tunnel at the V-UPF", || {
        v_upf.received(m::SESSION_MODIFICATION_REQUEST).len() > before
    })
    .await;
    let modification = v_upf.received(m::SESSION_MODIFICATION_REQUEST)[before].clone();
    let far = modification.ie(t::UPDATE_FAR).unwrap();
    assert_eq!(outer_header(far), OuterHeaderCreation::v4(GNB_TEID, GNB_N3));
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(h_upf.received(m::SESSION_MODIFICATION_REQUEST).len(), h_modifications);
}
