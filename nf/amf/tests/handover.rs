//! Handover between two gNBs, in process: a registered UE with PDU session
//! 1 on gNB 1 moves to gNB 2 over Xn (PATH SWITCH REQUEST) or N2 (HANDOVER
//! REQUIRED to HANDOVER NOTIFY), the SMF moving the downlink on the
//! simulated UPF.

mod common;

use std::net::Ipv4Addr;
use std::time::Duration;

use bitvec::prelude::*;
use common::*;
use corus_crypto::kdf;
use corus_nas::gmm::{GmmBody, GmmMessage, iei};
use corus_nas::gsm::{self, GsmBody, GsmMessage};
use corus_nas::security::header_type;
use corus_nas::types::{MobileIdentity, Ngksi, SNssai};
use corus_ngap::*;
use corus_pfcp::ies::OuterHeaderCreation;
use corus_pfcp::types::{ie as t, message as m};

const SOURCE_N3: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 9);
const TARGET_N3: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 10);
const SOURCE_TEID: u32 = 0x77;
const TARGET_TEID: u32 = 0xaa;
const SOURCE_GNB: u32 = 1;
const TARGET_GNB: u32 = 2;
const TARGET_RAN_ID: u32 = 20;
/// The target's tunnel for data forwarded from the source.
const FORWARDING_TEID: u32 = 0xbb;

fn gtp_tunnel(address: Ipv4Addr, teid: u32) -> UPTransportLayerInformation {
    UPTransportLayerInformation::GTPTunnel(GTPTunnel {
        transport_layer_address: TransportLayerAddress(BitVec::from_slice(&address.octets())),
        gtp_teid: GTP_TEID(teid.to_be_bytes().to_vec()),
        ie_extensions: None,
    })
}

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

fn setup_response(amf_ue_ngap_id: u64, psi: u8) -> NGAP_PDU {
    use PDUSessionResourceSetupResponseProtocolIEs_EntryValue as V;
    let transfer = PDUSessionResourceSetupResponseTransfer {
        dl_qos_flow_per_tnl_information: QosFlowPerTNLInformation {
            up_transport_layer_information: gtp_tunnel(SOURCE_N3, SOURCE_TEID),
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

/// The TEID the UPF last forwards downlink to.
fn downlink_teid(upf: &FakeUpf) -> Option<u32> {
    upf.received(m::SESSION_MODIFICATION_REQUEST)
        .iter()
        .rev()
        .find_map(|m| {
            m.ie(t::UPDATE_FAR)?
                .child(t::UPDATE_FORWARDING_PARAMETERS)?
                .child(t::OUTER_HEADER_CREATION)
                .and_then(|o| OuterHeaderCreation::from_ie(o).ok())
                .map(|o| o.teid)
        })
}

/// Whether the UPF got a modification with an IE of type `ie`.
fn received_ie(upf: &FakeUpf, ie: u16) -> bool {
    upf.received(m::SESSION_MODIFICATION_REQUEST)
        .iter()
        .any(|m| m.ie(ie).is_some())
}

/// Whether a FAR update asked the UPF for End Markers (SNDEM).
fn end_marker_requested(upf: &FakeUpf) -> bool {
    upf.received(m::SESSION_MODIFICATION_REQUEST).iter().any(|m| {
        m.ie(t::UPDATE_FAR)
            .and_then(|f| f.child(t::UPDATE_FORWARDING_PARAMETERS))
            .and_then(|p| p.child(t::PFCPSMREQ_FLAGS))
            .and_then(|f| f.octets())
            .is_some_and(|o| o.first().is_some_and(|f| f & 0x02 != 0))
    })
}

/// The tunnel a FAR created on the UPF forwards to.
fn created_far_tunnel(upf: &FakeUpf) -> Option<(u32, Ipv4Addr)> {
    upf.received(m::SESSION_MODIFICATION_REQUEST).iter().find_map(|m| {
        m.ie(t::CREATE_FAR)?
            .child(t::FORWARDING_PARAMETERS)?
            .child(t::OUTER_HEADER_CREATION)
            .and_then(|o| OuterHeaderCreation::from_ie(o).ok())
            .and_then(|o| Some((o.teid, o.ipv4?)))
    })
}

async fn until(what: &str, mut done: impl FnMut() -> bool) {
    for _ in 0..500 {
        if done() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("timed out waiting for {what}");
}

struct Setup {
    core: Core,
    source: Gnb,
    target: Gnb,
    ue: Ue,
    amf_id: u64,
    guti: corus_nas::types::Guti,
}

/// Two gNBs, and a UE registered on the first with PDU session 1 set up.
async fn connected_with_session() -> Setup {
    connected_with_session_on(Core::start_with_smf().await).await
}

async fn connected_with_session_on(core: Core) -> Setup {
    connected_with_request(core, establishment_request(1)).await
}

/// [`connected_with_session_on`], the UE asking for session 1 with
/// `request`.
async fn connected_with_request(core: Core, request: GmmMessage) -> Setup {
    let target = core.connect_gnb("gnb-2", TARGET_GNB).await;
    connected_with_target(core, request, target).await
}

/// [`connected_with_request`], with `target` as the target gNB.
async fn connected_with_target(core: Core, request: GmmMessage, mut target: Gnb) -> Setup {
    let mut source = core.connect_gnb("gnb-1", SOURCE_GNB).await;
    assert!(is_ng_setup_response(&source.ng_setup("001", "01").await));
    assert!(is_ng_setup_response(&target.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, accept) = register(&mut source, &mut ue).await;
    let MobileIdentity::Guti(guti) = MobileIdentity::decode(accept.ies.get(iei::GUTI).unwrap()).unwrap() else {
        panic!()
    };
    let request = ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &request);
    source.uplink_nas(amf_id, RAN_ID, request).await;
    let NGAP_PDU::InitiatingMessage(InitiatingMessage {
        value: InitiatingMessageValue::Id_PDUSessionResourceSetup(setup),
        ..
    }) = source.recv().await
    else {
        panic!("expected a PDU session resource setup request")
    };
    use PDUSessionResourceSetupRequestProtocolIEs_EntryValue as S;
    let items = find_ie!(setup.protocol_i_es, S::Id_PDUSessionResourceSetupListSUReq).unwrap();
    ue.read(&items.0[0].pdu_session_nas_pdu.as_ref().unwrap().0);
    source.send(setup_response(amf_id, 1)).await;
    let upf = core.upf.as_ref().unwrap();
    until("the downlink to the source", || downlink_teid(upf) == Some(SOURCE_TEID)).await;
    Setup {
        core,
        source,
        target,
        ue,
        amf_id,
        guti,
    }
}

/// The {NH, NCC} the target gets on the first handover: NH for NCC 1 from
/// the initial K_gNB, then the next (TS 33.501 §6.9.2.1.1, §6.9.2.3.3).
fn first_handover_nh(ue: &Ue) -> Vec<u8> {
    let kamf = ue.kamf.unwrap();
    let nh1 = kdf::nh(&kamf, &kdf::kgnb(&kamf, 0));
    kdf::nh(&kamf, &nh1).to_vec()
}

fn security_capabilities() -> UESecurityCapabilities {
    let field = || bitvec![u8, Msb0; 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    UESecurityCapabilities {
        n_rencryption_algorithms: NRencryptionAlgorithms(field()),
        n_rintegrity_protection_algorithms: NRintegrityProtectionAlgorithms(field()),
        eutr_aencryption_algorithms: EUTRAencryptionAlgorithms(field()),
        eutr_aintegrity_protection_algorithms: EUTRAintegrityProtectionAlgorithms(field()),
        ie_extensions: None,
    }
}

/// The UE deregisters through `gnb`, which gets the accept and the release.
async fn deregister_through(gnb: &mut Gnb, ue: &mut Ue, amf_id: u64, ran_id: u32, guti: corus_nas::types::Guti) {
    let dereg = GmmMessage::new(GmmBody::DeregistrationRequestUeOriginating {
        deregistration_type: 0x01,
        ngksi: Ngksi { mapped: false, ksi: 0 },
        mobile_identity: MobileIdentity::Guti(guti),
    });
    let nas = ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &dereg);
    gnb.uplink_nas(amf_id, ran_id, nas).await;
    let dl = gnb.downlink().await;
    assert_eq!(dl.amf_ue_ngap_id, amf_id);
    assert_eq!(ue.read(&dl.nas).body, GmmBody::DeregistrationAcceptUeOriginating);
    gnb.expect_release().await;
}

/// Xn handover: PATH SWITCH REQUEST from the target moves the downlink and
/// the UE's N2 connection there, with a fresh {NH, NCC}.
#[tokio::test]
async fn xn_handover() {
    let Setup {
        core,
        source: _source,
        mut target,
        mut ue,
        amf_id,
        guti,
    } = connected_with_session().await;
    let upf = core.upf.as_ref().unwrap();

    use PathSwitchRequestProtocolIEs_EntryValue as V;
    let transfer = PathSwitchRequestTransfer {
        dl_ngu_up_tnl_information: gtp_tunnel(TARGET_N3, TARGET_TEID),
        dl_ngu_tnl_information_reused: None,
        user_plane_security_information: None,
        qos_flow_accepted_list: QosFlowAcceptedList(vec![QosFlowAcceptedItem {
            qos_flow_identifier: QosFlowIdentifier(1),
            ie_extensions: None,
        }]),
        ie_extensions: None,
    };
    let item = PDUSessionResourceToBeSwitchedDLItem {
        pdu_session_id: PDUSessionID(1),
        path_switch_request_transfer: PDUSessionResourceToBeSwitchedDLItemPathSwitchRequestTransfer(
            encode_value(&transfer).unwrap(),
        ),
        ie_extensions: None,
    };
    let ies = ies!(PathSwitchRequestProtocolIEs, PathSwitchRequestProtocolIEs_Entry, V;
        (ID_RAN_UE_NGAP_ID, REJECT, Id_RAN_UE_NGAP_ID(RAN_UE_NGAP_ID(TARGET_RAN_ID))),
        (ID_SOURCE_AMF_UE_NGAP_ID, REJECT, Id_SourceAMF_UE_NGAP_ID(AMF_UE_NGAP_ID(amf_id))),
        (ID_USER_LOCATION_INFORMATION, IGNORE, Id_UserLocationInformation(uli())),
        (ID_UE_SECURITY_CAPABILITIES, IGNORE, Id_UESecurityCapabilities(security_capabilities())),
        (ID_PDU_SESSION_RESOURCE_TO_BE_SWITCHED_DL_LIST, IGNORE, Id_PDUSessionResourceToBeSwitchedDLList(PDUSessionResourceToBeSwitchedDLList(vec![item]))),
    );
    target
        .send(initiating(
            ID_PATH_SWITCH_REQUEST,
            InitiatingMessageValue::Id_PathSwitchRequest(PathSwitchRequest { protocol_i_es: ies }),
        ))
        .await;

    let NGAP_PDU::SuccessfulOutcome(SuccessfulOutcome {
        value: SuccessfulOutcomeValue::Id_PathSwitchRequest(ack),
        ..
    }) = target.recv().await
    else {
        panic!("expected a path switch request acknowledge")
    };
    use PathSwitchRequestAcknowledgeProtocolIEs_EntryValue as A;
    assert_eq!(find_ie!(ack.protocol_i_es, A::Id_AMF_UE_NGAP_ID).unwrap().0, amf_id);
    assert_eq!(
        find_ie!(ack.protocol_i_es, A::Id_RAN_UE_NGAP_ID).unwrap().0,
        TARGET_RAN_ID
    );
    let security = find_ie!(ack.protocol_i_es, A::Id_SecurityContext).unwrap();
    assert_eq!(security.next_hop_chaining_count.0, 2);
    assert_eq!(security.next_hop_nh.0.clone().into_vec(), first_handover_nh(&ue));
    let switched = find_ie!(ack.protocol_i_es, A::Id_PDUSessionResourceSwitchedList).unwrap();
    assert_eq!(switched.0.len(), 1);
    assert_eq!(switched.0[0].pdu_session_id.0, 1);
    until("the downlink to the target", || downlink_teid(upf) == Some(TARGET_TEID)).await;
    assert!(end_marker_requested(upf), "End Marker down the source's tunnel");

    // NAS now goes through the target.
    deregister_through(&mut target, &mut ue, amf_id, TARGET_RAN_ID, guti).await;
}

/// HANDOVER REQUIRED from the source, naming gNB `target_gnb`; `direct`:
/// the source can forward data to it directly.
fn handover_required(amf_id: u64, target_gnb: u32, direct: bool) -> NGAP_PDU {
    handover_required_in(amf_id, target_gnb, direct, 1)
}

/// [`handover_required`], the target in tracking area `tac`.
fn handover_required_in(amf_id: u64, target_gnb: u32, direct: bool, tac: u32) -> NGAP_PDU {
    use HandoverRequiredProtocolIEs_EntryValue as V;
    let target = TargetID::TargetRANNodeID(TargetRANNodeID {
        global_ran_node_id: global_gnb_id(target_gnb),
        selected_tai: TAI {
            plmn_identity: plmn(),
            tac: TAC(tac.to_be_bytes()[1..].to_vec()),
            ie_extensions: None,
        },
        ie_extensions: None,
    });
    let transfer = HandoverRequiredTransfer {
        direct_forwarding_path_availability: direct.then_some(DirectForwardingPathAvailability(
            DirectForwardingPathAvailability::DIRECT_PATH_AVAILABLE,
        )),
        ie_extensions: None,
    };
    let item = PDUSessionResourceItemHORqd {
        pdu_session_id: PDUSessionID(1),
        handover_required_transfer: PDUSessionResourceItemHORqdHandoverRequiredTransfer(
            encode_value(&transfer).unwrap(),
        ),
        ie_extensions: None,
    };
    let ies = ies!(HandoverRequiredProtocolIEs, HandoverRequiredProtocolIEs_Entry, V;
        (ID_AMF_UE_NGAP_ID, REJECT, Id_AMF_UE_NGAP_ID(AMF_UE_NGAP_ID(amf_id))),
        (ID_RAN_UE_NGAP_ID, REJECT, Id_RAN_UE_NGAP_ID(RAN_UE_NGAP_ID(RAN_ID))),
        (ID_HANDOVER_TYPE, REJECT, Id_HandoverType(HandoverType(HandoverType::INTRA5GS))),
        (ID_CAUSE, IGNORE, Id_Cause(Cause::RadioNetwork(CauseRadioNetwork(CauseRadioNetwork::HANDOVER_DESIRABLE_FOR_RADIO_REASON)))),
        (ID_TARGET_ID, REJECT, Id_TargetID(target)),
        (ID_PDU_SESSION_RESOURCE_LIST_HO_RQD, REJECT, Id_PDUSessionResourceListHORqd(PDUSessionResourceListHORqd(vec![item]))),
        (ID_SOURCE_TO_TARGET_TRANSPARENT_CONTAINER, REJECT, Id_SourceToTarget_TransparentContainer(SourceToTarget_TransparentContainer(vec![1, 2, 3]))),
    );
    initiating(
        ID_HANDOVER_PREPARATION,
        InitiatingMessageValue::Id_HandoverPreparation(HandoverRequired { protocol_i_es: ies }),
    )
}

/// The HANDOVER REQUEST at the target: its AMF UE NGAP ID.
async fn expect_handover_request(target: &mut Gnb, ue: &Ue) -> u64 {
    expect_handover_request_uplink(target, ue).await.0
}

/// [`expect_handover_request`], with the session's uplink TEID.
async fn expect_handover_request_uplink(target: &mut Gnb, ue: &Ue) -> (u64, u32) {
    let NGAP_PDU::InitiatingMessage(InitiatingMessage {
        value: InitiatingMessageValue::Id_HandoverResourceAllocation(request),
        ..
    }) = target.recv().await
    else {
        panic!("expected a handover request")
    };
    use HandoverRequestProtocolIEs_EntryValue as R;
    let ies = &request.protocol_i_es;
    let security = find_ie!(ies, R::Id_SecurityContext).unwrap();
    assert_eq!(security.next_hop_chaining_count.0, 2);
    assert_eq!(security.next_hop_nh.0.clone().into_vec(), first_handover_nh(ue));
    assert_eq!(
        find_ie!(ies, R::Id_SourceToTarget_TransparentContainer).unwrap().0,
        vec![1, 2, 3]
    );
    let sessions = find_ie!(ies, R::Id_PDUSessionResourceSetupListHOReq).unwrap();
    assert_eq!(sessions.0.len(), 1);
    assert_eq!(sessions.0[0].pdu_session_id.0, 1);
    let transfer: PDUSessionResourceSetupRequestTransfer =
        decode_value(&sessions.0[0].handover_request_transfer.0).unwrap();
    use PDUSessionResourceSetupRequestTransferProtocolIEs_EntryValue as T;
    let Some(UPTransportLayerInformation::GTPTunnel(tunnel)) =
        find_ie!(transfer.protocol_i_es, T::Id_UL_NGU_UP_TNLInformation)
    else {
        panic!()
    };
    assert_eq!(tunnel.transport_layer_address.0.clone().into_vec(), UPF_N3.octets());
    let teid = u32::from_be_bytes(tunnel.gtp_teid.0.clone().try_into().unwrap());
    (find_ie!(ies, R::Id_AMF_UE_NGAP_ID).unwrap().0, teid)
}

/// HANDOVER REQUEST ACKNOWLEDGE from the target, admitting session 1 and
/// accepting forwarded data for its QoS flow.
fn handover_request_acknowledge(target_id: u64) -> NGAP_PDU {
    use HandoverRequestAcknowledgeProtocolIEs_EntryValue as V;
    let transfer = HandoverRequestAcknowledgeTransfer {
        dl_ngu_up_tnl_information: gtp_tunnel(TARGET_N3, TARGET_TEID),
        dl_forwarding_up_tnl_information: Some(gtp_tunnel(TARGET_N3, FORWARDING_TEID)),
        security_result: None,
        qos_flow_setup_response_list: QosFlowListWithDataForwarding(vec![QosFlowItemWithDataForwarding {
            qos_flow_identifier: QosFlowIdentifier(1),
            data_forwarding_accepted: Some(DataForwardingAccepted(DataForwardingAccepted::DATA_FORWARDING_ACCEPTED)),
            ie_extensions: None,
        }]),
        qos_flow_failed_to_setup_list: None,
        data_forwarding_response_drb_list: None,
        ie_extensions: None,
    };
    let item = PDUSessionResourceAdmittedItem {
        pdu_session_id: PDUSessionID(1),
        handover_request_acknowledge_transfer: PDUSessionResourceAdmittedItemHandoverRequestAcknowledgeTransfer(
            encode_value(&transfer).unwrap(),
        ),
        ie_extensions: None,
    };
    let ies = ies!(HandoverRequestAcknowledgeProtocolIEs, HandoverRequestAcknowledgeProtocolIEs_Entry, V;
        (ID_AMF_UE_NGAP_ID, IGNORE, Id_AMF_UE_NGAP_ID(AMF_UE_NGAP_ID(target_id))),
        (ID_RAN_UE_NGAP_ID, IGNORE, Id_RAN_UE_NGAP_ID(RAN_UE_NGAP_ID(TARGET_RAN_ID))),
        (ID_PDU_SESSION_RESOURCE_ADMITTED_LIST, IGNORE, Id_PDUSessionResourceAdmittedList(PDUSessionResourceAdmittedList(vec![item]))),
        (ID_TARGET_TO_SOURCE_TRANSPARENT_CONTAINER, REJECT, Id_TargetToSource_TransparentContainer(TargetToSource_TransparentContainer(vec![4, 5]))),
    );
    NGAP_PDU::SuccessfulOutcome(SuccessfulOutcome {
        procedure_code: ProcedureCode(ID_HANDOVER_RESOURCE_ALLOCATION),
        criticality: Criticality(Criticality::REJECT),
        value: SuccessfulOutcomeValue::Id_HandoverResourceAllocation(HandoverRequestAcknowledge { protocol_i_es: ies }),
    })
}

/// The HANDOVER COMMAND at the source: where it is to forward data, and
/// for which QoS flows.
async fn expect_handover_command(source: &mut Gnb, amf_id: u64) -> Option<((Ipv4Addr, u32), Vec<u8>)> {
    let NGAP_PDU::SuccessfulOutcome(SuccessfulOutcome {
        value: SuccessfulOutcomeValue::Id_HandoverPreparation(command),
        ..
    }) = source.recv().await
    else {
        panic!("expected a handover command")
    };
    use HandoverCommandProtocolIEs_EntryValue as C;
    let ies = &command.protocol_i_es;
    assert_eq!(find_ie!(ies, C::Id_AMF_UE_NGAP_ID).unwrap().0, amf_id);
    assert_eq!(
        find_ie!(ies, C::Id_TargetToSource_TransparentContainer).unwrap().0,
        vec![4, 5]
    );
    let sessions = find_ie!(ies, C::Id_PDUSessionResourceHandoverList).unwrap();
    assert_eq!(sessions.0[0].pdu_session_id.0, 1);
    let transfer: HandoverCommandTransfer = decode_value(&sessions.0[0].handover_command_transfer.0).unwrap();
    let Some(UPTransportLayerInformation::GTPTunnel(tunnel)) = transfer.dl_forwarding_up_tnl_information else {
        return None;
    };
    let address: [u8; 4] = tunnel.transport_layer_address.0.into_vec().try_into().unwrap();
    let teid = u32::from_be_bytes(tunnel.gtp_teid.0.try_into().unwrap());
    let flows = transfer
        .qos_flow_to_be_forwarded_list
        .map(|l| l.0.iter().map(|f| f.qos_flow_identifier.0).collect())
        .unwrap_or_default();
    Some(((Ipv4Addr::from(address), teid), flows))
}

/// N2 handover: preparation through the SMF, with indirect data forwarding
/// through the UPF; execution, the downlink moved to the target with an End
/// Marker to the source, the source's context released, and the forwarding
/// removed.
#[tokio::test]
async fn n2_handover() {
    let Setup {
        core,
        mut source,
        mut target,
        mut ue,
        amf_id,
        guti,
    } = connected_with_session().await;
    let upf = core.upf.as_ref().unwrap();

    source.send(handover_required(amf_id, TARGET_GNB, false)).await;
    let target_id = expect_handover_request(&mut target, &ue).await;
    assert_ne!(target_id, amf_id, "a new AMF UE NGAP ID at the target");
    target.send(handover_request_acknowledge(target_id)).await;
    let (relay, flows) = expect_handover_command(&mut source, amf_id)
        .await
        .expect("data forwarding");
    assert_eq!(relay.0, UPF_N3, "the source forwards to the UPF");
    assert_eq!(flows, vec![1]);
    assert_eq!(
        created_far_tunnel(upf),
        Some((FORWARDING_TEID, TARGET_N3)),
        "the UPF relays to the target's forwarding tunnel"
    );
    assert_eq!(
        downlink_teid(upf),
        Some(SOURCE_TEID),
        "still to the source until the UE arrives"
    );

    handover_notify(&mut target, target_id).await;
    until("the downlink to the target", || downlink_teid(upf) == Some(TARGET_TEID)).await;
    assert!(end_marker_requested(upf), "End Marker down the source's tunnel");
    let release = source.expect_release().await;
    assert_eq!(
        release,
        Cause::RadioNetwork(CauseRadioNetwork(CauseRadioNetwork::SUCCESSFUL_HANDOVER))
    );
    until("indirect forwarding removed", || received_ie(upf, t::REMOVE_PDR)).await;

    deregister_through(&mut target, &mut ue, target_id, TARGET_RAN_ID, guti).await;
}

/// With a direct forwarding path, the source forwards straight to the
/// target: the UPF relays nothing.
#[tokio::test]
async fn n2_handover_with_direct_forwarding() {
    let Setup {
        core,
        mut source,
        mut target,
        ue,
        amf_id,
        ..
    } = connected_with_session().await;
    let upf = core.upf.as_ref().unwrap();

    source.send(handover_required(amf_id, TARGET_GNB, true)).await;
    let target_id = expect_handover_request(&mut target, &ue).await;
    target.send(handover_request_acknowledge(target_id)).await;
    let (tunnel, flows) = expect_handover_command(&mut source, amf_id)
        .await
        .expect("data forwarding");
    assert_eq!(tunnel, (TARGET_N3, FORWARDING_TEID));
    assert_eq!(flows, vec![1]);
    assert!(!received_ie(upf, t::CREATE_PDR), "no relay at the UPF");
}

/// The target cannot take the UE: HANDOVER PREPARATION FAILURE to the
/// source, and the downlink stays.
#[tokio::test]
async fn n2_handover_refused_by_the_target() {
    let Setup {
        core,
        mut source,
        mut target,
        ue,
        amf_id,
        ..
    } = connected_with_session().await;
    let upf = core.upf.as_ref().unwrap();

    source.send(handover_required(amf_id, TARGET_GNB, false)).await;
    let target_id = expect_handover_request(&mut target, &ue).await;
    use HandoverFailureProtocolIEs_EntryValue as V;
    let ies = ies!(HandoverFailureProtocolIEs, HandoverFailureProtocolIEs_Entry, V;
        (ID_AMF_UE_NGAP_ID, IGNORE, Id_AMF_UE_NGAP_ID(AMF_UE_NGAP_ID(target_id))),
        (ID_CAUSE, IGNORE, Id_Cause(Cause::RadioNetwork(CauseRadioNetwork(CauseRadioNetwork::NO_RADIO_RESOURCES_AVAILABLE_IN_TARGET_CELL)))),
    );
    target
        .send(NGAP_PDU::UnsuccessfulOutcome(UnsuccessfulOutcome {
            procedure_code: ProcedureCode(ID_HANDOVER_RESOURCE_ALLOCATION),
            criticality: Criticality(Criticality::REJECT),
            value: UnsuccessfulOutcomeValue::Id_HandoverResourceAllocation(HandoverFailure { protocol_i_es: ies }),
        }))
        .await;
    let NGAP_PDU::UnsuccessfulOutcome(UnsuccessfulOutcome {
        value: UnsuccessfulOutcomeValue::Id_HandoverPreparation(_),
        ..
    }) = source.recv().await
    else {
        panic!("expected a handover preparation failure")
    };
    assert_eq!(downlink_teid(upf), Some(SOURCE_TEID));
}

/// A target this AMF has no association with: HANDOVER PREPARATION FAILURE.
#[tokio::test]
async fn n2_handover_to_an_unknown_target() {
    let Setup {
        core: _core,
        mut source,
        amf_id,
        ..
    } = connected_with_session().await;
    source.send(handover_required(amf_id, 3, false)).await;
    let NGAP_PDU::UnsuccessfulOutcome(UnsuccessfulOutcome {
        value: UnsuccessfulOutcomeValue::Id_HandoverPreparation(failure),
        ..
    }) = source.recv().await
    else {
        panic!("expected a handover preparation failure")
    };
    use HandoverPreparationFailureProtocolIEs_EntryValue as F;
    assert_eq!(
        find_ie!(failure.protocol_i_es, F::Id_Cause),
        Some(&Cause::RadioNetwork(CauseRadioNetwork(
            CauseRadioNetwork::UNKNOWN_TARGET_ID
        )))
    );
}

/// The source cancels after the command: the target releases its context,
/// and the UE carries on at the source.
#[tokio::test]
async fn n2_handover_cancelled() {
    let Setup {
        core,
        mut source,
        mut target,
        mut ue,
        amf_id,
        guti,
    } = connected_with_session().await;
    let upf = core.upf.as_ref().unwrap();

    source.send(handover_required(amf_id, TARGET_GNB, false)).await;
    let target_id = expect_handover_request(&mut target, &ue).await;
    target.send(handover_request_acknowledge(target_id)).await;
    expect_handover_command(&mut source, amf_id).await;

    use HandoverCancelProtocolIEs_EntryValue as V;
    let ies = ies!(HandoverCancelProtocolIEs, HandoverCancelProtocolIEs_Entry, V;
        (ID_AMF_UE_NGAP_ID, REJECT, Id_AMF_UE_NGAP_ID(AMF_UE_NGAP_ID(amf_id))),
        (ID_RAN_UE_NGAP_ID, REJECT, Id_RAN_UE_NGAP_ID(RAN_UE_NGAP_ID(RAN_ID))),
        (ID_CAUSE, IGNORE, Id_Cause(Cause::RadioNetwork(CauseRadioNetwork(CauseRadioNetwork::HANDOVER_CANCELLED)))),
    );
    source
        .send(initiating(
            ID_HANDOVER_CANCEL,
            InitiatingMessageValue::Id_HandoverCancel(HandoverCancel { protocol_i_es: ies }),
        ))
        .await;
    let NGAP_PDU::SuccessfulOutcome(SuccessfulOutcome {
        value: SuccessfulOutcomeValue::Id_HandoverCancel(_),
        ..
    }) = source.recv().await
    else {
        panic!("expected a handover cancel acknowledge")
    };
    target.expect_release().await;
    assert_eq!(downlink_teid(upf), Some(SOURCE_TEID));
    until("indirect forwarding removed", || received_ie(upf, t::REMOVE_PDR)).await;

    deregister_through(&mut source, &mut ue, amf_id, RAN_ID, guti).await;
}

/// Xn handover where the target could not set up session 2: its SMF hears
/// it (PATH_SWITCH_SETUP_FAIL, TS 23.502 §4.9.1.2.2) and deactivates its
/// user plane; session 1 is switched.
#[tokio::test]
async fn xn_handover_with_a_session_the_target_failed() {
    let Setup {
        core,
        mut source,
        mut target,
        mut ue,
        amf_id,
        ..
    } = connected_with_session().await;
    let upf = core.upf.as_ref().unwrap();
    let request = ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &establishment_request(2));
    source.uplink_nas(amf_id, RAN_ID, request).await;
    let NGAP_PDU::InitiatingMessage(InitiatingMessage {
        value: InitiatingMessageValue::Id_PDUSessionResourceSetup(setup),
        ..
    }) = source.recv().await
    else {
        panic!("expected a PDU session resource setup request")
    };
    use PDUSessionResourceSetupRequestProtocolIEs_EntryValue as S;
    let items = find_ie!(setup.protocol_i_es, S::Id_PDUSessionResourceSetupListSUReq).unwrap();
    ue.read(&items.0[0].pdu_session_nas_pdu.as_ref().unwrap().0);
    let before = upf.received(m::SESSION_MODIFICATION_REQUEST).len();
    source.send(setup_response(amf_id, 2)).await;
    until("session 2's downlink", || {
        upf.received(m::SESSION_MODIFICATION_REQUEST).len() > before
    })
    .await;

    use PathSwitchRequestProtocolIEs_EntryValue as V;
    let transfer = PathSwitchRequestTransfer {
        dl_ngu_up_tnl_information: gtp_tunnel(TARGET_N3, TARGET_TEID),
        dl_ngu_tnl_information_reused: None,
        user_plane_security_information: None,
        qos_flow_accepted_list: QosFlowAcceptedList(vec![QosFlowAcceptedItem {
            qos_flow_identifier: QosFlowIdentifier(1),
            ie_extensions: None,
        }]),
        ie_extensions: None,
    };
    let switched = PDUSessionResourceToBeSwitchedDLItem {
        pdu_session_id: PDUSessionID(1),
        path_switch_request_transfer: PDUSessionResourceToBeSwitchedDLItemPathSwitchRequestTransfer(
            encode_value(&transfer).unwrap(),
        ),
        ie_extensions: None,
    };
    let failed_transfer = PathSwitchRequestSetupFailedTransfer {
        cause: Cause::RadioNetwork(CauseRadioNetwork(CauseRadioNetwork::UNSPECIFIED)),
        ie_extensions: None,
    };
    let failed = PDUSessionResourceFailedToSetupItemPSReq {
        pdu_session_id: PDUSessionID(2),
        path_switch_request_setup_failed_transfer:
            PDUSessionResourceFailedToSetupItemPSReqPathSwitchRequestSetupFailedTransfer(
                encode_value(&failed_transfer).unwrap(),
            ),
        ie_extensions: None,
    };
    let ies = ies!(PathSwitchRequestProtocolIEs, PathSwitchRequestProtocolIEs_Entry, V;
        (ID_RAN_UE_NGAP_ID, REJECT, Id_RAN_UE_NGAP_ID(RAN_UE_NGAP_ID(TARGET_RAN_ID))),
        (ID_SOURCE_AMF_UE_NGAP_ID, REJECT, Id_SourceAMF_UE_NGAP_ID(AMF_UE_NGAP_ID(amf_id))),
        (ID_USER_LOCATION_INFORMATION, IGNORE, Id_UserLocationInformation(uli())),
        (ID_UE_SECURITY_CAPABILITIES, IGNORE, Id_UESecurityCapabilities(security_capabilities())),
        (ID_PDU_SESSION_RESOURCE_TO_BE_SWITCHED_DL_LIST, IGNORE, Id_PDUSessionResourceToBeSwitchedDLList(PDUSessionResourceToBeSwitchedDLList(vec![switched]))),
        (ID_PDU_SESSION_RESOURCE_FAILED_TO_SETUP_LIST_PS_REQ, IGNORE, Id_PDUSessionResourceFailedToSetupListPSReq(PDUSessionResourceFailedToSetupListPSReq(vec![failed]))),
    );
    target
        .send(initiating(
            ID_PATH_SWITCH_REQUEST,
            InitiatingMessageValue::Id_PathSwitchRequest(PathSwitchRequest { protocol_i_es: ies }),
        ))
        .await;
    let NGAP_PDU::SuccessfulOutcome(SuccessfulOutcome {
        value: SuccessfulOutcomeValue::Id_PathSwitchRequest(_),
        ..
    }) = target.recv().await
    else {
        panic!("expected a path switch request acknowledge")
    };
    let buffered = corus_pfcp::ies::apply_action::BUFF | corus_pfcp::ies::apply_action::NOCP;
    until("session 2's downlink buffered", || {
        upf.received(m::SESSION_MODIFICATION_REQUEST).iter().any(|r| {
            r.ie(t::UPDATE_FAR)
                .and_then(|f| f.child(t::APPLY_ACTION))
                .and_then(|a| corus_pfcp::ies::read_apply_action(a).ok())
                == Some(buffered)
        })
    })
    .await;
}

/// A session to an LADN (TS 23.501 §5.6.5): the SMF watches the LADN's
/// service area at the AMF, and when the UE moves out of it (here over Xn,
/// to a cell in tracking area 2) releases the session with cause #46.
#[tokio::test]
async fn ladn_session_released_out_of_the_area() {
    let Setup {
        core,
        source: _source,
        mut target,
        mut ue,
        amf_id,
        ..
    } = connected_with_session_on(Core::start_with_ladn("internet", vec![1]).await).await;
    let smf = core.smf.as_ref().unwrap();
    until("the LADN area watched", || smf.ladn_watch_count() == 1).await;

    use PathSwitchRequestProtocolIEs_EntryValue as V;
    let transfer = PathSwitchRequestTransfer {
        dl_ngu_up_tnl_information: gtp_tunnel(TARGET_N3, TARGET_TEID),
        dl_ngu_tnl_information_reused: None,
        user_plane_security_information: None,
        qos_flow_accepted_list: QosFlowAcceptedList(vec![QosFlowAcceptedItem {
            qos_flow_identifier: QosFlowIdentifier(1),
            ie_extensions: None,
        }]),
        ie_extensions: None,
    };
    let item = PDUSessionResourceToBeSwitchedDLItem {
        pdu_session_id: PDUSessionID(1),
        path_switch_request_transfer: PDUSessionResourceToBeSwitchedDLItemPathSwitchRequestTransfer(
            encode_value(&transfer).unwrap(),
        ),
        ie_extensions: None,
    };
    let ies = ies!(PathSwitchRequestProtocolIEs, PathSwitchRequestProtocolIEs_Entry, V;
        (ID_RAN_UE_NGAP_ID, REJECT, Id_RAN_UE_NGAP_ID(RAN_UE_NGAP_ID(TARGET_RAN_ID))),
        (ID_SOURCE_AMF_UE_NGAP_ID, REJECT, Id_SourceAMF_UE_NGAP_ID(AMF_UE_NGAP_ID(amf_id))),
        (ID_USER_LOCATION_INFORMATION, IGNORE, Id_UserLocationInformation(uli_at(2))),
        (ID_UE_SECURITY_CAPABILITIES, IGNORE, Id_UESecurityCapabilities(security_capabilities())),
        (ID_PDU_SESSION_RESOURCE_TO_BE_SWITCHED_DL_LIST, IGNORE, Id_PDUSessionResourceToBeSwitchedDLList(PDUSessionResourceToBeSwitchedDLList(vec![item]))),
    );
    target
        .send(initiating(
            ID_PATH_SWITCH_REQUEST,
            InitiatingMessageValue::Id_PathSwitchRequest(PathSwitchRequest { protocol_i_es: ies }),
        ))
        .await;

    // The acknowledge, then the release, at the target.
    let release = loop {
        match target.recv().await {
            NGAP_PDU::SuccessfulOutcome(SuccessfulOutcome {
                value: SuccessfulOutcomeValue::Id_PathSwitchRequest(_),
                ..
            }) => continue,
            NGAP_PDU::InitiatingMessage(InitiatingMessage {
                value: InitiatingMessageValue::Id_PDUSessionResourceRelease(release),
                ..
            }) => break release,
            other => panic!("expected a PDU session resource release command, got {other:?}"),
        }
    };
    use PDUSessionResourceReleaseCommandProtocolIEs_EntryValue as R;
    let nas = find_ie!(release.protocol_i_es, R::Id_NAS_PDU).unwrap();
    let GmmBody::DlNasTransport { payload_container, .. } = ue.read(&nas.0).body else {
        panic!("expected DL NAS TRANSPORT")
    };
    assert_eq!(
        GsmMessage::decode(&payload_container).unwrap().body,
        GsmBody::ReleaseCommand { cause: 46 }
    );
}

/// PATH SWITCH REQUEST from `gnb` for session 1, its downlink tunnel
/// `(n3, teid)`, the UE in tracking area `tac`; returns the uplink TEID in
/// the acknowledge's transfer.
async fn path_switch_in(gnb: &mut Gnb, amf_id: u64, ran_id: u32, (n3, teid): (Ipv4Addr, u32), tac: u32) -> u32 {
    use PathSwitchRequestProtocolIEs_EntryValue as V;
    let transfer = PathSwitchRequestTransfer {
        dl_ngu_up_tnl_information: gtp_tunnel(n3, teid),
        dl_ngu_tnl_information_reused: None,
        user_plane_security_information: None,
        qos_flow_accepted_list: QosFlowAcceptedList(vec![QosFlowAcceptedItem {
            qos_flow_identifier: QosFlowIdentifier(1),
            ie_extensions: None,
        }]),
        ie_extensions: None,
    };
    let item = PDUSessionResourceToBeSwitchedDLItem {
        pdu_session_id: PDUSessionID(1),
        path_switch_request_transfer: PDUSessionResourceToBeSwitchedDLItemPathSwitchRequestTransfer(
            encode_value(&transfer).unwrap(),
        ),
        ie_extensions: None,
    };
    let ies = ies!(PathSwitchRequestProtocolIEs, PathSwitchRequestProtocolIEs_Entry, V;
        (ID_RAN_UE_NGAP_ID, REJECT, Id_RAN_UE_NGAP_ID(RAN_UE_NGAP_ID(ran_id))),
        (ID_SOURCE_AMF_UE_NGAP_ID, REJECT, Id_SourceAMF_UE_NGAP_ID(AMF_UE_NGAP_ID(amf_id))),
        (ID_USER_LOCATION_INFORMATION, IGNORE, Id_UserLocationInformation(uli_at(tac))),
        (ID_UE_SECURITY_CAPABILITIES, IGNORE, Id_UESecurityCapabilities(security_capabilities())),
        (ID_PDU_SESSION_RESOURCE_TO_BE_SWITCHED_DL_LIST, IGNORE, Id_PDUSessionResourceToBeSwitchedDLList(PDUSessionResourceToBeSwitchedDLList(vec![item]))),
    );
    gnb.send(initiating(
        ID_PATH_SWITCH_REQUEST,
        InitiatingMessageValue::Id_PathSwitchRequest(PathSwitchRequest { protocol_i_es: ies }),
    ))
    .await;
    let NGAP_PDU::SuccessfulOutcome(SuccessfulOutcome {
        value: SuccessfulOutcomeValue::Id_PathSwitchRequest(ack),
        ..
    }) = gnb.recv().await
    else {
        panic!("expected a path switch request acknowledge")
    };
    use PathSwitchRequestAcknowledgeProtocolIEs_EntryValue as A;
    let switched = find_ie!(ack.protocol_i_es, A::Id_PDUSessionResourceSwitchedList).unwrap();
    let transfer: PathSwitchRequestAcknowledgeTransfer =
        decode_value(&switched.0[0].path_switch_request_acknowledge_transfer.0).unwrap();
    let Some(UPTransportLayerInformation::GTPTunnel(tunnel)) = transfer.ul_ngu_up_tnl_information else {
        panic!("no uplink tunnel in the acknowledge")
    };
    u32::from_be_bytes(tunnel.gtp_teid.0.try_into().unwrap())
}

/// The F-TEID a UPF chose for PDR `pdr` of the session it established
/// `nth`.
fn chosen_teid(upf: &FakeUpf, nth: usize, pdr: u16) -> u32 {
    let response = &upf.responses(m::SESSION_ESTABLISHMENT_RESPONSE)[nth];
    let created = response
        .all(t::CREATED_PDR)
        .find(|p| p.child(t::PDR_ID) == Some(&corus_pfcp::ies::pdr_id(pdr)))
        .unwrap();
    match corus_pfcp::ies::FTeid::from_ie(created.child(t::F_TEID).unwrap()).unwrap() {
        corus_pfcp::ies::FTeid::Assigned { teid, .. } => teid,
        other => panic!("{other:?}"),
    }
}

/// Xn handovers across UPF service areas (ADR 0016): into a tracking area
/// the anchor does not serve, an intermediate UPF is inserted there (its
/// downlink to the target, the anchor's to it, with an End Marker down the
/// old path, and the gNB's uplink to it); back into the anchor's area, it
/// is removed (the anchor's downlink and uplink to the gNB again), its
/// PFCP session deleted a little later.
#[tokio::test]
async fn xn_handover_inserts_and_removes_an_intermediate_upf() {
    let edge = FakeUpf::start().await;
    let Setup {
        core,
        mut source,
        mut target,
        ue: _ue,
        amf_id,
        ..
    } = connected_with_an_edge_for_tac_2(&edge).await;
    let anchor = core.upf.as_ref().unwrap();
    assert!(edge.received(m::SESSION_ESTABLISHMENT_REQUEST).is_empty());

    // Into tracking area 2: an intermediate UPF.
    let uplink = path_switch_in(&mut target, amf_id, TARGET_RAN_ID, (TARGET_N3, TARGET_TEID), 2).await;
    assert_eq!(edge.received(m::SESSION_ESTABLISHMENT_REQUEST).len(), 1);
    assert_eq!(
        uplink,
        chosen_teid(&edge, 0, 1),
        "the gNB's uplink to the intermediate UPF"
    );
    assert_eq!(downlink_teid(&edge), Some(TARGET_TEID));
    assert_eq!(downlink_teid(anchor), Some(chosen_teid(&edge, 0, 2)));
    assert!(end_marker_requested(anchor), "End Marker down the old path");

    // Back into tracking area 1: no intermediate UPF.
    let uplink = path_switch_in(&mut source, amf_id, RAN_ID + 5, (SOURCE_N3, SOURCE_TEID), 1).await;
    assert_eq!(uplink, chosen_teid(anchor, 0, 1), "the gNB's uplink to the anchor");
    assert_eq!(downlink_teid(anchor), Some(SOURCE_TEID));
    until("the intermediate UPF's session deleted", || {
        !edge.received(m::SESSION_DELETION_REQUEST).is_empty()
    })
    .await;
    assert_eq!(core.smf.as_ref().unwrap().sessions_on(1), 0);
}

/// An establishment request for session `psi` asking for SSC mode
/// `ssc_mode`, for a new session for `old` if given (SSC mode 3).
fn ssc_request(psi: u8, ssc_mode: u8, old: Option<u8>) -> GmmMessage {
    let mut ul = establishment_request(psi);
    let GmmBody::UlNasTransport { payload_container, .. } = &mut ul.body else {
        unreachable!()
    };
    let mut sm = GsmMessage::decode(payload_container).unwrap();
    sm.ies.set(gsm::iei::SSC_MODE, vec![ssc_mode]).unwrap();
    *payload_container = sm.encode().unwrap();
    if let Some(old) = old {
        ul.ies.set(iei::OLD_PDU_SESSION_ID, vec![old]).unwrap();
    }
    ul
}

/// The next 5GSM message for the UE through `gnb`: alone, or in a PDU
/// session resource setup, modify or release; and which NGAP message
/// carried it.
async fn next_gsm(gnb: &mut Gnb, ue: &mut Ue) -> (&'static str, GsmMessage) {
    loop {
        let (kind, nas) = match gnb.recv().await {
            NGAP_PDU::InitiatingMessage(InitiatingMessage {
                value: InitiatingMessageValue::Id_DownlinkNASTransport(m),
                ..
            }) => {
                use DownlinkNASTransportProtocolIEs_EntryValue as D;
                ("alone", find_ie!(m.protocol_i_es, D::Id_NAS_PDU).unwrap().0.clone())
            }
            NGAP_PDU::InitiatingMessage(InitiatingMessage {
                value: InitiatingMessageValue::Id_PDUSessionResourceRelease(m),
                ..
            }) => {
                use PDUSessionResourceReleaseCommandProtocolIEs_EntryValue as R;
                ("release", find_ie!(m.protocol_i_es, R::Id_NAS_PDU).unwrap().0.clone())
            }
            NGAP_PDU::InitiatingMessage(InitiatingMessage {
                value: InitiatingMessageValue::Id_PDUSessionResourceSetup(m),
                ..
            }) => {
                use PDUSessionResourceSetupRequestProtocolIEs_EntryValue as S;
                let items = find_ie!(m.protocol_i_es, S::Id_PDUSessionResourceSetupListSUReq).unwrap();
                ("setup", items.0[0].pdu_session_nas_pdu.as_ref().unwrap().0.clone())
            }
            _ => continue,
        };
        let GmmBody::DlNasTransport { payload_container, .. } = ue.read(&nas).body else {
            continue;
        };
        return (kind, GsmMessage::decode(&payload_container).unwrap());
    }
}

/// A core whose UPF serves tracking area 1 and a second UPF (`near`)
/// tracking area 2, both for the session's DNN, and a session in
/// `ssc_mode` on the first; SSC mode 3's address lifetime one second.
async fn connected_in_ssc_mode(near: &FakeUpf, ssc_mode: u8) -> Setup {
    let a2 = near.addr;
    let core = Core::start_with_smf_tweak(Box::new(move |c: &mut corus_smf::Config| {
        c.upfs[0].tacs = vec!["000001".into()];
        c.upfs.push(corus_smf::config::UpfConfig {
            n4: a2,
            tacs: vec!["000002".into()],
            ..Default::default()
        });
        c.ssc_mode_3_lifetime = 1;
    }))
    .await;
    // The subscription allows SSC modes 2 and 3.
    use corus_subscriber_store::{Key, resource::SM_DATA};
    let key = Key::new(SUPI, SM_DATA);
    let mut data = core.store.get(&key).await.unwrap().unwrap();
    for entry in data.as_array_mut().unwrap() {
        if let Some(c) = entry["dnnConfigurations"].get_mut("internet") {
            c["sscModes"] =
                serde_json::json!({ "defaultSscMode": "SSC_MODE_1", "allowedSscModes": ["SSC_MODE_2", "SSC_MODE_3"] });
        }
    }
    core.store.put(&key, data).await.unwrap();
    connected_with_request(core, ssc_request(1, ssc_mode, None)).await
}

/// SSC mode 2 (ADR 0018): the UE moves into a tracking area the anchor
/// does not serve and another UPF does; the session is released with
/// cause #39, for the UE to establish it again there.
#[tokio::test]
async fn ssc_mode_2_session_released_for_a_nearer_anchor() {
    let near = FakeUpf::start().await;
    let Setup {
        core,
        source: _source,
        mut target,
        mut ue,
        amf_id,
        ..
    } = connected_in_ssc_mode(&near, 2).await;
    path_switch_in(&mut target, amf_id, TARGET_RAN_ID, (TARGET_N3, TARGET_TEID), 2).await;
    let (kind, command) = next_gsm(&mut target, &mut ue).await;
    assert_eq!(kind, "release");
    assert_eq!(command.body, GsmBody::ReleaseCommand { cause: 39 });
    assert_eq!(core.smf.as_ref().unwrap().session_count(), 1, "until the UE answers");
}

/// A SIM_CONN_FAIL subscription for any UE at the core's SMF, and where
/// its notifications reach.
async fn sim_conn_fail_subscription(core: &Core) -> tokio::sync::mpsc::UnboundedReceiver<serde_json::Value> {
    let (uri, notifications) = notification_sink().await;
    corus_sbi::client::SbiClient::new()
        .unwrap()
        .post::<_, serde_json::Value>(
            &format!(
                "{}/nsmf-event-exposure/v1/subscriptions",
                core.smf_api.as_ref().unwrap()
            ),
            &serde_json::json!({
                "anyUeInd": true, "notifId": "sim", "notifUri": uri, "eventSubs": [{ "event": "SIM_CONN_FAIL" }],
            }),
        )
        .await
        .unwrap();
    notifications
}

/// SSC mode 3 (ADR 0018): the UE is told to move (a PDU SESSION
/// MODIFICATION COMMAND with cause #39 and the address lifetime); its new
/// session, naming the old one, goes to the nearer anchor; the old one is
/// released when the lifetime ends. The UE had both: no SIM_CONN_FAIL.
#[tokio::test]
async fn ssc_mode_3_session_moves_make_before_break() {
    let near = FakeUpf::start().await;
    let Setup {
        core,
        source: _source,
        mut target,
        mut ue,
        amf_id,
        ..
    } = connected_in_ssc_mode(&near, 3).await;
    let anchor = core.upf.as_ref().unwrap();
    let mut failures = sim_conn_fail_subscription(&core).await;
    path_switch_in(&mut target, amf_id, TARGET_RAN_ID, (TARGET_N3, TARGET_TEID), 2).await;
    let (kind, command) = next_gsm(&mut target, &mut ue).await;
    assert_eq!(kind, "alone");
    assert!(matches!(command.body, GsmBody::ModificationCommand));
    assert_eq!(command.ies.get(gsm::iei::CAUSE), Some(&[39][..]));
    assert_eq!(
        command.ies.get(gsm::iei::EXTENDED_PCO),
        Some(&[0x80, 0x00, 0x1e, 2, 0, 1][..]),
        "an address lifetime of a second"
    );

    // The new session, naming the old one: at the nearer UPF.
    let before = near.received(m::SESSION_ESTABLISHMENT_REQUEST).len();
    let request = ue.protect(
        header_type::INTEGRITY_PROTECTED_AND_CIPHERED,
        &ssc_request(2, 3, Some(1)),
    );
    target.uplink_nas(amf_id, TARGET_RAN_ID, request).await;
    let (kind, accept) = next_gsm(&mut target, &mut ue).await;
    assert_eq!(kind, "setup");
    assert!(matches!(accept.body, GsmBody::EstablishmentAccept { ssc_mode: 3, .. }));
    assert_eq!(near.received(m::SESSION_ESTABLISHMENT_REQUEST).len(), before + 1);
    assert_eq!(anchor.received(m::SESSION_ESTABLISHMENT_REQUEST).len(), 1);

    // The lifetime over: the old session released.
    let (kind, release) = next_gsm(&mut target, &mut ue).await;
    assert_eq!(kind, "release");
    assert_eq!(release.pdu_session_id, 1);
    assert_eq!(release.body, GsmBody::ReleaseCommand { cause: 36 });
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(failures.try_recv().is_err(), "no SIM_CONN_FAIL");
}

/// SSC mode 3 without the new session (ADR 0018): the lifetime ends with
/// no session in the old one's place, so the UE never had both:
/// SIM_CONN_FAIL, with the old session's DNN and address; then the old
/// session is released.
#[tokio::test]
async fn ssc_mode_3_without_a_new_session_fails_simultaneous_connectivity() {
    let near = FakeUpf::start().await;
    let Setup {
        core,
        source: _source,
        mut target,
        mut ue,
        amf_id,
        ..
    } = connected_in_ssc_mode(&near, 3).await;
    let mut failures = sim_conn_fail_subscription(&core).await;
    path_switch_in(&mut target, amf_id, TARGET_RAN_ID, (TARGET_N3, TARGET_TEID), 2).await;
    let (kind, _) = next_gsm(&mut target, &mut ue).await;
    assert_eq!(kind, "alone");

    let n = next_notification(&mut failures).await;
    assert_eq!(n["notifId"], "sim");
    let report = &n["eventNotifs"][0];
    assert_eq!(report["event"], "SIM_CONN_FAIL");
    assert_eq!(
        (report["pduSeId"].as_u64(), &report["dnn"]),
        (Some(1), &serde_json::json!("internet"))
    );
    assert!(report["sourceUeIpv4Addr"].is_string());
    let (kind, release) = next_gsm(&mut target, &mut ue).await;
    assert_eq!(kind, "release");
    assert_eq!(release.body, GsmBody::ReleaseCommand { cause: 36 });
}

/// HANDOVER NOTIFY from the target: the UE arrived.
async fn handover_notify(target: &mut Gnb, target_id: u64) {
    use HandoverNotifyProtocolIEs_EntryValue as V;
    let ies = ies!(HandoverNotifyProtocolIEs, HandoverNotifyProtocolIEs_Entry, V;
        (ID_AMF_UE_NGAP_ID, REJECT, Id_AMF_UE_NGAP_ID(AMF_UE_NGAP_ID(target_id))),
        (ID_RAN_UE_NGAP_ID, REJECT, Id_RAN_UE_NGAP_ID(RAN_UE_NGAP_ID(TARGET_RAN_ID))),
        (ID_USER_LOCATION_INFORMATION, IGNORE, Id_UserLocationInformation(uli())),
    );
    target
        .send(initiating(
            ID_HANDOVER_NOTIFICATION,
            InitiatingMessageValue::Id_HandoverNotification(HandoverNotify { protocol_i_es: ies }),
        ))
        .await;
}

/// A core whose UPF serves tracking area 1 and an intermediate UPF
/// (`edge`) tracking area 2, with a session on the first.
async fn connected_with_an_edge_for_tac_2(edge: &FakeUpf) -> Setup {
    let a2 = edge.addr;
    let core = Core::start_with_smf_tweak(Box::new(move |c: &mut corus_smf::Config| {
        c.upfs[0].tacs = vec!["000001".into()];
        c.upfs.push(corus_smf::config::UpfConfig {
            n4: a2,
            dnns: vec!["edge-only".into()],
            tacs: vec!["000002".into()],
            ..Default::default()
        });
    }))
    .await;
    connected_with_session_on(core).await
}

/// N2 handover into a tracking area only an intermediate UPF serves (ADR
/// 0016): the target is prepared with the intermediate UPF's uplink tunnel
/// and its downlink; forwarding goes through the anchor, still the
/// source's UPF; when the UE arrives, the anchor's downlink moves to the
/// intermediate UPF, with an End Marker down the old path.
#[tokio::test]
async fn n2_handover_inserts_an_intermediate_upf() {
    let edge = FakeUpf::start().await;
    let Setup {
        core,
        mut source,
        mut target,
        ue,
        amf_id,
        ..
    } = connected_with_an_edge_for_tac_2(&edge).await;
    let anchor = core.upf.as_ref().unwrap();

    source.send(handover_required_in(amf_id, TARGET_GNB, false, 2)).await;
    let (target_id, uplink) = expect_handover_request_uplink(&mut target, &ue).await;
    assert_eq!(edge.received(m::SESSION_ESTABLISHMENT_REQUEST).len(), 1);
    assert_eq!(
        uplink,
        chosen_teid(&edge, 0, 1),
        "the target's uplink to the intermediate UPF"
    );
    target.send(handover_request_acknowledge(target_id)).await;
    let (relay, _) = expect_handover_command(&mut source, amf_id)
        .await
        .expect("data forwarding");
    assert_eq!(relay.0, UPF_N3);
    assert_eq!(
        created_far_tunnel(anchor),
        Some((FORWARDING_TEID, TARGET_N3)),
        "forwarding through the anchor"
    );
    assert_eq!(
        downlink_teid(&edge),
        Some(TARGET_TEID),
        "the intermediate UPF's downlink to the target"
    );
    assert_eq!(
        downlink_teid(anchor),
        Some(SOURCE_TEID),
        "still to the source until the UE arrives"
    );

    handover_notify(&mut target, target_id).await;
    let n9 = chosen_teid(&edge, 0, 2);
    until("the anchor's downlink to the intermediate UPF", || {
        downlink_teid(anchor) == Some(n9)
    })
    .await;
    assert!(end_marker_requested(anchor), "End Marker down the source's tunnel");
    source.expect_release().await;
    until("indirect forwarding removed", || received_ie(anchor, t::REMOVE_PDR)).await;
    assert!(edge.received(m::SESSION_DELETION_REQUEST).is_empty());
}

/// A cancelled N2 handover into an intermediate UPF's tracking area: the
/// intermediate UPF it was prepared with goes, and the downlink stays.
#[tokio::test]
async fn n2_handover_cancelled_drops_the_prepared_intermediate_upf() {
    let edge = FakeUpf::start().await;
    let Setup {
        core,
        mut source,
        mut target,
        ue,
        amf_id,
        ..
    } = connected_with_an_edge_for_tac_2(&edge).await;
    let anchor = core.upf.as_ref().unwrap();

    source.send(handover_required_in(amf_id, TARGET_GNB, false, 2)).await;
    let (target_id, _) = expect_handover_request_uplink(&mut target, &ue).await;
    target.send(handover_request_acknowledge(target_id)).await;
    expect_handover_command(&mut source, amf_id).await;

    use HandoverCancelProtocolIEs_EntryValue as V;
    let ies = ies!(HandoverCancelProtocolIEs, HandoverCancelProtocolIEs_Entry, V;
        (ID_AMF_UE_NGAP_ID, REJECT, Id_AMF_UE_NGAP_ID(AMF_UE_NGAP_ID(amf_id))),
        (ID_RAN_UE_NGAP_ID, REJECT, Id_RAN_UE_NGAP_ID(RAN_UE_NGAP_ID(RAN_ID))),
        (ID_CAUSE, IGNORE, Id_Cause(Cause::RadioNetwork(CauseRadioNetwork(CauseRadioNetwork::HANDOVER_CANCELLED)))),
    );
    source
        .send(initiating(
            ID_HANDOVER_CANCEL,
            InitiatingMessageValue::Id_HandoverCancel(HandoverCancel { protocol_i_es: ies }),
        ))
        .await;
    source.recv().await;
    until("the prepared intermediate UPF's session deleted", || {
        !edge.received(m::SESSION_DELETION_REQUEST).is_empty()
    })
    .await;
    assert_eq!(downlink_teid(anchor), Some(SOURCE_TEID));
}

/// NAS NON DELIVERY INDICATION from `gnb` for `nas`, with `cause`.
fn nas_non_delivery(amf_id: u64, ran_id: u32, nas: Vec<u8>, cause: u8) -> NGAP_PDU {
    use NASNonDeliveryIndicationProtocolIEs_EntryValue as V;
    let ies = ies!(NASNonDeliveryIndicationProtocolIEs, NASNonDeliveryIndicationProtocolIEs_Entry, V;
        (ID_AMF_UE_NGAP_ID, REJECT, Id_AMF_UE_NGAP_ID(AMF_UE_NGAP_ID(amf_id))),
        (ID_RAN_UE_NGAP_ID, REJECT, Id_RAN_UE_NGAP_ID(RAN_UE_NGAP_ID(ran_id))),
        (ID_NAS_PDU, IGNORE, Id_NAS_PDU(NAS_PDU(nas))),
        (ID_CAUSE, IGNORE, Id_Cause(Cause::RadioNetwork(CauseRadioNetwork(cause)))),
    );
    initiating(
        ID_NAS_NON_DELIVERY_INDICATION,
        InitiatingMessageValue::Id_NASNonDeliveryIndication(NASNonDeliveryIndication { protocol_i_es: ies }),
    )
}

/// A DL NAS TRANSPORT for the UE: its LPP payload returned (#90), which
/// the AMF cannot route.
async fn returned_payload(gnb: &mut Gnb, ue: &mut Ue, amf_id: u64) -> Vec<u8> {
    let ul = GmmMessage::new(GmmBody::UlNasTransport {
        payload_container_type: 3,
        payload_container: vec![0xab],
    });
    let nas = ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &ul);
    gnb.uplink_nas(amf_id, RAN_ID, nas).await;
    gnb.downlink().await.nas
}

/// A DL NAS TRANSPORT the source could not deliver because of an Xn
/// handover goes to the UE through the target once the path is switched
/// (TS 24.501 §5.4.5.3.3), protected afresh; one not delivered for
/// another reason is not sent again.
#[tokio::test]
async fn nas_not_delivered_for_a_handover_is_sent_again() {
    let Setup {
        core: _core,
        mut source,
        mut target,
        mut ue,
        amf_id,
        guti,
    } = connected_with_session().await;
    // Lost for another reason: dropped.
    let lost = returned_payload(&mut source, &mut ue, amf_id).await;
    source
        .send(nas_non_delivery(
            amf_id,
            RAN_ID,
            lost,
            CauseRadioNetwork::RADIO_CONNECTION_WITH_UE_LOST,
        ))
        .await;
    // Stopped by the handover: held.
    let held = returned_payload(&mut source, &mut ue, amf_id).await;
    source
        .send(nas_non_delivery(
            amf_id,
            RAN_ID,
            held.clone(),
            CauseRadioNetwork::XN_HANDOVER_TRIGGERED,
        ))
        .await;

    // The indications reach the UE's task before the target's request.
    tokio::time::sleep(Duration::from_millis(50)).await;
    path_switch_in(&mut target, amf_id, TARGET_RAN_ID, (TARGET_N3, TARGET_TEID), 1).await;
    let again = target.downlink().await;
    assert_ne!(again.nas, held, "protected afresh");
    let message = ue.read(&again.nas);
    assert!(
        matches!(
            message.body,
            GmmBody::DlNasTransport {
                payload_container_type: 3,
                ..
            }
        ),
        "{message:?}"
    );
    assert_eq!(message.ies.get(iei::CAUSE), Some(&[90u8][..]));
    // Only that one: the next is the deregistration's accept.
    deregister_through(&mut target, &mut ue, amf_id, TARGET_RAN_ID, guti).await;
}

// ---- N2 handover to another AMF's gNB (ADR 0020 §3) --------------------

/// The AMF Set ID of the target AMF.
const TARGET_SET: u16 = 2;

/// A UE registered on gNB 1 with PDU session 1 set up, and gNB 2 served by
/// an AMF of another set.
async fn connected_with_target_amf() -> (Setup, Worker) {
    let mut core = Core::start_with_smf().await;
    let b = core.another_amf(|c| c.guami.set_id = TARGET_SET).await;
    let target = b.connect_gnb("gnb-2", TARGET_GNB).await;
    (connected_with_target(core, establishment_request(1), target).await, b)
}

/// N2 handover to a gNB of another AMF (TS 23.502 §4.9.1.3.3): the source
/// AMF hands the UE to it (CreateUEContext), which prepares the target
/// with the SMF; the source gNB gets the command, the target AMF tells the
/// source AMF the UE arrived, the source's context is released, and the
/// target AMF serves the UE: the SMF and the UDM have it, and it gives the
/// UE a 5G-GUTI of its own.
#[tokio::test]
async fn n2_handover_to_another_amf() {
    let (
        Setup {
            core,
            mut source,
            mut target,
            mut ue,
            amf_id,
            ..
        },
        b,
    ) = connected_with_target_amf().await;
    let upf = core.upf.as_ref().unwrap();

    source.send(handover_required(amf_id, TARGET_GNB, false)).await;
    let target_id = expect_handover_request(&mut target, &ue).await;
    target.send(handover_request_acknowledge(target_id)).await;
    let (relay, flows) = expect_handover_command(&mut source, amf_id)
        .await
        .expect("data forwarding");
    assert_eq!(relay.0, UPF_N3);
    assert_eq!(flows, vec![1]);

    handover_notify(&mut target, target_id).await;
    until("the downlink to the target", || downlink_teid(upf) == Some(TARGET_TEID)).await;
    let release = source.expect_release().await;
    assert_eq!(
        release,
        Cause::RadioNetwork(CauseRadioNetwork(CauseRadioNetwork::SUCCESSFUL_HANDOVER))
    );

    // The target AMF's own 5G-GUTI.
    let dl = target.downlink().await;
    let command = ue.read(&dl.nas);
    assert_eq!(command.body, GmmBody::ConfigurationUpdateCommand, "{command:?}");
    let MobileIdentity::Guti(new) = MobileIdentity::decode(command.ies.get(iei::GUTI).unwrap()).unwrap() else {
        panic!()
    };
    assert_eq!(new.amf_set_id, TARGET_SET);
    send_protected(
        &target,
        &mut ue,
        target_id,
        TARGET_RAN_ID,
        GmmBody::ConfigurationUpdateComplete,
    )
    .await;

    let id = b.amf.nf_instance_id.to_string();
    let smf = core.smf.clone().unwrap();
    until("the SMF has the target AMF", || smf.session_amfs() == [id.clone()]).await;
    until("the source AMF dropped the UE", || core.amf.registered_count() == 0).await;
    let registration = core
        .store
        .get(&corus_udr::store::Key::new(SUPI, "context-amf-3gpp-access"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(registration["amfInstanceId"], id);

    // NAS goes through the target AMF.
    deregister_through(&mut target, &mut ue, target_id, TARGET_RAN_ID, new).await;
}

/// The source cancels a handover to another AMF's gNB after the command:
/// the target AMF cancels it with the SMF and releases the target's
/// context, and the UE carries on with the source AMF.
#[tokio::test]
async fn n2_handover_to_another_amf_cancelled() {
    let (
        Setup {
            core,
            mut source,
            mut target,
            mut ue,
            amf_id,
            guti,
        },
        b,
    ) = connected_with_target_amf().await;
    let upf = core.upf.as_ref().unwrap();

    source.send(handover_required(amf_id, TARGET_GNB, false)).await;
    let target_id = expect_handover_request(&mut target, &ue).await;
    target.send(handover_request_acknowledge(target_id)).await;
    expect_handover_command(&mut source, amf_id).await;

    use HandoverCancelProtocolIEs_EntryValue as V;
    let ies = ies!(HandoverCancelProtocolIEs, HandoverCancelProtocolIEs_Entry, V;
        (ID_AMF_UE_NGAP_ID, REJECT, Id_AMF_UE_NGAP_ID(AMF_UE_NGAP_ID(amf_id))),
        (ID_RAN_UE_NGAP_ID, REJECT, Id_RAN_UE_NGAP_ID(RAN_UE_NGAP_ID(RAN_ID))),
        (ID_CAUSE, IGNORE, Id_Cause(Cause::RadioNetwork(CauseRadioNetwork(CauseRadioNetwork::HANDOVER_CANCELLED)))),
    );
    source
        .send(initiating(
            ID_HANDOVER_CANCEL,
            InitiatingMessageValue::Id_HandoverCancel(HandoverCancel { protocol_i_es: ies }),
        ))
        .await;
    let NGAP_PDU::SuccessfulOutcome(SuccessfulOutcome {
        value: SuccessfulOutcomeValue::Id_HandoverCancel(_),
        ..
    }) = source.recv().await
    else {
        panic!("expected a handover cancel acknowledge")
    };
    target.expect_release().await;
    assert_eq!(downlink_teid(upf), Some(SOURCE_TEID));
    until("the target AMF dropped the UE", || b.amf.registered_count() == 0).await;
    assert_eq!(core.amf.registered_count(), 1);

    deregister_through(&mut source, &mut ue, amf_id, RAN_ID, guti).await;
}
