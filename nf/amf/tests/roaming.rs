//! Home-routed sessions end to end (ADR 0019 step 4): the AMF sends
//! `hSmfUri` for its subscribers' sessions, a corus SMF serves them as the
//! V-SMF with one simulated UPF, and another corus SMF anchors them as the
//! H-SMF with another.

mod common;

use std::sync::Arc;
use std::time::Duration;

use bitvec::prelude::*;
use common::*;
use corus_nas::gmm::{GmmBody, GmmMessage, iei};
use corus_nas::gsm::{self, GsmBody, GsmMessage};
use corus_nas::security::header_type;
use corus_nas::types::{MobileIdentity, Ngksi, SNssai};
use corus_ngap::*;
use corus_pfcp::ies::{FTeid, OuterHeaderCreation, read_apply_action};
use corus_pfcp::types::{ie as t, message as m};
use corus_sbi::nrf::NrfClient;

const GNB_N3: std::net::Ipv4Addr = std::net::Ipv4Addr::new(10, 0, 0, 9);
const GNB_TEID: u32 = 0x77;

async fn until(what: &str, mut done: impl FnMut() -> bool) {
    for _ in 0..300 {
        if done() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("timed out waiting for {what}");
}

/// The AMF with a V-SMF, and the H-SMF with its own UPF. The H-SMF reads
/// subscriptions from the same UDM and is not registered at the NRF, so
/// the AMF finds only the V-SMF there.
struct Roaming {
    core: Core,
    h_smf: Arc<corus_smf::Smf>,
    h_upf: FakeUpf,
    _stops: Vec<tokio::sync::oneshot::Sender<()>>,
}

async fn start() -> Roaming {
    start_with(None).await
}

/// A change to the V-SMF's configuration.
type SmfTweak = Box<dyn FnOnce(&mut corus_smf::Config) + Send>;

/// [`start`], the V-SMF's configuration changed by `tweak`.
async fn start_with(tweak: Option<SmfTweak>) -> Roaming {
    let (l, h_api) = listener().await;
    let core = Core::start_with_home_smf(h_api, tweak).await;
    let udm = NrfClient::new(corus_sbi::client::SbiClient::new().unwrap(), &core.nrf.api_root)
        .discover_api_root("UDM", "SMF", "nudm-sdm")
        .await
        .unwrap()
        .expect("a UDM");
    let h_upf = FakeUpf::start().await;
    let config = corus_smf::Config {
        nrf: None,
        udm_api_root: Some(udm),
        upfs: vec![corus_smf::config::UpfConfig {
            n4: h_upf.addr,
            ..Default::default()
        }],
        ..core.smf_config.clone().unwrap()
    };
    let (h_smf, serving) = corus_smf::start(l, config).await.unwrap();
    for u in &h_smf.upfs {
        assert!(u.n4.wait_associated(Duration::from_secs(5)).await, "PFCP association");
    }
    let mut stops = Vec::new();
    tokio::spawn(serving.serve(h_smf.clone(), stopper(&mut stops)));
    Roaming {
        core,
        h_smf,
        h_upf,
        _stops: stops,
    }
}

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

/// A 5GSM message from the UE.
async fn gsm_up(gnb: &Gnb, ue: &mut Ue, amf_id: u64, sm: GsmMessage) {
    let mut ul = GmmMessage::new(GmmBody::UlNasTransport {
        payload_container_type: 1,
        payload_container: sm.encode().unwrap(),
    });
    ul.ies.set(iei::PDU_SESSION_ID, vec![sm.pdu_session_id]).unwrap();
    let nas = ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &ul);
    gnb.uplink_nas(amf_id, RAN_ID, nas).await;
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

/// The F-TEID a UPF chose for a PDR of a session it set up.
fn chosen(upf: &FakeUpf, pdr: u16) -> (u32, std::net::Ipv4Addr) {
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
fn outer_header(far: &corus_pfcp::Ie) -> OuterHeaderCreation {
    let params = far
        .child(t::FORWARDING_PARAMETERS)
        .or_else(|| far.child(t::UPDATE_FORWARDING_PARAMETERS))
        .unwrap();
    OuterHeaderCreation::from_ie(params.child(t::OUTER_HEADER_CREATION).unwrap()).unwrap()
}

/// A session set up through the AMF: the V-SMF's on the V-UPF, the
/// H-SMF's on the H-UPF, N9 between them, and the gNB's tunnel at the
/// V-UPF.
async fn establish(r: &Roaming, gnb: &mut Gnb, ue: &mut Ue, amf_id: u64) {
    let (v_upf, v_smf) = (r.core.upf.as_ref().unwrap(), r.core.smf.as_ref().unwrap());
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
    let item = &items.0[0];
    assert_eq!(item.pdu_session_id.0, 1);

    // The H-SMF's accept, with the address from its pool.
    let dl = ue.read(&item.pdu_session_nas_pdu.as_ref().unwrap().0);
    let GmmBody::DlNasTransport { payload_container, .. } = &dl.body else {
        panic!("{dl:?}")
    };
    let accept = GsmMessage::decode(payload_container).unwrap();
    assert!(matches!(accept.body, GsmBody::EstablishmentAccept { .. }), "{accept:?}");
    assert_eq!(accept.ies.get(gsm::iei::PDU_ADDRESS), Some(&[1, 10, 45, 0, 2][..]));

    // The gNB sends uplink to the V-UPF's N3.
    let transfer: PDUSessionResourceSetupRequestTransfer =
        decode_value(&item.pdu_session_resource_setup_request_transfer.0).unwrap();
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
    assert_eq!(r.h_smf.session_count(), 1);
    assert_eq!(v_upf.received(m::SESSION_ESTABLISHMENT_REQUEST).len(), 1);
    assert_eq!(r.h_upf.received(m::SESSION_ESTABLISHMENT_REQUEST).len(), 1);

    // N9: the H-UPF sends downlink to the V-UPF's N9 F-TEID, and the V-UPF
    // uplink to the H-UPF's.
    let (v_n9, v_addr) = chosen(v_upf, 2);
    let (h_n9, h_addr) = chosen(&r.h_upf, 1);
    until("the H-UPF's downlink to N9", || {
        r.h_upf
            .received(m::SESSION_MODIFICATION_REQUEST)
            .iter()
            .flat_map(|m| m.all(t::UPDATE_FAR).cloned().collect::<Vec<_>>())
            .any(|f| {
                f.child(t::UPDATE_FORWARDING_PARAMETERS).is_some()
                    && outer_header(&f) == OuterHeaderCreation::v4(v_n9, v_addr)
            })
    })
    .await;
    let h_modifications = r.h_upf.received(m::SESSION_MODIFICATION_REQUEST).len();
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
    assert_eq!(r.h_upf.received(m::SESSION_MODIFICATION_REQUEST).len(), h_modifications);
}

/// The UE asks for its session's release: the V-SMF relays it to the
/// H-SMF, whose command reaches the UE through the AMF; both SMFs and
/// UPFs let the session go.
#[tokio::test]
async fn home_routed_session_through_the_amf() {
    let r = start().await;
    let (v_upf, v_smf) = (r.core.upf.as_ref().unwrap(), r.core.smf.as_ref().unwrap());
    let mut gnb = r.core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;
    establish(&r, &mut gnb, &mut ue, amf_id).await;

    gsm_up(&gnb, &mut ue, amf_id, GsmMessage::new(1, 3, GsmBody::ReleaseRequest)).await;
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
    assert_eq!(command.body, GsmBody::ReleaseCommand { cause: 36 });
    assert_eq!(command.pti, 3);

    gsm_up(&gnb, &mut ue, amf_id, GsmMessage::new(1, 3, GsmBody::ReleaseComplete)).await;
    until("both sessions released", || {
        v_smf.session_count() == 0 && r.h_smf.session_count() == 0
    })
    .await;
    until("both PFCP sessions deleted", || {
        v_upf.received(m::SESSION_DELETION_REQUEST).len() == 1
            && r.h_upf.received(m::SESSION_DELETION_REQUEST).len() == 1
    })
    .await;
}

/// Deregistration releases the session at the V-SMF, which releases it at
/// the H-SMF.
#[tokio::test]
async fn deregistration_releases_at_both_smfs() {
    let r = start().await;
    let (v_upf, v_smf) = (r.core.upf.as_ref().unwrap(), r.core.smf.as_ref().unwrap());
    let mut gnb = r.core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, accept) = register(&mut gnb, &mut ue).await;
    establish(&r, &mut gnb, &mut ue, amf_id).await;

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
    until("both sessions released", || {
        v_smf.session_count() == 0 && r.h_smf.session_count() == 0
    })
    .await;
    assert_eq!(v_upf.received(m::SESSION_DELETION_REQUEST).len(), 1);
    assert_eq!(r.h_upf.received(m::SESSION_DELETION_REQUEST).len(), 1);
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

/// An Xn handover to a gNB in a tracking area only another V-UPF serves:
/// the session moves to it, and the H-SMF moves the H-UPF's downlink to
/// its N9 tunnel; the old V-UPF goes.
#[tokio::test]
async fn xn_handover_to_another_v_upf() {
    const TARGET_N3: std::net::Ipv4Addr = std::net::Ipv4Addr::new(10, 0, 0, 10);
    const TARGET_TEID: u32 = 0xaa;
    const TARGET_RAN_ID: u32 = 20;
    let near = FakeUpf::start().await;
    let a2 = near.addr;
    let r = start_with(Some(Box::new(move |c: &mut corus_smf::Config| {
        c.upfs[0].tacs = vec!["000001".into()];
        c.upfs.push(corus_smf::config::UpfConfig {
            n4: a2,
            tacs: vec!["000002".into()],
            ..Default::default()
        });
    })))
    .await;
    let (v_upf, v_smf) = (r.core.upf.as_ref().unwrap(), r.core.smf.as_ref().unwrap());
    let mut source = r.core.connect_gnb("gnb-1", 1).await;
    assert!(is_ng_setup_response(&source.ng_setup("001", "01").await));
    let mut target = r.core.connect_gnb("gnb-2", 2).await;
    assert!(is_ng_setup_response(&target.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut source, &mut ue).await;
    establish(&r, &mut source, &mut ue, amf_id).await;
    assert!(near.received(m::SESSION_ESTABLISHMENT_REQUEST).is_empty());

    use PathSwitchRequestProtocolIEs_EntryValue as V;
    let transfer = PathSwitchRequestTransfer {
        dl_ngu_up_tnl_information: UPTransportLayerInformation::GTPTunnel(GTPTunnel {
            transport_layer_address: TransportLayerAddress(BitVec::from_slice(&TARGET_N3.octets())),
            gtp_teid: GTP_TEID(TARGET_TEID.to_be_bytes().to_vec()),
            ie_extensions: None,
        }),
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
    let NGAP_PDU::SuccessfulOutcome(SuccessfulOutcome {
        value: SuccessfulOutcomeValue::Id_PathSwitchRequest(_),
        ..
    }) = target.recv().await
    else {
        panic!("expected a path switch request acknowledge")
    };

    // The new V-UPF: downlink to the target; the H-UPF's downlink to it.
    assert_eq!(near.received(m::SESSION_ESTABLISHMENT_REQUEST).len(), 1);
    let (n9, n9_addr) = chosen(&near, 2);
    until("the H-UPF's downlink to the new V-UPF", || {
        r.h_upf
            .received(m::SESSION_MODIFICATION_REQUEST)
            .iter()
            .flat_map(|m| m.all(t::UPDATE_FAR).cloned().collect::<Vec<_>>())
            .any(|f| {
                f.child(t::UPDATE_FORWARDING_PARAMETERS).is_some()
                    && outer_header(&f) == OuterHeaderCreation::v4(n9, n9_addr)
            })
    })
    .await;
    let to_target = near
        .received(m::SESSION_MODIFICATION_REQUEST)
        .iter()
        .flat_map(|m| m.all(t::UPDATE_FAR).cloned().collect::<Vec<_>>())
        .any(|f| {
            f.child(t::UPDATE_FORWARDING_PARAMETERS).is_some()
                && outer_header(&f) == OuterHeaderCreation::v4(TARGET_TEID, TARGET_N3)
        });
    assert!(to_target, "the new V-UPF's downlink to the target");

    // The old V-UPF goes; one session at each SMF still.
    until("the old V-UPF session deleted", || {
        v_upf.received(m::SESSION_DELETION_REQUEST).len() == 1
    })
    .await;
    assert_eq!(v_smf.session_count(), 1);
    assert_eq!(r.h_smf.session_count(), 1);
    assert!(r.h_upf.received(m::SESSION_DELETION_REQUEST).is_empty());
    // The H-SMF heard where the UE is now.
    assert_eq!(r.h_smf.session_tacs(), vec![Some("000002".to_string())]);
}
