//! Home-routed sessions end to end (ADR 0019 step 4): the AMF sends
//! `hSmfUri` for its subscribers' sessions, a corus SMF serves them as the
//! V-SMF with one simulated UPF, and another corus SMF anchors them as the
//! H-SMF with another.

mod common;

use std::sync::Arc;
use std::time::Duration;

use bitvec::prelude::*;
use common::sessions::*;
use common::*;
use corus_nas::gmm::{GmmBody, GmmMessage, iei};
use corus_nas::gsm::{GsmBody, GsmMessage};
use corus_nas::security::header_type;
use corus_nas::types::{MobileIdentity, Ngksi};
use corus_ngap::*;
use corus_pfcp::ies::OuterHeaderCreation;
use corus_pfcp::types::{ie as t, message as m};
use corus_sbi::nrf::NrfClient;

/// The AMF with a V-SMF, and the H-SMF with its own UPF. The H-SMF reads
/// subscriptions from the same UDM and is not registered at the NRF, so
/// the AMF finds only the V-SMF there.
struct Roaming {
    core: Core,
    h_smf: Arc<corus_smf::Smf>,
    h_upf: FakeUpf,
    _stops: Vec<tokio::sync::oneshot::Sender<()>>,
}

impl Roaming {
    fn smfs(&self) -> HomeRouted<'_> {
        HomeRouted {
            v_smf: self.core.smf.as_ref().unwrap(),
            v_upf: self.core.upf.as_ref().unwrap(),
            h_smf: &self.h_smf,
            h_upf: &self.h_upf,
        }
    }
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
    establish(&r.smfs(), &mut gnb, &mut ue, amf_id).await;

    gsm_up(&gnb, &mut ue, amf_id, GsmMessage::new(1, 3, GsmBody::ReleaseRequest)).await;
    let command = release_command(&mut gnb, &mut ue).await;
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
    establish(&r.smfs(), &mut gnb, &mut ue, amf_id).await;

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
    establish(&r.smfs(), &mut source, &mut ue, amf_id).await;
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
