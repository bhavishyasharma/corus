//! An SNPN by itself (ADR 0027): an AMF, AUSF, UDM, SMF and NRF with a NID
//! next to their PLMN ID, and a gNB and a UE of theirs. UERANSIM has no
//! SNPNs, so that no other test has them.

mod common;

use common::sessions::open;
use common::*;
use corus_nas::gmm::GmmBody;
use corus_ngap::*;
use corus_udr::store::Key;
use serde_json::json;

const NID: &str = "000007ed9d5";

/// The network's ID as a `PlmnIdNid`.
fn snpn() -> serde_json::Value {
    json!({ "mcc": "001", "mnc": "01", "nid": NID })
}

/// A gNB of the SNPN, set up.
async fn gnb_of(core: &Core, nid: &'static str) -> Gnb {
    let mut gnb = core.connect().await;
    gnb.nid = Some(nid);
    let answer = gnb.ng_setup("001", "01").await;
    assert!(is_ng_setup_response(&answer), "{answer:?}");
    gnb
}

fn refused_as_unknown(cause: Option<&Cause>) -> bool {
    matches!(cause, Some(Cause::Misc(c)) if c.0 == CauseMisc::UNKNOWN_PLMN_OR_SNPN)
}

/// The AMF serves the gNBs of its own SNPN, and tells them which that is;
/// not those of another, or of the PLMN with its PLMN ID.
#[tokio::test]
async fn whose_gnbs_are_served() {
    let snpns = Core::start_snpn(NID, None).await;
    let plmns = Core::start("000000000000", 6).await;
    for (core, own, other) in [
        (&snpns, Some(NID), None),
        (&snpns, Some(NID), Some("000007ed9d6")),
        (&plmns, None, Some(NID)),
    ] {
        let mut gnb = core.connect().await;
        gnb.nid = other;
        let NGAP_PDU::UnsuccessfulOutcome(UnsuccessfulOutcome {
            value: UnsuccessfulOutcomeValue::Id_NGSetup(failure),
            ..
        }) = gnb.ng_setup("001", "01").await
        else {
            panic!("a gNB of {other:?} is not of {own:?}")
        };
        use NGSetupFailureProtocolIEs_EntryValue as F;
        assert!(refused_as_unknown(find_ie!(failure.protocol_i_es, F::Id_Cause)));

        let mut gnb = core.connect().await;
        gnb.nid = own;
        let NGAP_PDU::SuccessfulOutcome(SuccessfulOutcome {
            value: SuccessfulOutcomeValue::Id_NGSetup(response),
            ..
        }) = gnb.ng_setup("001", "01").await
        else {
            panic!("a gNB of {own:?} is served")
        };
        use NGSetupResponseProtocolIEs_EntryValue as R;
        use PLMNSupportItemIE_Extensions_EntryExtensionValue as X;
        let supported = find_ie!(response.protocol_i_es, R::Id_PLMNSupportList).unwrap();
        let told: Vec<_> = supported.0[0]
            .ie_extensions
            .iter()
            .flat_map(|e| &e.0)
            .map(|e| &e.extension_value)
            .collect();
        match own {
            Some(own) => assert_eq!(told, [&X::Id_NPN_Support(NPN_Support::SNPN(nid(own)))]),
            None => assert!(told.is_empty()),
        }
    }
}

/// A subscriber of the SNPN's registers, with keys for its serving network
/// name, and has a session: each NF hears of the SNPN, and not of a PLMN.
#[tokio::test]
async fn a_subscriber_registers_and_has_a_session() {
    let pcf = FakePcf::start(json!({})).await;
    let root = pcf.root.clone();
    let core = Core::start_snpn(NID, Some(Box::new(move |c| c.pcf_api_root = Some(root)))).await;
    let mut gnb = gnb_of(&core, NID).await;
    let mut ue = Ue::new(0);
    ue.nid = Some(NID);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;

    let stored = async |resource: &'static str| core.store.get(&Key::new(SUPI, resource)).await.unwrap().unwrap();
    let status = stored("authentication-status").await;
    assert_eq!(
        status["servingNetworkName"],
        "5G:mnc001.mcc001.3gppnetwork.org:000007ED9D5"
    );
    // The UDM has the AMF by its network; it takes none of another.
    let registration = stored("context-amf-3gpp-access").await;
    assert_eq!(registration["guami"]["plmnId"], snpn());

    // The gNB is to choose cells of the SNPN.
    let restrictions = gnb.last_restrictions.clone().expect("a Mobility Restriction List");
    use MobilityRestrictionListIE_Extensions_EntryExtensionValue as M;
    let extensions = restrictions.ie_extensions.unwrap();
    let [
        MobilityRestrictionListIE_Extensions_Entry {
            extension_value: M::Id_NPN_MobilityInformation(NPN_MobilityInformation::SNPN_MobilityInformation(serving)),
            ..
        },
    ] = &extensions.0[..]
    else {
        panic!("{extensions:?}")
    };
    assert_eq!(serving.serving_nid, nid(NID));

    // Found through the SNPN's NRF, the SMF is told of the SNPN, too.
    open(&mut gnb, &mut ue, amf_id, 1, "internet").await;
    assert_eq!(core.smf.as_ref().unwrap().session_count(), 1);
    assert_eq!(pcf.created()[0]["servingNetwork"], snpn());

    let (status, location) = ask_amf(
        &core,
        http::Method::POST,
        &format!("/namf-loc/v1/{SUPI}/provide-loc-info"),
        Some(json!({ "req5gsLoc": true })),
    )
    .await;
    assert_eq!(status, 200, "{location}");
    let nr = &location["location"]["nrLocation"];
    assert_eq!((&nr["tai"]["nid"], &nr["ncgi"]["nid"]), (&json!(NID), &json!(NID)));
}

/// A UE whose USIM takes the network for the PLMN has other keys, and does
/// not get in: the networks' names differ.
#[tokio::test]
async fn a_ue_that_takes_it_for_the_plmn() {
    let core = Core::start_snpn(NID, None).await;
    let mut gnb = gnb_of(&core, NID).await;
    let mut ue = Ue::new(0);
    gnb.initial_ue_message(RAN_ID, ue.registration_request().encode().unwrap())
        .await;
    let request = gnb.downlink().await;
    let challenge = ue.read(&request.nas);
    let response = ue.authenticate(&challenge);
    gnb.uplink_nas(request.amf_ue_ngap_id, RAN_ID, response.encode().unwrap())
        .await;
    let answer = gnb.downlink().await;
    let answer = ue.read(&answer.nas).body;
    assert!(
        matches!(answer, GmmBody::AuthenticationReject | GmmBody::IdentityRequest { .. }),
        "{answer:?}"
    );
}

/// The UE selected another network of a gNB's that several share: the
/// message is not for this AMF.
#[tokio::test]
async fn a_ue_that_selected_another_network() {
    let core = Core::start_snpn(NID, None).await;
    let mut gnb = gnb_of(&core, NID).await;
    for other in [None, Some("000007ed9d6")] {
        gnb.nid = other;
        let request = Ue::new(0).registration_request().encode().unwrap();
        gnb.initial_ue_message(RAN_ID, request).await;
        let NGAP_PDU::InitiatingMessage(InitiatingMessage {
            value: InitiatingMessageValue::Id_ErrorIndication(error),
            ..
        }) = gnb.recv().await
        else {
            panic!("{other:?} is not served")
        };
        use ErrorIndicationProtocolIEs_EntryValue as E;
        assert!(refused_as_unknown(find_ie!(error.protocol_i_es, E::Id_Cause)));
        assert_eq!(find_ie!(error.protocol_i_es, E::Id_RAN_UE_NGAP_ID).unwrap().0, RAN_ID);
    }
}

/// A UE without a subscription is not to try the SNPN again, or, if its NID
/// is self-assigned and so not unique, not soon (TS 23.501 §5.30.2.5).
#[tokio::test]
async fn a_ue_without_a_subscription() {
    for (nid, cause) in [(NID, 75), ("100007ed9d5", 74)] {
        let core = Core::start_snpn(nid, None).await;
        let mut gnb = gnb_of(&core, nid).await;
        let mut ue = Ue::new(0);
        ue.nai = Some(("nobody", "5gc.mnc001.mcc001.3gppnetwork.org"));
        gnb.initial_ue_message(RAN_ID, ue.registration_request().encode().unwrap())
            .await;
        let reject = gnb.downlink().await;
        assert_eq!(ue.read(&reject.nas).body, GmmBody::RegistrationReject { cause });
    }
}
