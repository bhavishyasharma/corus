//! The ME identity check: at registration the AMF asks the 5G-EIR about
//! the IMEISV the UE gave in SECURITY MODE COMPLETE, and refuses
//! blacklisted equipment.

mod common;

use common::*;
use corus_nas::gmm::GmmBody;

#[tokio::test]
async fn whitelisted_equipment_registers() {
    // The test UE's IMEISV is of TAC 43708161.
    let core = Core::start_with_eir("[[equipment]]\ntac = \"43708161\"\nstatus = \"whitelisted\"").await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    register(&mut gnb, &mut ue).await;
}

#[tokio::test]
async fn unknown_equipment_registers_by_default() {
    let core = Core::start_with_eir("").await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    register(&mut gnb, &mut ue).await;
}

#[tokio::test]
async fn blacklisted_equipment_is_refused() {
    // The IMEI of the test UE's IMEISV (its first 14 digits).
    let eir = format!("[[equipment]]\nimei = \"{}\"\nstatus = \"blacklisted\"", &IMEISV[..14]);
    let core = Core::start_with_eir(&eir).await;
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    authenticate_and_secure(&mut gnb, &mut ue).await;
    let reject = ue.read(&gnb.downlink().await.nas);
    assert!(
        matches!(reject.body, GmmBody::RegistrationReject { cause: 5 }),
        "PEI not accepted: {reject:?}"
    );
}
