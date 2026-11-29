//! Slice selection with an NSSF: the AMF reports the slices it supports in
//! its TAs, asks the NSSF at registration, and tells the UE which requested
//! slices were refused.

mod common;

use std::time::Duration;

use common::*;
use corus_nas::gmm::iei;
use corus_nas::types::{Nssai, SNssai};

/// Slice 1 everywhere; slice 1:000001 only in TA 2. The test UE is in TA
/// 1 and requests 1:000001.
const NSSF: &str = r#"
[[slices]]
sst = 1
[[slices]]
sst = 1
sd = "000001"
tacs = [2]
"#;

#[tokio::test]
async fn the_nssf_selects_and_rejects_slices() {
    let core = Core::start_with_nssf(NSSF).await;
    let nssf = core.nssf.as_ref().unwrap();
    // The AMF reports its slices in its TA.
    for _ in 0..300 {
        if !nssf.availability.lock().unwrap().reported.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let reported = nssf.availability.lock().unwrap().reported.clone();
    let (_, tas) = reported.iter().next().expect("the AMF's report");
    assert_eq!(tas.len(), 1);
    assert_eq!(tas[0].0, 1, "TAC 1");
    assert_eq!(tas[0].1.len(), 2, "both of the AMF's slices");

    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (_, accept) = register(&mut gnb, &mut ue).await;
    // 1:000001 is not offered in TA 1: the default slice instead.
    let allowed = Nssai::decode(accept.ies.get(iei::ALLOWED_NSSAI).unwrap()).unwrap();
    assert_eq!(allowed.0, [SNssai::new(1, None)]);
    assert_eq!(
        accept.ies.get(iei::REJECTED_NSSAI),
        Some(&[0x41, 1, 0, 0, 1][..]),
        "1:000001, not available in the registration area"
    );
}
