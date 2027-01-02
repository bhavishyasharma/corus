//! A UE of a credentials holder that is a PLMN, in an SNPN.

mod common;
#[path = "common/visited_network.rs"]
mod scenario;

#[tokio::test]
async fn a_plmns_subscriber_in_an_snpn() {
    scenario::in_an_snpn(None).await;
}
