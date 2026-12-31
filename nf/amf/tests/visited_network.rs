//! A roaming UE, with TLS between the SEPPs.

mod common;
#[path = "common/visited_network.rs"]
mod scenario;

#[tokio::test]
async fn a_roaming_ue_is_served_through_its_home_network() {
    scenario::run(scenario::N32f::Tls).await;
}
