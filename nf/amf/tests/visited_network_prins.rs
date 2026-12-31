//! A roaming UE, with PRINS between the SEPPs, and a roaming intermediary
//! of each PLMN's on the way (ADR 0026).

mod common;
#[path = "common/visited_network.rs"]
mod scenario;

#[tokio::test]
async fn a_roaming_ue_is_served_through_intermediaries() {
    scenario::run(scenario::N32f::Prins).await;
}
