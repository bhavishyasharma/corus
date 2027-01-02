//! A UE of a credentials holder that is an SNPN, too, in another: its IMSI
//! names the holder by its PLMN ID alone.

mod common;
#[path = "common/visited_network.rs"]
mod scenario;

#[tokio::test]
async fn an_snpns_subscriber_in_another() {
    scenario::in_an_snpn(Some("000007ed9d6")).await;
}
