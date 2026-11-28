//! Create one PFCP session on a UPF, as the SMF would, for testing its
//! datapath (lab/upf-datapath.sh):
//!
//!     pfcp-session <upf N4 address> <UE IPv4> <gNB IPv4> <gNB TEID>
//!
//! Prints the uplink TEID the UPF chose, then keeps the session until killed.

use std::time::Duration;

use corus_smf::n4::N4;
use corus_smf::session;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [upf, ue, gnb, teid] = &args[..] else {
        anyhow::bail!("usage: pfcp-session <upf N4 address> <UE IPv4> <gNB IPv4> <gNB TEID>");
    };
    let teid = u32::from_str_radix(teid.trim_start_matches("0x"), 16)?;
    let n4 = N4::start("127.0.0.1:0".parse()?, upf.parse()?).await?;
    anyhow::ensure!(n4.wait_associated(Duration::from_secs(5)).await, "no PFCP association");
    let established = session::establish(&n4, 1, ue.parse()?, "internet", Default::default()).await?;
    session::forward_downlink(&n4, established.upf_seid, (gnb.parse()?, teid)).await?;
    println!("{:#x}", established.upf_n3.1);
    std::future::pending::<()>().await;
    Ok(())
}
