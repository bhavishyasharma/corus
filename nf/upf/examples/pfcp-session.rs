//! Create one PFCP session on a UPF, as the SMF would, for testing its
//! datapath (lab/upf-datapath.sh):
//!
//!     pfcp-session <upf N4 address> <UE IPv4> <gNB IPv4> <gNB TEID>
//!         [<target gNB IPv4> <target forwarding TEID> <target TEID> <trigger file>]
//!
//! Prints the uplink TEID the UPF chose, then keeps the session until killed.
//! With a target, as for an N2 handover with indirect data forwarding, it
//! also sets up forwarding to the target's forwarding tunnel and prints the
//! TEID the UPF chose for it; once the trigger file exists, it moves the
//! downlink to the target's tunnel, which sends an End Marker to the gNB.

use std::time::Duration;

use corus_smf::n4::N4;
use corus_smf::session;

fn teid(s: &str) -> anyhow::Result<u32> {
    Ok(u32::from_str_radix(s.trim_start_matches("0x"), 16)?)
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (upf, ue, gnb, gnb_teid, target) = match &args[..] {
        [upf, ue, gnb, t] => (upf, ue, gnb, teid(t)?, None),
        [upf, ue, gnb, t, target, forwarding, target_teid, trigger] => (
            upf,
            ue,
            gnb,
            teid(t)?,
            Some((target.parse()?, teid(forwarding)?, teid(target_teid)?, trigger.clone())),
        ),
        _ => anyhow::bail!(
            "usage: pfcp-session <upf N4 address> <UE IPv4> <gNB IPv4> <gNB TEID> \
             [<target gNB IPv4> <target forwarding TEID> <target TEID> <trigger file>]"
        ),
    };
    let n4 = N4::start("127.0.0.1:0".parse()?, upf.parse()?).await?;
    anyhow::ensure!(n4.wait_associated(Duration::from_secs(5)).await, "no PFCP association");
    let established = session::establish(&n4, 1, ue.parse()?, "internet", Default::default()).await?;
    let seid = established.upf_seid;
    session::forward_downlink(&n4, seid, (gnb.parse()?, gnb_teid)).await?;
    println!("{:#x}", established.upf_n3.1);
    if let Some((target, forwarding, target_teid, trigger)) = target {
        let (_, relay) = session::create_forwarding(&n4, seid, (target, forwarding)).await?;
        println!("{relay:#x}");
        while !std::path::Path::new(&trigger).exists() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        session::switch_downlink(&n4, seid, (target, target_teid)).await?;
        println!("switched");
    }
    std::future::pending::<()>().await;
    Ok(())
}
