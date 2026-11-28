//! Where the UPF's forwarding rules go: eBPF maps on Linux, or memory.

use std::collections::HashMap;
use std::sync::Mutex;

use corus_upf_common::{DownlinkRule, UplinkRule};

/// Forwarding rules, keyed as the eBPF maps key them (see corus-upf-common).
pub trait Datapath: Send + Sync + std::fmt::Debug {
    fn set_uplink(&self, teid: u32, rule: UplinkRule) -> anyhow::Result<()>;
    fn remove_uplink(&self, teid: u32) -> anyhow::Result<()>;
    fn set_downlink(&self, ue_ipv4: u32, rule: DownlinkRule) -> anyhow::Result<()>;
    fn remove_downlink(&self, ue_ipv4: u32) -> anyhow::Result<()>;
    /// Packets forwarded uplink and downlink, and dropped.
    fn counters(&self) -> [u64; 3] {
        [0; 3]
    }
}

/// Rules in memory, forwarding nothing.
#[derive(Debug, Default)]
pub struct Memory {
    pub uplink: Mutex<HashMap<u32, UplinkRule>>,
    pub downlink: Mutex<HashMap<u32, DownlinkRule>>,
}

impl Datapath for Memory {
    fn set_uplink(&self, teid: u32, rule: UplinkRule) -> anyhow::Result<()> {
        self.uplink.lock().unwrap_or_else(|e| e.into_inner()).insert(teid, rule);
        Ok(())
    }

    fn remove_uplink(&self, teid: u32) -> anyhow::Result<()> {
        self.uplink.lock().unwrap_or_else(|e| e.into_inner()).remove(&teid);
        Ok(())
    }

    fn set_downlink(&self, ue_ipv4: u32, rule: DownlinkRule) -> anyhow::Result<()> {
        self.downlink
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(ue_ipv4, rule);
        Ok(())
    }

    fn remove_downlink(&self, ue_ipv4: u32) -> anyhow::Result<()> {
        self.downlink.lock().unwrap_or_else(|e| e.into_inner()).remove(&ue_ipv4);
        Ok(())
    }
}
