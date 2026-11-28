//! Where the UPF's forwarding rules go: eBPF maps on Linux, or memory.

use std::collections::HashMap;
use std::sync::Mutex;

use corus_upf_common::{ACTION_DROP, ACTION_NOTIFY, DownlinkRule, UplinkRule};
use tokio::sync::mpsc;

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
    /// Downlink data notifications: the key of each `ACTION_NOTIFY` rule a
    /// packet arrived for. Taken once, by the N4 side.
    fn take_notifications(&self) -> Option<mpsc::UnboundedReceiver<u32>> {
        None
    }
}

/// Rules in memory, forwarding nothing.
#[derive(Debug)]
pub struct Memory {
    pub uplink: Mutex<HashMap<u32, UplinkRule>>,
    pub downlink: Mutex<HashMap<u32, DownlinkRule>>,
    notify: mpsc::UnboundedSender<u32>,
    notifications: Mutex<Option<mpsc::UnboundedReceiver<u32>>>,
}

impl Default for Memory {
    fn default() -> Self {
        let (notify, notifications) = mpsc::unbounded_channel();
        Memory {
            uplink: Mutex::default(),
            downlink: Mutex::default(),
            notify,
            notifications: Mutex::new(Some(notifications)),
        }
    }
}

impl Memory {
    /// What the XDP program does with a downlink packet for `ue_ipv4`, as
    /// far as notification goes: for an `ACTION_NOTIFY` rule, notify and
    /// make the rule drop. For tests.
    pub fn downlink_packet(&self, ue_ipv4: u32) {
        let mut rules = self.downlink.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(rule) = rules.get_mut(&ue_ipv4)
            && rule.action == ACTION_NOTIFY
        {
            rule.action = ACTION_DROP;
            let _ = self.notify.send(ue_ipv4);
        }
    }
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

    fn take_notifications(&self) -> Option<mpsc::UnboundedReceiver<u32>> {
        self.notifications.lock().unwrap_or_else(|e| e.into_inner()).take()
    }
}
