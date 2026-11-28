//! Where the UPF's forwarding rules go: eBPF maps on Linux, or memory.

use std::collections::HashMap;
use std::sync::Mutex;

use corus_upf_common::{ACTION_BUFFER, DownlinkRule, Policer, UplinkRule, Usage};
use tokio::sync::mpsc;

/// A downlink packet the datapath buffered: its rule's key (the UE's
/// address) and the IP packet.
pub type Buffered = (u32, Vec<u8>);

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
    /// The downlink packets that arrive for `ACTION_BUFFER` rules. Taken
    /// once, by the N4 side.
    fn take_buffered(&self) -> Option<mpsc::UnboundedReceiver<Buffered>> {
        None
    }
    /// Send an IP packet to the UE down the GTP-U tunnel of a forwarding
    /// downlink rule, from userspace (a packet that was buffered).
    fn send_downlink(&self, rule: &DownlinkRule, packet: &[u8]) -> anyhow::Result<()>;
    /// Start counting the traffic of the UE with key `ue_ipv4`, from zero.
    fn track_usage(&self, ue_ipv4: u32) -> anyhow::Result<()>;
    /// The traffic counted for the UE so far.
    fn usage(&self, ue_ipv4: u32) -> Option<Usage>;
    fn untrack_usage(&self, ue_ipv4: u32);
    /// Limit the UE's traffic to `policer`, or lift the limit (`None`).
    fn set_policer(&self, ue_ipv4: u32, policer: Option<Policer>) -> anyhow::Result<()>;
    /// Relay G-PDUs arriving on N3 for TEID key `teid` (whose uplink rule
    /// is `ACTION_RELAY`) down the tunnel of `target`, or stop (`None`):
    /// indirect data forwarding.
    fn set_relay(&self, teid: u32, target: Option<DownlinkRule>) -> anyhow::Result<()>;
    /// Send an End Marker down a tunnel (TS 29.281 §7.3.2).
    fn send_end_marker(&self, teid: u32, gnb: std::net::Ipv4Addr) -> anyhow::Result<()>;
}

/// Rules in memory, forwarding nothing.
#[derive(Debug)]
pub struct Memory {
    pub uplink: Mutex<HashMap<u32, UplinkRule>>,
    pub downlink: Mutex<HashMap<u32, DownlinkRule>>,
    /// What [`Datapath::send_downlink`] sent: the rule and the packet.
    pub sent: Mutex<Vec<(DownlinkRule, Vec<u8>)>>,
    /// Traffic counts by UE, as the programs would keep them; tests set them.
    pub usage: Mutex<HashMap<u32, Usage>>,
    /// Rate limits by UE.
    pub policers: Mutex<HashMap<u32, Policer>>,
    /// Relays by TEID key.
    pub relays: Mutex<HashMap<u32, DownlinkRule>>,
    /// End Markers sent: TEID and gNB.
    pub end_markers: Mutex<Vec<(u32, std::net::Ipv4Addr)>>,
    buffer: mpsc::UnboundedSender<Buffered>,
    buffered: Mutex<Option<mpsc::UnboundedReceiver<Buffered>>>,
}

impl Default for Memory {
    fn default() -> Self {
        let (buffer, buffered) = mpsc::unbounded_channel();
        Memory {
            uplink: Mutex::default(),
            downlink: Mutex::default(),
            sent: Mutex::default(),
            usage: Mutex::default(),
            policers: Mutex::default(),
            relays: Mutex::default(),
            end_markers: Mutex::default(),
            buffer,
            buffered: Mutex::new(Some(buffered)),
        }
    }
}

impl Memory {
    /// What the datapath does with a G-PDU on N3 for TEID key `teid`, as
    /// far as relaying goes: if there is a relay, the IP packet is sent on
    /// (to [`Memory::sent`]). For tests.
    pub fn uplink_g_pdu(&self, teid: u32, packet: &[u8]) -> bool {
        let relay = self
            .relays
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&teid)
            .copied();
        match relay {
            Some(rule) => self.send_downlink(&rule, packet).is_ok(),
            None => false,
        }
    }

    /// What the XDP program does with a downlink packet for `ue_ipv4`, as
    /// far as buffering goes: for an `ACTION_BUFFER` rule, hand it to
    /// userspace. For tests.
    pub fn downlink_packet(&self, ue_ipv4: u32, packet: &[u8]) {
        let rules = self.downlink.lock().unwrap_or_else(|e| e.into_inner());
        if rules.get(&ue_ipv4).is_some_and(|r| r.action == ACTION_BUFFER) {
            let _ = self.buffer.send((ue_ipv4, packet.to_vec()));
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

    fn take_buffered(&self) -> Option<mpsc::UnboundedReceiver<Buffered>> {
        self.buffered.lock().unwrap_or_else(|e| e.into_inner()).take()
    }

    fn track_usage(&self, ue_ipv4: u32) -> anyhow::Result<()> {
        self.usage
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(ue_ipv4, Usage::default());
        Ok(())
    }

    fn usage(&self, ue_ipv4: u32) -> Option<Usage> {
        self.usage
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&ue_ipv4)
            .copied()
    }

    fn untrack_usage(&self, ue_ipv4: u32) {
        self.usage.lock().unwrap_or_else(|e| e.into_inner()).remove(&ue_ipv4);
    }

    fn set_policer(&self, ue_ipv4: u32, policer: Option<Policer>) -> anyhow::Result<()> {
        let mut policers = self.policers.lock().unwrap_or_else(|e| e.into_inner());
        match policer {
            Some(p) => policers.insert(ue_ipv4, p),
            None => policers.remove(&ue_ipv4),
        };
        Ok(())
    }

    fn set_relay(&self, teid: u32, target: Option<DownlinkRule>) -> anyhow::Result<()> {
        let mut relays = self.relays.lock().unwrap_or_else(|e| e.into_inner());
        match target {
            Some(rule) => relays.insert(teid, rule),
            None => relays.remove(&teid),
        };
        Ok(())
    }

    fn send_end_marker(&self, teid: u32, gnb: std::net::Ipv4Addr) -> anyhow::Result<()> {
        self.end_markers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push((teid, gnb));
        Ok(())
    }

    fn send_downlink(&self, rule: &DownlinkRule, packet: &[u8]) -> anyhow::Result<()> {
        self.sent
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push((*rule, packet.to_vec()));
        Ok(())
    }
}
