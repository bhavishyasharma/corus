//! The eBPF datapath (Linux): the XDP programs of nf/upf/ebpf on the N3
//! and N6 interfaces, and their rule maps.
//!
//! Downlink rules carry the next hop to the gNB (interface and MAC
//! addresses), which this side resolves from the kernel's neighbour table,
//! prompting ARP with a GTP-U Echo Request when the gNB is not in it yet.
//! The gNB must be on the N3 interface's link.

use std::collections::HashMap as StdHashMap;
use std::net::{Ipv4Addr, UdpSocket};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Context;
use aya::maps::{HashMap, MapData, PerCpuArray, RingBuf};
use aya::programs::{Xdp, XdpMode};
use tokio::sync::mpsc;

use corus_upf_common::{
    COUNTERS_MAP, DOWNLINK_MAP, DownlinkRule, EVENTS_MAP, GTPU_PORT, N3_PROGRAM, N6_PROGRAM, UPLINK_MAP, UplinkRule,
};

use crate::datapath::Datapath;

#[derive(Debug)]
struct N3Link {
    interface: String,
    ifindex: u32,
    mac: [u8; 6],
}

pub struct Ebpf {
    // Keeps the programs attached.
    _ebpf: Mutex<aya::Ebpf>,
    uplink: Mutex<HashMap<MapData, u32, [u8; UplinkRule::SIZE]>>,
    downlink: Arc<Mutex<HashMap<MapData, u32, [u8; DownlinkRule::SIZE]>>>,
    counters: PerCpuArray<MapData, u64>,
    n3: Arc<N3Link>,
    /// Downlink rules waiting for the gNB's MAC address.
    unresolved: Arc<Mutex<StdHashMap<u32, DownlinkRule>>>,
    /// Downlink data notifications, from the program's ring buffer.
    notifications: Mutex<Option<mpsc::UnboundedReceiver<u32>>>,
}

impl std::fmt::Debug for Ebpf {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ebpf").field("n3", &self.n3).finish_non_exhaustive()
    }
}

impl Ebpf {
    /// Load the object and attach `upf_n3` to `n3` and `upf_n6` to `n6`.
    pub fn load(object: &Path, n3: &str, n6: &str, skb_mode: bool) -> anyhow::Result<Self> {
        anyhow::ensure!(n3 != n6, "N3 and N6 must be different interfaces");
        let mut ebpf = aya::Ebpf::load_file(object).with_context(|| format!("loading {}", object.display()))?;
        let mode = if skb_mode { XdpMode::Skb } else { XdpMode::Default };
        for (name, interface) in [(N3_PROGRAM, n3), (N6_PROGRAM, n6)] {
            let program: &mut Xdp = ebpf
                .program_mut(name)
                .with_context(|| format!("no program {name} in the object"))?
                .try_into()?;
            program.load().with_context(|| format!("loading {name}"))?;
            let name_c = std::ffi::CString::new(interface)?;
            program
                .attach(name_c.as_c_str(), mode)
                .with_context(|| format!("attaching {name} to {interface}"))?;
            tracing::info!(program = name, interface, ?mode, "XDP program attached");
        }
        let mut map = |name: &str| ebpf.take_map(name).with_context(|| format!("no map {name}"));
        let uplink = HashMap::try_from(map(UPLINK_MAP)?)?;
        let downlink = Arc::new(Mutex::new(HashMap::try_from(map(DOWNLINK_MAP)?)?));
        let counters = PerCpuArray::try_from(map(COUNTERS_MAP)?)?;
        let events = RingBuf::try_from(map(EVENTS_MAP)?)?;
        let notifications = spawn_events(events)?;
        let n3 = Arc::new(N3Link {
            interface: n3.to_string(),
            ifindex: sysfs(n3, "ifindex")?.trim().parse()?,
            mac: parse_mac(sysfs(n3, "address")?.trim()).context("N3 interface MAC address")?,
        });
        let unresolved = Arc::new(Mutex::new(StdHashMap::new()));
        spawn_resolver(n3.clone(), downlink.clone(), unresolved.clone());
        Ok(Ebpf {
            _ebpf: Mutex::new(ebpf),
            uplink: Mutex::new(uplink),
            downlink,
            counters,
            n3,
            unresolved,
            notifications: Mutex::new(Some(notifications)),
        })
    }
}

/// Read downlink data notifications from the program's ring buffer, every
/// 10 ms (registering its descriptor with the async runtime needs `unsafe`).
fn spawn_events(mut events: RingBuf<MapData>) -> anyhow::Result<mpsc::UnboundedReceiver<u32>> {
    let (tx, rx) = mpsc::unbounded_channel();
    std::thread::spawn(move || {
        loop {
            while let Some(item) = events.next() {
                if let Ok(ue) = <[u8; 4]>::try_from(&*item) {
                    let _ = tx.send(u32::from_ne_bytes(ue));
                }
            }
            if tx.is_closed() {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    });
    Ok(rx)
}

impl Datapath for Ebpf {
    fn set_uplink(&self, teid: u32, rule: UplinkRule) -> anyhow::Result<()> {
        lock(&self.uplink).insert(&teid, &rule.to_bytes(), 0)?;
        Ok(())
    }

    fn remove_uplink(&self, teid: u32) -> anyhow::Result<()> {
        let _ = lock(&self.uplink).remove(&teid);
        Ok(())
    }

    fn set_downlink(&self, ue_ipv4: u32, mut rule: DownlinkRule) -> anyhow::Result<()> {
        // A newer rule replaces one still waiting for its next hop.
        lock(&self.unresolved).remove(&ue_ipv4);
        rule.ifindex = self.n3.ifindex;
        rule.smac = self.n3.mac;
        let gnb = Ipv4Addr::from(rule.gnb_ipv4.to_ne_bytes());
        if rule.gnb_ipv4 != 0 {
            match neighbour(gnb, &self.n3.interface).or_else(|| resolve_now(gnb, &self.n3.interface)) {
                Some(mac) => rule.dmac = mac,
                None => {
                    // Until resolved the rule has no next hop, and the program drops.
                    lock(&self.unresolved).insert(ue_ipv4, rule);
                    rule.ifindex = 0;
                }
            }
        }
        lock(&self.downlink).insert(&ue_ipv4, &rule.to_bytes(), 0)?;
        Ok(())
    }

    fn remove_downlink(&self, ue_ipv4: u32) -> anyhow::Result<()> {
        lock(&self.unresolved).remove(&ue_ipv4);
        let _ = lock(&self.downlink).remove(&ue_ipv4);
        Ok(())
    }

    fn take_notifications(&self) -> Option<mpsc::UnboundedReceiver<u32>> {
        lock(&self.notifications).take()
    }

    fn counters(&self) -> [u64; 3] {
        let mut out = [0u64; 3];
        for (i, slot) in out.iter_mut().enumerate() {
            if let Ok(values) = self.counters.get(&(i as u32), 0) {
                *slot = values.iter().sum();
            }
        }
        out
    }
}

/// Retry unresolved next hops every 200 ms.
fn spawn_resolver(
    n3: Arc<N3Link>,
    downlink: Arc<Mutex<HashMap<MapData, u32, [u8; DownlinkRule::SIZE]>>>,
    unresolved: Arc<Mutex<StdHashMap<u32, DownlinkRule>>>,
) {
    std::thread::spawn(move || {
        loop {
            std::thread::sleep(Duration::from_millis(200));
            let pending: Vec<(u32, DownlinkRule)> = lock(&unresolved).iter().map(|(k, v)| (*k, *v)).collect();
            for (ue, mut rule) in pending {
                let gnb = Ipv4Addr::from(rule.gnb_ipv4.to_ne_bytes());
                match neighbour(gnb, &n3.interface) {
                    Some(mac) => {
                        rule.dmac = mac;
                        if lock(&downlink).insert(&ue, &rule.to_bytes(), 0).is_ok() {
                            lock(&unresolved).remove(&ue);
                            tracing::info!(%gnb, "gNB next hop resolved");
                        }
                    }
                    None => prompt_arp(gnb),
                }
            }
        }
    });
}

/// Prompt ARP for `ip` and wait briefly for the answer, so the first
/// downlink packets are not dropped (the gNB is normally on the N3 link).
fn resolve_now(ip: Ipv4Addr, interface: &str) -> Option<[u8; 6]> {
    prompt_arp(ip);
    for _ in 0..20 {
        std::thread::sleep(Duration::from_millis(10));
        if let Some(mac) = neighbour(ip, interface) {
            return Some(mac);
        }
    }
    None
}

/// The MAC address of `ip` on `interface` in the kernel's neighbour table.
fn neighbour(ip: Ipv4Addr, interface: &str) -> Option<[u8; 6]> {
    let table = std::fs::read_to_string("/proc/net/arp").ok()?;
    table.lines().skip(1).find_map(|line| {
        let f: Vec<&str> = line.split_whitespace().collect();
        // IP address, HW type, Flags, HW address, Mask, Device
        let complete = f
            .get(2)
            .and_then(|x| u32::from_str_radix(x.trim_start_matches("0x"), 16).ok())?
            & 0x2
            != 0;
        (f.len() >= 6 && f[0] == ip.to_string() && f[5] == interface && complete)
            .then(|| parse_mac(f[3]))
            .flatten()
    })
}

/// Make the kernel resolve `ip`: a GTP-U Echo Request (TS 29.281 §7.2.1) to it.
fn prompt_arp(ip: Ipv4Addr) {
    if let Ok(socket) = UdpSocket::bind("0.0.0.0:0") {
        let echo = [0x32, 0x01, 0x00, 0x04, 0, 0, 0, 0, 0, 0, 0, 0];
        let _ = socket.send_to(&echo, (ip, GTPU_PORT));
    }
}

fn sysfs(interface: &str, file: &str) -> anyhow::Result<String> {
    let path = format!("/sys/class/net/{interface}/{file}");
    std::fs::read_to_string(&path).with_context(|| format!("reading {path}"))
}

fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let octets: Vec<u8> = s
        .split(':')
        .map(|o| u8::from_str_radix(o, 16).ok())
        .collect::<Option<_>>()?;
    octets.try_into().ok()
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}
