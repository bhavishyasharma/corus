//! The eBPF datapath (Linux): the XDP programs of nf/upf/ebpf on the N3
//! and N6 interfaces, and their rule maps.
//!
//! Downlink rules carry the next hop to the gNB (interface and MAC
//! addresses), which this side resolves from the kernel's routes on the N3
//! interface (the gNB itself, or the gateway to it) and neighbour table,
//! prompting ARP with a GTP-U Echo Request when it is not in it yet.
//!
//! Uplink G-PDUs the kernel reassembled from fragments reach userspace
//! whole; it sends their inner packets to N6 on a raw socket bound to the
//! N6 interface.

use std::collections::HashMap as StdHashMap;
use std::net::{Ipv4Addr, UdpSocket};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Context;
use aya::maps::{Array, HashMap, MapData, PerCpuArray, PerCpuHashMap, PerCpuValues, RingBuf};
use aya::programs::{Xdp, XdpMode};
use tokio::sync::mpsc;

use corus_upf_common::{
    BUFFER_MAP, BUFFERED_RECORD, BUFFERED_UPLINK, CONFIG_MAP, CONFIG_N3_ADDRESS, CONFIG_N3_ADDRESS6, CONFIG_N3_MTU,
    COUNTERS_MAP, DOWNLINK_MAP, DOWNLINK6_MAP, DownlinkRule, FLOW_MAP, FLOW_POLICER_MAP, FlowKey, FlowPolicerKey,
    FlowValue, GTPU_PORT, N3_PROGRAM, N6_PROGRAM, POLICER_MAP, Policer, TUNNEL_MAP, UL_FLOW_MAP, UPLINK_MAP, USAGE_MAP,
    UplinkRule, Usage, be_key,
};

use crate::datapath::{Datapath, Event};
use crate::n3::{N3, Received};

#[derive(Debug)]
struct N3Link {
    interface: String,
    ifindex: u32,
    mac: [u8; 6],
}

pub struct Ebpf {
    // Keeps the programs attached.
    _ebpf: Mutex<aya::Ebpf>,
    uplink: Arc<Mutex<HashMap<MapData, u32, [u8; UplinkRule::SIZE]>>>,
    downlink: Arc<Mutex<HashMap<MapData, u32, [u8; DownlinkRule::SIZE]>>>,
    counters: PerCpuArray<MapData, u64>,
    usage: Mutex<PerCpuHashMap<MapData, [u8; FlowPolicerKey::SIZE], [u8; Usage::SIZE]>>,
    policers: Mutex<HashMap<MapData, u32, [u8; Policer::SIZE]>>,
    flows: Mutex<HashMap<MapData, [u8; FlowKey::SIZE], [u8; FlowValue::SIZE]>>,
    ul_flows: Mutex<HashMap<MapData, [u8; FlowKey::SIZE], [u8; FlowValue::SIZE]>>,
    /// Its config, kept so the program keeps it.
    _config: Array<MapData, u32>,
    flow_policers: Mutex<HashMap<MapData, [u8; FlowPolicerKey::SIZE], [u8; Policer::SIZE]>>,
    n3: Arc<N3Link>,
    /// Rules waiting for their next hop's MAC address, by where they go.
    unresolved: Arc<Mutex<StdHashMap<RuleKey, DownlinkRule>>>,
    downlink6: Arc<Mutex<HashMap<MapData, u64, [u8; DownlinkRule::SIZE]>>>,
    /// The tunnels of `ACTION_TUNNEL` rules.
    tunnels: Arc<Mutex<HashMap<MapData, u32, [u8; DownlinkRule::SIZE]>>>,
    /// Downlink packets the program buffered, from its ring buffer, and
    /// Error Indications from gNBs.
    events: Mutex<Option<mpsc::UnboundedReceiver<Event>>>,
    /// For sending buffered packets to gNBs, from the N3 address; it also
    /// receives the GTP-U messages the program passes up ([`crate::n3`]).
    gtpu: UdpSocket,
    /// The same on the N3 IPv6 address, if N3 is dual-stack (ADR 0007).
    gtpu6: Option<UdpSocket>,
    /// Indirect data forwarding: the target tunnel by TEID key.
    relays: Arc<Mutex<StdHashMap<u32, DownlinkRule>>>,
}

impl std::fmt::Debug for Ebpf {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ebpf").field("n3", &self.n3).finish_non_exhaustive()
    }
}

impl Ebpf {
    /// Load the object and attach `upf_n3` to `n3` (whose address is
    /// `n3_address`) and `upf_n6` to `n6`.
    pub fn load(
        object: &Path,
        n3: &str,
        n3_address: Ipv4Addr,
        n3_address6: Option<std::net::Ipv6Addr>,
        n4_address: Option<Ipv4Addr>,
        n6_interfaces: &[String],
        skb_mode: bool,
    ) -> anyhow::Result<Self> {
        let n6 = n6_interfaces.first().context("no N6 interface")?.as_str();
        // Without it (no CAP_NET_RAW) the UPF still forwards; only uplink
        // G-PDUs that arrive in fragments are dropped.
        let raw = match n6_socket(n6) {
            Ok(raw) => Some(raw),
            Err(e) => {
                tracing::warn!(error = %e, "no raw socket on N6: uplink G-PDUs in fragments will be dropped");
                None
            }
        };
        anyhow::ensure!(
            n6_interfaces.iter().all(|i| i != n3),
            "N3 and N6 must be different interfaces"
        );
        let mut ebpf = aya::Ebpf::load_file(object).with_context(|| format!("loading {}", object.display()))?;
        let mode = if skb_mode { XdpMode::Skb } else { XdpMode::Default };
        // upf_n6 on every N6 interface (a data network each).
        let attachments =
            std::iter::once((N3_PROGRAM, n3)).chain(n6_interfaces.iter().map(|i| (N6_PROGRAM, i.as_str())));
        for (name, interface) in attachments {
            let program: &mut Xdp = ebpf
                .program_mut(name)
                .with_context(|| format!("no program {name} in the object"))?
                .try_into()?;
            if program.fd().is_err() {
                program.load().with_context(|| format!("loading {name}"))?;
            }
            let name_c = std::ffi::CString::new(interface)?;
            program
                .attach(name_c.as_c_str(), mode)
                .with_context(|| format!("attaching {name} to {interface}"))?;
            tracing::info!(program = name, interface, ?mode, "XDP program attached");
        }
        let mut map = |name: &str| ebpf.take_map(name).with_context(|| format!("no map {name}"));
        let uplink = Arc::new(Mutex::new(HashMap::try_from(map(UPLINK_MAP)?)?));
        let downlink = Arc::new(Mutex::new(HashMap::try_from(map(DOWNLINK_MAP)?)?));
        let tunnels = Arc::new(Mutex::new(HashMap::try_from(map(TUNNEL_MAP)?)?));
        let downlink6 = Arc::new(Mutex::new(HashMap::try_from(map(DOWNLINK6_MAP)?)?));
        let counters = PerCpuArray::try_from(map(COUNTERS_MAP)?)?;
        let usage = Mutex::new(PerCpuHashMap::try_from(map(USAGE_MAP)?)?);
        let policers = Mutex::new(HashMap::try_from(map(POLICER_MAP)?)?);
        let flows = Mutex::new(HashMap::try_from(map(FLOW_MAP)?)?);
        let ul_flows = Mutex::new(HashMap::try_from(map(UL_FLOW_MAP)?)?);
        let mut config: Array<MapData, u32> = Array::try_from(map(CONFIG_MAP)?)?;
        let mtu: u32 = sysfs(n3, "mtu")?.trim().parse().context("N3 interface MTU")?;
        config.set(CONFIG_N3_ADDRESS, &be_key(n3_address.octets()), 0)?;
        config.set(CONFIG_N3_MTU, &mtu, 0)?;
        if let Some(a) = n3_address6 {
            for (i, word) in a.octets().chunks(4).enumerate() {
                let word = u32::from_ne_bytes(word.try_into().expect("4"));
                config.set(CONFIG_N3_ADDRESS6 + i as u32, &word, 0)?;
            }
        }
        let flow_policers = Mutex::new(HashMap::try_from(map(FLOW_POLICER_MAP)?)?);
        let ring = RingBuf::try_from(map(BUFFER_MAP)?)?;
        let (events_tx, events) = mpsc::unbounded_channel();
        spawn_buffered(ring, events_tx.clone());
        let n3 = Arc::new(N3Link {
            interface: n3.to_string(),
            ifindex: sysfs(n3, "ifindex")?.trim().parse()?,
            mac: parse_mac(sysfs(n3, "address")?.trim()).context("N3 interface MAC address")?,
        });
        let gtpu = UdpSocket::bind((n3_address, GTPU_PORT))
            .or_else(|_| UdpSocket::bind((n3_address, 0)))
            .context("binding the GTP-U socket on N3")?;
        let gtpu6 = n3_address6
            .map(|a| UdpSocket::bind((a, GTPU_PORT)).context("binding the IPv6 GTP-U socket on N3"))
            .transpose()?;
        let relay6 = || gtpu6.as_ref().map(UdpSocket::try_clone).transpose();
        let unresolved = Arc::new(Mutex::new(StdHashMap::new()));
        spawn_resolver(
            n3.clone(),
            Maps {
                downlink: downlink.clone(),
                downlink6: downlink6.clone(),
                tunnels: tunnels.clone(),
            },
            unresolved.clone(),
        );
        let relays = Arc::new(Mutex::new(StdHashMap::new()));
        // GTP-U from the SMF (CP to UP data forwarding, as its IPv6 Router
        // Advertisements) comes to the N4 address.
        let n4 = n4_address
            .filter(|a| *a != n3_address)
            .and_then(|a| match UdpSocket::bind((a, GTPU_PORT)) {
                Ok(s) => Some(s),
                Err(e) => {
                    tracing::warn!(error = %e, address = %a, "no GTP-U socket on the N4 address");
                    None
                }
            });
        if let Some(n4) = n4 {
            spawn_n3(
                n4,
                gtpu.try_clone().context("cloning the GTP-U socket")?,
                relay6()?,
                N3::new(n3_address),
                relays.clone(),
                uplink.clone(),
                None,
                events_tx.clone(),
            );
        }
        if let (Some(socket), Some(a)) = (gtpu6.as_ref(), n3_address6) {
            spawn_n3(
                socket.try_clone()?,
                gtpu.try_clone().context("cloning the GTP-U socket")?,
                relay6()?,
                N3::new(a),
                relays.clone(),
                uplink.clone(),
                None,
                events_tx.clone(),
            );
        }
        spawn_n3(
            gtpu.try_clone().context("cloning the GTP-U socket")?,
            gtpu.try_clone().context("cloning the GTP-U socket")?,
            relay6()?,
            N3::new(n3_address),
            relays.clone(),
            uplink.clone(),
            raw,
            events_tx,
        );
        Ok(Ebpf {
            _ebpf: Mutex::new(ebpf),
            uplink,
            downlink,
            counters,
            usage,
            policers,
            flows,
            ul_flows,
            _config: config,
            flow_policers,
            n3,
            unresolved,
            tunnels,
            downlink6,
            events: Mutex::new(Some(events)),
            gtpu,
            gtpu6,
            relays,
        })
    }
}

/// Read buffered downlink packets from the program's ring buffer, every
/// 10 ms (registering its descriptor with the async runtime needs `unsafe`).
fn spawn_buffered(mut ring: RingBuf<MapData>, tx: mpsc::UnboundedSender<Event>) {
    std::thread::spawn(move || {
        loop {
            while let Some(item) = ring.next() {
                if item.len() < 8 || item.len() > BUFFERED_RECORD {
                    continue;
                }
                let session = u32::from_ne_bytes([item[0], item[1], item[2], item[3]]);
                let len = u32::from_ne_bytes([item[4], item[5], item[6], item[7]]);
                let uplink = len & BUFFERED_UPLINK != 0;
                let len = (len & !BUFFERED_UPLINK) as usize;
                if let Some(packet) = item.get(8..8 + len) {
                    let packet = packet.to_vec();
                    let _ = tx.send(if uplink {
                        Event::ForCp { session, packet }
                    } else {
                        Event::Buffered { session, packet }
                    });
                }
            }
            if tx.is_closed() {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    });
}

impl Ebpf {
    /// The GTP-U socket for a peer at `ip`: the N3 address of its family.
    fn socket_for(&self, ip: std::net::IpAddr) -> anyhow::Result<&UdpSocket> {
        match ip {
            std::net::IpAddr::V4(_) => Ok(&self.gtpu),
            std::net::IpAddr::V6(_) => self.gtpu6.as_ref().context("no IPv6 N3 address"),
        }
    }

    /// `rule` with its next hop on N3 (interface and MAC addresses), or,
    /// until the far end's is resolved, none: the program drops meanwhile
    /// and the resolver fills it in (`key`: which map, and the key there).
    fn with_next_hop(&self, key: RuleKey, mut rule: DownlinkRule) -> DownlinkRule {
        // A newer rule replaces one still waiting for its next hop.
        lock(&self.unresolved).remove(&key);
        // Over IPv6, userspace sends for now (ADR 0007, 6c): no next hop.
        if rule.outer6 != 0 {
            return rule;
        }
        rule.ifindex = self.n3.ifindex;
        rule.smac = self.n3.mac;
        let far = Ipv4Addr::from(rule.gnb_ipv4.to_ne_bytes());
        if rule.gnb_ipv4 != 0 {
            let hop = next_hop(far, &self.n3.interface);
            match neighbour(hop, &self.n3.interface).or_else(|| resolve_now(far, hop, &self.n3.interface)) {
                Some(mac) => rule.dmac = mac,
                None => {
                    lock(&self.unresolved).insert(key, rule);
                    rule.ifindex = 0;
                }
            }
        }
        rule
    }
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

    fn set_downlink(&self, ue_ipv4: u32, rule: DownlinkRule) -> anyhow::Result<()> {
        let rule = self.with_next_hop(RuleKey::Downlink(ue_ipv4), rule);
        lock(&self.downlink).insert(&ue_ipv4, &rule.to_bytes(), 0)?;
        Ok(())
    }

    fn remove_downlink(&self, ue_ipv4: u32) -> anyhow::Result<()> {
        lock(&self.unresolved).remove(&RuleKey::Downlink(ue_ipv4));
        let _ = lock(&self.downlink).remove(&ue_ipv4);
        Ok(())
    }

    fn set_downlink6(&self, prefix: u64, rule: DownlinkRule) -> anyhow::Result<()> {
        let rule = self.with_next_hop(RuleKey::Downlink6(prefix), rule);
        lock(&self.downlink6).insert(&prefix, &rule.to_bytes(), 0)?;
        Ok(())
    }

    fn remove_downlink6(&self, prefix: u64) -> anyhow::Result<()> {
        lock(&self.unresolved).remove(&RuleKey::Downlink6(prefix));
        let _ = lock(&self.downlink6).remove(&prefix);
        Ok(())
    }

    fn track_usage(&self, key: FlowPolicerKey) -> anyhow::Result<()> {
        let cpus = aya::util::nr_cpus().map_err(|(_, e)| e)?;
        let zero = PerCpuValues::try_from(vec![[0u8; Usage::SIZE]; cpus.get() as usize])?;
        lock(&self.usage).insert(&key.to_bytes(), zero, 0)?;
        Ok(())
    }

    fn usage(&self, key: FlowPolicerKey) -> Option<Usage> {
        let values = lock(&self.usage).get(&key.to_bytes(), 0).ok()?;
        Some(
            values
                .iter()
                .fold(Usage::default(), |sum, v| sum.plus(&Usage::from_bytes(v))),
        )
    }

    fn untrack_usage(&self, key: FlowPolicerKey) {
        let _ = lock(&self.usage).remove(&key.to_bytes());
    }

    fn set_policer(&self, ue_ipv4: u32, policer: Option<Policer>) -> anyhow::Result<()> {
        match policer {
            Some(p) => lock(&self.policers).insert(&ue_ipv4, &p.to_bytes(), 0)?,
            None => {
                let _ = lock(&self.policers).remove(&ue_ipv4);
            }
        }
        Ok(())
    }

    fn set_flow(&self, key: FlowKey, flow: Option<FlowValue>) -> anyhow::Result<()> {
        match flow {
            Some(f) => lock(&self.flows).insert(&key.to_bytes(), &f.to_bytes(), 0)?,
            None => {
                let _ = lock(&self.flows).remove(&key.to_bytes());
            }
        }
        Ok(())
    }

    fn set_ul_flow(&self, key: FlowKey, flow: Option<FlowValue>) -> anyhow::Result<()> {
        match flow {
            Some(f) => lock(&self.ul_flows).insert(&key.to_bytes(), &f.to_bytes(), 0)?,
            None => {
                let _ = lock(&self.ul_flows).remove(&key.to_bytes());
            }
        }
        Ok(())
    }

    fn set_flow_policer(&self, key: FlowPolicerKey, policer: Option<Policer>) -> anyhow::Result<()> {
        match policer {
            Some(p) => lock(&self.flow_policers).insert(&key.to_bytes(), &p.to_bytes(), 0)?,
            None => {
                let _ = lock(&self.flow_policers).remove(&key.to_bytes());
            }
        }
        Ok(())
    }

    fn take_events(&self) -> Option<mpsc::UnboundedReceiver<Event>> {
        lock(&self.events).take()
    }

    fn send_downlink(&self, rule: &DownlinkRule, packet: &[u8]) -> anyhow::Result<()> {
        let teid = u32::from_be_bytes(rule.teid.to_ne_bytes());
        let gnb = rule.far_end();
        let pdu = corus_gtpu::downlink_g_pdu(teid, rule.qfi, packet);
        self.socket_for(gnb)?.send_to(&pdu, (gnb, GTPU_PORT))?;
        Ok(())
    }

    fn set_relay(&self, teid: u32, target: Option<DownlinkRule>) -> anyhow::Result<()> {
        // Userspace keeps it too, for End Markers and packets too long to
        // re-encapsulate in XDP.
        match target {
            Some(rule) => {
                lock(&self.relays).insert(teid, rule);
                let rule = self.with_next_hop(RuleKey::Tunnel(teid), rule);
                lock(&self.tunnels).insert(&teid, &rule.to_bytes(), 0)?;
            }
            None => {
                lock(&self.relays).remove(&teid);
                lock(&self.unresolved).remove(&RuleKey::Tunnel(teid));
                let _ = lock(&self.tunnels).remove(&teid);
            }
        }
        Ok(())
    }

    fn send_g_pdu(&self, octets: &[u8], to: std::net::SocketAddr) -> anyhow::Result<()> {
        self.socket_for(to.ip())?.send_to(octets, to)?;
        Ok(())
    }

    fn send_end_marker(&self, teid: u32, gnb: std::net::IpAddr) -> anyhow::Result<()> {
        self.socket_for(gnb)?
            .send_to(&corus_gtpu::end_marker(teid), (gnb, GTPU_PORT))?;
        Ok(())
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

/// Read the GTP-U messages the program passes up on N3 (signalling,
/// G-PDUs on unknown TEIDs, G-PDUs to relay) and do what [`N3`] says:
/// answer, relay, or hand an event to the N4 side.
/// `socket` receives and answers; `relay_socket` (the N3 address's) sends
/// down tunnels.
fn spawn_n3(
    socket: UdpSocket,
    relay_socket: UdpSocket,
    relay_socket6: Option<UdpSocket>,
    n3: N3,
    relays: Arc<Mutex<StdHashMap<u32, DownlinkRule>>>,
    uplink: Arc<Mutex<HashMap<MapData, u32, [u8; UplinkRule::SIZE]>>>,
    raw: Option<socket2::Socket>,
    events: mpsc::UnboundedSender<Event>,
) {
    std::thread::spawn(move || {
        let mut buf = vec![0u8; 65_535];
        while let Ok((n, from)) = socket.recv_from(&mut buf) {
            let rule = |teid: u32| lock(&uplink).get(&teid, 0).ok().map(|b| UplinkRule::from_bytes(&b));
            match n3.receive(&buf[..n], from, |teid| lock(&relays).get(&teid).copied(), rule) {
                Received::Send(octets, to) => {
                    if let Err(e) = socket.send_to(&octets, to) {
                        tracing::warn!(error = %e, %to, "answering on GTP-U failed");
                    }
                }
                Received::Relay(octets, to) => {
                    let relay = match (to.is_ipv6(), relay_socket6.as_ref()) {
                        (true, Some(s)) => s,
                        (true, None) => continue,
                        (false, _) => &relay_socket,
                    };
                    if let Err(e) = relay.send_to(&octets, to) {
                        tracing::warn!(error = %e, %to, "relaying on N3 failed");
                    }
                }
                Received::Forward { ue, packet } => {
                    let (Some(raw), Some(dst)) = (raw.as_ref(), packet.get(16..20)) else {
                        continue;
                    };
                    let dst = std::net::SocketAddrV4::new(Ipv4Addr::new(dst[0], dst[1], dst[2], dst[3]), 0);
                    match raw.send_to(&packet, &dst.into()) {
                        Ok(_) => {
                            let _ = events.send(Event::Uplink {
                                ue,
                                octets: packet.len() as u64,
                            });
                        }
                        Err(e) => tracing::warn!(error = %e, "sending a reassembled uplink packet to N6 failed"),
                    }
                }
                Received::Event(event) => {
                    let _ = events.send(event);
                }
                Received::Nothing => {}
            }
        }
    });
}

/// Retry unresolved next hops every 200 ms.
fn spawn_resolver(n3: Arc<N3Link>, maps: Maps, unresolved: Arc<Mutex<StdHashMap<RuleKey, DownlinkRule>>>) {
    std::thread::spawn(move || {
        loop {
            std::thread::sleep(Duration::from_millis(200));
            let pending: Vec<(RuleKey, DownlinkRule)> = lock(&unresolved).iter().map(|(k, v)| (*k, *v)).collect();
            for (key, mut rule) in pending {
                let far = Ipv4Addr::from(rule.gnb_ipv4.to_ne_bytes());
                match neighbour(next_hop(far, &n3.interface), &n3.interface) {
                    Some(mac) => {
                        rule.dmac = mac;
                        let placed = match key {
                            RuleKey::Downlink(k) => lock(&maps.downlink).insert(&k, &rule.to_bytes(), 0),
                            RuleKey::Downlink6(k) => lock(&maps.downlink6).insert(&k, &rule.to_bytes(), 0),
                            RuleKey::Tunnel(k) => lock(&maps.tunnels).insert(&k, &rule.to_bytes(), 0),
                        };
                        if placed.is_ok() {
                            lock(&unresolved).remove(&key);
                            tracing::info!(%far, "next hop on N3 resolved");
                        }
                    }
                    None => prompt_arp(far),
                }
            }
        }
    });
}

/// Where a rule waiting for its next hop goes: a downlink rule (by UE
/// IPv4 address or /64) or a tunnel (by TEID).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum RuleKey {
    Downlink(u32),
    Downlink6(u64),
    Tunnel(u32),
}

/// The maps of rules with next hops.
struct Maps {
    downlink: Arc<Mutex<HashMap<MapData, u32, [u8; DownlinkRule::SIZE]>>>,
    downlink6: Arc<Mutex<HashMap<MapData, u64, [u8; DownlinkRule::SIZE]>>>,
    tunnels: Arc<Mutex<HashMap<MapData, u32, [u8; DownlinkRule::SIZE]>>>,
}

/// Prompt ARP for the next hop `hop` to `gnb` and wait briefly for the
/// answer, so the first downlink packets are not dropped.
fn resolve_now(gnb: Ipv4Addr, hop: Ipv4Addr, interface: &str) -> Option<[u8; 6]> {
    prompt_arp(gnb);
    for _ in 0..20 {
        std::thread::sleep(Duration::from_millis(10));
        if let Some(mac) = neighbour(hop, interface) {
            return Some(mac);
        }
    }
    None
}

/// The next hop to `ip` on `interface`: the gateway of the most specific
/// route there that has one (from `/proc/net/route`), else `ip` itself.
fn next_hop(ip: Ipv4Addr, interface: &str) -> Ipv4Addr {
    let Ok(table) = std::fs::read_to_string("/proc/net/route") else {
        return ip;
    };
    best_route(&table, ip, interface).unwrap_or(ip)
}

/// From a `/proc/net/route` table: the gateway of the longest prefix route
/// to `ip` on `interface`; `None` if it is on the link or has no route.
fn best_route(table: &str, ip: Ipv4Addr, interface: &str) -> Option<Ipv4Addr> {
    // Iface Destination Gateway Flags RefCnt Use Metric Mask ..., the
    // addresses in hex as the kernel holds them (network order read as a
    // host-order integer).
    let hex = |s: &str| u32::from_str_radix(s, 16).ok().map(|v| Ipv4Addr::from(v.to_le_bytes()));
    let target = u32::from(ip);
    table
        .lines()
        .skip(1)
        .filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() < 8 || f[0] != interface {
                return None;
            }
            let (dest, gateway, mask) = (hex(f[1])?, hex(f[2])?, hex(f[7])?);
            (target & u32::from(mask) == u32::from(dest)).then_some((u32::from(mask).count_ones(), gateway))
        })
        .max_by_key(|(len, _)| *len)
        .map(|(_, gateway)| gateway)
        .filter(|g| !g.is_unspecified())
}

/// A raw IPv4 socket bound to the N6 interface, for uplink packets sent
/// from userspace (the IP header is the packet's own).
fn n6_socket(n6: &str) -> anyhow::Result<socket2::Socket> {
    let raw = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::RAW,
        Some(socket2::Protocol::from(255)), // IPPROTO_RAW
    )
    .context("a raw socket for N6")?;
    raw.bind_device(Some(n6.as_bytes()))
        .with_context(|| format!("binding the raw socket to {n6}"))?;
    Ok(raw)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routes() {
        let table = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT
eth0\t00000000\t0100000A\t0003\t0\t0\t0\t00000000\t0\t0\t0
n3\t0000C80A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0
n3\t0000CA0A\t01C8C80A\t0003\t0\t0\t0\t00FFFFFF\t0\t0\t0
";
        let on_link = Ipv4Addr::new(10, 200, 0, 2);
        assert_eq!(best_route(table, on_link, "n3"), None, "on the link");
        let routed = Ipv4Addr::new(10, 202, 0, 7);
        assert_eq!(best_route(table, routed, "n3"), Some(Ipv4Addr::new(10, 200, 200, 1)));
        assert_eq!(
            best_route(table, routed, "eth0"),
            Some(Ipv4Addr::new(10, 0, 0, 1)),
            "the default"
        );
    }
}
