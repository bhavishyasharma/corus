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
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, UdpSocket};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Context;
use aya::maps::lpm_trie::{Key as LpmKey, LpmTrie};
use aya::maps::{Array, HashMap, MapData, PerCpuArray, PerCpuHashMap, PerCpuValues, RingBuf};
use aya::programs::{Xdp, XdpMode};
use tokio::sync::mpsc;

use corus_upf_common::{
    ACCESS_RULES_MAP, ACTION_FORWARD, BUFFER_MAP, BUFFERED_FLAGS, BUFFERED_FLOOD, BUFFERED_RECORD, BUFFERED_UPLINK,
    CONFIG_FRAMED_ROUTES, CONFIG_MAP, CONFIG_MULTI_ACCESS, CONFIG_N3_ADDRESS, CONFIG_N3_ADDRESS6, CONFIG_N3_MTU,
    CONFIG_N6_TUNNELS6, CONFIG_PMF_ADDRESS, CONFIG_PMF_ADDRESS6, CONFIG_REDIRECTING, CONFIG_REDUNDANT, COUNTERS_MAP,
    DOWNLINK_MAP, DOWNLINK6_MAP, DownlinkRule, ELIMINATE_MAP, ELIMINATION_WINDOW, ETH_FLOW_MAP, ETHERNET_DOWNLINK_MAP,
    ETHERNET_MAP, ETHERNET_NETWORKS, EthFlowKey, FLOW_MAP, FLOW_POLICER_MAP, FRAMED4_MAP, FRAMED6_MAP, FlowKey,
    FlowPolicerKey, FlowValue, GTPU_PORT, LEARNED_MAP, LEARNED_RECORD, Learned, MAC_MAP, MacEntry, MacKey, N3_PROGRAM,
    N6_ENDPOINT_MAP, N6_ENDPOINT6_MAP, N6_ETHERNET_PROGRAM, N6_PROGRAM, N6_TUNNEL_MAP, N6_TUNNELS, N6Endpoint,
    N6Endpoint6, N6Tunnel, NON_IP_MAP, PACKET_RATE_MAP, POLICER_MAP, PROXY_MAP, PacketRates, Policer, ProxyKey,
    REDIRECT_MAP, REDIRECTS, REDUNDANT_COPIES_MAP, REDUNDANT_MAP, Redundant, STEER_MAP, STEERING_MAP, STEERS, Steer,
    TUNNEL_MAP, UL_FLOW_MAP, UPLINK_MAP, USAGE_MAP, UplinkRule, Usage, be_key, redundancy_key,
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
    packet_rates: Mutex<HashMap<MapData, u32, [u8; PacketRates::SIZE]>>,
    flows: Mutex<HashMap<MapData, [u8; FlowKey::SIZE], [u8; FlowValue::SIZE]>>,
    /// Ethernet PDU sessions' downlink QoS flows (ADR 0010).
    eth_flows: Mutex<HashMap<MapData, [u8; EthFlowKey::SIZE], [u8; FlowValue::SIZE]>>,
    ul_flows: Mutex<HashMap<MapData, [u8; FlowKey::SIZE], [u8; FlowValue::SIZE]>>,
    /// Its config (kept so the program keeps it).
    config: Mutex<Array<MapData, u32>>,
    /// Redirect addresses, by index.
    redirects: Mutex<Array<MapData, u32>>,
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
    /// N6 tunnels' endpoints, whose packets lose their outer header.
    n6_endpoints: Mutex<HashMap<MapData, [u8; N6Endpoint::SIZE], u32>>,
    /// The same over IPv6.
    n6_endpoints6: Mutex<HashMap<MapData, [u8; N6Endpoint6::SIZE], u32>>,
    /// Non-IP sessions' IPv6 addresses, by session (ADR 0010).
    non_ip: Mutex<HashMap<MapData, u32, [u8; 16]>>,
    /// Framed routes, by longest prefix, to their sessions' downlink keys.
    framed4: Mutex<LpmTrie<MapData, u32, u32>>,
    framed6: Mutex<LpmTrie<MapData, [u8; 16], u64>>,
    /// N6 tunnels by index, for their next hops to be resolved.
    n6_tunnels: Arc<Mutex<StdHashMap<u32, corus_pfcp::ies::N6Tunnel>>>,
    /// Ethernet PDU sessions' downlink rules, by session (ADR 0010).
    ethernet_downlink: Arc<Mutex<HashMap<MapData, u32, [u8; DownlinkRule::SIZE]>>>,
    /// MAC addresses behind Ethernet PDU sessions' UEs.
    macs: Mutex<HashMap<MapData, [u8; MacKey::SIZE], [u8; MacEntry::SIZE]>>,
    /// Ethernet data networks' interfaces (ifindex), by index from 1.
    ethernet_ifindexes: Vec<u32>,
    /// Addresses proxied for on Ethernet data networks.
    proxies: Mutex<HashMap<MapData, [u8; ProxyKey::SIZE], [u8; 8]>>,
    /// Redundant QoS flows' second downlink tunnels, and the uplink flows
    /// whose duplicates are eliminated (ADR 0013).
    redundant: Mutex<HashMap<MapData, u64, [u8; Redundant::SIZE]>>,
    eliminate: Mutex<HashMap<MapData, u64, [u64; ELIMINATION_WINDOW]>>,
    /// ATSSS (ADR 0014): multi-access QoS flows' share over 3GPP access,
    /// and their non-3GPP access's tunnel.
    steering: Mutex<HashMap<MapData, u64, u32>>,
    access_rules: Arc<Mutex<HashMap<MapData, u64, [u8; DownlinkRule::SIZE]>>>,
    /// The PMF's addresses, for the N3 side.
    pmf: crate::n3::PmfAddresses,
}

impl std::fmt::Debug for Ebpf {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ebpf").field("n3", &self.n3).finish_non_exhaustive()
    }
}

impl Ebpf {
    /// Load the object and attach `upf_n3` to `n3` (whose address is
    /// `n3_address`), `upf_n6` to each N6 interface and each Forwarding
    /// Policy's (`policies`: its interface and next hop, by index), and
    /// `upf_n6_ethernet` to each Ethernet data network's (`ethernet`, by
    /// index from 1, ADR 0010).
    pub fn load(
        object: &Path,
        n3: &str,
        n3_address: Ipv4Addr,
        n3_address6: Option<std::net::Ipv6Addr>,
        n4_address: Option<Ipv4Addr>,
        (n6_interfaces, policies, ethernet): (&[String], &[(String, Ipv4Addr)], &[String]),
        skb_mode: bool,
    ) -> anyhow::Result<Self> {
        anyhow::ensure!(
            ethernet.len() < ETHERNET_NETWORKS as usize,
            "at most {} Ethernet data networks",
            ETHERNET_NETWORKS - 1
        );
        anyhow::ensure!(
            ethernet.iter().all(|e| e != n3 && !n6_interfaces.contains(e)),
            "an Ethernet data network's interface must be its own"
        );
        anyhow::ensure!(
            policies.len() <= STEERS as usize,
            "at most {STEERS} Forwarding Policies"
        );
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
        // upf_n6 on every N6 interface (a data network each) and N6-LAN
        // (a Forwarding Policy's; several may share one).
        let mut n6_all: Vec<&str> = n6_interfaces.iter().map(String::as_str).collect();
        for (i, _) in policies {
            if !n6_all.contains(&i.as_str()) {
                n6_all.push(i);
            }
        }
        let attachments = std::iter::once((N3_PROGRAM, n3))
            .chain(n6_all.into_iter().map(|i| (N6_PROGRAM, i)))
            .chain(ethernet.iter().map(|i| (N6_ETHERNET_PROGRAM, i.as_str())));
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
        let packet_rates = Mutex::new(HashMap::try_from(map(PACKET_RATE_MAP)?)?);
        let flows = Mutex::new(HashMap::try_from(map(FLOW_MAP)?)?);
        let eth_flows = Mutex::new(HashMap::try_from(map(ETH_FLOW_MAP)?)?);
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
        let steers: Array<MapData, [u8; Steer::SIZE]> = Array::try_from(map(STEER_MAP)?)?;
        if !policies.is_empty() {
            spawn_steering(steers, policies.to_vec())?;
        }
        let redirects = Mutex::new(Array::try_from(map(REDIRECT_MAP)?)?);
        let n6_endpoints = Mutex::new(HashMap::try_from(map(N6_ENDPOINT_MAP)?)?);
        let n6_endpoints6 = Mutex::new(HashMap::try_from(map(N6_ENDPOINT6_MAP)?)?);
        let non_ip = Mutex::new(HashMap::try_from(map(NON_IP_MAP)?)?);
        let framed4 = Mutex::new(LpmTrie::try_from(map(FRAMED4_MAP)?)?);
        let framed6 = Mutex::new(LpmTrie::try_from(map(FRAMED6_MAP)?)?);
        let n6_tunnels = Arc::new(Mutex::new(StdHashMap::new()));
        spawn_n6_tunnels(
            Array::try_from(map(N6_TUNNEL_MAP)?)?,
            n6_interfaces.to_vec(),
            n6_tunnels.clone(),
        );
        let ring = RingBuf::try_from(map(BUFFER_MAP)?)?;
        let (events_tx, events) = mpsc::unbounded_channel();
        let ethernet_ifindexes = ethernet
            .iter()
            .map(|i| {
                sysfs(i, "ifindex")
                    .ok()
                    .and_then(|x| x.trim().parse().ok())
                    .unwrap_or(0)
            })
            .collect::<Vec<u32>>();
        spawn_buffered(ring, events_tx.clone(), ethernet_ifindexes.clone());
        // Ethernet data networks (ADR 0010): their interfaces by index, from
        // 1; frames to UEs' MAC addresses are for them, so they listen to
        // every address.
        let mut ethernet_networks: Array<MapData, u32> = Array::try_from(map(ETHERNET_MAP)?)?;
        for (i, interface) in ethernet.iter().enumerate() {
            let ifindex: u32 = sysfs(interface, "ifindex")?
                .trim()
                .parse()
                .with_context(|| format!("the Ethernet data network interface {interface}"))?;
            ethernet_networks.set(i as u32 + 1, &ifindex, 0)?;
            if sysfs(interface, "flags")
                .ok()
                .and_then(|f| u32::from_str_radix(f.trim().trim_start_matches("0x"), 16).ok())
                .is_some_and(|f| f & 0x100 == 0)
            {
                tracing::warn!(
                    interface,
                    "an Ethernet data network's interface should be in promiscuous mode"
                );
            }
        }
        let ethernet_downlink = Arc::new(Mutex::new(HashMap::try_from(map(ETHERNET_DOWNLINK_MAP)?)?));
        let macs = Mutex::new(HashMap::try_from(map(MAC_MAP)?)?);
        let proxies = Mutex::new(HashMap::try_from(map(PROXY_MAP)?)?);
        spawn_learned(RingBuf::try_from(map(LEARNED_MAP)?)?, events_tx.clone());
        let redundant = Mutex::new(HashMap::try_from(map(REDUNDANT_MAP)?)?);
        let eliminate = Mutex::new(HashMap::try_from(map(ELIMINATE_MAP)?)?);
        let copies = RingBuf::try_from(map(REDUNDANT_COPIES_MAP)?)?;
        let steering = Mutex::new(HashMap::try_from(map(STEERING_MAP)?)?);
        let access_rules = Arc::new(Mutex::new(HashMap::try_from(map(ACCESS_RULES_MAP)?)?));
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
                ethernet_downlink: ethernet_downlink.clone(),
                access_rules: access_rules.clone(),
            },
            unresolved.clone(),
        );
        let relays = Arc::new(Mutex::new(StdHashMap::new()));
        let pmf = crate::n3::PmfAddresses::default();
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
                (gtpu.try_clone().context("cloning the GTP-U socket")?, relay6()?),
                N3::new(n3_address).with_pmf(pmf.clone()),
                relays.clone(),
                uplink.clone(),
                None,
                events_tx.clone(),
            );
        }
        if let (Some(socket), Some(a)) = (gtpu6.as_ref(), n3_address6) {
            spawn_n3(
                socket.try_clone()?,
                (gtpu.try_clone().context("cloning the GTP-U socket")?, relay6()?),
                N3::new(a).with_pmf(pmf.clone()),
                relays.clone(),
                uplink.clone(),
                None,
                events_tx.clone(),
            );
        }
        spawn_redundant_copies(
            copies,
            (gtpu.try_clone().context("cloning the GTP-U socket")?, relay6()?),
        );
        spawn_n3(
            gtpu.try_clone().context("cloning the GTP-U socket")?,
            (gtpu.try_clone().context("cloning the GTP-U socket")?, relay6()?),
            N3::new(n3_address).with_pmf(pmf.clone()),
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
            packet_rates,
            flows,
            eth_flows,
            ul_flows,
            config: Mutex::new(config),
            redirects,
            flow_policers,
            n3,
            unresolved,
            tunnels,
            downlink6,
            events: Mutex::new(Some(events)),
            gtpu,
            gtpu6,
            relays,
            n6_endpoints,
            n6_endpoints6,
            non_ip,
            framed4,
            framed6,
            n6_tunnels,
            ethernet_downlink,
            macs,
            ethernet_ifindexes,
            proxies,
            redundant,
            eliminate,
            steering,
            access_rules,
            pmf,
        })
    }
}

/// Send the downlink packets the program copied for redundant transmission
/// (ADR 0013) down their flow's second tunnel, numbered as the program
/// numbered the first copy. The thread waits on the ring buffer's
/// descriptor, so a copy leaves at once rather than at the next poll.
fn spawn_redundant_copies(mut ring: RingBuf<MapData>, (socket, socket6): (UdpSocket, Option<UdpSocket>)) {
    std::thread::spawn(move || {
        let timeout = rustix::time::Timespec { tv_sec: 1, tv_nsec: 0 };
        loop {
            while let Some(item) = ring.next() {
                let (Some(head), Some(len)) = (
                    item.get(..Redundant::SIZE),
                    item.get(Redundant::SIZE..Redundant::SIZE + 4),
                ) else {
                    continue;
                };
                let r = Redundant::from_bytes(head.try_into().expect("a record"));
                let len = u32::from_ne_bytes(len.try_into().expect("4")) as usize;
                let Some(packet) = item.get(Redundant::SIZE + 4..Redundant::SIZE + 4 + len) else {
                    continue;
                };
                let ppi = (r.ppi & corus_upf_common::PPI_PRESENT != 0).then_some(r.ppi & 0x07);
                let pdu = corus_gtpu::downlink_g_pdu_sequenced(
                    u32::from_be_bytes(r.teid.to_ne_bytes()),
                    (r.sequence >> 24) as u8,
                    r.rqi != 0,
                    ppi,
                    r.sequence & 0x00ff_ffff,
                    packet,
                );
                let gnb = r.far_end();
                let sent = match (gnb, socket6.as_ref()) {
                    (IpAddr::V6(_), Some(s)) => s.send_to(&pdu, (gnb, GTPU_PORT)),
                    (IpAddr::V6(_), None) => continue,
                    (IpAddr::V4(_), _) => socket.send_to(&pdu, (gnb, GTPU_PORT)),
                };
                if let Err(e) = sent {
                    tracing::debug!(error = %e, %gnb, "sending a redundant copy failed");
                }
            }
            let mut fds = [rustix::event::PollFd::new(&ring, rustix::event::PollFlags::IN)];
            if let Err(e) = rustix::event::poll(&mut fds, Some(&timeout)) {
                tracing::warn!(error = %e, "waiting for redundant copies failed");
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    });
}

/// Read the MAC addresses for userspace to learn from the program's ring
/// buffer, every 10 ms, as [`spawn_buffered`] does.
fn spawn_learned(mut ring: RingBuf<MapData>, tx: mpsc::UnboundedSender<Event>) {
    std::thread::spawn(move || {
        loop {
            while let Some(item) = ring.next() {
                let Some(record) = item.get(..LEARNED_RECORD) else {
                    continue;
                };
                let l = Learned::from_bytes(record.try_into().expect("a record"));
                let ip = match l.family {
                    4 => Some(IpAddr::from([l.ip[0], l.ip[1], l.ip[2], l.ip[3]])),
                    6 => Some(IpAddr::from(l.ip)),
                    _ => None,
                };
                let _ = tx.send(Event::Learned {
                    session: l.session,
                    key: l.key,
                    ip,
                });
            }
            if tx.is_closed() {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    });
}

/// Read buffered downlink packets from the program's ring buffer, every
/// 10 ms (registering its descriptor with the async runtime needs `unsafe`).
/// A flooded frame's record names its Ethernet data network by ifindex:
/// `ethernet` gives their indexes (from 1).
fn spawn_buffered(mut ring: RingBuf<MapData>, tx: mpsc::UnboundedSender<Event>, ethernet: Vec<u32>) {
    std::thread::spawn(move || {
        loop {
            while let Some(item) = ring.next() {
                if item.len() < 8 || item.len() > BUFFERED_RECORD {
                    continue;
                }
                let session = u32::from_ne_bytes([item[0], item[1], item[2], item[3]]);
                let len = u32::from_ne_bytes([item[4], item[5], item[6], item[7]]);
                let uplink = len & BUFFERED_UPLINK != 0;
                let flood = len & BUFFERED_FLOOD != 0;
                let len = (len & !BUFFERED_FLAGS) as usize;
                if let Some(packet) = item.get(8..8 + len) {
                    let packet = packet.to_vec();
                    let _ = tx.send(if flood {
                        let Some(i) = ethernet.iter().position(|i| *i == session) else {
                            continue;
                        };
                        Event::Flood {
                            network: i as u32 + 1,
                            frame: packet,
                        }
                    } else if uplink {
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
        rule.ifindex = self.n3.ifindex;
        rule.smac = self.n3.mac;
        let far = rule.far_end();
        if !far.is_unspecified() {
            let hop = next_hop(far, &self.n3.interface);
            match neighbour(hop, &self.n3).or_else(|| resolve_now(far, hop, &self.n3)) {
                Some(mac) => rule.dmac = mac,
                None => {
                    tracing::info!(%far, %hop, "next hop on N3 not resolved yet");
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

    fn set_ethernet_downlink(&self, session: u32, rule: Option<DownlinkRule>) -> anyhow::Result<()> {
        match rule {
            Some(rule) => {
                let rule = self.with_next_hop(RuleKey::Ethernet(session), rule);
                lock(&self.ethernet_downlink).insert(&session, &rule.to_bytes(), 0)?;
            }
            None => {
                lock(&self.unresolved).remove(&RuleKey::Ethernet(session));
                let _ = lock(&self.ethernet_downlink).remove(&session);
            }
        }
        Ok(())
    }

    fn set_proxy(&self, key: ProxyKey, mac: Option<[u8; 6]>) -> anyhow::Result<()> {
        match mac {
            Some(m) => {
                let mut value = [0u8; 8];
                value[..6].copy_from_slice(&m);
                lock(&self.proxies).insert(&key.to_bytes(), &value, 0)?;
            }
            None => {
                let _ = lock(&self.proxies).remove(&key.to_bytes());
            }
        }
        Ok(())
    }

    fn set_mac(&self, key: MacKey, session: Option<u32>) -> anyhow::Result<()> {
        match session {
            Some(s) => {
                let entry = MacEntry {
                    session: s,
                    ..Default::default()
                };
                lock(&self.macs).insert(&key.to_bytes(), &entry.to_bytes(), 0)?
            }
            None => {
                let _ = lock(&self.macs).remove(&key.to_bytes());
            }
        }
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

    fn set_packet_rates(&self, session: u32, rates: Option<PacketRates>) -> anyhow::Result<()> {
        match rates {
            Some(r) => lock(&self.packet_rates).insert(&session, &r.to_bytes(), 0)?,
            None => {
                let _ = lock(&self.packet_rates).remove(&session);
            }
        }
        Ok(())
    }

    fn packet_rates(&self, session: u32) -> Option<PacketRates> {
        let b = lock(&self.packet_rates).get(&session, 0).ok()?;
        Some(PacketRates::from_bytes(&b))
    }

    fn mac_seen(&self, key: MacKey) -> Option<u64> {
        let entry = lock(&self.macs).get(&key.to_bytes(), 0).ok()?;
        Some(MacEntry::from_bytes(&entry).seen)
    }

    fn ethernet_interface(&self, network: u32) -> Option<u32> {
        let i = usize::try_from(network).ok()?.checked_sub(1)?;
        self.ethernet_ifindexes.get(i).copied().filter(|x| *x != 0)
    }

    fn clock_ns(&self) -> u64 {
        // bpf_ktime_get_ns's clock.
        let t = rustix::time::clock_gettime(rustix::time::ClockId::Monotonic);
        t.tv_sec as u64 * 1_000_000_000 + t.tv_nsec as u64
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

    fn set_eth_flow(&self, key: EthFlowKey, flow: Option<FlowValue>) -> anyhow::Result<()> {
        match flow {
            Some(f) => lock(&self.eth_flows).insert(&key.to_bytes(), &f.to_bytes(), 0)?,
            None => {
                let _ = lock(&self.eth_flows).remove(&key.to_bytes());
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
        let ppi = (rule.ppi & corus_upf_common::PPI_PRESENT != 0).then_some(rule.ppi & 0x07);
        let pdu = corus_gtpu::downlink_g_pdu_marked(teid, rule.qfi, rule.rqi != 0, ppi, packet);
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

    fn set_n6_tunnel(&self, index: u32, tunnel: corus_pfcp::ies::N6Tunnel) -> anyhow::Result<()> {
        anyhow::ensure!(index < N6_TUNNELS, "at most {N6_TUNNELS} N6 tunnels");
        match tunnel.address {
            IpAddr::V4(a) => {
                let endpoint = N6Endpoint {
                    address: be_key(a.octets()),
                    port: tunnel.port.unwrap_or(0),
                    _pad: 0,
                };
                lock(&self.n6_endpoints).insert(&endpoint.to_bytes(), &1, 0)?;
            }
            IpAddr::V6(a) => {
                let endpoint = N6Endpoint6 {
                    address: a.octets(),
                    port: tunnel.port.unwrap_or(0),
                    _pad: 0,
                };
                lock(&self.n6_endpoints6).insert(&endpoint.to_bytes(), &1, 0)?;
                lock(&self.config).set(CONFIG_N6_TUNNELS6, &1, 0)?;
            }
        }
        lock(&self.n6_tunnels).insert(index, tunnel);
        Ok(())
    }

    fn set_non_ip(&self, session: u32, address: Option<Ipv6Addr>) -> anyhow::Result<()> {
        let mut all = lock(&self.non_ip);
        match address {
            Some(a) => all.insert(&session, &a.octets(), 0)?,
            None => {
                let _ = all.remove(&session);
            }
        }
        Ok(())
    }

    fn set_framed_route(&self, route: corus_pfcp::ies::FramedRoute, ue: Option<u64>) -> anyhow::Result<()> {
        let len = u32::from(route.len);
        match route.network {
            std::net::IpAddr::V4(a) => {
                let key = LpmKey::new(len, be_key(a.octets()));
                let mut all = lock(&self.framed4);
                match ue {
                    Some(k) => all.insert(&key, &u32::try_from(k)?, 0)?,
                    None => {
                        let _ = all.remove(&key);
                    }
                }
            }
            std::net::IpAddr::V6(a) => {
                let key = LpmKey::new(len, a.octets());
                let mut all = lock(&self.framed6);
                match ue {
                    Some(k) => all.insert(&key, &k, 0)?,
                    None => {
                        let _ = all.remove(&key);
                    }
                }
            }
        }
        if ue.is_some() {
            lock(&self.config).set(CONFIG_FRAMED_ROUTES, &1, 0)?;
        }
        Ok(())
    }

    fn set_redundant(&self, session: u32, qfi: u8, tunnel: Option<Redundant>) -> anyhow::Result<()> {
        let key = redundancy_key(session, qfi);
        let mut map = lock(&self.redundant);
        match tunnel {
            Some(mut t) => {
                // The flow's numbering goes on where it was.
                if let Ok(old) = map.get(&key, 0) {
                    t.sequence = Redundant::from_bytes(&old).sequence;
                }
                map.insert(&key, &t.to_bytes(), 0)?;
                lock(&self.config).set(CONFIG_REDUNDANT, &1, 0)?;
            }
            None => {
                let _ = map.remove(&key);
            }
        }
        Ok(())
    }

    fn set_steering(&self, session: u32, qfi: u8, steering: Option<(u32, DownlinkRule)>) -> anyhow::Result<()> {
        let key = redundancy_key(session, qfi);
        lock(&self.unresolved).remove(&RuleKey::Access(key));
        match steering {
            Some((share, rule)) => {
                if rule.action == ACTION_FORWARD {
                    let rule = self.with_next_hop(RuleKey::Access(key), rule);
                    lock(&self.access_rules).insert(&key, &rule.to_bytes(), 0)?;
                } else {
                    let _ = lock(&self.access_rules).remove(&key);
                }
                lock(&self.steering).insert(&key, &share, 0)?;
                lock(&self.config).set(CONFIG_MULTI_ACCESS, &1, 0)?;
            }
            None => {
                let _ = lock(&self.steering).remove(&key);
                let _ = lock(&self.access_rules).remove(&key);
            }
        }
        Ok(())
    }

    fn set_pmf(&self, ipv4: Option<Ipv4Addr>, ipv6: Option<std::net::Ipv6Addr>) -> anyhow::Result<()> {
        *lock(&self.pmf) = (ipv4, ipv6);
        let mut config = lock(&self.config);
        config.set(CONFIG_PMF_ADDRESS, &ipv4.map_or(0, |a| be_key(a.octets())), 0)?;
        let words = ipv6.map_or([0; 16], |a| a.octets());
        for (i, word) in words.chunks(4).enumerate() {
            config.set(
                CONFIG_PMF_ADDRESS6 + i as u32,
                &u32::from_ne_bytes(word.try_into().expect("4")),
                0,
            )?;
        }
        Ok(())
    }

    fn set_eliminate(&self, session: u32, qfi: u8, on: bool) -> anyhow::Result<()> {
        let key = redundancy_key(session, qfi);
        let mut map = lock(&self.eliminate);
        if on {
            if map.get(&key, 0).is_err() {
                map.insert(&key, &[0u64; ELIMINATION_WINDOW], 0)?;
            }
            lock(&self.config).set(CONFIG_REDUNDANT, &1, 0)?;
        } else {
            let _ = map.remove(&key);
        }
        Ok(())
    }

    fn set_redirect(&self, index: u32, address: Ipv4Addr) -> anyhow::Result<()> {
        anyhow::ensure!(index < REDIRECTS, "at most {REDIRECTS} redirect addresses");
        lock(&self.redirects).set(index, &be_key(address.octets()), 0)?;
        lock(&self.config).set(CONFIG_REDIRECTING, &1, 0)?;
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
/// `socket` receives and answers; `relay_sockets` (the N3 addresses',
/// IPv4 and IPv6) send down tunnels.
fn spawn_n3(
    socket: UdpSocket,
    (relay_socket, relay_socket6): (UdpSocket, Option<UdpSocket>),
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
            let mut received = n3.receive(&buf[..n], from, |teid| lock(&relays).get(&teid).copied(), rule);
            if let Received::Monitored(event, then) = received {
                let _ = events.send(event);
                received = *then;
            }
            match received {
                Received::Monitored(..) => {}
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

/// Keep each Forwarding Policy's next hop in the program's `STEERS`: its
/// interface and MAC addresses, resolved from the neighbour table (ARP
/// prompted while unknown), checked every 200 ms until found and every 10
/// seconds after, in case it changes.
fn spawn_steering(
    mut steers: Array<MapData, [u8; Steer::SIZE]>,
    policies: Vec<(String, Ipv4Addr)>,
) -> anyhow::Result<()> {
    let mut links = Vec::new();
    for (interface, next_hop) in &policies {
        let ifindex: u32 = sysfs(interface, "ifindex")?
            .trim()
            .parse()
            .with_context(|| format!("the N6-LAN interface {interface}"))?;
        let mac = parse_mac(sysfs(interface, "address")?.trim()).context("N6-LAN interface MAC address")?;
        links.push((interface.clone(), ifindex, mac, *next_hop));
    }
    std::thread::spawn(move || {
        let mut known: Vec<Option<[u8; 6]>> = vec![None; links.len()];
        loop {
            for (i, (interface, ifindex, smac, next_hop)) in links.iter().enumerate() {
                let found = neighbour4(*next_hop, interface);
                if found.is_none() {
                    prompt(IpAddr::V4(*next_hop));
                }
                if found == known[i] {
                    continue;
                }
                let steer = Steer {
                    ifindex: if found.is_some() { *ifindex } else { 0 },
                    smac: *smac,
                    dmac: found.unwrap_or_default(),
                };
                if steers.set(i as u32, &steer.to_bytes(), 0).is_ok() {
                    known[i] = found;
                    tracing::info!(%interface, %next_hop, resolved = found.is_some(), "N6-LAN next hop");
                }
            }
            let all = known.iter().all(Option::is_some);
            std::thread::sleep(Duration::from_millis(if all { 10_000 } else { 200 }));
        }
    });
    Ok(())
}

/// Keep each N6 tunnel's next hop in the program's `N6_TUNNELS`: the N6
/// interface with the most specific route to its endpoint, the gateway
/// there or the endpoint itself, its MAC address from the neighbour table
/// (ARP prompted while unknown), and the UPF's address toward it. Checked
/// every 200 ms while one is unresolved, and every 10 seconds after.
fn spawn_n6_tunnels(
    mut map: Array<MapData, [u8; N6Tunnel::SIZE]>,
    interfaces: Vec<String>,
    tunnels: Arc<Mutex<StdHashMap<u32, corus_pfcp::ies::N6Tunnel>>>,
) {
    std::thread::spawn(move || {
        let mut known: StdHashMap<u32, N6Tunnel> = StdHashMap::new();
        let mut tick = 0u64;
        loop {
            std::thread::sleep(Duration::from_millis(200));
            tick += 1;
            let all: Vec<(u32, corus_pfcp::ies::N6Tunnel)> = lock(&tunnels).iter().map(|(i, t)| (*i, *t)).collect();
            let pending = all.iter().any(|(i, _)| known.get(i).is_none_or(|k| k.ifindex == 0));
            if !pending && !tick.is_multiple_of(50) {
                continue;
            }
            let table = std::fs::read_to_string("/proc/net/route").unwrap_or_default();
            let table6 = std::fs::read_to_string("/proc/net/ipv6_route").unwrap_or_default();
            for (index, tunnel) in all {
                let resolved = match tunnel.address {
                    IpAddr::V4(_) => resolve_n6_tunnel(&table, &interfaces, tunnel),
                    IpAddr::V6(_) => resolve_n6_tunnel6(&table6, &interfaces, tunnel),
                };
                let entry = resolved.unwrap_or_else(|| unresolved_n6_tunnel(tunnel));
                if known.get(&index) == Some(&entry) {
                    continue;
                }
                if map.set(index, &entry.to_bytes(), 0).is_ok() {
                    known.insert(index, entry);
                    tracing::info!(endpoint = %tunnel.address, port = ?tunnel.port, resolved = resolved.is_some(), "N6 tunnel next hop");
                }
            }
        }
    });
}

/// An N6 tunnel's entry while its next hop is unknown: its endpoint, no
/// interface.
fn unresolved_n6_tunnel(tunnel: corus_pfcp::ies::N6Tunnel) -> N6Tunnel {
    let mut entry = N6Tunnel {
        port: tunnel.port.unwrap_or(0),
        ..Default::default()
    };
    match tunnel.address {
        IpAddr::V4(a) => entry.destination = be_key(a.octets()),
        IpAddr::V6(a) => {
            entry.ipv6 = 1;
            entry.destination6 = a.octets();
        }
    }
    entry
}

/// An IPv6 N6 tunnel's entry, once its next hop's MAC address is known:
/// as [`resolve_n6_tunnel`], from `/proc/net/ipv6_route` and the
/// neighbour table.
fn resolve_n6_tunnel6(table: &str, interfaces: &[String], tunnel: corus_pfcp::ies::N6Tunnel) -> Option<N6Tunnel> {
    let IpAddr::V6(endpoint) = tunnel.address else {
        return None;
    };
    let (interface, gateway) = route_among6(table, endpoint, interfaces)?;
    let hop = gateway.unwrap_or(endpoint);
    let ifindex: u32 = sysfs(&interface, "ifindex").ok()?.trim().parse().ok()?;
    let Some(dmac) = neighbours6(ifindex)
        .into_iter()
        .find_map(|(a, mac)| (a == hop).then_some(mac))
    else {
        prompt(IpAddr::V6(hop));
        return None;
    };
    // The source address the kernel would use toward the endpoint.
    let socket = UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0)).ok()?;
    socket.connect((endpoint, tunnel.port.unwrap_or(GTPU_PORT))).ok()?;
    let IpAddr::V6(source) = socket.local_addr().ok()?.ip() else {
        return None;
    };
    Some(N6Tunnel {
        ifindex,
        smac: parse_mac(sysfs(&interface, "address").ok()?.trim())?,
        dmac,
        port: tunnel.port.unwrap_or(0),
        ipv6: 1,
        source6: source.octets(),
        destination6: endpoint.octets(),
        ..Default::default()
    })
}

/// From a `/proc/net/ipv6_route` table: of `interfaces`, the one with the
/// longest prefix route to `ip`, and the route's gateway (`None` on the
/// link).
fn route_among6(table: &str, ip: Ipv6Addr, interfaces: &[String]) -> Option<(String, Option<Ipv6Addr>)> {
    let target = u128::from(ip);
    table
        .lines()
        .filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() < 10 || !interfaces.iter().any(|i| i == f[9]) {
                return None;
            }
            let dest = u128::from_str_radix(f[0], 16).ok()?;
            let len = u32::from_str_radix(f[1], 16).ok().filter(|l| *l <= 128)?;
            let gateway = Ipv6Addr::from(u128::from_str_radix(f[4], 16).ok()?);
            let mask = u128::MAX.checked_shl(128 - len).unwrap_or(0);
            (target & mask == dest & mask).then_some((len, f[9], gateway))
        })
        .max_by_key(|(len, _, _)| *len)
        .map(|(_, interface, gateway)| (interface.to_string(), Some(gateway).filter(|g| !g.is_unspecified())))
}

/// An N6 tunnel's entry, once its next hop's MAC address is known.
fn resolve_n6_tunnel(table: &str, interfaces: &[String], tunnel: corus_pfcp::ies::N6Tunnel) -> Option<N6Tunnel> {
    let IpAddr::V4(endpoint) = tunnel.address else {
        return None;
    };
    let (interface, gateway) = route_among(table, endpoint, interfaces)?;
    let hop = gateway.unwrap_or(endpoint);
    let Some(dmac) = neighbour4(hop, &interface) else {
        prompt(IpAddr::V4(hop));
        return None;
    };
    // The source address the kernel would use toward the endpoint.
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    socket.connect((endpoint, tunnel.port.unwrap_or(GTPU_PORT))).ok()?;
    let IpAddr::V4(source) = socket.local_addr().ok()?.ip() else {
        return None;
    };
    Some(N6Tunnel {
        ifindex: sysfs(&interface, "ifindex").ok()?.trim().parse().ok()?,
        smac: parse_mac(sysfs(&interface, "address").ok()?.trim())?,
        dmac,
        source: be_key(source.octets()),
        destination: be_key(endpoint.octets()),
        port: tunnel.port.unwrap_or(0),
        ..Default::default()
    })
}

/// From a `/proc/net/route` table: of `interfaces`, the one with the
/// longest prefix route to `ip`, and the route's gateway (`None` on the
/// link).
fn route_among(table: &str, ip: Ipv4Addr, interfaces: &[String]) -> Option<(String, Option<Ipv4Addr>)> {
    let hex = |s: &str| u32::from_str_radix(s, 16).ok().map(|v| Ipv4Addr::from(v.to_le_bytes()));
    let target = u32::from(ip);
    table
        .lines()
        .skip(1)
        .filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() < 8 || !interfaces.iter().any(|i| i == f[0]) {
                return None;
            }
            let (dest, gateway, mask) = (hex(f[1])?, hex(f[2])?, hex(f[7])?);
            (target & u32::from(mask) == u32::from(dest)).then_some((u32::from(mask).count_ones(), f[0], gateway))
        })
        .max_by_key(|(len, _, _)| *len)
        .map(|(_, interface, gateway)| (interface.to_string(), Some(gateway).filter(|g| !g.is_unspecified())))
}

/// Retry unresolved next hops every 200 ms.
fn spawn_resolver(n3: Arc<N3Link>, maps: Maps, unresolved: Arc<Mutex<StdHashMap<RuleKey, DownlinkRule>>>) {
    std::thread::spawn(move || {
        loop {
            std::thread::sleep(Duration::from_millis(200));
            let pending: Vec<(RuleKey, DownlinkRule)> = lock(&unresolved).iter().map(|(k, v)| (*k, *v)).collect();
            for (key, mut rule) in pending {
                let far = rule.far_end();
                match neighbour(next_hop(far, &n3.interface), &n3) {
                    Some(mac) => {
                        rule.dmac = mac;
                        let placed = match key {
                            RuleKey::Downlink(k) => lock(&maps.downlink).insert(&k, &rule.to_bytes(), 0),
                            RuleKey::Downlink6(k) => lock(&maps.downlink6).insert(&k, &rule.to_bytes(), 0),
                            RuleKey::Tunnel(k) => lock(&maps.tunnels).insert(&k, &rule.to_bytes(), 0),
                            RuleKey::Ethernet(k) => lock(&maps.ethernet_downlink).insert(&k, &rule.to_bytes(), 0),
                            RuleKey::Access(k) => lock(&maps.access_rules).insert(&k, &rule.to_bytes(), 0),
                        };
                        if placed.is_ok() {
                            lock(&unresolved).remove(&key);
                            tracing::info!(%far, "next hop on N3 resolved");
                        }
                    }
                    None => prompt(far),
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
    /// An Ethernet PDU session's downlink rule, by session.
    Ethernet(u32),
    /// A multi-access QoS flow's non-3GPP access tunnel (ADR 0014), by
    /// `redundancy_key`.
    Access(u64),
}

/// The maps of rules with next hops.
struct Maps {
    downlink: Arc<Mutex<HashMap<MapData, u32, [u8; DownlinkRule::SIZE]>>>,
    downlink6: Arc<Mutex<HashMap<MapData, u64, [u8; DownlinkRule::SIZE]>>>,
    tunnels: Arc<Mutex<HashMap<MapData, u32, [u8; DownlinkRule::SIZE]>>>,
    ethernet_downlink: Arc<Mutex<HashMap<MapData, u32, [u8; DownlinkRule::SIZE]>>>,
    access_rules: Arc<Mutex<HashMap<MapData, u64, [u8; DownlinkRule::SIZE]>>>,
}

/// Prompt ARP or Neighbour Discovery for the next hop `hop` to `gnb` and
/// wait briefly for the answer, so the first downlink packets are not
/// dropped.
fn resolve_now(gnb: IpAddr, hop: IpAddr, n3: &N3Link) -> Option<[u8; 6]> {
    prompt(gnb);
    for _ in 0..20 {
        std::thread::sleep(Duration::from_millis(10));
        if let Some(mac) = neighbour(hop, n3) {
            return Some(mac);
        }
    }
    None
}

/// The next hop to `ip` on `interface`: the gateway of the most specific
/// route there that has one (from `/proc/net/route` or
/// `/proc/net/ipv6_route`), else `ip` itself.
fn next_hop(ip: IpAddr, interface: &str) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => std::fs::read_to_string("/proc/net/route")
            .ok()
            .and_then(|table| best_route(&table, v4, interface))
            .map_or(ip, IpAddr::V4),
        IpAddr::V6(v6) => std::fs::read_to_string("/proc/net/ipv6_route")
            .ok()
            .and_then(|table| best_route6(&table, v6, interface))
            .map_or(ip, IpAddr::V6),
    }
}

/// From a `/proc/net/ipv6_route` table: the gateway of the longest prefix
/// route to `ip` on `interface`; `None` if it is on the link or has no
/// route.
fn best_route6(table: &str, ip: Ipv6Addr, interface: &str) -> Option<Ipv6Addr> {
    // Destination, its prefix length, source, its prefix length, next hop,
    // metric, reference count, use, flags, device; addresses as 32 hex
    // digits in network order.
    let target = u128::from(ip);
    table
        .lines()
        .filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() < 10 || f[9] != interface {
                return None;
            }
            let dest = u128::from_str_radix(f[0], 16).ok()?;
            let len = u32::from_str_radix(f[1], 16).ok().filter(|l| *l <= 128)?;
            let gateway = u128::from_str_radix(f[4], 16).ok()?;
            let mask = u128::MAX.checked_shl(128 - len).unwrap_or(0);
            (target & mask == dest & mask).then_some((len, Ipv6Addr::from(gateway)))
        })
        .max_by_key(|(len, _)| *len)
        .map(|(_, gateway)| gateway)
        .filter(|g| !g.is_unspecified())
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

/// The MAC address of `ip` on N3 in the kernel's neighbour table.
fn neighbour(ip: IpAddr, n3: &N3Link) -> Option<[u8; 6]> {
    match ip {
        IpAddr::V4(v4) => neighbour4(v4, &n3.interface),
        IpAddr::V6(v6) => neighbours6(n3.ifindex)
            .into_iter()
            .find_map(|(a, mac)| (a == v6).then_some(mac)),
    }
}

/// The MAC address of `ip` on `interface` in `/proc/net/arp`.
fn neighbour4(ip: Ipv4Addr, interface: &str) -> Option<[u8; 6]> {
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

/// The usable IPv6 neighbours on the interface `ifindex` (an RTM_GETNEIGH
/// dump over netlink): addresses and MAC addresses.
fn neighbours6(ifindex: u32) -> Vec<(Ipv6Addr, [u8; 6])> {
    use netlink_sys::{Socket, SocketAddr, protocols::NETLINK_ROUTE};
    let mut found = Vec::new();
    let Ok(mut socket) = Socket::new(NETLINK_ROUTE) else {
        return found;
    };
    if socket.bind_auto().is_err() {
        return found;
    }
    // nlmsghdr (length, RTM_GETNEIGH, NLM_F_REQUEST | NLM_F_DUMP, sequence,
    // port), then ndmsg (AF_INET6, padding, the interface, state, flags,
    // type).
    let mut request = Vec::with_capacity(28);
    request.extend_from_slice(&28u32.to_ne_bytes());
    request.extend_from_slice(&RTM_GETNEIGH.to_ne_bytes());
    request.extend_from_slice(&0x0301u16.to_ne_bytes());
    request.extend_from_slice(&1u32.to_ne_bytes());
    request.extend_from_slice(&0u32.to_ne_bytes());
    request.extend_from_slice(&[AF_INET6, 0, 0, 0]);
    request.extend_from_slice(&ifindex.to_ne_bytes());
    request.extend_from_slice(&[0; 4]);
    if socket.send_to(&request, &SocketAddr::new(0, 0), 0).is_err() {
        return found;
    }
    // The kernel ends a dump with NLMSG_DONE.
    for _ in 0..1024 {
        let Ok((reply, _)) = socket.recv_from_full() else {
            break;
        };
        if parse_neighbours6(&reply, ifindex, &mut found) {
            break;
        }
    }
    found
}

const RTM_GETNEIGH: u16 = 30;
const RTM_NEWNEIGH: u16 = 28;
const AF_INET6: u8 = 10;

/// Add the usable IPv6 neighbours on `ifindex` in the netlink messages of
/// `reply` to `found`: whether the dump is over (done, or an error).
fn parse_neighbours6(reply: &[u8], ifindex: u32, found: &mut Vec<(Ipv6Addr, [u8; 6])>) -> bool {
    const NLMSG_ERROR: u16 = 2;
    const NLMSG_DONE: u16 = 3;
    const NDA_DST: u16 = 1;
    const NDA_LLADDR: u16 = 2;
    // NUD_REACHABLE, STALE, DELAY, PROBE and PERMANENT: an address to send to.
    const USABLE: u16 = 0x02 | 0x04 | 0x08 | 0x10 | 0x80;
    let u16_at = |b: &[u8], i: usize| b.get(i..i + 2).map(|o| u16::from_ne_bytes([o[0], o[1]]));
    let u32_at = |b: &[u8], i: usize| b.get(i..i + 4).map(|o| u32::from_ne_bytes([o[0], o[1], o[2], o[3]]));
    let mut at = 0;
    while let (Some(len), Some(ty)) = (u32_at(reply, at), u16_at(reply, at + 4)) {
        let len = len as usize;
        if len < 16 || at + len > reply.len() {
            return true;
        }
        match ty {
            NLMSG_DONE | NLMSG_ERROR => return true,
            RTM_NEWNEIGH => {
                let m = &reply[at + 16..at + len];
                let usable = u16_at(m, 8).is_some_and(|state| state & USABLE != 0);
                if m.len() >= 12 && m[0] == AF_INET6 && u32_at(m, 4) == Some(ifindex) && usable {
                    let (mut dst, mut mac) = (None, None);
                    let mut a = 12;
                    while let (Some(alen), Some(aty)) = (u16_at(m, a), u16_at(m, a + 2)) {
                        let alen = alen as usize;
                        if alen < 4 || a + alen > m.len() {
                            break;
                        }
                        let value = &m[a + 4..a + alen];
                        match aty {
                            NDA_DST => dst = <[u8; 16]>::try_from(value).ok().map(Ipv6Addr::from),
                            NDA_LLADDR => mac = <[u8; 6]>::try_from(value).ok(),
                            _ => {}
                        }
                        a += (alen + 3) & !3;
                    }
                    if let (Some(dst), Some(mac)) = (dst, mac) {
                        found.push((dst, mac));
                    }
                }
            }
            _ => {}
        }
        at += (len + 3) & !3;
    }
    false
}

/// Make the kernel resolve `ip` (ARP or Neighbour Discovery): a GTP-U Echo
/// Request (TS 29.281 §7.2.1) to it.
fn prompt(ip: IpAddr) {
    let any: std::net::SocketAddr = match ip {
        IpAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
        IpAddr::V6(_) => (Ipv6Addr::UNSPECIFIED, 0).into(),
    };
    if let Ok(socket) = UdpSocket::bind(any) {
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
        // Among interfaces: the most specific route's, with its gateway.
        let both = ["eth0".to_string(), "n3".to_string()];
        assert_eq!(
            route_among(table, routed, &both),
            Some(("n3".into(), Some(Ipv4Addr::new(10, 200, 200, 1))))
        );
        assert_eq!(route_among(table, on_link, &both), Some(("n3".into(), None)));
        assert_eq!(
            route_among(table, on_link, &both[..1]),
            Some(("eth0".into(), Some(Ipv4Addr::new(10, 0, 0, 1))))
        );
        assert_eq!(route_among(table, on_link, &[]), None);
    }

    #[test]
    fn routes6() {
        // ::/0 via fe80::1 on eth0; 2001:db8:200::/64 on n3; 2001:db8:202::/48
        // via 2001:db8:200::fe on n3.
        let table = "\
00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000400 00000001 00000000 00000003     eth0
20010db8020000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001       n3
20010db8020200000000000000000000 30 00000000000000000000000000000000 00 20010db80200000000000000000000fe 00000400 00000001 00000000 00000003       n3
";
        let on_link: Ipv6Addr = "2001:db8:200::2".parse().unwrap();
        assert_eq!(best_route6(table, on_link, "n3"), None, "on the link");
        let routed: Ipv6Addr = "2001:db8:202:5::7".parse().unwrap();
        assert_eq!(
            best_route6(table, routed, "n3"),
            Some("2001:db8:200::fe".parse().unwrap())
        );
        assert_eq!(
            best_route6(table, routed, "eth0"),
            Some("fe80::1".parse().unwrap()),
            "the default"
        );
    }

    /// A netlink message: its header (`ty`) and payload, padded.
    fn netlink(ty: u16, payload: &[u8]) -> Vec<u8> {
        let mut m = Vec::new();
        m.extend_from_slice(&((16 + payload.len()) as u32).to_ne_bytes());
        m.extend_from_slice(&ty.to_ne_bytes());
        m.extend_from_slice(&[0; 10]);
        m.extend_from_slice(payload);
        while m.len() % 4 != 0 {
            m.push(0);
        }
        m
    }

    /// An ndmsg for an IPv6 neighbour, with its address and MAC address.
    fn neighbour_message(ifindex: u32, state: u16, ip: Ipv6Addr, mac: [u8; 6]) -> Vec<u8> {
        let mut m = vec![AF_INET6, 0, 0, 0];
        m.extend_from_slice(&ifindex.to_ne_bytes());
        m.extend_from_slice(&state.to_ne_bytes());
        m.extend_from_slice(&[0, 1]);
        m.extend_from_slice(&20u16.to_ne_bytes());
        m.extend_from_slice(&1u16.to_ne_bytes());
        m.extend_from_slice(&ip.octets());
        m.extend_from_slice(&10u16.to_ne_bytes());
        m.extend_from_slice(&2u16.to_ne_bytes());
        m.extend_from_slice(&mac);
        m.extend_from_slice(&[0, 0]);
        netlink(RTM_NEWNEIGH, &m)
    }

    #[test]
    fn ipv6_neighbours() {
        let gnb: Ipv6Addr = "2001:db8:200::2".parse().unwrap();
        let mac = [2, 0, 0, 0, 0, 2];
        let mut reply = neighbour_message(7, 0x02, gnb, mac);
        reply.extend(neighbour_message(8, 0x02, "2001:db8:300::2".parse().unwrap(), mac));
        reply.extend(neighbour_message(7, 0x01, "2001:db8:200::3".parse().unwrap(), mac));
        let mut found = Vec::new();
        assert!(!parse_neighbours6(&reply, 7, &mut found), "more to come");
        assert_eq!(found, vec![(gnb, mac)], "reachable on the interface only");
        assert!(parse_neighbours6(&netlink(3, &[0; 4]), 7, &mut found), "done");
    }
}
