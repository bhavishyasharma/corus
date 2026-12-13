//! UPF configuration, read from a TOML file.

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;

use serde::Deserialize;

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Config {
    pub n4: N4Config,
    pub n3: N3Config,
    /// The default data network.
    pub n6: N6Config,
    /// Other data networks, by the Network Instances they serve
    /// ([`crate::networks`]).
    pub n6_networks: Vec<N6Network>,
    /// Forwarding Policies for traffic steering to N6-LANs (TS 29.244
    /// §5.4.8, ADR 0009).
    pub forwarding_policies: Vec<ForwardingPolicy>,
    /// Ethernet data networks, for Ethernet PDU sessions (ADR 0010).
    pub ethernet_networks: Vec<EthernetNetwork>,
    /// Address pools the UPF allocates UEs' addresses from when the SMF
    /// asks it to (CHV4, TS 29.244 §5.21).
    pub ue_pools: Vec<UePool>,
    /// The PMF of MA PDU sessions (ATSSS, ADR 0014).
    pub pmf: PmfConfig,
    pub datapath: DatapathConfig,
}

/// The Performance Measurement Function of MA PDU sessions (ATSSS,
/// TS 24.193 §5.4, ADR 0014).
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct PmfConfig {
    /// The PMF's addresses, which UEs send PMF messages to over each
    /// access. The UPF takes them from the sessions' uplink, so they need
    /// not be routable. With neither, the UPF offers no PMF.
    pub address: Option<Ipv4Addr>,
    pub address6: Option<std::net::Ipv6Addr>,
    /// The UDP ports given to sessions, first and last: two per session
    /// (one per access), and two more per QoS flow measured on its own.
    pub ports: (u16, u16),
}

impl Default for PmfConfig {
    fn default() -> Self {
        PmfConfig {
            address: None,
            address6: None,
            ports: (20000, 29999),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct N4Config {
    /// The PFCP address.
    pub bind: SocketAddr,
    /// The address SMFs reach N4 at: the UPF's Node ID and the address of
    /// its F-SEIDs. Needed when `bind` is the unspecified address; else
    /// `bind`'s.
    pub address: Option<Ipv4Addr>,
    /// Milliseconds between Heartbeat Requests to each associated SMF
    /// (TS 29.244 §6.2.2).
    pub heartbeat_interval_ms: u64,
    /// T1: milliseconds to wait for the response to a request the UPF
    /// sends before sending it again (TS 29.244 §6.4).
    pub t1_ms: u64,
    /// N1: how many times a request is sent again. A Heartbeat that gets
    /// no answer after them means the SMF cannot be reached: its
    /// association and sessions are released.
    pub n1: u32,
    /// Milliseconds between Echo Requests to each remote GTP-U peer the
    /// sessions send to (TS 29.281 §7.2.1; ADR 0012): path supervision,
    /// whose failures and recoveries are reported to the SMFs. 0 turns it
    /// off.
    pub gtpu_echo_interval_ms: u64,
    /// T3-RESPONSE: milliseconds before an unanswered Echo Request is sent
    /// again.
    pub gtpu_t3_ms: u64,
    /// N3-REQUESTS: how many times it is sent again before the path has
    /// failed.
    pub gtpu_n3: u32,
    /// The most sessions the UPF takes; more are refused (No resources
    /// available). Its load is the share of them in use (TS 29.244 §6.2.8).
    pub max_sessions: u32,
    /// The load, in percent, from which the UPF is overloaded and asks
    /// SMFs to send fewer sessions (TS 29.244 §6.2.9).
    pub overload_threshold: u8,
}

impl Default for N4Config {
    fn default() -> Self {
        N4Config {
            bind: SocketAddr::from(([127, 0, 0, 2], corus_pfcp::PORT)),
            address: None,
            heartbeat_interval_ms: 10_000,
            t1_ms: 3_000,
            n1: 3,
            gtpu_echo_interval_ms: 60_000,
            gtpu_t3_ms: 3_000,
            gtpu_n3: 3,
            max_sessions: 65_536,
            overload_threshold: 80,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct N3Config {
    /// The N3 address gNBs send GTP-U to, given in the F-TEIDs the UPF chooses.
    pub address: Ipv4Addr,
    /// Its IPv6 address, if N3 (and N9) is dual-stack (ADR 0007).
    pub address6: Option<std::net::Ipv6Addr>,
    /// The interface GTP-U arrives on (for the eBPF datapath).
    pub interface: String,
}

impl Default for N3Config {
    fn default() -> Self {
        N3Config {
            address: Ipv4Addr::LOCALHOST,
            address6: None,
            interface: "lo".into(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct N6Config {
    /// The interface downlink traffic from the data network arrives on.
    pub interface: String,
    /// The data network's gateway: if set, uplink packets go to it on
    /// `interface` whatever the host's other routes ([`crate::routing`]).
    pub gateway: Option<Ipv4Addr>,
}

impl Default for N6Config {
    fn default() -> Self {
        N6Config {
            interface: "eth0".into(),
            gateway: None,
        }
    }
}

/// A data network other than the default one.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct N6Network {
    /// The Network Instances (DNNs) it serves.
    pub network_instances: Vec<String>,
    /// The interface it is on.
    pub interface: String,
    /// Its gateway, which uplink packets go to.
    pub gateway: Option<Ipv4Addr>,
}

/// An Ethernet data network (ADR 0010): a layer-2 interface that
/// Ethernet PDU sessions' frames go out of as they are, and frames to the
/// MAC addresses behind their UEs come in on. It should be in promiscuous
/// mode.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct EthernetNetwork {
    /// The Network Instances (DNNs) it serves.
    pub network_instances: Vec<String>,
    /// The interface it is on.
    pub interface: String,
    /// The 5GS bridge it is part of, if any (TSN, ADR 0015): its interface
    /// is the bridge's NW-TT port.
    pub tsn: Option<TsnBridge>,
}

/// A 5GS TSN bridge (TS 23.501 §5.28, ADR 0015).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct TsnBridge {
    /// The Bridge ID (TS 29.244 §8.2.143).
    pub bridge_id: u64,
    /// The NW-TT port number of the data network's interface.
    pub nw_tt_port: u16,
    /// The DS-TT port numbers given to PDU sessions, first and last.
    #[serde(default = "default_ds_tt_ports")]
    pub ds_tt_ports: (u16, u16),
    /// The bridge's MAC address (`aa:bb:cc:dd:ee:ff`); the interface's if
    /// not given.
    #[serde(default)]
    pub bridge_address: Option<String>,
}

fn default_ds_tt_ports() -> (u16, u16) {
    (1000, 65535)
}

impl TsnBridge {
    /// Why it cannot be used, if it cannot.
    pub fn check(&self) -> Result<(), String> {
        let (first, last) = self.ds_tt_ports;
        if first == 0 || first > last {
            return Err("ds-tt-ports: not a range of port numbers".into());
        }
        if (first..=last).contains(&self.nw_tt_port) || self.nw_tt_port == 0 {
            return Err("nw-tt-port: zero, or among the DS-TT ports".into());
        }
        if let Some(a) = &self.bridge_address
            && parse_mac(a).is_none()
        {
            return Err(format!("bridge-address {a:?}: not a MAC address"));
        }
        Ok(())
    }
}

/// A MAC address written `aa:bb:cc:dd:ee:ff` (or with `-`).
pub fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let parts: Vec<u8> = s
        .split([':', '-'])
        .map(|p| (p.len() == 2).then(|| u8::from_str_radix(p, 16).ok()).flatten())
        .collect::<Option<_>>()?;
    parts.try_into().ok()
}

/// A Forwarding Policy: where the traffic of FARs that name one of its
/// identifiers goes, the first service function of an N6-LAN.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct ForwardingPolicy {
    /// The Forwarding Policy Identifiers it serves.
    pub identifiers: Vec<String>,
    /// The interface the N6-LAN is on; packets from there to UEs are
    /// downlink traffic back from it.
    pub interface: String,
    /// The next hop the steered packets go to.
    pub next_hop: Ipv4Addr,
}

/// UE addresses for a DNN (TS 28.541 DnnUpfInfoItem): IPv4 addresses and
/// IPv6 /64 prefixes (ADR 0007).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct UePool {
    pub dnn: String,
    /// The N6 Network Instance, if not the DNN.
    pub network_instance: Option<String>,
    /// First and last addresses.
    pub ranges: Vec<(Ipv4Addr, Ipv4Addr)>,
    /// First and last /64 prefixes (their first addresses).
    pub ipv6_ranges: Vec<(std::net::Ipv6Addr, std::net::Ipv6Addr)>,
}

/// How packets are forwarded.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum DatapathConfig {
    /// Rules are kept but no packet is forwarded: for tests and for running
    /// the control plane without eBPF.
    #[default]
    None,
    /// XDP programs on the N3 and N6 interfaces (Linux).
    #[serde(rename_all = "kebab-case")]
    Ebpf {
        /// The compiled eBPF object (from nf/upf/ebpf).
        object: PathBuf,
        /// Attach in generic (skb) mode rather than native (driver) mode.
        #[serde(default)]
        skb_mode: bool,
    },
}

impl Config {
    pub fn from_toml(text: &str) -> Result<Self, toml::de::Error> {
        toml::from_str(text)
    }
}
