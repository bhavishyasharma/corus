//! The eBPF map keys and values shared by the UPF's XDP programs and its
//! userspace (`corus-upf`). `no_std`, `repr(C)` and plain old data, so both
//! sides agree on their layout.
//!
//! IPv4 addresses and TEIDs are kept as they are in packets (network byte
//! order), read as native-endian `u32`s: the eBPF programs compare them
//! without converting. [`be_key`] makes such a value from octets.
#![no_std]

/// Map names, as the eBPF programs declare them.
pub const UPLINK_MAP: &str = "UPLINK";
pub const DOWNLINK_MAP: &str = "DOWNLINK";
/// Downlink rules for IPv6 packets, keyed by the UE's /64 prefix (as
/// [`be_key6`] makes it).
pub const DOWNLINK6_MAP: &str = "DOWNLINK6";
pub const COUNTERS_MAP: &str = "COUNTERS";
/// Per-CPU traffic counts by UE and QoS flow ([`FlowPolicerKey`] to
/// [`Usage`]), for usage reporting: each URR measures the flows of the PDRs
/// that list it. Userspace creates an entry per flow; the programs add to
/// it.
pub const USAGE_MAP: &str = "USAGE";
/// Rate limits by session index ([`Policer`]): the session's AMBR.
pub const POLICER_MAP: &str = "POLICERS";
/// Packet rate limits per session (TS 29.244 §5.4.15), by its index.
pub const PACKET_RATE_MAP: &str = "PACKET_RATES";
/// Downlink QoS flows ([`FlowKey`] to [`FlowValue`]), for UEs whose
/// downlink rule has `flows` set.
pub const FLOW_MAP: &str = "DL_FLOWS";
/// Uplink QoS flows ([`FlowKey`] to [`FlowValue`], the remote being the
/// destination), for UEs whose uplink rule has `flows` set: the QFI a
/// packet the gNB marks with a flow's QFI must match (TS 23.501 §5.7.1.1).
pub const UL_FLOW_MAP: &str = "UL_FLOWS";
/// Settings of this UPF ([`CONFIG_N3_ADDRESS`], [`CONFIG_N3_MTU`]): an
/// array of `u32`.
pub const CONFIG_MAP: &str = "CONFIG";
/// The N3 address (as [`be_key`] makes it): uplink G-PDUs to another
/// address are not this UPF's.
pub const CONFIG_N3_ADDRESS: u32 = 0;
/// The N3 interface's MTU: encapsulated downlink packets longer go to
/// userspace, which sends them fragmented.
pub const CONFIG_N3_MTU: u32 = 1;
/// The N3 IPv6 address, if any, in four entries from here (each four of
/// its octets as [`be_key`] makes them): uplink G-PDUs over IPv6 to
/// another address are not this UPF's.
pub const CONFIG_N3_ADDRESS6: u32 = 2;
/// Non-zero once any flow is redirected: the N6 program then looks for
/// the original destination of downlink packets ([`REDIRECTED_MAP`]).
pub const CONFIG_REDIRECTING: u32 = 6;
/// Non-zero once any N6 tunnel is over IPv6: the N6 program then looks
/// IPv6 UDP packets up in [`N6_ENDPOINT6_MAP`].
pub const CONFIG_N6_TUNNELS6: u32 = 7;
/// Non-zero once any session has a framed route: the programs then look
/// addresses that are no UE's up in [`FRAMED4_MAP`] and [`FRAMED6_MAP`].
pub const CONFIG_FRAMED_ROUTES: u32 = 8;
/// Non-zero once any QoS flow has redundant transmission (ADR 0013): the
/// programs then look flows up in [`REDUNDANT_MAP`] and
/// [`ELIMINATE_MAP`].
pub const CONFIG_REDUNDANT: u32 = 9;
/// Non-zero once any session is multi-access (ATSSS, ADR 0014): the
/// programs then look QoS flows up in [`STEERING_MAP`], and the uplink of
/// multi-access sessions for packets to the PMF.
pub const CONFIG_MULTI_ACCESS: u32 = 10;
/// The PMF's IPv4 address (as [`be_key`] makes it), and its IPv6 address
/// in four entries from [`CONFIG_PMF_ADDRESS6`]: a multi-access session's
/// uplink UDP packets to it go to userspace (ADR 0014). 0: none.
pub const CONFIG_PMF_ADDRESS: u32 = 11;
pub const CONFIG_PMF_ADDRESS6: u32 = 12;
pub const CONFIG_ENTRIES: u32 = 16;

/// ATSSS (ADR 0014): how a multi-access QoS flow's downlink is split, by
/// [`redundancy_key`]: a `u32` whose low octet is the share over 3GPP
/// access in percent (100 all, 0 none), or [`NO_ACCESS`].
pub const STEERING_MAP: &str = "STEERING";
/// In [`STEERING_MAP`]: no access is usable; the downlink is dropped.
pub const NO_ACCESS: u32 = 255;
/// The non-3GPP access's tunnel of a multi-access QoS flow, by
/// [`redundancy_key`]: a [`DownlinkRule`].
pub const ACCESS_RULES_MAP: &str = "ACCESS_RULES";
/// [`UplinkRule::access`] and [`FlowPolicerKey::access`]: the non-3GPP
/// access.
pub const ACCESS_NON_3GPP: u8 = 0x01;
/// [`UplinkRule::access`]: the session is multi-access, so packets to
/// the PMF go to userspace.
pub const ACCESS_MULTI: u8 = 0x02;

/// Redundant transmission on N3 (TS 29.244 §5.24.2, ADR 0013): the second
/// downlink tunnel of a QoS flow whose packets are duplicated, by
/// [`redundancy_key`] ([`Redundant`]). The program numbers the flow's
/// packets from its `sequence`.
pub const REDUNDANT_MAP: &str = "REDUNDANT";
/// The uplink QoS flows whose duplicates are eliminated, by
/// [`redundancy_key`]: a window of [`ELIMINATION_WINDOW`] slots, each the
/// last UL QFI Sequence Number seen there with [`SEEN`] set, in a 64-bit
/// word (the program swaps them with 64-bit compare-and-swap).
pub const ELIMINATE_MAP: &str = "ELIMINATE";
pub const ELIMINATION_WINDOW: usize = 1024;
pub const SEEN: u32 = 1 << 31;
/// A ring buffer of the downlink packets to send down their flow's second
/// tunnel: records of [`REDUNDANT_RECORD`] octets, the flow's
/// [`Redundant`] (its `sequence` the packet's number, with the QFI in the
/// top octet), the packet's length (`u32`) and the IP packet.
pub const REDUNDANT_COPIES_MAP: &str = "REDUNDANT_COPIES";
pub const REDUNDANT_RECORD: usize = Redundant::SIZE + 4 + BUFFERED_SPACE;

/// The key of a session's QoS flow in [`REDUNDANT_MAP`] and
/// [`ELIMINATE_MAP`].
pub const fn redundancy_key(session: u32, qfi: u8) -> u64 {
    (session as u64) << 8 | qfi as u64
}

/// The second downlink tunnel of a redundant QoS flow ([`REDUNDANT_MAP`]):
/// its TEID and far end as [`DownlinkRule`] holds them, and the flow's
/// marks.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Redundant {
    /// The next DL QFI Sequence Number (TS 38.415 §5.5.3.18), 24 bits.
    /// The program counts it with compare-and-swap on the 64-bit word it
    /// and `teid` make, first in the value (which is 8-octet aligned).
    pub sequence: u32,
    pub teid: u32,
    pub gnb_ipv4: u32,
    pub outer6: u8,
    pub rqi: u8,
    pub ppi: u8,
    pub tos: u8,
    pub gnb_ipv6: [u8; 16],
}

impl Redundant {
    pub const SIZE: usize = 32;

    pub fn to_bytes(&self) -> [u8; Self::SIZE] {
        let mut b = [0u8; Self::SIZE];
        b[0..4].copy_from_slice(&self.sequence.to_ne_bytes());
        b[4..8].copy_from_slice(&self.teid.to_ne_bytes());
        b[8..12].copy_from_slice(&self.gnb_ipv4.to_ne_bytes());
        b[12] = self.outer6;
        b[13] = self.rqi;
        b[14] = self.ppi;
        b[15] = self.tos;
        b[16..32].copy_from_slice(&self.gnb_ipv6);
        b
    }

    pub fn from_bytes(b: &[u8; Self::SIZE]) -> Self {
        let word = |i: usize| u32::from_ne_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
        let mut gnb_ipv6 = [0u8; 16];
        gnb_ipv6.copy_from_slice(&b[16..32]);
        Redundant {
            sequence: word(0),
            teid: word(4),
            gnb_ipv4: word(8),
            outer6: b[12],
            rqi: b[13],
            ppi: b[14],
            tos: b[15],
            gnb_ipv6,
        }
    }

    /// The far end of the tunnel.
    pub fn far_end(&self) -> core::net::IpAddr {
        if self.outer6 != 0 {
            core::net::IpAddr::V6(core::net::Ipv6Addr::from(self.gnb_ipv6))
        } else {
            core::net::IpAddr::V4(core::net::Ipv4Addr::from(self.gnb_ipv4.to_ne_bytes()))
        }
    }
}
/// Rate limits by QoS flow ([`FlowPolicerKey`] to [`Policer`]): the
/// flow's MBR.
pub const FLOW_POLICER_MAP: &str = "FLOW_POLICERS";
/// A ring buffer of downlink packets for `ACTION_BUFFER` rules: records
/// of [`BUFFERED_RECORD`] octets, the rule's session index (`u32`), the
/// packet's length (`u32`, native endian) and the IP packet. With
/// [`BUFFERED_UPLINK`] in the length, an uplink packet for the CP function
/// ([`ROUTE_CP`]).
pub const BUFFER_MAP: &str = "BUFFERED";
/// In a buffered record's length: the packet is an uplink one for the CP
/// function.
pub const BUFFERED_UPLINK: u32 = 1 << 31;
/// In a [`BUFFER_MAP`] record's length: a group-addressed frame on an
/// Ethernet data network (ADR 0010), whose interface (ifindex) is in the
/// record's session field, for userspace to send to each of its
/// sessions.
pub const BUFFERED_FLOOD: u32 = 1 << 30;
/// The flags of a [`BUFFER_MAP`] record's length.
pub const BUFFERED_FLAGS: u32 = BUFFERED_UPLINK | BUFFERED_FLOOD;
/// The largest IP packet the program buffers; longer ones are dropped.
pub const BUFFERED_MAX: usize = 1500;
/// The room for the packet in a record: the copy length the verifier can
/// bound (1 to 2048, from an 11-bit mask), not less than [`BUFFERED_MAX`].
pub const BUFFERED_SPACE: usize = 2048;
/// The octets of one buffered packet record.
pub const BUFFERED_RECORD: usize = 8 + BUFFERED_SPACE;

/// Program names.
pub const N3_PROGRAM: &str = "upf_n3";
pub const N6_PROGRAM: &str = "upf_n6";

/// The GTP-U UDP port (TS 29.281 §4.4.2.3).
pub const GTPU_PORT: u16 = 2152;

/// Rule actions.
pub const ACTION_DROP: u8 = 0;
pub const ACTION_FORWARD: u8 = 1;
/// Downlink for a UE in CM-IDLE: the program copies each packet to
/// [`BUFFER_MAP`] for userspace to hold, and drops it.
pub const ACTION_BUFFER: u8 = 2;
/// Uplink: a G-PDU on an indirect data forwarding tunnel (a handover). The
/// program passes it, still encapsulated, to userspace, which relays it to
/// the target gNB.
pub const ACTION_RELAY: u8 = 3;
/// A G-PDU whose inner packet goes on in another GTP-U tunnel, the one in
/// [`TUNNEL_MAP`] for its TEID: to a PSA over N9 (an intermediate UPF or
/// uplink classifier), from a PSA to the gNB, or to a target gNB during a
/// handover (indirect data forwarding).
pub const ACTION_TUNNEL: u8 = 4;

/// The tunnels of `ACTION_TUNNEL` rules, by TEID ([`DownlinkRule`]: the
/// outer header to create and where to send it).
pub const TUNNEL_MAP: &str = "TUNNELS";

/// Where an uplink QoS flow's packets go ([`FlowValue::route`]): as the
/// TEID's rule says, out to N6 here, or on in the TEID's tunnel (an uplink
/// classifier's branches, TS 23.501 §5.6.4.2).
pub const ROUTE_DEFAULT: u8 = 0;
pub const ROUTE_LOCAL: u8 = 1;
pub const ROUTE_TUNNEL: u8 = 2;
/// To the CP function (TS 29.244 §5.3.1, UP to CP data forwarding: IPv6
/// Router Solicitations to the SMF): the program hands the packet to
/// userspace ([`BUFFERED_UPLINK`]), which tunnels it there.
pub const ROUTE_CP: u8 = 3;
/// To an N6-LAN by a Forwarding Policy (TS 29.244 §5.4.8, traffic
/// steering): the program sends the packet straight out of the policy's
/// interface to its next hop, [`STEER_MAP`] at [`FlowValue::index`].
pub const ROUTE_STEER: u8 = 4;

/// Where steered packets go, by the index of their Forwarding Policy
/// ([`Steer`]).
pub const STEER_MAP: &str = "STEERS";
/// How many Forwarding Policies the program holds.
pub const STEERS: u32 = 64;

/// A Forwarding Policy's next hop: the interface and the MAC addresses of
/// the frame (`ifindex` 0 until the next hop is resolved: the kernel
/// routes meanwhile).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Steer {
    pub ifindex: u32,
    pub smac: [u8; 6],
    pub dmac: [u8; 6],
}

impl Steer {
    pub const SIZE: usize = 16;

    pub fn to_bytes(&self) -> [u8; Self::SIZE] {
        let mut b = [0u8; Self::SIZE];
        b[0..4].copy_from_slice(&self.ifindex.to_ne_bytes());
        b[4..10].copy_from_slice(&self.smac);
        b[10..16].copy_from_slice(&self.dmac);
        b
    }
}

/// Through an N6 tunnel (TS 29.244 §8.2.56 NOTE 5, N6 tunnelling): the
/// program adds an IPv4 header (IP-in-IP) or UDP/IPv4 for the tunnel's
/// endpoint and sends the packet out of N6 to its next hop,
/// [`N6_TUNNEL_MAP`] at [`FlowValue::index`].
pub const ROUTE_N6_TUNNEL: u8 = 5;

/// Redirected (traffic redirection, TS 29.244 §5.4.7): the program puts
/// the redirect address, [`REDIRECT_MAP`] at [`FlowValue::index`], in the
/// packet's destination and remembers the original in
/// [`REDIRECTED_MAP`]; the kernel routes the packet as any other.
pub const ROUTE_REDIRECT: u8 = 6;

/// Redirect addresses (`u32`, as [`be_key`] makes them), by index.
pub const REDIRECT_MAP: &str = "REDIRECTS";
/// How many redirect addresses the program holds.
pub const REDIRECTS: u32 = 256;
/// The original destinations of redirected connections
/// ([`RedirectKey`] to the address, as [`be_key`] makes it), for the
/// N6 program to put back as the source of their downlink packets.
pub const REDIRECTED_MAP: &str = "REDIRECTED";

/// A redirected connection, as its downlink packets show it: the UE's
/// address and port, the redirect server's, the protocol. Addresses as
/// [`be_key`] makes them, ports in host order (0 for protocols without,
/// and for fragments).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct RedirectKey {
    pub ue: u32,
    pub server: u32,
    pub ue_port: u16,
    pub server_port: u16,
    pub proto: u8,
    pub _pad: [u8; 3],
}

impl RedirectKey {
    pub const SIZE: usize = 16;
}

/// N6 tunnels, by index ([`N6Tunnel`]).
pub const N6_TUNNEL_MAP: &str = "N6_TUNNELS";
/// How many N6 tunnel endpoints the program holds.
pub const N6_TUNNELS: u32 = 256;
/// The N6 tunnel endpoints whose packets to this UPF lose their outer
/// header on N6 ([`N6Endpoint`]; the value is unused).
pub const N6_ENDPOINT_MAP: &str = "N6_ENDPOINTS";
/// The same for endpoints over IPv6 ([`N6Endpoint6`]).
pub const N6_ENDPOINT6_MAP: &str = "N6_ENDPOINTS6";
/// Non-IP (Unstructured) PDU sessions' IPv6 addresses (`[u8; 16]`), by
/// session index: the source of their uplink UDP/IPv6 tunnel (ADR 0010).
pub const NON_IP_MAP: &str = "NON_IP_SOURCES";
/// Framed routes (TS 23.501 §5.6.14): longest-prefix-match tries from an
/// IPv4 network (as the packet holds it) to the session's UE address
/// ([`DOWNLINK_MAP`]'s key), and from an IPv6 network to the session's
/// /64 ([`DOWNLINK6_MAP`]'s key).
pub const FRAMED4_MAP: &str = "FRAMED4";
pub const FRAMED6_MAP: &str = "FRAMED6";

/// An N6 tunnel: its endpoint (and UDP port, 0 for IP-in-IP), the UPF's
/// address for it, and the next hop's interface and MAC addresses
/// (`ifindex` 0 until resolved: packets are dropped meanwhile). IPv4
/// addresses as [`be_key`] makes them; over IPv6 (`ipv6` non-zero, always
/// UDP), `source6` and `destination6` instead.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct N6Tunnel {
    pub ifindex: u32,
    pub smac: [u8; 6],
    pub dmac: [u8; 6],
    pub source: u32,
    pub destination: u32,
    pub port: u16,
    pub ipv6: u8,
    pub _pad: u8,
    pub source6: [u8; 16],
    pub destination6: [u8; 16],
}

impl N6Tunnel {
    pub const SIZE: usize = 60;

    pub fn to_bytes(&self) -> [u8; Self::SIZE] {
        let mut b = [0u8; Self::SIZE];
        b[0..4].copy_from_slice(&self.ifindex.to_ne_bytes());
        b[4..10].copy_from_slice(&self.smac);
        b[10..16].copy_from_slice(&self.dmac);
        b[16..20].copy_from_slice(&self.source.to_ne_bytes());
        b[20..24].copy_from_slice(&self.destination.to_ne_bytes());
        b[24..26].copy_from_slice(&self.port.to_ne_bytes());
        b[26] = self.ipv6;
        b[28..44].copy_from_slice(&self.source6);
        b[44..60].copy_from_slice(&self.destination6);
        b
    }
}

/// [`N6Endpoint`] over IPv6.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct N6Endpoint6 {
    pub address: [u8; 16],
    pub port: u16,
    pub _pad: u16,
}

impl N6Endpoint6 {
    pub const SIZE: usize = 20;

    pub fn to_bytes(&self) -> [u8; Self::SIZE] {
        let mut b = [0u8; Self::SIZE];
        b[0..16].copy_from_slice(&self.address);
        b[16..18].copy_from_slice(&self.port.to_ne_bytes());
        b
    }
}

/// An N6 tunnel's far end as its packets come: their source address (as
/// [`be_key`] makes it) and UDP source port (0: IP-in-IP).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct N6Endpoint {
    pub address: u32,
    pub port: u16,
    pub _pad: u16,
}

impl N6Endpoint {
    pub const SIZE: usize = 8;

    pub fn to_bytes(&self) -> [u8; Self::SIZE] {
        let mut b = [0u8; Self::SIZE];
        b[0..4].copy_from_slice(&self.address.to_ne_bytes());
        b[4..6].copy_from_slice(&self.port.to_ne_bytes());
        b
    }
}

/// Ethernet data networks' interfaces (`u32` ifindex), by index (ADR
/// 0010); index 0 is unused, as [`UplinkRule::ethernet`] 0 means none.
pub const ETHERNET_MAP: &str = "ETHERNET_NETWORKS";
/// How many Ethernet data networks the program holds (and one unused).
pub const ETHERNET_NETWORKS: u32 = 64;
/// MAC addresses learned behind Ethernet PDU sessions' UEs ([`MacKey`] to
/// a [`MacEntry`]).
pub const MAC_MAP: &str = "MACS";
/// Ethernet PDU sessions' downlink rules ([`DownlinkRule`]), by the
/// session's index: what a frame to one of its MAC addresses gets.
pub const ETHERNET_DOWNLINK_MAP: &str = "ETHERNET_DOWNLINK";
/// MAC addresses the uplink saw that are not (or not yet) the session's in
/// [`MAC_MAP`]: records of the session's index (`u32`) and the
/// [`MacKey`], for userspace to learn.
pub const LEARNED_MAP: &str = "LEARNED";
pub const LEARNED_RECORD: usize = Learned::SIZE;
/// Addresses to answer ARP requests and Neighbour Solicitations for on
/// Ethernet data networks (proxying, ADR 0010): [`ProxyKey`] to the MAC
/// address (`[u8; 8]`, the last two octets unused).
pub const PROXY_MAP: &str = "PROXIES";
/// The program attached to Ethernet data networks' interfaces.
pub const N6_ETHERNET_PROGRAM: &str = "upf_n6_ethernet";

/// What the uplink of an Ethernet PDU session showed userspace: the
/// session, the source MAC address and, from an ARP or Neighbour
/// Discovery frame, the IP address behind it (`family` 4 or 6, 0 for
/// none; an IPv4 address in the first four octets).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Learned {
    pub session: u32,
    pub key: MacKey,
    pub family: u8,
    pub _pad: [u8; 3],
    pub ip: [u8; 16],
}

impl Learned {
    pub const SIZE: usize = 36;

    pub fn from_bytes(b: &[u8; Self::SIZE]) -> Self {
        let mut ip = [0u8; 16];
        ip.copy_from_slice(&b[20..36]);
        Learned {
            session: u32::from_ne_bytes([b[0], b[1], b[2], b[3]]),
            key: MacKey::from_bytes(b[4..16].try_into().expect("12 octets")),
            family: b[16],
            _pad: [0; 3],
            ip,
        }
    }
}

/// An IP address on an Ethernet data network (interface, VLAN ID), whose
/// ARP requests (`family` 4, the address in the first four octets) or
/// Neighbour Solicitations (6) the program answers.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ProxyKey {
    pub network: u32,
    pub vlan: u16,
    pub family: u8,
    pub _pad: u8,
    pub ip: [u8; 16],
}

impl ProxyKey {
    pub const SIZE: usize = 24;

    pub fn to_bytes(&self) -> [u8; Self::SIZE] {
        let mut b = [0u8; Self::SIZE];
        b[0..4].copy_from_slice(&self.network.to_ne_bytes());
        b[4..6].copy_from_slice(&self.vlan.to_ne_bytes());
        b[6] = self.family;
        b[8..24].copy_from_slice(&self.ip);
        b
    }
}

/// A MAC address on an Ethernet data network: the network's interface
/// (ifindex), the frame's VLAN ID (0: untagged) and the address.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct MacKey {
    pub network: u32,
    pub vlan: u16,
    pub mac: [u8; 6],
}

impl MacKey {
    pub const SIZE: usize = 12;

    pub fn to_bytes(&self) -> [u8; Self::SIZE] {
        let mut b = [0u8; Self::SIZE];
        b[0..4].copy_from_slice(&self.network.to_ne_bytes());
        b[4..6].copy_from_slice(&self.vlan.to_ne_bytes());
        b[6..12].copy_from_slice(&self.mac);
        b
    }

    pub fn from_bytes(b: &[u8; Self::SIZE]) -> Self {
        MacKey {
            network: u32::from_ne_bytes([b[0], b[1], b[2], b[3]]),
            vlan: u16::from_ne_bytes([b[4], b[5]]),
            mac: [b[6], b[7], b[8], b[9], b[10], b[11]],
        }
    }
}

/// A learned MAC address's session (its index), and when the uplink last
/// had a frame from it (the program's clock, nanoseconds; 0 for not since
/// it was learned): userspace forgets addresses gone quiet for the
/// Ethernet Inactivity Timer.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MacEntry {
    pub session: u32,
    pub _pad: u32,
    pub seen: u64,
}

impl MacEntry {
    pub const SIZE: usize = 16;

    pub fn to_bytes(&self) -> [u8; Self::SIZE] {
        let mut b = [0u8; Self::SIZE];
        b[0..4].copy_from_slice(&self.session.to_ne_bytes());
        b[8..16].copy_from_slice(&self.seen.to_ne_bytes());
        b
    }

    pub fn from_bytes(b: &[u8; Self::SIZE]) -> Self {
        MacEntry {
            session: u32::from_ne_bytes([b[0], b[1], b[2], b[3]]),
            _pad: 0,
            seen: u64::from_ne_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]),
        }
    }
}

/// The /64 of IPv6 link-local addresses (fe80::/64), as [`be_key6`] makes
/// it: a UE's Router Solicitations come from there.
pub const LINK_LOCAL6: u64 = u64::from_ne_bytes([0xfe, 0x80, 0, 0, 0, 0, 0, 0]);

/// Counter indexes.
pub const COUNTER_UPLINK: u32 = 0;
pub const COUNTER_DOWNLINK: u32 = 1;
pub const COUNTER_DROPPED: u32 = 2;
pub const COUNTERS: u32 = 3;

/// Four octets as they sit in a packet, as a native-endian `u32`.
pub const fn be_key(octets: [u8; 4]) -> u32 {
    u32::from_ne_bytes(octets)
}

/// An IPv4 address as a flow's remote ([`FlowKey::remote`]): IPv4-mapped
/// (`::ffff:a.b.c.d`), so IPv4 and IPv6 remotes share the flow maps.
pub const fn remote_v4(octets: [u8; 4]) -> [u8; 16] {
    [
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, octets[0], octets[1], octets[2], octets[3],
    ]
}

/// The first eight octets of an IPv6 address (its /64 prefix) as they sit
/// in a packet, as a native-endian `u64`.
pub fn be_key6(octets: [u8; 16]) -> u64 {
    let mut prefix = [0u8; 8];
    prefix.copy_from_slice(&octets[..8]);
    u64::from_ne_bytes(prefix)
}

// Userspace stores rules as octet arrays (aya implements its `Pod` for
// those), so no `unsafe impl` is needed outside the eBPF programs. The
// layouts below match `repr(C)`.

impl UplinkRule {
    pub const SIZE: usize = 32;

    pub fn to_bytes(&self) -> [u8; Self::SIZE] {
        let mut b = [0u8; Self::SIZE];
        b[0..4].copy_from_slice(&self.ue_ipv4.to_ne_bytes());
        b[4] = self.action;
        b[5] = self.qfi;
        b[6] = self.flows;
        b[7] = self.toward_ue;
        b[8..12].copy_from_slice(&self.session.to_ne_bytes());
        b[12..16].copy_from_slice(&self.ethernet.to_ne_bytes());
        b[16..24].copy_from_slice(&self.ue_ipv6.to_ne_bytes());
        b[24..28].copy_from_slice(&self.n6_tunnel.to_ne_bytes());
        b[28] = self.access;
        b
    }

    pub fn from_bytes(b: &[u8; Self::SIZE]) -> Self {
        UplinkRule {
            ue_ipv4: u32::from_ne_bytes([b[0], b[1], b[2], b[3]]),
            action: b[4],
            qfi: b[5],
            flows: b[6],
            toward_ue: b[7],
            session: u32::from_ne_bytes([b[8], b[9], b[10], b[11]]),
            ethernet: u32::from_ne_bytes([b[12], b[13], b[14], b[15]]),
            ue_ipv6: u64::from_ne_bytes([b[16], b[17], b[18], b[19], b[20], b[21], b[22], b[23]]),
            n6_tunnel: u32::from_ne_bytes([b[24], b[25], b[26], b[27]]),
            access: b[28],
            _pad: [0; 3],
        }
    }
}

impl DownlinkRule {
    pub const SIZE: usize = 72;

    pub fn to_bytes(&self) -> [u8; Self::SIZE] {
        let mut b = [0u8; Self::SIZE];
        b[0] = self.action;
        b[1] = self.qfi;
        b[2] = self.flows;
        b[3] = self.tos;
        b[4..8].copy_from_slice(&self.teid.to_ne_bytes());
        b[8..12].copy_from_slice(&self.gnb_ipv4.to_ne_bytes());
        b[12..16].copy_from_slice(&self.n3_ipv4.to_ne_bytes());
        b[16..20].copy_from_slice(&self.ifindex.to_ne_bytes());
        b[20..26].copy_from_slice(&self.dmac);
        b[26..32].copy_from_slice(&self.smac);
        b[32..36].copy_from_slice(&self.session.to_ne_bytes());
        b[36] = self.outer6;
        b[37] = self.rqi;
        b[38] = self.ppi;
        b[39] = self.non_ip;
        b[40..56].copy_from_slice(&self.gnb_ipv6);
        b[56..72].copy_from_slice(&self.n3_ipv6);
        b
    }

    pub fn from_bytes(b: &[u8; Self::SIZE]) -> Self {
        let word = |i: usize| u32::from_ne_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
        DownlinkRule {
            action: b[0],
            qfi: b[1],
            flows: b[2],
            tos: b[3],
            teid: word(4),
            gnb_ipv4: word(8),
            n3_ipv4: word(12),
            ifindex: word(16),
            dmac: [b[20], b[21], b[22], b[23], b[24], b[25]],
            smac: [b[26], b[27], b[28], b[29], b[30], b[31]],
            session: word(32),
            outer6: b[36],
            rqi: b[37],
            ppi: b[38],
            non_ip: b[39],
            gnb_ipv6: b[40..56].try_into().expect("16"),
            n3_ipv6: b[56..72].try_into().expect("16"),
        }
    }
}

/// Uplink: what to do with a G-PDU arriving on N3, keyed by its TEID.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UplinkRule {
    /// The UE's IPv4 address; inner IPv4 packets must come from it. 0:
    /// none.
    pub ue_ipv4: u32,
    pub action: u8,
    /// The default QoS flow's QFI: a G-PDU marked with another must belong
    /// to the flow of that QFI (0: not checked).
    pub qfi: u8,
    /// Non-zero if the UE has uplink QoS flows (`UL_FLOWS`).
    pub flows: u8,
    /// Non-zero if the tunnel's inner packets go to the UE (from a PSA, or
    /// forwarded during a handover): the UE is their destination.
    pub toward_ue: u8,
    /// The session's index, which its rate limits, usage counts and QoS
    /// flows are keyed by (userspace assigns it).
    pub session: u32,
    /// For an Ethernet PDU session (ADR 0010): its data network's index
    /// in [`ETHERNET_MAP`], 1 or more; its inner frames go out there as
    /// they are. 0: an IP session.
    pub ethernet: u32,
    /// The UE's IPv6 /64 prefix (as [`be_key6`] makes it); inner IPv6
    /// packets must come from it. 0: none.
    pub ue_ipv6: u64,
    /// For a Non-IP (Unstructured) PDU session (ADR 0010): its N6 tunnel's
    /// index in [`N6_TUNNEL_MAP`] plus one; its payloads go there in
    /// UDP/IPv6 from its address in [`NON_IP_MAP`]. 0: not one.
    pub n6_tunnel: u32,
    /// For a multi-access session (ATSSS, ADR 0014): [`ACCESS_NON_3GPP`]
    /// if the tunnel is the non-3GPP access's, and [`ACCESS_MULTI`].
    pub access: u8,
    pub _pad: [u8; 3],
}

/// Downlink: what to do with a packet to a UE arriving on N6, keyed by the
/// UE's IPv4 address.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DownlinkRule {
    pub action: u8,
    /// QFI for the PDU session container (TS 38.415): the default QoS
    /// flow's.
    pub qfi: u8,
    /// Non-zero if the UE has QoS flows of its own: look its packets up in
    /// `DL_FLOWS` for theirs.
    pub flows: u8,
    /// The outer IPv4 header's ToS (DSCP and ECN): the FAR's Transport
    /// Level Marking (TS 29.244 §8.2.12).
    pub tos: u8,
    /// The gNB's TEID, in network byte order (see [`be_key`]).
    pub teid: u32,
    /// The gNB's N3 address.
    pub gnb_ipv4: u32,
    /// The UPF's N3 address, the outer source.
    pub n3_ipv4: u32,
    /// Where to send the encapsulated packet: the N3 interface, and the
    /// MAC addresses of the next hop and of the interface. Userspace fills
    /// these (it resolves the neighbour), so the programs need no GPL-only
    /// helper such as `bpf_fib_lookup`.
    pub ifindex: u32,
    pub dmac: [u8; 6],
    pub smac: [u8; 6],
    /// The session's index (see [`UplinkRule::session`]).
    pub session: u32,
    /// Non-zero if the tunnel is over IPv6 (ADR 0007): `gnb_ipv6` and
    /// `n3_ipv6`, not `gnb_ipv4` and `n3_ipv4`, are its ends.
    pub outer6: u8,
    /// The default QoS flow's RQI and PPI, for its DL PDU session
    /// information (TS 38.415 §5.5.2.1): see [`PPI_PRESENT`].
    pub rqi: u8,
    pub ppi: u8,
    /// Non-zero for a Non-IP (Unstructured) PDU session (ADR 0010): its
    /// downlink comes in UDP/IPv6 to its address, and only the UDP payload
    /// goes to the UE.
    pub non_ip: u8,
    pub gnb_ipv6: [u8; 16],
    pub n3_ipv6: [u8; 16],
}

impl DownlinkRule {
    /// The far end of the tunnel, IPv4 or IPv6 as [`Self::outer6`] says.
    pub fn far_end(&self) -> core::net::IpAddr {
        if self.outer6 != 0 {
            core::net::IpAddr::V6(core::net::Ipv6Addr::from(self.gnb_ipv6))
        } else {
            core::net::IpAddr::V4(core::net::Ipv4Addr::from(self.gnb_ipv4.to_ne_bytes()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layouts_match_repr_c() {
        assert_eq!(core::mem::size_of::<UplinkRule>(), UplinkRule::SIZE);
        assert_eq!(core::mem::size_of::<DownlinkRule>(), DownlinkRule::SIZE);
        assert_eq!(core::mem::size_of::<FlowKey>(), FlowKey::SIZE);
        assert_eq!(core::mem::size_of::<FlowPolicerKey>(), FlowPolicerKey::SIZE);
        assert_eq!(core::mem::size_of::<FlowValue>(), FlowValue::SIZE);
        assert_eq!(core::mem::size_of::<Steer>(), Steer::SIZE);
        assert_eq!(core::mem::size_of::<N6Tunnel>(), N6Tunnel::SIZE);
        assert_eq!(core::mem::size_of::<Redundant>(), Redundant::SIZE);
        let r = Redundant {
            sequence: 7,
            teid: 9,
            gnb_ipv4: 10,
            outer6: 1,
            rqi: 1,
            ppi: 0x83,
            tos: 4,
            gnb_ipv6: [6; 16],
        };
        assert_eq!(Redundant::from_bytes(&r.to_bytes()), r);
        assert_eq!(core::mem::size_of::<N6Endpoint>(), N6Endpoint::SIZE);
        assert_eq!(core::mem::size_of::<N6Endpoint6>(), N6Endpoint6::SIZE);
        assert_eq!(core::mem::size_of::<RedirectKey>(), RedirectKey::SIZE);
        assert_eq!(core::mem::size_of::<Policer>(), Policer::SIZE);
        assert_eq!(core::mem::size_of::<PacketRates>(), PacketRates::SIZE);
        let mut rates = PacketRates::default();
        rates.downlink[1] = RateWindow {
            max: 10,
            unit_ns: 60_000_000_000,
            start_ns: 5,
            count: 3,
            initial: 2,
            initial_end_ns: 9,
        };
        assert_eq!(PacketRates::from_bytes(&rates.to_bytes()), rates);
        assert_eq!(&rates.to_bytes()[3 * 48..3 * 48 + 8], &10u64.to_ne_bytes());
        let key = FlowKey {
            session: be_key([10, 45, 0, 2]),
            remote: remote_v4([10, 201, 0, 2]),
            port: be_port(5000),
            proto: 17,
            _pad: 0,
        };
        assert_eq!(
            key.to_bytes(),
            [
                10, 45, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 10, 201, 0, 2, 0x13, 0x88, 17, 0
            ]
        );
        let up = UplinkRule {
            ue_ipv4: be_key([10, 45, 0, 2]),
            action: ACTION_FORWARD,
            qfi: 1,
            flows: 1,
            toward_ue: 1,
            session: 7,
            ethernet: 0,
            ue_ipv6: be_key6([0xfd, 0, 0, 0x45, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0]),
            n6_tunnel: 3,
            access: 0,
            _pad: [0; 3],
        };
        assert_eq!(UplinkRule::from_bytes(&up.to_bytes()), up);
        let down = DownlinkRule {
            action: ACTION_FORWARD,
            qfi: 1,
            flows: 1,
            tos: 0xb8,
            teid: be_key(0x77u32.to_be_bytes()),
            gnb_ipv4: be_key([10, 200, 0, 2]),
            n3_ipv4: be_key([10, 200, 0, 1]),
            ifindex: 3,
            dmac: [2, 0, 0, 0, 0, 2],
            smac: [2, 0, 0, 0, 0, 1],
            session: 7,
            outer6: 1,
            rqi: 1,
            ppi: PPI_PRESENT | 5,
            non_ip: 1,
            gnb_ipv6: [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
            n3_ipv6: [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        };
        assert_eq!(DownlinkRule::from_bytes(&down.to_bytes()), down);
        assert_eq!(down.far_end(), "2001:db8::2".parse::<core::net::IpAddr>().unwrap());
        // Field offsets as repr(C) lays them out.
        assert_eq!(&down.to_bytes()[4..8], &[0, 0, 0, 0x77]);
    }
}

/// Traffic forwarded for one UE: the IP packets' octets and count, per
/// direction. Per CPU in the map; userspace adds the CPUs' values up.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Usage {
    pub uplink_octets: u64,
    pub uplink_packets: u64,
    pub downlink_octets: u64,
    pub downlink_packets: u64,
}

impl Usage {
    pub const SIZE: usize = 32;

    pub fn to_bytes(&self) -> [u8; Self::SIZE] {
        let mut b = [0u8; Self::SIZE];
        b[0..8].copy_from_slice(&self.uplink_octets.to_ne_bytes());
        b[8..16].copy_from_slice(&self.uplink_packets.to_ne_bytes());
        b[16..24].copy_from_slice(&self.downlink_octets.to_ne_bytes());
        b[24..32].copy_from_slice(&self.downlink_packets.to_ne_bytes());
        b
    }

    pub fn from_bytes(b: &[u8; Self::SIZE]) -> Self {
        let word = |i: usize| {
            u64::from_ne_bytes([
                b[i],
                b[i + 1],
                b[i + 2],
                b[i + 3],
                b[i + 4],
                b[i + 5],
                b[i + 6],
                b[i + 7],
            ])
        };
        Usage {
            uplink_octets: word(0),
            uplink_packets: word(8),
            downlink_octets: word(16),
            downlink_packets: word(24),
        }
    }

    /// The sum of two counts (as of CPUs).
    pub fn plus(&self, other: &Usage) -> Usage {
        Usage {
            uplink_octets: self.uplink_octets.wrapping_add(other.uplink_octets),
            uplink_packets: self.uplink_packets.wrapping_add(other.uplink_packets),
            downlink_octets: self.downlink_octets.wrapping_add(other.downlink_octets),
            downlink_packets: self.downlink_packets.wrapping_add(other.downlink_packets),
        }
    }

    /// What was counted since `earlier`.
    pub fn since(&self, earlier: &Usage) -> Usage {
        Usage {
            uplink_octets: self.uplink_octets.wrapping_sub(earlier.uplink_octets),
            uplink_packets: self.uplink_packets.wrapping_sub(earlier.uplink_packets),
            downlink_octets: self.downlink_octets.wrapping_sub(earlier.downlink_octets),
            downlink_packets: self.downlink_packets.wrapping_sub(earlier.downlink_packets),
        }
    }
}

/// A downlink packet's QoS flow (`DL_FLOWS`): the key of a packet of
/// session `session` from `remote` port `port` with IP protocol `proto`
/// (IPv6's next header), 0 (all zero) for any of them;
/// the value is the QFI. The program looks a packet up from the most
/// specific key to the least: remote, protocol and port; remote and
/// protocol; protocol and port; remote; protocol; any.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct FlowKey {
    /// The session's index.
    pub session: u32,
    /// The remote address as the packet holds it: IPv6, or IPv4 as
    /// [`remote_v4`] maps it.
    pub remote: [u8; 16],
    /// The remote port as it is in the packet (see [`be_port`]).
    pub port: u16,
    pub proto: u8,
    pub _pad: u8,
}

impl FlowKey {
    pub const SIZE: usize = 24;

    pub fn to_bytes(&self) -> [u8; Self::SIZE] {
        let mut b = [0u8; Self::SIZE];
        b[0..4].copy_from_slice(&self.session.to_ne_bytes());
        b[4..20].copy_from_slice(&self.remote);
        b[20..22].copy_from_slice(&self.port.to_ne_bytes());
        b[22] = self.proto;
        b
    }

    /// The keys a packet is looked up by, most specific first.
    pub fn lookups(session: u32, remote: [u8; 16], proto: u8, port: u16) -> [FlowKey; 6] {
        let k = |remote, proto, port| FlowKey {
            session,
            remote,
            port,
            proto,
            _pad: 0,
        };
        let any = [0; 16];
        [
            k(remote, proto, port),
            k(remote, proto, 0),
            k(any, proto, port),
            k(remote, 0, 0),
            k(any, proto, 0),
            k(any, 0, 0),
        ]
    }
}

/// Ethernet PDU sessions' downlink QoS flows (ADR 0010): [`EthFlowKey`]
/// to a [`FlowValue`].
pub const ETH_FLOW_MAP: &str = "ETH_FLOWS";

/// A downlink frame's QoS flow on an Ethernet PDU session (Ethernet Packet
/// Filters, TS 29.244 §5.13.3A): of session `session`, from the peer MAC
/// address `mac` (the frame's source), with Ethertype `ethertype` and
/// outer VLAN ID `vlan` (both host order); all zero for any of them.
/// Every combination is looked up, and the match of the lowest
/// precedence wins.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EthFlowKey {
    pub session: u32,
    pub ethertype: u16,
    pub vlan: u16,
    pub mac: [u8; 6],
    pub _pad: [u8; 2],
}

impl EthFlowKey {
    pub const SIZE: usize = 16;

    pub fn to_bytes(&self) -> [u8; Self::SIZE] {
        let mut b = [0u8; Self::SIZE];
        b[0..4].copy_from_slice(&self.session.to_ne_bytes());
        b[4..6].copy_from_slice(&self.ethertype.to_ne_bytes());
        b[6..8].copy_from_slice(&self.vlan.to_ne_bytes());
        b[8..14].copy_from_slice(&self.mac);
        b
    }
}

/// The QoS flow a [`FlowKey`] leads to: its QFI and the precedence of the
/// PDR it is from. Of the keys a packet matches, the one with the lowest
/// precedence wins (TS 29.244 §5.2.1).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FlowValue {
    pub qfi: u8,
    /// For uplink flows, where the packets go (`ROUTE_*`).
    pub route: u8,
    /// The flow's RQI and PPI (downlink, see [`PPI_PRESENT`]).
    pub rqi: u8,
    pub ppi: u8,
    pub precedence: u32,
    /// For [`ROUTE_STEER`]: the Forwarding Policy's index in [`STEER_MAP`];
    /// for [`ROUTE_N6_TUNNEL`], the tunnel's in [`N6_TUNNEL_MAP`]; for
    /// [`ROUTE_REDIRECT`], the address's in [`REDIRECT_MAP`].
    pub index: u32,
}

/// The marks of a downlink packet's DL PDU session information beyond
/// its QFI (TS 38.415 §5.5.2.1), from its QER: `rqi` (non-zero: Reflective
/// QoS, TS 29.244 §8.2.88) and `ppi` (this flag and the Paging Policy
/// Indicator's value in the low 3 bits, §8.2.116; 0: none).
pub const PPI_PRESENT: u8 = 0x80;

impl FlowValue {
    pub const SIZE: usize = 12;

    pub fn to_bytes(&self) -> [u8; Self::SIZE] {
        let mut b = [0u8; Self::SIZE];
        b[0] = self.qfi;
        b[1] = self.route;
        b[2] = self.rqi;
        b[3] = self.ppi;
        b[4..8].copy_from_slice(&self.precedence.to_ne_bytes());
        b[8..12].copy_from_slice(&self.index.to_ne_bytes());
        b
    }
}

/// A port as the packet holds it, for [`FlowKey::port`].
pub fn be_port(port: u16) -> u16 {
    u16::from_ne_bytes(port.to_be_bytes())
}

/// A QoS flow's rate limit (`FLOW_POLICERS`) and usage count (`USAGE`):
/// the session's index and the QFI.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct FlowPolicerKey {
    pub session: u32,
    pub qfi: u8,
    /// In `USAGE`: the access the traffic went over, 0 or
    /// [`ACCESS_NON_3GPP`] (ATSSS, ADR 0014); 0 in `FLOW_POLICERS`.
    pub access: u8,
    pub _pad: [u8; 2],
}

impl FlowPolicerKey {
    pub const SIZE: usize = 8;

    pub fn to_bytes(&self) -> [u8; Self::SIZE] {
        let mut b = [0u8; Self::SIZE];
        b[0..4].copy_from_slice(&self.session.to_ne_bytes());
        b[4] = self.qfi;
        b[5] = self.access;
        b
    }
}

/// A token bucket: up to `rate` octets per second, in bursts of up to
/// `burst` octets. `rate` 0 is no limit. `tokens` and `last_ns` are the
/// program's state; userspace sets them to a full bucket.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Bucket {
    pub rate: u64,
    pub burst: u64,
    pub tokens: u64,
    pub last_ns: u64,
}

impl Bucket {
    /// A bucket that lets nothing through: a closed gate (TS 29.244
    /// §8.2.7). It refills at one octet a second into a burst of none.
    pub const fn closed() -> Self {
        Bucket {
            rate: 1,
            burst: 0,
            tokens: 0,
            last_ns: 0,
        }
    }

    /// A full bucket for `bits_per_second`, with a burst of 100 ms of
    /// traffic, at least 16 KiB.
    pub fn for_rate(bits_per_second: u64) -> Self {
        let rate = bits_per_second / 8;
        let burst = (rate / 10).max(16 * 1024);
        Bucket {
            rate,
            burst,
            tokens: burst,
            last_ns: 0,
        }
    }
}

/// A packet rate limit (TS 29.244 §5.4.15): at most `max` packets in a
/// window of `unit_ns`, the current one started at `start_ns` (the
/// programs' clock, `bpf_ktime_get_ns`) with `count` packets so far.
/// Until `initial_end_ns`, if not 0, a Packet Rate Status's limit,
/// `initial` packets, applies instead (counted in `count` too). With
/// neither, no limit.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RateWindow {
    pub max: u64,
    pub unit_ns: u64,
    pub start_ns: u64,
    pub count: u64,
    pub initial: u64,
    pub initial_end_ns: u64,
}

/// How many packet rate limits a session has per direction (a QER for
/// small data rate control, and one for serving PLMN rate control).
pub const RATE_WINDOWS: usize = 2;

/// A session's packet rate limits (`PACKET_RATES`): a packet must be
/// within all of its direction's.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PacketRates {
    pub uplink: [RateWindow; RATE_WINDOWS],
    pub downlink: [RateWindow; RATE_WINDOWS],
}

impl PacketRates {
    pub const SIZE: usize = 4 * 48;

    fn windows(&self) -> [&RateWindow; 2 * RATE_WINDOWS] {
        [&self.uplink[0], &self.uplink[1], &self.downlink[0], &self.downlink[1]]
    }

    pub fn to_bytes(&self) -> [u8; Self::SIZE] {
        let mut b = [0u8; Self::SIZE];
        for (i, w) in self.windows().into_iter().enumerate() {
            for (j, v) in [w.max, w.unit_ns, w.start_ns, w.count, w.initial, w.initial_end_ns]
                .into_iter()
                .enumerate()
            {
                let at = i * 48 + j * 8;
                b[at..at + 8].copy_from_slice(&v.to_ne_bytes());
            }
        }
        b
    }

    pub fn from_bytes(b: &[u8; Self::SIZE]) -> Self {
        let w = |i: usize| {
            let v = |j: usize| {
                let at = i * 48 + j * 8;
                let mut o = [0u8; 8];
                o.copy_from_slice(&b[at..at + 8]);
                u64::from_ne_bytes(o)
            };
            RateWindow {
                max: v(0),
                unit_ns: v(1),
                start_ns: v(2),
                count: v(3),
                initial: v(4),
                initial_end_ns: v(5),
            }
        };
        PacketRates {
            uplink: [w(0), w(1)],
            downlink: [w(2), w(3)],
        }
    }
}

/// A UE's rate limits, per direction.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Policer {
    pub uplink: Bucket,
    pub downlink: Bucket,
    /// Non-zero for a GBR QoS flow, whose traffic the session's AMBR does
    /// not limit (TS 23.501 §5.7.2.6).
    pub gbr: u64,
}

impl Policer {
    pub const SIZE: usize = 72;

    pub fn to_bytes(&self) -> [u8; Self::SIZE] {
        let mut b = [0u8; Self::SIZE];
        for (i, v) in [
            self.uplink.rate,
            self.uplink.burst,
            self.uplink.tokens,
            self.uplink.last_ns,
            self.downlink.rate,
            self.downlink.burst,
            self.downlink.tokens,
            self.downlink.last_ns,
        ]
        .iter()
        .enumerate()
        {
            b[i * 8..i * 8 + 8].copy_from_slice(&v.to_ne_bytes());
        }
        b[64..72].copy_from_slice(&self.gbr.to_ne_bytes());
        b
    }

    pub fn from_bytes(b: &[u8; Self::SIZE]) -> Self {
        let w = |i: usize| {
            let mut o = [0u8; 8];
            o.copy_from_slice(&b[i * 8..i * 8 + 8]);
            u64::from_ne_bytes(o)
        };
        Policer {
            uplink: Bucket {
                rate: w(0),
                burst: w(1),
                tokens: w(2),
                last_ns: w(3),
            },
            downlink: Bucket {
                rate: w(4),
                burst: w(5),
                tokens: w(6),
                last_ns: w(7),
            },
            gbr: w(8),
        }
    }
}
