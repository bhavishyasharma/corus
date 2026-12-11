//! The UPF's XDP programs (TS 29.281 GTP-U, TS 38.415 PDU session container).
//!
//! - `upf_n3`, on the N3 interface: a G-PDU to this UPF's N3 address (IPv4
//!   or IPv6) and UDP port 2152 whose TEID has an uplink rule loses its
//!   outer IP/UDP/GTP-U headers and goes on to the kernel, which routes the UE's
//!   packet towards the data network (N6). Passed to userspace instead:
//!   G-PDUs on unknown TEIDs (it answers with an Error Indication), with an
//!   extension header that must be understood and is not (a Supported
//!   Extension Headers Notification), or in IPv4 fragments (the kernel
//!   reassembles them and userspace forwards them), with an UL PDU session
//!   container flagged QMP (QoS monitoring time stamps); GTP-U signalling.
//! - `upf_n6`, on the N6 interface: an IPv4 or IPv6 packet to a UE with a
//!   downlink rule (by its address, or its /64) gets outer IPv4 or
//!   IPv6/UDP/GTP-U headers, as the gNB's address is (with a PDU session
//!   container holding the QFI, and the FAR's DSCP; over IPv6, the UDP
//!   checksum) and is redirected out of the N3 interface to the gNB. One
//!   too long for the N3 MTU once encapsulated goes to userspace, which
//!   sends it fragmented. It is also on each
//!   N6-LAN's interface (traffic steering): packets coming back from
//!   there to UEs are downlink like any other.
//! - Traffic steering: an uplink packet whose flow is `ROUTE_STEER` goes
//!   straight out of its Forwarding Policy's interface to its next hop
//!   (`STEERS`).
//! - N6 tunnelling: an uplink packet whose flow is `ROUTE_N6_TUNNEL` gets
//!   an outer IPv4 or UDP/IPv4 header for the tunnel's endpoint and goes
//!   out of N6 to its next hop (`N6_TUNNELS`). On N6, a packet from a
//!   known endpoint (`N6_ENDPOINTS`) loses its outer header first.
//! - Traffic redirection: an uplink IPv4 packet whose flow is
//!   `ROUTE_REDIRECT` gets the redirect address (`REDIRECTS`) as its
//!   destination, checksums updated, and the original goes in
//!   `REDIRECTED` by connection; a downlink packet of that connection gets
//!   it back as its source.
//!
//! - Ethernet PDU sessions (ADR 0010): an uplink frame goes out of its
//!   data network's interface as it is (`ETHERNET_NETWORKS`), its source
//!   MAC address reported (`LEARNED`) unless it is the session's in
//!   `MACS`. `upf_n6_ethernet`, on those interfaces, sends a unicast frame
//!   to a MAC address in `MACS` whole in its session's tunnel
//!   (`ETHERNET_DOWNLINK`). It answers ARP requests and Neighbour
//!   Solicitations for addresses in `PROXIES` itself (`XDP_TX`), and
//!   copies other group-addressed frames to userspace (the `BUFFERED`
//!   ring, flagged `BUFFERED_FLOOD`), which sends them to the network's
//!   sessions. The uplink reports the IP addresses in UEs' ARP and
//!   Neighbour Discovery frames too, for userspace to proxy for.
//!
//! - A downlink packet for a UE in CM-IDLE (an `ACTION_BUFFER` rule) is
//!   copied to a ring buffer for userspace to hold, and dropped.
//! - QoS flows: a downlink packet for a UE with flows is looked up in
//!   `DL_FLOWS` by its source address, protocol and source port; of the
//!   keys it matches, the one of the PDR with the lowest precedence gives
//!   its QFI. An uplink G-PDU marked with a QFI other than the default
//!   flow's must match an uplink filter of that flow (`UL_FLOWS`). A flow
//!   with a policer in `FLOW_POLICERS` is held to its MBR (a closed gate
//!   being a bucket that lets nothing through); a GBR flow's traffic is not
//!   held to the session's AMBR.
//!
//! - Redundant transmission on N3 (ADR 0013): a downlink packet of a QoS
//!   flow in `REDUNDANT` gets the flow's next DL QFI Sequence Number in
//!   its PDU session container and is copied, with the number and the
//!   flow's second tunnel, to `REDUNDANT_COPIES` for userspace to send
//!   down that tunnel. An uplink G-PDU of a flow in `ELIMINATE` whose UL
//!   QFI Sequence Number was already seen (on either tunnel, on any CPU)
//!   is dropped. Both use 64-bit compare-and-swap (BPF_ATOMIC, Linux 5.12), not helpers.
//!
//! Only helpers that are not GPL-only are used (map lookups,
//! `bpf_xdp_adjust_head`, `bpf_redirect`, `bpf_xdp_load_bytes`, `bpf_csum_diff` and the ring
//! buffer's), and the object declares its licence as corus does.
#![no_std]
#![no_main]
// Atomic instructions: the BPF target's core has no atomic types.
#![allow(internal_features)]
#![feature(core_intrinsics)]

use core::intrinsics::{AtomicOrdering, atomic_cxchg};
use core::mem::size_of;
use core::ptr;

use aya_ebpf::bindings::BPF_F_NO_PREALLOC;
use aya_ebpf::bindings::xdp_action::{XDP_DROP, XDP_PASS, XDP_TX};
use aya_ebpf::helpers::{
    bpf_csum_diff, bpf_ktime_get_ns, bpf_redirect, bpf_xdp_adjust_head, bpf_xdp_load_bytes, bpf_xdp_store_bytes,
};
use aya_ebpf::macros::{map, xdp};
use aya_ebpf::maps::lpm_trie::Key as LpmKey;
use aya_ebpf::maps::{Array, HashMap, LpmTrie, LruHashMap, PerCpuArray, PerCpuHashMap, RingBuf};
use aya_ebpf::programs::XdpContext;
use core::ffi::c_void;
use corus_upf_common::{
    ACCESS_MULTI, ACCESS_NON_3GPP, ACTION_BUFFER, ACTION_FORWARD, ACTION_RELAY, ACTION_TUNNEL, BUFFERED_FLOOD,
    BUFFERED_MAX, BUFFERED_RECORD, BUFFERED_SPACE, BUFFERED_UPLINK, Bucket, CONFIG_ENTRIES, CONFIG_FRAMED_ROUTES,
    CONFIG_MULTI_ACCESS, CONFIG_N3_ADDRESS, CONFIG_N3_ADDRESS6, CONFIG_N3_MTU, CONFIG_N6_TUNNELS6, CONFIG_PMF_ADDRESS,
    CONFIG_PMF_ADDRESS6, CONFIG_REDIRECTING, CONFIG_REDUNDANT, COUNTER_DOWNLINK, COUNTER_DROPPED, COUNTER_UPLINK,
    COUNTERS, DownlinkRule, ELIMINATION_WINDOW, ETHERNET_NETWORKS, EthFlowKey, FlowKey, FlowPolicerKey, FlowValue,
    GTPU_PORT, LEARNED_RECORD, LINK_LOCAL6, MacEntry, MacKey, N6_TUNNELS as N6_TUNNEL_ENTRIES, N6Endpoint, N6Endpoint6,
    N6Tunnel, NO_ACCESS, PPI_PRESENT, PacketRates, Policer, ProxyKey, RATE_WINDOWS, REDIRECTS as REDIRECT_ENTRIES,
    REDUNDANT_RECORD, ROUTE_CP, ROUTE_LOCAL, ROUTE_N6_TUNNEL, ROUTE_REDIRECT, ROUTE_STEER, ROUTE_TUNNEL, RateWindow,
    RedirectKey, Redundant, SEEN, STEERS as STEER_ENTRIES, Steer, UplinkRule, Usage, redundancy_key, remote_v4,
};

#[unsafe(no_mangle)]
#[unsafe(link_section = "license")]
static LICENSE: [u8; 14] = *b"AGPL-3.0-only\0";

#[map(name = "UPLINK")]
static UPLINK: HashMap<u32, UplinkRule> = HashMap::with_max_entries(65_536, 0);

#[map(name = "DOWNLINK")]
static DOWNLINK: HashMap<u32, DownlinkRule> = HashMap::with_max_entries(65_536, 0);

/// Downlink rules for IPv6 packets, by the UE's /64 (`DOWNLINK6_MAP`).
#[map(name = "DOWNLINK6")]
static DOWNLINK6: HashMap<u64, DownlinkRule> = HashMap::with_max_entries(65_536, 0);

/// The tunnels of `ACTION_TUNNEL` rules, by TEID (`TUNNEL_MAP`).
#[map(name = "TUNNELS")]
static TUNNELS: HashMap<u32, DownlinkRule> = HashMap::with_max_entries(65_536, 0);

/// Downlink packets for `ACTION_BUFFER` rules (`BUFFER_MAP`), and those too
/// long for N3, for userspace. Ring buffer helpers are not GPL-only.
#[map(name = "BUFFERED")]
static BUFFERED: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);

/// Rate limits per session (`POLICER_MAP`): its AMBR.
#[map(name = "POLICERS")]
static POLICERS: HashMap<u32, Policer> = HashMap::with_max_entries(65_536, 0);

/// QoS flows of downlink packets (`FLOW_MAP`).
#[map(name = "DL_FLOWS")]
static DL_FLOWS: HashMap<FlowKey, FlowValue> = HashMap::with_max_entries(65_536, 0);

/// QoS flows of uplink packets (`UL_FLOW_MAP`).
#[map(name = "UL_FLOWS")]
static UL_FLOWS: HashMap<FlowKey, FlowValue> = HashMap::with_max_entries(65_536, 0);

/// Packet rate limits per session (`PACKET_RATE_MAP`).
#[map(name = "PACKET_RATES")]
static PACKET_RATES: HashMap<u32, PacketRates> = HashMap::with_max_entries(65_536, 0);

/// Rate limits per QoS flow (`FLOW_POLICER_MAP`): the flow's MBR and gates.
#[map(name = "FLOW_POLICERS")]
static FLOW_POLICERS: HashMap<FlowPolicerKey, Policer> = HashMap::with_max_entries(65_536, 0);

/// Traffic per UE and QoS flow (`USAGE_MAP`), for usage reporting.
#[map(name = "USAGE")]
static USAGE: PerCpuHashMap<FlowPolicerKey, Usage> = PerCpuHashMap::with_max_entries(65_536, 0);

/// This UPF's settings (`CONFIG_MAP`).
/// Where steered uplink packets go, by Forwarding Policy index.
#[map(name = "STEERS")]
static STEERS: Array<Steer> = Array::with_max_entries(STEER_ENTRIES, 0);

#[map(name = "N6_TUNNELS")]
static N6_TUNNELS: Array<N6Tunnel> = Array::with_max_entries(N6_TUNNEL_ENTRIES, 0);

#[map(name = "N6_ENDPOINTS")]
static N6_ENDPOINTS: HashMap<N6Endpoint, u32> = HashMap::with_max_entries(N6_TUNNEL_ENTRIES, 0);

/// N6 tunnel endpoints over IPv6.
#[map(name = "N6_ENDPOINTS6")]
static N6_ENDPOINTS6: HashMap<N6Endpoint6, u32> = HashMap::with_max_entries(N6_TUNNEL_ENTRIES, 0);

/// The `N6_ENDPOINTS6` key of a downlink packet, off the stack.
#[map(name = "ENDPOINT6_KEY")]
static ENDPOINT6_KEY: PerCpuArray<N6Endpoint6> = PerCpuArray::with_max_entries(1, 0);

/// Non-IP sessions' IPv6 addresses, by session (`NON_IP_MAP`, ADR 0010).
#[map(name = "NON_IP_SOURCES")]
static NON_IP_SOURCES: HashMap<u32, [u8; 16]> = HashMap::with_max_entries(65_536, 0);

/// Framed routes (TS 23.501 §5.6.14), by longest prefix: to the session's
/// UE address (`DOWNLINK`'s key) or /64 (`DOWNLINK6`'s).
#[map(name = "FRAMED4")]
static FRAMED4: LpmTrie<u32, u32> = LpmTrie::with_max_entries(65_536, 0);
#[map(name = "FRAMED6")]
static FRAMED6: LpmTrie<[u8; 16], u64> = LpmTrie::with_max_entries(65_536, 0);
/// Their lookup keys, off the stack.
#[map(name = "FRAMED_KEY4")]
static FRAMED_KEY4: PerCpuArray<LpmKey<u32>> = PerCpuArray::with_max_entries(1, 0);
#[map(name = "FRAMED_KEY6")]
static FRAMED_KEY6: PerCpuArray<LpmKey<[u8; 16]>> = PerCpuArray::with_max_entries(1, 0);

/// Where outer headers over IPv6 are built, off the stack: Ethernet, IPv6
/// and UDP (62 octets), then GTP-U, if any; from [`HEADERS_PSEUDO`], the
/// pseudo-header and UDP header their checksum covers. At [`TAIL`] after
/// the GTP-U header's place (beyond the pseudo-header, over IPv4 and over
/// IPv6 alike), the PDU session container's last five octets with the DL
/// QFI Sequence Number [`redundant_copy`] took ([`number_image`]): zeros
/// otherwise.
#[map(name = "HEADERS")]
static HEADERS: PerCpuArray<[u8; HEADERS_GTP + TAIL + 5]> = PerCpuArray::with_max_entries(1, 0);
const TAIL: usize = 100;
const HEADERS_GTP: usize = ETH + IPV6 + UDP;
const HEADERS_PSEUDO: usize = 88;

#[map(name = "REDIRECTS")]
static REDIRECTS: Array<u32> = Array::with_max_entries(REDIRECT_ENTRIES, 0);

#[map(name = "REDIRECTED")]
static REDIRECTED: LruHashMap<RedirectKey, u32> = LruHashMap::with_max_entries(65_536, 0);

/// Ethernet data networks' interfaces, by index (ADR 0010).
#[map(name = "ETHERNET_NETWORKS")]
static ETHERNET_NETWORKS_MAP: Array<u32> = Array::with_max_entries(ETHERNET_NETWORKS, 0);

/// MAC addresses behind Ethernet PDU sessions' UEs, to the session.
#[map(name = "MACS")]
static MACS: HashMap<MacKey, MacEntry> = HashMap::with_max_entries(65_536, 0);

/// Ethernet PDU sessions' downlink rules, by session.
/// Ethernet PDU sessions' downlink QoS flows (Ethernet Packet Filters).
#[map(name = "ETH_FLOWS")]
static ETH_FLOWS: HashMap<EthFlowKey, FlowValue> = HashMap::with_max_entries(65_536, 0);

/// `eth_flow`'s `ETH_FLOWS` keys (the frame's, and the one looked up),
/// off the stack.
#[map(name = "ETH_FLOW_KEY")]
static ETH_FLOW_KEY: PerCpuArray<[EthFlowKey; 2]> = PerCpuArray::with_max_entries(1, 0);

#[map(name = "ETHERNET_DOWNLINK")]
static ETHERNET_DOWNLINK: HashMap<u32, DownlinkRule> = HashMap::with_max_entries(65_536, 0);

/// Addresses whose ARP requests and Neighbour Solicitations the program
/// answers, to the MAC address to answer with.
#[map(name = "PROXIES")]
static PROXIES: HashMap<ProxyKey, [u8; 8]> = HashMap::with_max_entries(65_536, 0);

/// `ethernet_group`'s `PROXIES` key, and room for an address it moves:
/// off the stack.
#[map(name = "PROXY_KEY")]
static PROXY_KEY: PerCpuArray<[ProxyKey; 2]> = PerCpuArray::with_max_entries(1, 0);

/// Source MAC addresses for userspace to learn.
#[map(name = "LEARNED")]
static LEARNED: RingBuf = RingBuf::with_byte_size(16 * 1024, 0);

#[map(name = "CONFIG")]
static CONFIG: Array<u32> = Array::with_max_entries(CONFIG_ENTRIES, 0);

/// Redundant transmission (ADR 0013): the second downlink tunnel of
/// duplicated QoS flows, and their numbering (`REDUNDANT_MAP`).
#[map(name = "REDUNDANT")]
static REDUNDANT: HashMap<u64, Redundant> = HashMap::with_max_entries(65_536, 0);

/// The windows of UL QFI Sequence Numbers seen, by uplink QoS flow
/// (`ELIMINATE_MAP`); allocated as flows are added.
#[map(name = "ELIMINATE")]
static ELIMINATE: HashMap<u64, [u64; ELIMINATION_WINDOW]> = HashMap::with_max_entries(16_384, BPF_F_NO_PREALLOC);

/// ATSSS (ADR 0014): the share over 3GPP access of multi-access QoS
/// flows' downlink (`STEERING_MAP`), and their non-3GPP access's tunnel
/// (`ACCESS_RULES_MAP`).
#[map(name = "STEERING")]
static STEERING: HashMap<u64, u32> = HashMap::with_max_entries(65_536, 0);
#[map(name = "ACCESS_RULES")]
static ACCESS_RULES: HashMap<u64, DownlinkRule> = HashMap::with_max_entries(65_536, 0);

/// Downlink packets for userspace to send down their flow's second
/// tunnel (`REDUNDANT_COPIES_MAP`).
#[map(name = "REDUNDANT_COPIES")]
static REDUNDANT_COPIES: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);

#[map(name = "COUNTERS")]
static COUNTERS_MAP: PerCpuArray<u64> = PerCpuArray::with_max_entries(COUNTERS, 0);

/// Room to load packet octets into for checksumming (`bpf_csum_diff` takes
/// at most 512 octets at a time).
#[map(name = "SCRATCH")]
static SCRATCH: PerCpuArray<[u8; CHUNK]> = PerCpuArray::with_max_entries(1, 0);

/// `learn`'s `MACS` key: off its stack, which with `upf_n3`'s is at the
/// verifier's limit for a call chain.
#[map(name = "LEARN_KEY")]
static LEARN_KEY: PerCpuArray<MacKey> = PerCpuArray::with_max_entries(1, 0);

const ETH: usize = 14;
const IPV4: usize = 20;
const UDP: usize = 8;
const ETH_P_IPV4: u16 = 0x0800;
const ETH_P_IPV6: u16 = 0x86dd;
/// VLAN tags: 802.1Q (a C-TAG) and 802.1ad (an S-TAG).
const ETH_P_8021Q: u16 = 0x8100;
const ETH_P_8021AD: u16 = 0x88a8;
const ETH_P_ARP: u16 = 0x0806;
const IPPROTO_ICMPV6: u8 = 58;
/// ICMPv6 Neighbour Discovery types (RFC 4861): Router Solicitation to
/// Neighbour Advertisement.
const ND_ROUTER_SOLICITATION: u8 = 133;
const ND_NEIGHBOUR_SOLICITATION: u8 = 135;
const ND_NEIGHBOUR_ADVERTISEMENT: u8 = 136;
const IPV6: usize = 40;
const IPPROTO_UDP: u8 = 17;
const IPPROTO_TCP: u8 = 6;
const IPPROTO_IPIP: u8 = 4;
const IPPROTO_IPV6: u8 = 41;
/// GTP-U message type of a G-PDU (TS 29.281 §6.1).
const G_PDU: u8 = 0xff;
/// Octets checksummed at a time, and at most how many times: packets of up
/// to 4 KiB (an XDP frame is a page).
const CHUNK: usize = 512;
const CHUNKS: usize = 8;
/// PDU Session Container extension header type (TS 29.281 §5.2.1).
const PDU_SESSION_CONTAINER: u8 = 0x85;

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

/// A pointer to `T` at `offset`, if it lies within the packet.
#[inline(always)]
fn at<T>(ctx: &XdpContext, offset: usize) -> Result<*mut T, ()> {
    let start = ctx.data();
    if start + offset + size_of::<T>() > ctx.data_end() {
        return Err(());
    }
    Ok((start + offset) as *mut T)
}

#[inline(always)]
fn byte(ctx: &XdpContext, offset: usize) -> Result<u8, ()> {
    Ok(unsafe { *at::<u8>(ctx, offset)? })
}

#[inline(always)]
fn be16(ctx: &XdpContext, offset: usize) -> Result<u16, ()> {
    Ok(u16::from_be(unsafe { ptr::read_unaligned(at::<u16>(ctx, offset)?) }))
}

/// Four octets as they are in the packet (see corus-upf-common).
#[inline(always)]
fn raw32(ctx: &XdpContext, offset: usize) -> Result<u32, ()> {
    Ok(unsafe { ptr::read_unaligned(at::<u32>(ctx, offset)?) })
}

/// Eight octets as they are in the packet: an IPv6 address's /64.
#[inline(always)]
fn raw64(ctx: &XdpContext, offset: usize) -> Result<u64, ()> {
    Ok(unsafe { ptr::read_unaligned(at::<u64>(ctx, offset)?) })
}

/// The length of the IP packet after the Ethernet header: IPv4's total
/// length, or IPv6's payload length and its header.
#[inline(always)]
fn ip_len(ctx: &XdpContext, ipv6: bool) -> Result<usize, ()> {
    Ok(if ipv6 {
        IPV6 + be16(ctx, ETH + 4)? as usize
    } else {
        be16(ctx, ETH + 2)? as usize
    })
}

/// A setting from `CONFIG`; 0 if unset.
#[inline(always)]
fn config(index: u32) -> u32 {
    CONFIG.get(index).copied().unwrap_or(0)
}

/// Whether the UE's rate limit in this direction lets a packet of `octets`
/// through, taking the octets from its token bucket. Without a policer, or
/// with rate 0, every packet passes. The bucket is shared by the CPUs
/// without a lock, so concurrent packets may overshoot it slightly.
#[inline(always)]
fn within_rate(session: u32, octets: u64, uplink: bool) -> bool {
    match POLICERS.get_ptr_mut(&session) {
        Some(p) => take(p, octets, uplink),
        None => true,
    }
}

/// Whether the session's packet rate limits in this direction (TS 29.244
/// §5.4.15) let one more packet through; if so, it is counted in each.
/// Shared by the CPUs without a lock, as the policers are.
#[inline(always)]
fn within_packet_rate(session: u32, uplink: bool) -> bool {
    let Some(r) = PACKET_RATES.get_ptr_mut(&session) else {
        return true;
    };
    let now = unsafe { bpf_ktime_get_ns() };
    let windows = unsafe { if uplink { &mut (*r).uplink } else { &mut (*r).downlink } };
    let mut open = true;
    let mut i = 0;
    while i < RATE_WINDOWS {
        open &= window_open(&mut windows[i], now);
        i += 1;
    }
    if open {
        i = 0;
        while i < RATE_WINDOWS {
            windows[i].count += 1;
            i += 1;
        }
    }
    open
}

/// Whether a packet rate window has room at `now`, starting a new window
/// once the last is over, or once a Packet Rate Status's validity ends.
#[inline(always)]
fn window_open(w: &mut RateWindow, now: u64) -> bool {
    if w.initial_end_ns != 0 {
        if now < w.initial_end_ns {
            return w.count < w.initial;
        }
        w.initial_end_ns = 0;
        w.start_ns = now;
        w.count = 0;
    }
    if w.max == 0 {
        return true;
    }
    if now.wrapping_sub(w.start_ns) >= w.unit_ns {
        w.start_ns = now;
        w.count = 0;
    }
    w.count < w.max
}

/// The policer of the UE's QoS flow `qfi`, if it has one: whether the
/// packet is within its rate, and whether the flow is GBR.
#[inline(always)]
fn flow_policer(session: u32, qfi: u8, octets: u64, uplink: bool) -> (bool, bool) {
    let key = FlowPolicerKey {
        session,
        qfi,
        access: 0,
        _pad: [0; 2],
    };
    match FLOW_POLICERS.get_ptr_mut(&key) {
        Some(p) => (take(p, octets, uplink), unsafe { (*p).gbr } != 0),
        None => (true, false),
    }
}

/// Take `octets` from the policer's bucket for the direction, if it has
/// them.
#[inline(always)]
fn take(p: *mut Policer, octets: u64, uplink: bool) -> bool {
    let b: &mut Bucket = unsafe { if uplink { &mut (*p).uplink } else { &mut (*p).downlink } };
    if b.rate == 0 {
        return true;
    }
    let now = unsafe { bpf_ktime_get_ns() };
    // At most a second of refill, so the product stays in 64 bits.
    let elapsed = now.saturating_sub(b.last_ns).min(1_000_000_000);
    let refill = elapsed * b.rate / 1_000_000_000;
    if refill > 0 {
        b.tokens = (b.tokens + refill).min(b.burst);
        b.last_ns = now;
    }
    if b.tokens >= octets {
        b.tokens -= octets;
        true
    } else {
        false
    }
}

/// Add one packet of `octets` to the usage of the UE's QoS flow `qfi`, in
/// its direction, over `access` (0, or [`ACCESS_NON_3GPP`] for an MA PDU
/// session's non-3GPP access). A flow with no entry (no session asked for
/// usage) is not counted.
fn add_usage(session: u32, qfi: u8, octets: u64, uplink: bool, access: u8) {
    usage(session, qfi, octets, uplink, access)
}

/// [`add_usage`], inlined: for a function a call deeper would take the
/// call chain over the verifier's stack limit.
#[inline(always)]
fn usage(session: u32, qfi: u8, octets: u64, uplink: bool, access: u8) {
    let key = FlowPolicerKey {
        session,
        qfi,
        access,
        _pad: [0; 2],
    };
    if let Some(u) = USAGE.get_ptr_mut(&key) {
        // This CPU's own copy: no other CPU writes it.
        unsafe {
            if uplink {
                (*u).uplink_octets += octets;
                (*u).uplink_packets += 1;
            } else {
                (*u).downlink_octets += octets;
                (*u).downlink_packets += 1;
            }
        }
    }
}

fn count(index: u32) {
    if let Some(c) = COUNTERS_MAP.get_ptr_mut(index) {
        unsafe { *c += 1 };
    }
}

/// The QoS flow of a packet in `flows`: of the keys for `ue`, `remote`,
/// `proto` and `port` it matches, the one of the lowest precedence.
#[inline(always)]
fn best_flow(
    flows: &HashMap<FlowKey, FlowValue>,
    session: u32,
    remote: [u8; 16],
    proto: u8,
    port: u16,
) -> Option<FlowValue> {
    let mut best: Option<FlowValue> = None;
    for key in FlowKey::lookups(session, remote, proto, port).iter() {
        if let Some(v) = unsafe { flows.get(key) }
            && best.is_none_or(|b| v.precedence < b.precedence)
        {
            best = Some(*v);
        }
    }
    best
}

/// The protocol and, for TCP, UDP and SCTP without IPv4 options or IPv6
/// extension headers, the port at `port_offset` in the transport header
/// (source or destination) of the IP packet at `ETH`.
#[inline(always)]
fn proto_port(ctx: &XdpContext, ipv6: bool, port_offset: usize) -> Result<(u8, u16), ()> {
    let (proto, transport) = if ipv6 {
        (byte(ctx, ETH + 6)?, true)
    } else {
        (byte(ctx, ETH + 9)?, byte(ctx, ETH)? == 0x45)
    };
    let header = if ipv6 { IPV6 } else { IPV4 };
    let port = if transport && matches!(proto, 6 | 17 | 132) {
        unsafe { ptr::read_unaligned(at::<u16>(ctx, ETH + header + port_offset)?) }
    } else {
        0
    };
    Ok((proto, port))
}

/// The remote address of the IP packet at `ETH` for the flow maps: its
/// source (`source`) or destination, IPv4 ones mapped as
/// corus-upf-common's `remote_v4` does.
#[inline(always)]
fn remote(ctx: &XdpContext, ipv6: bool, source: bool) -> Result<[u8; 16], ()> {
    if ipv6 {
        let offset = if source { ETH + 8 } else { ETH + 24 };
        return Ok(unsafe { ptr::read_unaligned(at::<[u8; 16]>(ctx, offset)?) });
    }
    let a = raw32(ctx, if source { ETH + 12 } else { ETH + 16 })?.to_ne_bytes();
    Ok(remote_v4(a))
}

/// The extension headers this UPF understands: the PDU session container.
#[inline(always)]
fn understood(ty: u8) -> bool {
    ty == PDU_SESSION_CONTAINER
}

/// One that must be understood by the receiving endpoint (TS 29.281
/// §5.2.1, the two most significant bits) and is not.
#[inline(always)]
fn not_understood(ty: u8) -> bool {
    !understood(ty) && ty & 0x80 != 0
}

/// What the GTP-U header of a G-PDU at `gtp` is: its length and the QFI of
/// its PDU session container (0 if none); `None` if it has an extension
/// header that must be understood and is not; an error if malformed or
/// longer than this program reads (a first extension header of up to 16
/// octets, then one of 4).
#[inline(always)]
fn gtp_header(ctx: &XdpContext, gtp: usize, flags: u8) -> Result<Option<(usize, u8)>, ()> {
    if flags & 0x07 == 0 {
        return Ok(Some((8, 0)));
    }
    let first = byte(ctx, gtp + 11)?;
    if flags & 0x04 == 0 || first == 0 {
        return Ok(Some((12, 0)));
    }
    if not_understood(first) {
        return Ok(None);
    }
    let qfi = if first == PDU_SESSION_CONTAINER {
        byte(ctx, gtp + 14)? & 0x3f
    } else {
        0
    };
    // Each length at its own fixed offset, which the verifier can check.
    match byte(ctx, gtp + 12)? {
        1 => second::<16>(ctx, gtp, qfi),
        2 => second::<20>(ctx, gtp, qfi),
        3 => second::<24>(ctx, gtp, qfi),
        4 => second::<28>(ctx, gtp, qfi),
        _ => Err(()),
    }
}

/// After a first extension header ending at `OFF`: none more, or one of 4
/// octets.
#[inline(always)]
fn second<const OFF: usize>(ctx: &XdpContext, gtp: usize, qfi: u8) -> Result<Option<(usize, u8)>, ()> {
    let next = byte(ctx, gtp + OFF - 1)?;
    if next == 0 {
        return Ok(Some((OFF, qfi)));
    }
    if not_understood(next) {
        return Ok(None);
    }
    if byte(ctx, gtp + OFF)? != 1 || byte(ctx, gtp + OFF + 3)? != 0 {
        return Err(());
    }
    let qfi = if next == PDU_SESSION_CONTAINER && qfi == 0 {
        byte(ctx, gtp + OFF + 2)? & 0x3f
    } else {
        qfi
    };
    Ok(Some((OFF + 4, qfi)))
}

#[xdp]
pub fn upf_n3(ctx: XdpContext) -> u32 {
    uplink(&ctx).unwrap_or(XDP_PASS)
}

fn uplink(ctx: &XdpContext) -> Result<u32, ()> {
    // G-PDUs over IPv4 without options, or over IPv6 with UDP right after
    // the fixed header (extension headers, fragments among them, are for
    // the kernel and userspace).
    let outer6 = match be16(ctx, 12)? {
        ETH_P_IPV4 if byte(ctx, ETH)? == 0x45 && byte(ctx, ETH + 9)? == IPPROTO_UDP => false,
        ETH_P_IPV6 if byte(ctx, ETH)? >> 4 == 6 && byte(ctx, ETH + 6)? == IPPROTO_UDP => true,
        _ => return Ok(XDP_PASS),
    };
    let outer = if outer6 { IPV6 } else { IPV4 };
    if be16(ctx, ETH + outer + 2)? != GTPU_PORT {
        return Ok(XDP_PASS);
    }
    // Not to this UPF's N3 address: not its traffic.
    if outer6 {
        let mut i = 0;
        while i < 4 {
            if raw32(ctx, ETH + 24 + 4 * i as usize)? != config(CONFIG_N3_ADDRESS6 + i) {
                return Ok(XDP_PASS);
            }
            i += 1;
        }
    } else {
        let n3 = config(CONFIG_N3_ADDRESS);
        if n3 != 0 && raw32(ctx, ETH + 16)? != n3 {
            return Ok(XDP_PASS);
        }
        // A fragment (more fragments, or an offset): the kernel reassembles
        // the G-PDU and userspace forwards it.
        if be16(ctx, ETH + 6)? & 0x3fff != 0 {
            return Ok(XDP_PASS);
        }
    }
    let gtp = ETH + outer + UDP;
    let flags = byte(ctx, gtp)?;
    if flags >> 5 != 1 || byte(ctx, gtp + 1)? != G_PDU {
        // GTP-U signalling (echo, error indication) is for userspace.
        return Ok(XDP_PASS);
    }
    let teid = raw32(ctx, gtp + 4)?;
    // A QoS monitoring packet: an UL PDU session container (PDU type 1)
    // with the QMP flag (TS 38.415 §5.5.2.2). Userspace reads its time
    // stamps (and forwards its T-PDU, if any); there is one a second per
    // monitored QoS flow. Checked first: with its time stamps the container
    // is longer than this program reads.
    if flags & 0x04 != 0 && byte(ctx, gtp + 11)? == PDU_SESSION_CONTAINER && byte(ctx, gtp + 13)? & 0xf8 == 0x18 {
        return Ok(XDP_PASS);
    }
    let (header, qfi) = match gtp_header(ctx, gtp, flags) {
        Ok(Some(h)) => h,
        // Userspace answers with the extension headers it supports.
        Ok(None) => return Ok(XDP_PASS),
        Err(()) => {
            count(COUNTER_DROPPED);
            return Ok(XDP_DROP);
        }
    };

    let Some(rule) = (unsafe { UPLINK.get(&teid) }) else {
        // No tunnel: userspace answers with an Error Indication (TS 29.281
        // §7.3.1), rate limited there.
        count(COUNTER_DROPPED);
        return Ok(XDP_PASS);
    };
    if rule.action == ACTION_RELAY {
        return Ok(XDP_PASS);
    }
    if rule.action != ACTION_FORWARD && rule.action != ACTION_TUNNEL {
        count(COUNTER_DROPPED);
        return Ok(XDP_DROP);
    }
    let rule = *rule;
    // Redundant transmission (ADR 0013): an UL PDU session container with
    // a UL QFI Sequence Number (SNP, no QMP: right after the QFI) whose
    // number this flow already had is the other tunnel's copy.
    if config(CONFIG_REDUNDANT) != 0
        && flags & 0x04 != 0
        && byte(ctx, gtp + 11)? == PDU_SESSION_CONTAINER
        && byte(ctx, gtp + 12)? >= 2
        && byte(ctx, gtp + 13)? & 0xf9 == 0x11
    {
        let sequence = u32::from(byte(ctx, gtp + 15)?) << 16
            | u32::from(byte(ctx, gtp + 16)?) << 8
            | u32::from(byte(ctx, gtp + 17)?);
        let flow = if qfi != 0 { qfi } else { rule.qfi };
        if duplicate(redundancy_key(rule.session, flow), sequence) {
            count(COUNTER_DROPPED);
            return Ok(XDP_DROP);
        }
    }
    // The inner packet's length, from the outer IP header's.
    let inner_len = if outer6 {
        (be16(ctx, ETH + 4)? as usize).saturating_sub(UDP + header)
    } else {
        (be16(ctx, ETH + 2)? as usize).saturating_sub(IPV4 + UDP + header)
    };
    // An Ethernet PDU session's frame (ADR 0010).
    if rule.ethernet != 0 {
        return ethernet_uplink(ctx, &rule, teid, outer + UDP + header, inner_len, qfi);
    }
    // A Non-IP (Unstructured) session's payload (ADR 0010) is not parsed:
    // it goes in UDP/IPv6 from the session's address to its N6 tunnel's
    // endpoint, below.
    if rule.n6_tunnel != 0 {
        // The payload now starts where an inner packet would, after room
        // for the Ethernet header the tunnel's replaces.
        if unsafe { bpf_xdp_adjust_head(ctx.ctx, (outer + UDP + header) as i32) } != 0 {
            return Err(());
        }
        let qfi = if qfi != 0 { qfi } else { rule.qfi };
        let tunnel = u64::from(rule.n6_tunnel - 1) | (inner_len as u64) << 32;
        return Ok(non_ip_uplink(
            ctx,
            tunnel,
            u64::from(rule.session) | u64::from(qfi) << 32,
        ));
    }
    // An MA PDU session's PMF message (ATSSS, ADR 0014): the whole G-PDU
    // goes to userspace, which answers it over the access it came on.
    if rule.access & ACCESS_MULTI != 0 && to_pmf(ctx, (ETH + outer + UDP + header) as u32) {
        return Ok(XDP_PASS);
    }
    // Into a tunnel, but too long for N3 once encapsulated anew: userspace
    // relays it, and the kernel fragments the outer packet.
    let mtu = config(CONFIG_N3_MTU) as usize;
    if rule.action == ACTION_TUNNEL
        && mtu != 0
        && unsafe { TUNNELS.get(&teid) }
            .is_some_and(|t| outer_len(t, ppp((t.rqi, t.ppi), rule.toward_ue == 0)) + inner_len > mtu)
    {
        return Ok(XDP_PASS);
    }

    // Keep the Ethernet header, drop the outer IP/UDP/GTP-U ones; then the
    // inner packet starts at a fixed offset.
    let eth: [u8; ETH] = unsafe { ptr::read_unaligned(at::<[u8; ETH]>(ctx, 0)?) };
    if unsafe { bpf_xdp_adjust_head(ctx.ctx, (outer + UDP + header) as i32) } != 0 {
        return Err(());
    }
    unsafe { ptr::write_unaligned(at::<[u8; ETH]>(ctx, 0)?, eth) };
    // The inner packet must be IPv4 or IPv6 from the UE (to it, for a
    // tunnel toward the UE): from its address or its /64, if the rule says
    // which (a rule with neither, as for indirect forwarding, takes any).
    let toward_ue = rule.toward_ue != 0;
    let ipv6 = match byte(ctx, ETH)? >> 4 {
        4 => false,
        6 => true,
        _ => {
            count(COUNTER_DROPPED);
            return Ok(XDP_DROP);
        }
    };
    let checked = rule.ue_ipv4 != 0 || rule.ue_ipv6 != 0;
    let mut from_ue = if ipv6 {
        rule.ue_ipv6 == raw64(ctx, if toward_ue { ETH + 24 } else { ETH + 8 })?
    } else {
        rule.ue_ipv4 == raw32(ctx, if toward_ue { ETH + 16 } else { ETH + 12 })?
    };
    // Or from a network behind the UE: one of its session's framed routes.
    if checked && !from_ue && config(CONFIG_FRAMED_ROUTES) != 0 {
        let at = match (ipv6, toward_ue) {
            (true, true) => ETH + 24,
            (true, false) => ETH + 8,
            (false, true) => ETH + 16,
            (false, false) => ETH + 12,
        };
        let key = framed(ctx, at as u32, u32::from(ipv6));
        from_ue = key != 0 && key == if ipv6 { rule.ue_ipv6 } else { u64::from(rule.ue_ipv4) };
    }
    // From the UE's link-local address: only for the CP function (a
    // Router Solicitation), as a flow says below.
    let link_local = ipv6 && !toward_ue && !from_ue && raw64(ctx, ETH + 8)? == LINK_LOCAL6;
    if checked && !from_ue && !link_local {
        count(COUNTER_DROPPED);
        return Ok(XDP_DROP);
    }
    // The frame's type was the outer header's: now the inner packet's.
    if ipv6 != outer6 {
        let ty = if ipv6 { ETH_P_IPV6 } else { ETH_P_IPV4 };
        unsafe { ptr::write_unaligned(at::<u16>(ctx, 12)?, ty.to_be()) };
    }
    // The uplink flow the packet matches: its QFI, and where it goes.
    let flow = if rule.flows != 0 && !toward_ue {
        let (proto, port) = proto_port(ctx, ipv6, 2)?;
        best_flow(&UL_FLOWS, rule.session, remote(ctx, ipv6, false)?, proto, port)
    } else {
        None
    };
    // For the CP function: userspace tunnels it there.
    if flow.is_some_and(|f| f.route == ROUTE_CP) {
        count(COUNTER_UPLINK);
        buffer(ctx, rule.session, ip_len(ctx, ipv6)?, BUFFERED_UPLINK);
        return Ok(XDP_DROP);
    }
    if link_local {
        count(COUNTER_DROPPED);
        return Ok(XDP_DROP);
    }
    // Marked with a QFI other than the default flow's: it must be the QFI
    // of the uplink flow the packet matches (TS 23.501 §5.7.1.1).
    if !toward_ue && qfi != 0 && rule.qfi != 0 && qfi != rule.qfi && flow.map(|f| f.qfi) != Some(qfi) {
        count(COUNTER_DROPPED);
        return Ok(XDP_DROP);
    }
    let octets = ip_len(ctx, ipv6)? as u64;
    let (within, gbr) = if qfi != 0 {
        flow_policer(rule.session, qfi, octets, !toward_ue)
    } else {
        (true, false)
    };
    if !within || (!gbr && !within_rate(rule.session, octets, !toward_ue)) {
        count(COUNTER_DROPPED);
        return Ok(XDP_DROP);
    }
    // The session's packet rate (small data rate control).
    if !within_packet_rate(rule.session, !toward_ue) {
        count(COUNTER_DROPPED);
        return Ok(XDP_DROP);
    }
    // Counted for the flow the packet was marked with, or the default one.
    let counted_qfi = if qfi != 0 { qfi } else { rule.qfi };
    // Steered to an N6-LAN (a Forwarding Policy): straight out of its
    // interface to its next hop. Until that is resolved, the kernel routes
    // the packet as any other.
    if let Some(f) = flow.filter(|f| f.route == ROUTE_STEER) {
        if let Some(steer) = STEERS.get(f.index) {
            let steer = *steer;
            if steer.ifindex != 0 {
                count(COUNTER_UPLINK);
                add_usage(rule.session, counted_qfi, octets, true, rule.access & ACCESS_NON_3GPP);
                unsafe {
                    ptr::write_unaligned(at::<[u8; 6]>(ctx, 0)?, steer.dmac);
                    ptr::write_unaligned(at::<[u8; 6]>(ctx, 6)?, steer.smac);
                }
                return Ok(unsafe { bpf_redirect(steer.ifindex, 0) } as u32);
            }
        }
    }
    // Through an N6 tunnel: an outer IPv4 (or UDP/IPv4) header for its
    // endpoint, straight out of N6 to the next hop.
    if let Some(f) = flow.filter(|f| f.route == ROUTE_N6_TUNNEL) {
        let Some(t) = N6_TUNNELS.get(f.index) else {
            count(COUNTER_DROPPED);
            return Ok(XDP_DROP);
        };
        if t.ifindex == 0 {
            // Its next hop is not resolved yet.
            count(COUNTER_DROPPED);
            return Ok(XDP_DROP);
        }
        count(COUNTER_UPLINK);
        add_usage(rule.session, counted_qfi, octets, true, rule.access & ACCESS_NON_3GPP);
        return if t.ipv6 != 0 {
            Ok(n6_tunnel6(ctx, f.index, octets as u32, 0, false))
        } else if t.port == 0 {
            n6_tunnel::<{ ETH + IPV4 }>(ctx, t, octets as usize, ipv6)
        } else {
            n6_tunnel::<{ ETH + IPV4 + UDP }>(ctx, t, octets as usize, ipv6)
        };
    }
    // Redirected: to the redirect address, for the kernel to route there.
    if let Some(f) = flow.filter(|f| f.route == ROUTE_REDIRECT)
        && !ipv6
        && let Some(server) = REDIRECTS.get(f.index)
    {
        let server = *server;
        let original = raw32(ctx, ETH + 16)?;
        if server != 0 && server != original {
            let (proto, ue_port, server_port) = ports4(ctx)?;
            readdress4(ctx, ETH + 16, original, server, proto)?;
            let key = RedirectKey {
                ue: raw32(ctx, ETH + 12)?,
                server,
                ue_port,
                server_port,
                proto,
                _pad: [0; 3],
            };
            let _ = REDIRECTED.insert(&key, &original, 0);
        }
    }
    let tunnel = match flow.map(|f| f.route) {
        Some(ROUTE_LOCAL | ROUTE_STEER | ROUTE_N6_TUNNEL | ROUTE_REDIRECT) => false,
        Some(ROUTE_TUNNEL) => true,
        _ => rule.action == ACTION_TUNNEL,
    };
    if !tunnel {
        count(COUNTER_UPLINK);
        add_usage(rule.session, counted_qfi, octets, true, rule.access & ACCESS_NON_3GPP);
        return Ok(XDP_PASS);
    }
    let Some(target) = (unsafe { TUNNELS.get(&teid) }) else {
        count(COUNTER_DROPPED);
        return Ok(XDP_DROP);
    };
    let target = *target;
    if target.ifindex == 0 {
        // Its next hop is not resolved yet.
        count(COUNTER_DROPPED);
        return Ok(XDP_DROP);
    }
    count(if toward_ue { COUNTER_DOWNLINK } else { COUNTER_UPLINK });
    add_usage(
        rule.session,
        counted_qfi,
        octets,
        !toward_ue,
        rule.access & ACCESS_NON_3GPP,
    );
    // The QFI goes with the packet; the container says its direction.
    let out_qfi = if qfi != 0 { qfi } else { target.qfi };
    encapsulate(
        ctx,
        &target,
        out_qfi,
        (target.rqi, target.ppi),
        !toward_ue,
        octets as usize,
        false,
    )
}

/// Copy the IP packet of `total` octets after the Ethernet header to
/// [`BUFFERED`]: its session's index, the length and the packet. Packets
/// that do not fit, or a full ring, are dropped and counted.
fn buffer(ctx: &XdpContext, session: u32, total: usize, flags: u32) {
    buffer_at(ctx, session, ETH, total, flags)
}

/// [`buffer`] for the `total` octets from `from`: an Ethernet PDU
/// session's frame, from 0.
#[inline(always)]
fn buffer_at(ctx: &XdpContext, session: u32, from: usize, total: usize, flags: u32) {
    let len = total as u32;
    if len == 0 || len as usize > BUFFERED_MAX {
        count(COUNTER_DROPPED);
        return;
    }
    // The same length, in a form whose bounds the verifier sees (1 to
    // BUFFERED_SPACE): LLVM may fold the checks above into one range check
    // on another register, which the verifier does not carry back.
    let len = ((len - 1) & (BUFFERED_SPACE as u32 - 1)) + 1;
    let Some(mut entry) = BUFFERED.reserve::<[u8; BUFFERED_RECORD]>(0) else {
        count(COUNTER_DROPPED);
        return;
    };
    let record = entry.as_mut_ptr() as *mut u8;
    unsafe {
        ptr::write_unaligned(record as *mut u32, session);
        ptr::write_unaligned(record.add(4) as *mut u32, len | flags);
    }
    let copied = unsafe { bpf_xdp_load_bytes(ctx.ctx, from as u32, record.add(8) as *mut c_void, len) };
    if copied == 0 {
        entry.submit(0);
    } else {
        entry.discard(0);
        count(COUNTER_DROPPED);
    }
}

/// The VLAN ID of the frame at the start of the packet: its outer tag's,
/// 0 if untagged.
#[inline(always)]
fn vlan(ctx: &XdpContext) -> Result<u16, ()> {
    Ok(match be16(ctx, 12)? {
        ETH_P_8021Q | ETH_P_8021AD => be16(ctx, 14)? & 0x0fff,
        _ => 0,
    })
}

/// An Ethernet PDU session's uplink G-PDU (ADR 0010), its GTP-U header
/// `strip` octets after the outer Ethernet header's and its frame
/// `inner_len` long: the frame goes out of the data network's interface as
/// it is (or on in a tunnel, as an IP packet does). A source MAC address
/// that is not the session's goes to userspace to learn.
#[inline(always)]
fn ethernet_uplink(
    ctx: &XdpContext,
    rule: &UplinkRule,
    teid: u32,
    strip: usize,
    inner_len: usize,
    qfi: u8,
) -> Result<u32, ()> {
    let toward_ue = rule.toward_ue != 0;
    let octets = inner_len as u64;
    // Without QoS flows of its own (Ethernet Packet Filters), an Ethernet
    // session's uplink has only the default QFI.
    if !toward_ue && rule.flows == 0 && qfi != 0 && rule.qfi != 0 && qfi != rule.qfi {
        count(COUNTER_DROPPED);
        return Ok(XDP_DROP);
    }
    let (within, gbr) = if qfi != 0 {
        flow_policer(rule.session, qfi, octets, !toward_ue)
    } else {
        (true, false)
    };
    if !within
        || (!gbr && !within_rate(rule.session, octets, !toward_ue))
        || !within_packet_rate(rule.session, !toward_ue)
    {
        count(COUNTER_DROPPED);
        return Ok(XDP_DROP);
    }
    let counted_qfi = if qfi != 0 { qfi } else { rule.qfi };
    if rule.action == ACTION_TUNNEL {
        let Some(target) = (unsafe { TUNNELS.get(&teid) }) else {
            count(COUNTER_DROPPED);
            return Ok(XDP_DROP);
        };
        let target = *target;
        if target.ifindex == 0 {
            count(COUNTER_DROPPED);
            return Ok(XDP_DROP);
        }
        // The frame after the outer Ethernet header, as an IP packet is.
        let eth: [u8; ETH] = unsafe { ptr::read_unaligned(at::<[u8; ETH]>(ctx, 0)?) };
        if unsafe { bpf_xdp_adjust_head(ctx.ctx, strip as i32) } != 0 {
            return Err(());
        }
        unsafe { ptr::write_unaligned(at::<[u8; ETH]>(ctx, 0)?, eth) };
        count(if toward_ue { COUNTER_DOWNLINK } else { COUNTER_UPLINK });
        add_usage(
            rule.session,
            counted_qfi,
            octets,
            !toward_ue,
            rule.access & ACCESS_NON_3GPP,
        );
        let out_qfi = if qfi != 0 { qfi } else { target.qfi };
        return encapsulate(
            ctx,
            &target,
            out_qfi,
            (target.rqi, target.ppi),
            !toward_ue,
            inner_len,
            false,
        );
    }
    let Some(ifindex) = ETHERNET_NETWORKS_MAP.get(rule.ethernet) else {
        count(COUNTER_DROPPED);
        return Ok(XDP_DROP);
    };
    let ifindex = *ifindex;
    if ifindex == 0 || toward_ue {
        count(COUNTER_DROPPED);
        return Ok(XDP_DROP);
    }
    // The frame alone.
    if unsafe { bpf_xdp_adjust_head(ctx.ctx, (ETH + strip) as i32) } != 0 {
        return Err(());
    }
    let source: [u8; 6] = unsafe { ptr::read_unaligned(at::<[u8; 6]>(ctx, 6)?) };
    // A group address is never a source; and a bridge forwards no frame to
    // a reserved link-local address (IEEE 802.1Q Table 8-1, ADR 0015).
    if source[0] & 0x01 != 0 || link_local(ctx)? {
        count(COUNTER_DROPPED);
        return Ok(XDP_DROP);
    }
    // Learning is a subprogram of its own: inlined, it overflows this
    // program's stack.
    let _ = learn(ctx, rule.session, ifindex);
    count(COUNTER_UPLINK);
    add_usage(rule.session, counted_qfi, octets, true, rule.access & ACCESS_NON_3GPP);
    Ok(unsafe { bpf_redirect(ifindex, 0) } as u32)
}

/// Reports an Ethernet session's uplink frame's source MAC address (on
/// the data network whose interface is `network`) to userspace to learn,
/// unless it is the session's in `MACS`, and with the IP address its ARP
/// or Neighbour Discovery message gives, if any. The frame is at the
/// start of the packet.
#[inline(never)]
fn learn(ctx: &XdpContext, session: u32, network: u32) -> Result<(), ()> {
    let source: [u8; 6] = unsafe { ptr::read_unaligned(at::<[u8; 6]>(ctx, 6)?) };
    let key = LEARN_KEY.get_ptr_mut(0).ok_or(())?;
    unsafe {
        *key = MacKey {
            network,
            vlan: vlan(ctx)?,
            mac: source,
        };
    }
    // The IP address behind it, from ARP and Neighbour Discovery (for
    // proxying), every time: they are few. Where it is, and its family;
    // the record ([`Learned`]) is filled in the ring buffer itself.
    let l2 = l2_len(ctx)?;
    let (family, from) = match be16(ctx, l2 - 2)? {
        ETH_P_ARP => (4u8, l2 + 14),
        ETH_P_IPV6
            if byte(ctx, l2 + 6)? == IPPROTO_ICMPV6
                && (ND_ROUTER_SOLICITATION..=ND_NEIGHBOUR_ADVERTISEMENT).contains(&byte(ctx, l2 + 40)?) =>
        {
            // An advertisement's target, else the sender's own address
            // (none: ::, as in duplicate address detection).
            let from = if byte(ctx, l2 + 40)? == ND_NEIGHBOUR_ADVERTISEMENT {
                l2 + 48
            } else {
                l2 + 8
            };
            if raw64(ctx, from)? | raw64(ctx, from + 8)? != 0 {
                (6, from)
            } else {
                (0, 0)
            }
        }
        _ => (0, 0),
    };
    // The session's already: when it was last seen, for userspace to
    // forget it once quiet for the Ethernet Inactivity Timer.
    let known = match MACS.get_ptr_mut(unsafe { &*key }) {
        Some(e) if unsafe { (*e).session } == session => {
            unsafe { (*e).seen = bpf_ktime_get_ns() };
            true
        }
        _ => false,
    };
    if (family != 0 || !known)
        && let Some(mut entry) = LEARNED.reserve::<[u8; LEARNED_RECORD]>(0)
    {
        let record = entry.as_mut_ptr() as *mut u8;
        unsafe {
            ptr::write_bytes(record, 0, LEARNED_RECORD);
            ptr::write_unaligned(record as *mut u32, session);
            ptr::copy_nonoverlapping(key as *const u8, record.add(4), MacKey::SIZE);
            ptr::write_unaligned(record.add(16), family);
        }
        // Copied by the kernel from the packet into the record: read into
        // registers, an IPv6 address's octets overflow to the stack.
        let ip = unsafe { record.add(20) } as *mut c_void;
        let copied = match family {
            4 => unsafe { bpf_xdp_load_bytes(ctx.ctx, from as u32, ip, 4) },
            6 => unsafe { bpf_xdp_load_bytes(ctx.ctx, from as u32, ip, 16) },
            _ => 0,
        };
        if copied == 0 {
            entry.submit(0);
        } else {
            entry.discard(0);
        }
    }
    Ok(())
}

/// Whether the frame at the start of the packet is to a reserved
/// link-local address, 01-80-C2-00-00-00 to 0F (IEEE 802.1Q Table 8-1):
/// LLDP, the Spanning Tree, PAUSE and the like, which bridges do not
/// forward.
#[inline(always)]
fn link_local(ctx: &XdpContext) -> Result<bool, ()> {
    let d: [u8; 6] = unsafe { ptr::read_unaligned(at::<[u8; 6]>(ctx, 0)?) };
    Ok(d[0] == 0x01 && d[1] == 0x80 && d[2] == 0xc2 && d[3] == 0 && d[4] == 0 && d[5] & 0xf0 == 0)
}

/// On an Ethernet data network's interface (ADR 0010): a unicast frame to
/// a MAC address learned behind a UE goes to it whole, in its session's
/// tunnel. Others (group addresses, and frames for this host) are for the
/// kernel.
#[xdp]
pub fn upf_n6_ethernet(ctx: XdpContext) -> u32 {
    ethernet_downlink(&ctx).unwrap_or(XDP_PASS)
}

fn ethernet_downlink(ctx: &XdpContext) -> Result<u32, ()> {
    let destination: [u8; 6] = unsafe { ptr::read_unaligned(at::<[u8; 6]>(ctx, 0)?) };
    let network = unsafe { (*ctx.ctx).ingress_ifindex };
    if destination[0] & 0x01 != 0 {
        // LLDP and the other reserved link-local addresses are the
        // kernel's (the NW-TT's LLDP agent, ADR 0015), not the sessions'.
        if link_local(ctx)? {
            return Ok(XDP_PASS);
        }
        return ethernet_group(ctx, network);
    }
    let key = MacKey {
        network,
        vlan: vlan(ctx)?,
        mac: destination,
    };
    let Some(entry) = (unsafe { MACS.get(&key) }) else {
        return Ok(XDP_PASS);
    };
    let session = entry.session;
    let Some(rule) = (unsafe { ETHERNET_DOWNLINK.get(&session) }) else {
        return Ok(XDP_PASS);
    };
    let rule = *rule;
    let len = ctx.data_end() - ctx.data();
    if rule.action == ACTION_BUFFER {
        buffer_at(ctx, rule.session, 0, len, 0);
        return Ok(XDP_DROP);
    }
    if rule.action != ACTION_FORWARD || rule.ifindex == 0 {
        count(COUNTER_DROPPED);
        return Ok(XDP_DROP);
    }
    // The QoS flow its Ethernet Packet Filters give, or the default one.
    let flow = if rule.flows != 0 {
        eth_flow(ctx, rule.session)
    } else {
        0
    };
    let (qfi, marks) = if flow != 0 {
        (flow as u8, ((flow >> 8) as u8, (flow >> 16) as u8))
    } else {
        (rule.qfi, (rule.rqi, rule.ppi))
    };
    let (within, gbr) = flow_policer(rule.session, qfi, len as u64, false);
    if !within || (!gbr && !within_rate(rule.session, len as u64, false)) || !within_packet_rate(rule.session, false) {
        count(COUNTER_DROPPED);
        return Ok(XDP_DROP);
    }
    let mtu = config(CONFIG_N3_MTU) as usize;
    if mtu != 0 && outer_len(&rule, ppp(marks, false)) + len > mtu {
        buffer_at(ctx, rule.session, 0, len, 0);
        return Ok(XDP_DROP);
    }
    count(COUNTER_DOWNLINK);
    add_usage(rule.session, qfi, len as u64, false, 0);
    // Room for an outer Ethernet header: the frame is then where an IP
    // packet would be.
    if unsafe { bpf_xdp_adjust_head(ctx.ctx, -(ETH as i32)) } != 0 {
        return Err(());
    }
    encapsulate(ctx, &rule, qfi, marks, false, len, false)
}

/// The QoS flow of session `session`'s downlink frame (at the start of the
/// packet) in `ETH_FLOWS`: of the keys for its source MAC address,
/// Ethertype and VLAN ID (each or any) it matches, the one of the lowest
/// precedence; its QFI, RQI (<< 8) and PPI (<< 16), or 0 for none. A
/// subprogram of its own, its key in a map: `upf_n6_ethernet`'s stack is
/// nearly full.
#[inline(never)]
fn eth_flow(ctx: &XdpContext, session: u32) -> u32 {
    // The frame's own key, then each probe: both in the map.
    let Some(keys) = ETH_FLOW_KEY.get_ptr_mut(0) else {
        return 0;
    };
    let (frame, probe) = unsafe { (&mut (*keys)[0], &mut (*keys)[1]) };
    let Ok(l2) = l2_len(ctx) else { return 0 };
    let (Ok(ethertype), Ok(vlan), Ok(mac)) = (
        be16(ctx, l2 - 2),
        vlan(ctx),
        at::<[u8; 6]>(ctx, 6).map(|m| unsafe { ptr::read_unaligned(m) }),
    ) else {
        return 0;
    };
    *frame = EthFlowKey {
        session,
        ethertype,
        vlan,
        mac,
        _pad: [0; 2],
    };
    let mut best = 0u32;
    let mut precedence = u32::MAX;
    let mut i = 0;
    while i < 8 {
        probe.session = frame.session;
        probe.ethertype = if i & 1 == 0 { frame.ethertype } else { 0 };
        probe.vlan = if i & 2 == 0 { frame.vlan } else { 0 };
        probe.mac = if i & 4 == 0 { frame.mac } else { [0; 6] };
        probe._pad = [0; 2];
        if let Some(v) = unsafe { ETH_FLOWS.get(probe) }
            && v.precedence < precedence
        {
            precedence = v.precedence;
            best = u32::from(v.qfi) | u32::from(v.rqi) << 8 | u32::from(v.ppi) << 16;
        }
        i += 1;
    }
    best
}

/// The length of the frame's Ethernet header: 14, or 18 with a VLAN tag.
#[inline(always)]
fn l2_len(ctx: &XdpContext) -> Result<usize, ()> {
    Ok(match be16(ctx, 12)? {
        ETH_P_8021Q | ETH_P_8021AD => ETH + 4,
        _ => ETH,
    })
}

/// A group-addressed frame on an Ethernet data network (`network`, its
/// ifindex): an ARP request or Neighbour Solicitation for an address in
/// `PROXIES` is answered here, out of the interface it came in on
/// (`XDP_TX`); others are copied to userspace to send to each of the
/// network's sessions, and go on to the kernel. The answer is made in the
/// frame itself and the key kept in a map, for little stack.
#[inline(never)]
fn ethernet_group(ctx: &XdpContext, network: u32) -> Result<u32, ()> {
    let l2 = l2_len(ctx)?;
    let len = ctx.data_end() - ctx.data();
    let keys = PROXY_KEY.get_ptr_mut(0).ok_or(())?;
    let (key, spare) = unsafe { (&raw mut (*keys)[0], &raw mut (*keys)[1]) };
    unsafe {
        (*key).network = network;
        (*key).vlan = vlan(ctx)?;
        (*key).family = 0;
        (*key)._pad = 0;
        ptr::write_bytes((*key).ip.as_mut_ptr(), 0, 16);
    }
    match be16(ctx, l2 - 2)? {
        // An ARP request (Ethernet, IPv4): its target address.
        ETH_P_ARP if be16(ctx, l2 + 6)? == 1 && byte(ctx, l2 + 4)? == 6 && byte(ctx, l2 + 5)? == 4 => {
            let target = raw32(ctx, l2 + 24)?;
            unsafe {
                (*key).family = 4;
                ptr::write_unaligned((*key).ip.as_mut_ptr() as *mut u32, target);
            }
            if let Some(mac) = unsafe { PROXIES.get(&*key) } {
                let mac: [u8; 6] = [mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]];
                let requester: [u8; 6] = unsafe { ptr::read_unaligned(at::<[u8; 6]>(ctx, l2 + 8)?) };
                let requester_ip = raw32(ctx, l2 + 14)?;
                unsafe {
                    ptr::write_unaligned(at::<[u8; 6]>(ctx, 0)?, requester);
                    ptr::write_unaligned(at::<[u8; 6]>(ctx, 6)?, mac);
                    ptr::write_unaligned(at::<u16>(ctx, l2 + 6)?, 2u16.to_be());
                    ptr::write_unaligned(at::<[u8; 6]>(ctx, l2 + 8)?, mac);
                    ptr::write_unaligned(at::<u32>(ctx, l2 + 14)?, target);
                    ptr::write_unaligned(at::<[u8; 6]>(ctx, l2 + 18)?, requester);
                    ptr::write_unaligned(at::<u32>(ctx, l2 + 24)?, requester_ip);
                }
                return Ok(XDP_TX);
            }
        }
        // A Neighbour Solicitation from an address (not duplicate address
        // detection's ::) with its source link-layer address option: the
        // size its advertisement will be. Its IPv6 payload length, not the
        // frame's: from that, the compiler would drop the reads' bounds
        // checks, which the verifier needs.
        ETH_P_IPV6
            if byte(ctx, l2 + 6)? == IPPROTO_ICMPV6
                && byte(ctx, l2 + 40)? == ND_NEIGHBOUR_SOLICITATION
                && be16(ctx, l2 + 4)? == 32
                && raw64(ctx, l2 + 8)? | raw64(ctx, l2 + 16)? != 0 =>
        {
            // Its target, as the key's address.
            unsafe { (*key).family = 6 };
            let ip = unsafe { (*key).ip.as_mut_ptr() } as *mut c_void;
            if unsafe { bpf_xdp_load_bytes(ctx.ctx, (l2 + 48) as u32, ip, 16) } != 0 {
                return Err(());
            }
            if let Some(mac) = unsafe { PROXIES.get(&*key) } {
                let mac: [u8; 6] = [mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]];
                let requester: [u8; 6] = unsafe { ptr::read_unaligned(at::<[u8; 6]>(ctx, 6)?) };
                // The solicitor's address, aside: held in registers, the
                // addresses' octets overflow to the stack.
                let solicitor = unsafe { (*spare).ip.as_mut_ptr() };
                if unsafe { bpf_xdp_load_bytes(ctx.ctx, (l2 + 8) as u32, solicitor as *mut c_void, 16) } != 0 {
                    return Err(());
                }
                let (s0, s1) = unsafe {
                    (
                        ptr::read_unaligned(solicitor as *const u64),
                        ptr::read_unaligned(solicitor.add(8) as *const u64),
                    )
                };
                let target = unsafe { (*key).ip.as_ptr() };
                let (t0, t1) = unsafe {
                    (
                        ptr::read_unaligned(target as *const u64),
                        ptr::read_unaligned(target.add(8) as *const u64),
                    )
                };
                unsafe {
                    // To the solicitor, from the MAC address answered with.
                    ptr::write_unaligned(at::<[u8; 6]>(ctx, 0)?, requester);
                    ptr::write_unaligned(at::<[u8; 6]>(ctx, 6)?, mac);
                    // From the target, to the solicitor's address; hop
                    // limit 255.
                    ptr::write_unaligned(at::<u8>(ctx, l2 + 7)?, 255);
                    ptr::write_unaligned(at::<u64>(ctx, l2 + 24)?, s0);
                    ptr::write_unaligned(at::<u64>(ctx, l2 + 32)?, s1);
                    ptr::write_unaligned(at::<u64>(ctx, l2 + 8)?, t0);
                    ptr::write_unaligned(at::<u64>(ctx, l2 + 16)?, t1);
                    // An advertisement (flags S and O) of the target, which
                    // stays where it is, with a target link-layer address
                    // option.
                    ptr::write_unaligned(
                        at::<u32>(ctx, l2 + 40)?,
                        u32::from_ne_bytes([ND_NEIGHBOUR_ADVERTISEMENT, 0, 0, 0]),
                    );
                    ptr::write_unaligned(at::<u32>(ctx, l2 + 44)?, u32::from_ne_bytes([0x60, 0, 0, 0]));
                    ptr::write_unaligned(at::<u16>(ctx, l2 + 64)?, u16::from_ne_bytes([2, 1]));
                    ptr::write_unaligned(at::<[u8; 6]>(ctx, l2 + 66)?, mac);
                }
                // The ICMPv6 checksum, over the pseudo-header (the
                // addresses, length 32, next header 58) and the message,
                // summed by the kernel from the frame: as the octets lie in
                // memory, and stored the same way.
                let addresses = at::<[u8; 32]>(ctx, l2 + 8)? as *mut u32;
                let message = at::<[u8; 32]>(ctx, l2 + 40)? as *mut u32;
                let sum = unsafe { bpf_csum_diff(ptr::null_mut(), 0, addresses, 32, 0) };
                if sum < 0 {
                    return Err(());
                }
                let sum = unsafe { bpf_csum_diff(ptr::null_mut(), 0, message, 32, sum as u32) };
                if sum < 0 {
                    return Err(());
                }
                let mut sum = sum as u32 + u32::from(u16::from_ne_bytes([0, 32 + IPPROTO_ICMPV6]));
                sum = (sum & 0xffff) + (sum >> 16);
                sum = (sum & 0xffff) + (sum >> 16);
                unsafe { ptr::write_unaligned(at::<u16>(ctx, l2 + 42)?, !(sum as u16)) };
                return Ok(XDP_TX);
            }
        }
        _ => {}
    }
    buffer_at(ctx, network, 0, len, BUFFERED_FLOOD);
    Ok(XDP_PASS)
}

#[xdp]
pub fn upf_n6(ctx: XdpContext) -> u32 {
    downlink(&ctx).unwrap_or(XDP_PASS)
}

fn downlink(ctx: &XdpContext) -> Result<u32, ()> {
    // From an N6 tunnel's endpoint (IP-in-IP, or UDP from its port): the
    // inner packet, without the outer header, is the downlink packet.
    if be16(ctx, 12)? == ETH_P_IPV4 && byte(ctx, ETH)? == 0x45 {
        let (port, outer) = match byte(ctx, ETH + 9)? {
            IPPROTO_IPIP | IPPROTO_IPV6 => (0, IPV4),
            IPPROTO_UDP => (be16(ctx, ETH + IPV4)?, IPV4 + UDP),
            _ => (0, 0),
        };
        if outer != 0 {
            let key = N6Endpoint {
                address: raw32(ctx, ETH + 12)?,
                port,
                _pad: 0,
            };
            if unsafe { N6_ENDPOINTS.get(&key) }.is_some() {
                let macs = unsafe { ptr::read_unaligned(at::<[u8; 12]>(ctx, 0)?) };
                if unsafe { bpf_xdp_adjust_head(ctx.ctx, outer as i32) } != 0 {
                    return Err(());
                }
                let ty = match byte(ctx, ETH)? >> 4 {
                    4 => ETH_P_IPV4,
                    6 => ETH_P_IPV6,
                    _ => {
                        count(COUNTER_DROPPED);
                        return Ok(XDP_DROP);
                    }
                };
                unsafe {
                    ptr::write_unaligned(at::<[u8; 12]>(ctx, 0)?, macs);
                    ptr::write_unaligned(at::<u16>(ctx, 12)?, ty.to_be());
                }
            }
        }
    }
    // From an N6 tunnel's endpoint over IPv6 (UDP from its port), to this
    // UPF rather than to a Non-IP session's address: likewise.
    if config(CONFIG_N6_TUNNELS6) != 0
        && be16(ctx, 12)? == ETH_P_IPV6
        && byte(ctx, ETH)? >> 4 == 6
        && byte(ctx, ETH + 6)? == IPPROTO_UDP
        && unsafe { DOWNLINK6.get(&raw64(ctx, ETH + 24)?) }.is_none()
        && from_endpoint6(ctx)?
    {
        let macs = unsafe { ptr::read_unaligned(at::<[u8; 12]>(ctx, 0)?) };
        if unsafe { bpf_xdp_adjust_head(ctx.ctx, (IPV6 + UDP) as i32) } != 0 {
            return Err(());
        }
        let ty = match byte(ctx, ETH)? >> 4 {
            4 => ETH_P_IPV4,
            6 => ETH_P_IPV6,
            _ => {
                count(COUNTER_DROPPED);
                return Ok(XDP_DROP);
            }
        };
        unsafe {
            ptr::write_unaligned(at::<[u8; 12]>(ctx, 0)?, macs);
            ptr::write_unaligned(at::<u16>(ctx, 12)?, ty.to_be());
        }
    }
    // From a redirect server, on a redirected connection: from the
    // original destination again.
    if config(CONFIG_REDIRECTING) != 0 && be16(ctx, 12)? == ETH_P_IPV4 && byte(ctx, ETH)? >> 4 == 4 {
        let (proto, server_port, ue_port) = ports4(ctx)?;
        let key = RedirectKey {
            ue: raw32(ctx, ETH + 16)?,
            server: raw32(ctx, ETH + 12)?,
            ue_port,
            server_port,
            proto,
            _pad: [0; 3],
        };
        if let Some(original) = unsafe { REDIRECTED.get(&key) } {
            let original = *original;
            readdress4(ctx, ETH + 12, key.server, original, proto)?;
        }
    }
    // A packet to a UE: IPv4 by its address, IPv6 by its /64.
    let ipv6 = match (be16(ctx, 12)?, byte(ctx, ETH)? >> 4) {
        (ETH_P_IPV4, 4) => false,
        (ETH_P_IPV6, 6) => true,
        _ => return Ok(XDP_PASS),
    };
    let rule = if ipv6 {
        unsafe { DOWNLINK6.get(&raw64(ctx, ETH + 24)?) }
    } else {
        unsafe { DOWNLINK.get(&raw32(ctx, ETH + 16)?) }
    };
    // Or to a network behind a UE: its session's, by a framed route.
    let rule = match rule {
        Some(r) => r,
        None if config(CONFIG_FRAMED_ROUTES) != 0 => {
            let key = framed(ctx, (if ipv6 { ETH + 24 } else { ETH + 16 }) as u32, u32::from(ipv6));
            let found = match (key, ipv6) {
                (0, _) => None,
                (k, true) => unsafe { DOWNLINK6.get(&k) },
                (k, false) => unsafe { DOWNLINK.get(&(k as u32)) },
            };
            let Some(r) = found else {
                return Ok(XDP_PASS);
            };
            r
        }
        None => return Ok(XDP_PASS),
    };
    let rule = *rule;
    let inner_len = if rule.non_ip != 0 {
        // A Non-IP (Unstructured) session's (ADR 0010): only the UDP
        // payload goes to the UE. Its rule has no flows to look up.
        if byte(ctx, ETH + 6)? != IPPROTO_UDP {
            count(COUNTER_DROPPED);
            return Ok(XDP_DROP);
        }
        let len = (be16(ctx, ETH + IPV6 + 4)? as usize).saturating_sub(UDP);
        if unsafe { bpf_xdp_adjust_head(ctx.ctx, (IPV6 + UDP) as i32) } != 0 {
            return Err(());
        }
        len
    } else {
        ip_len(ctx, ipv6)?
    };
    if rule.action == ACTION_BUFFER {
        // A UE in CM-IDLE: copy the IP packet to userspace, which holds it.
        buffer(ctx, rule.session, inner_len, 0);
        return Ok(XDP_DROP);
    }
    if rule.action != ACTION_FORWARD || rule.ifindex == 0 {
        count(COUNTER_DROPPED);
        return Ok(XDP_DROP);
    }
    // The QoS flow's QFI, RQI and PPI, or the default flow's.
    let mut qfi = rule.qfi;
    let mut marks = (rule.rqi, rule.ppi);
    if rule.flows != 0 {
        let (proto, port) = proto_port(ctx, ipv6, 0)?;
        if let Some(f) = best_flow(&DL_FLOWS, rule.session, remote(ctx, ipv6, true)?, proto, port) {
            (qfi, marks) = (f.qfi, (f.rqi, f.ppi));
        }
    }
    let (within, gbr) = flow_policer(rule.session, qfi, inner_len as u64, false);
    if !within || (!gbr && !within_rate(rule.session, inner_len as u64, false)) {
        count(COUNTER_DROPPED);
        return Ok(XDP_DROP);
    }
    // The session's packet rate (small data rate control, serving PLMN
    // rate control).
    if !within_packet_rate(rule.session, false) {
        count(COUNTER_DROPPED);
        return Ok(XDP_DROP);
    }
    // Too long for N3 once encapsulated: userspace sends it, and the kernel
    // fragments the outer packet.
    // (With redundant flows about, as if with a DL QFI Sequence Number,
    // which takes the PPI's room.)
    // ATSSS (ADR 0014): a multi-access QoS flow's packet goes over 3GPP
    // access, the rule's tunnel, or over non-3GPP access, by its flow.
    let mut access = 0;
    if config(CONFIG_MULTI_ACCESS) != 0 {
        access = access_of(ctx, redundancy_key(rule.session, qfi), u32::from(ipv6));
        if access > 1 {
            count(COUNTER_DROPPED);
            return Ok(XDP_DROP);
        }
    }
    let out = if access == 0 {
        &rule
    } else {
        match unsafe { ACCESS_RULES.get(&redundancy_key(rule.session, qfi)) } {
            Some(r) if r.ifindex != 0 => r,
            _ => {
                count(COUNTER_DROPPED);
                return Ok(XDP_DROP);
            }
        }
    };
    let mtu = config(CONFIG_N3_MTU) as usize;
    let long = ppp(marks, false) || config(CONFIG_REDUNDANT) != 0;
    if mtu != 0 && outer_len(out, long) + inner_len > mtu {
        buffer(ctx, rule.session, inner_len, 0);
        return Ok(XDP_DROP);
    }
    // A redundant QoS flow's (ADR 0013): numbered, and copied for its
    // second tunnel.
    let numbered = config(CONFIG_REDUNDANT) != 0
        && redundant_copy(
            ctx,
            redundancy_key(rule.session, qfi),
            inner_len as u32,
            u32::from(ppp(marks, false)) | u32::from(rule.outer6 != 0) << 1,
        );

    count(COUNTER_DOWNLINK);
    add_usage(rule.session, qfi, inner_len as u64, false, access as u8);
    encapsulate(ctx, out, qfi, marks, false, inner_len, numbered)
}

/// ATSSS steering (ADR 0014): which access the downlink packet after the
/// Ethernet header (IPv6 if `ipv6`) of multi-access QoS flow `key` goes
/// over: 0 for 3GPP access, 1 for non-3GPP access, 2 for none (dropped).
/// A flow that is not multi-access goes over 3GPP access. Between all
/// and nothing, a hash of the packet's addresses, protocol and ports in
/// 0–99, against the share over 3GPP access, keeps each flow on one
/// access. Not inlined: `upf_n6`'s stack is at the limit (ADR 0013).
#[inline(never)]
fn access_of(ctx: &XdpContext, key: u64, ipv6: u32) -> u32 {
    let Some(share) = (unsafe { STEERING.get(&key) }) else {
        return 0;
    };
    match *share {
        NO_ACCESS => 2,
        s if s >= 100 => 0,
        0 => 1,
        s => match flow_hash(ctx, ipv6 != 0) {
            Ok(h) if h % 100 < u64::from(s) => 0,
            Ok(_) => 1,
            Err(()) => 0,
        },
    }
}

/// A hash of a downlink packet's flow: its addresses, protocol and ports.
#[inline(always)]
fn flow_hash(ctx: &XdpContext, ipv6: bool) -> Result<u64, ()> {
    let (proto, port) = proto_port(ctx, ipv6, 0)?;
    let ue_port = proto_port(ctx, ipv6, 2)?.1;
    let mut h = u64::from(proto) | u64::from(port) << 8 | u64::from(ue_port) << 24;
    if ipv6 {
        h ^= raw64(ctx, ETH + 8)? ^ raw64(ctx, ETH + 16)?.rotate_left(17) ^ raw64(ctx, ETH + 24)?.rotate_left(31);
        h ^= raw64(ctx, ETH + 32)?.rotate_left(47);
    } else {
        h ^= u64::from(raw32(ctx, ETH + 12)?) << 32 | u64::from(raw32(ctx, ETH + 16)?);
    }
    // Fibonacci hashing: the multiplication mixes every bit into the top.
    Ok(h.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 32)
}

/// Whether the inner packet at `offset` (after the outer headers) of an
/// MA PDU session's G-PDU is UDP to the PMF's address (ADR 0014). Not
/// inlined; it reads with `bpf_xdp_load_bytes`, as the GTP-U header's
/// length varies.
#[inline(never)]
fn to_pmf(ctx: &XdpContext, offset: u32) -> bool {
    let mut ip = [0u8; IPV6];
    let ptr = ip.as_mut_ptr() as *mut c_void;
    if unsafe { bpf_xdp_load_bytes(ctx.ctx, offset, ptr, IPV4 as u32) } != 0 {
        return false;
    }
    if ip[0] == 0x45 {
        let pmf = config(CONFIG_PMF_ADDRESS);
        return ip[9] == IPPROTO_UDP && pmf != 0 && u32::from_ne_bytes([ip[16], ip[17], ip[18], ip[19]]) == pmf;
    }
    if ip[0] >> 4 != 6 || ip[6] != IPPROTO_UDP || unsafe { bpf_xdp_load_bytes(ctx.ctx, offset, ptr, IPV6 as u32) } != 0
    {
        return false;
    }
    let mut i = 0;
    let mut any = 0;
    while i < 4 {
        let word = config(CONFIG_PMF_ADDRESS6 + i as u32);
        let at = 24 + 4 * i;
        if u32::from_ne_bytes([ip[at], ip[at + 1], ip[at + 2], ip[at + 3]]) != word {
            return false;
        }
        any |= word;
        i += 1;
    }
    any != 0
}

/// The protocol and the source and destination ports (host order) of the
/// IPv4 packet after the Ethernet header: ports only for TCP and UDP,
/// with no IP options and not in a later fragment, else 0.
fn ports4(ctx: &XdpContext) -> Result<(u8, u16, u16), ()> {
    let proto = byte(ctx, ETH + 9)?;
    let plain = byte(ctx, ETH)? == 0x45 && be16(ctx, ETH + 6)? & 0x1fff == 0;
    if plain && (proto == IPPROTO_TCP || proto == IPPROTO_UDP) {
        Ok((proto, be16(ctx, ETH + IPV4)?, be16(ctx, ETH + IPV4 + 2)?))
    } else {
        Ok((proto, 0, 0))
    }
}

/// Replace the IPv4 address at `offset` (the source's or destination's)
/// `from` with `to` (both as the packet holds them), updating the IPv4
/// header checksum and, for TCP and UDP not in a later fragment, theirs
/// (whose pseudo-header holds it), incrementally (RFC 1624).
fn readdress4(ctx: &XdpContext, offset: usize, from: u32, to: u32, proto: u8) -> Result<(), ()> {
    unsafe { ptr::write_unaligned(at::<u32>(ctx, offset)?, to) };
    replace_sum(ctx, ETH + 10, from, to, false)?;
    let plain = byte(ctx, ETH)? == 0x45 && be16(ctx, ETH + 6)? & 0x1fff == 0;
    match proto {
        IPPROTO_TCP if plain => replace_sum(ctx, ETH + IPV4 + 16, from, to, false),
        IPPROTO_UDP if plain => replace_sum(ctx, ETH + IPV4 + 6, from, to, true),
        _ => Ok(()),
    }
}

/// Update the checksum at `offset` for a 32-bit word changed from `from`
/// to `to` (RFC 1624 eqn. 3). A UDP checksum of 0 (none) stays 0, and a
/// computed 0 is sent as all ones.
fn replace_sum(ctx: &XdpContext, offset: usize, from: u32, to: u32, udp: bool) -> Result<(), ()> {
    let p = at::<[u8; 2]>(ctx, offset)?;
    let old = u16::from_be_bytes(unsafe { ptr::read_unaligned(p) });
    if udp && old == 0 {
        return Ok(());
    }
    let (f, t) = (from.to_ne_bytes(), to.to_ne_bytes());
    let mut sum = u32::from(!old);
    sum += u32::from(!u16::from_be_bytes([f[0], f[1]])) + u32::from(!u16::from_be_bytes([f[2], f[3]]));
    sum += u32::from(u16::from_be_bytes([t[0], t[1]])) + u32::from(u16::from_be_bytes([t[2], t[3]]));
    sum = (sum & 0xffff) + (sum >> 16);
    sum = (sum & 0xffff) + (sum >> 16);
    let mut new = !(sum as u16);
    if udp && new == 0 {
        new = 0xffff;
    }
    unsafe { ptr::write_unaligned(p, new.to_be_bytes()) };
    Ok(())
}

/// Put the IP packet of `inner_len` octets after the Ethernet header (IPv6
/// if `inner6`) in an N6 tunnel: new headers of `H` octets, Ethernet and
/// an outer IPv4 header with UDP after it (without a checksum) or none
/// (IP-in-IP, protocol 4 or 41), and redirect it to the tunnel's next hop.
#[inline(always)]
fn n6_tunnel<const H: usize>(ctx: &XdpContext, t: &N6Tunnel, inner_len: usize, inner6: bool) -> Result<u32, ()> {
    const { assert!(H == ETH + IPV4 || H == ETH + IPV4 + UDP) };
    let outer = H - ETH;
    if unsafe { bpf_xdp_adjust_head(ctx.ctx, -(outer as i32)) } != 0 {
        return Err(());
    }
    let p = at::<[u8; H]>(ctx, 0)?;
    let mut h = [0u8; H];
    h[0..6].copy_from_slice(&t.dmac);
    h[6..12].copy_from_slice(&t.smac);
    h[12..14].copy_from_slice(&ETH_P_IPV4.to_be_bytes());
    let ip = ETH;
    h[ip] = 0x45;
    h[ip + 2..ip + 4].copy_from_slice(&((outer + inner_len) as u16).to_be_bytes());
    h[ip + 8] = 64;
    h[ip + 9] = match (outer > IPV4, inner6) {
        (true, _) => IPPROTO_UDP,
        (false, false) => IPPROTO_IPIP,
        (false, true) => IPPROTO_IPV6,
    };
    h[ip + 12..ip + 16].copy_from_slice(&t.source.to_ne_bytes());
    h[ip + 16..ip + 20].copy_from_slice(&t.destination.to_ne_bytes());
    let mut sum = 0u32;
    let mut i = 0;
    while i < IPV4 {
        sum += u32::from(u16::from_be_bytes([h[ip + i], h[ip + i + 1]]));
        i += 2;
    }
    sum = (sum & 0xffff) + (sum >> 16);
    sum = (sum & 0xffff) + (sum >> 16);
    h[ip + 10..ip + 12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    if outer > IPV4 {
        let udp = ip + IPV4;
        h[udp..udp + 2].copy_from_slice(&t.port.to_be_bytes());
        h[udp + 2..udp + 4].copy_from_slice(&t.port.to_be_bytes());
        h[udp + 4..udp + 6].copy_from_slice(&((UDP + inner_len) as u16).to_be_bytes());
    }
    unsafe { ptr::write_unaligned(p, h) };
    Ok(unsafe { bpf_redirect(t.ifindex, 0) } as u32)
}

/// A Non-IP session's uplink payload of `len` octets after the Ethernet
/// header, in its session's rate limits, into its N6 tunnel `index`
/// (`tunnel`: `index | len << 32`; `flow`: `session | qfi << 32`). Not
/// inlined, with its arguments packed: `upf_n3`'s stack leaves it little.
#[inline(never)]
fn non_ip_uplink(ctx: &XdpContext, tunnel: u64, flow: u64) -> u32 {
    let (session, len) = (flow as u32, (tunnel >> 32) as u32);
    if !within_rate(session, u64::from(len), true) || !within_packet_rate(session, true) {
        count(COUNTER_DROPPED);
        return XDP_DROP;
    }
    match tunnel6(ctx, tunnel as u32, len as usize, session, true) {
        Ok(action) => {
            count(COUNTER_UPLINK);
            add_usage(flow as u32, (flow >> 32) as u8, tunnel >> 32, true, 0);
            action
        }
        Err(()) => {
            count(COUNTER_DROPPED);
            XDP_DROP
        }
    }
}

/// The key of the session whose framed route holds the IPv4 (or, if
/// `ipv6`, IPv6) address at `offset` in the packet: its UE address as
/// `DOWNLINK` keys it, or its /64 as `DOWNLINK6` does; 0 if none. Not
/// inlined, its key in a map: its callers' stacks leave it little.
#[inline(never)]
fn framed(ctx: &XdpContext, offset: u32, ipv6: u32) -> u64 {
    framed_key(ctx, offset, ipv6 != 0).unwrap_or(0)
}

#[inline(always)]
fn framed_key(ctx: &XdpContext, offset: u32, ipv6: bool) -> Result<u64, ()> {
    if ipv6 {
        let k = FRAMED_KEY6.get_ptr_mut(0).ok_or(())?;
        unsafe {
            ptr::addr_of_mut!((*k).prefix_len).write_unaligned(128);
            if bpf_xdp_load_bytes(ctx.ctx, offset, ptr::addr_of_mut!((*k).data) as *mut c_void, 16) != 0 {
                return Err(());
            }
            Ok(FRAMED6.get(&*k).map_or(0, |v| *v))
        }
    } else {
        let k = FRAMED_KEY4.get_ptr_mut(0).ok_or(())?;
        unsafe {
            ptr::addr_of_mut!((*k).prefix_len).write_unaligned(32);
            if bpf_xdp_load_bytes(ctx.ctx, offset, ptr::addr_of_mut!((*k).data) as *mut c_void, 4) != 0 {
                return Err(());
            }
            Ok(FRAMED4.get(&*k).map_or(0, |v| u64::from(*v)))
        }
    }
}

/// Whether the IPv6 UDP packet after the Ethernet header comes from an
/// N6 tunnel's endpoint (`N6_ENDPOINTS6`), its key built off the stack.
#[inline(always)]
fn from_endpoint6(ctx: &XdpContext) -> Result<bool, ()> {
    let key = ENDPOINT6_KEY.get_ptr_mut(0).ok_or(())?;
    if unsafe { bpf_xdp_load_bytes(ctx.ctx, (ETH + 8) as u32, key as *mut c_void, 16) } != 0 {
        return Err(());
    }
    unsafe {
        (*key).port = be16(ctx, ETH + IPV6)?;
        (*key)._pad = 0;
        Ok(N6_ENDPOINTS6.get(&*key).is_some())
    }
}

/// Put the `len` octets after the Ethernet header in UDP/IPv6 to N6
/// tunnel `index`'s endpoint and port (also the source port), from the
/// tunnel's source address or, for a Non-IP session, the session's
/// (`NON_IP_SOURCES`), and redirect it to the tunnel's next hop. The UDP
/// checksum is mandatory over IPv6: a packet too long to checksum, or a
/// tunnel not resolved, is dropped. Not inlined, and its headers built in
/// `TUNNEL6`: `upf_n3`'s stack leaves a callee little.
#[inline(never)]
fn n6_tunnel6(ctx: &XdpContext, index: u32, len: u32, session: u32, non_ip: bool) -> u32 {
    match tunnel6(ctx, index, len as usize, session, non_ip) {
        Ok(action) => action,
        Err(()) => {
            count(COUNTER_DROPPED);
            XDP_DROP
        }
    }
}

#[inline(always)]
fn tunnel6(ctx: &XdpContext, index: u32, len: usize, session: u32, non_ip: bool) -> Result<u32, ()> {
    let t = N6_TUNNELS.get(index).ok_or(())?;
    if t.ifindex == 0 || t.ipv6 == 0 {
        return Err(());
    }
    let source: *const u8 = if non_ip {
        unsafe { NON_IP_SOURCES.get(&session) }.ok_or(())?.as_ptr()
    } else {
        t.source6.as_ptr()
    };
    let b = HEADERS.get_ptr_mut(0).ok_or(())? as *mut u8;
    let udp_len = (UDP + len) as u16;
    let port = t.port.to_be_bytes();
    unsafe {
        let put2 = |at: usize, v: [u8; 2]| ptr::write_unaligned(b.add(at) as *mut [u8; 2], v);
        // Ethernet, to the next hop.
        ptr::copy_nonoverlapping(t.dmac.as_ptr(), b, 6);
        ptr::copy_nonoverlapping(t.smac.as_ptr(), b.add(6), 6);
        put2(12, ETH_P_IPV6.to_be_bytes());
        // IPv6: version, no traffic class or flow label; payload length,
        // UDP, hop limit; source, destination.
        put2(14, [0x60, 0]);
        put2(16, [0, 0]);
        put2(18, udp_len.to_be_bytes());
        put2(20, [IPPROTO_UDP, 64]);
        ptr::copy_nonoverlapping(source, b.add(22), 16);
        ptr::copy_nonoverlapping(t.destination6.as_ptr(), b.add(38), 16);
        // UDP, its checksum 0 while summed.
        put2(54, port);
        put2(56, port);
        put2(58, udp_len.to_be_bytes());
        put2(60, [0, 0]);
        pseudo6(b, udp_len);
    }
    let sum = checksum_packet(ctx, ETH, len)?;
    let sum = unsafe { bpf_csum_diff(ptr::null_mut(), 0, b.add(HEADERS_PSEUDO) as *mut u32, 48, sum) };
    if sum < 0 {
        return Err(());
    }
    unsafe { ptr::write_unaligned(b.add(60) as *mut [u8; 2], fold_udp6(sum as u32)) };
    if unsafe { bpf_xdp_adjust_head(ctx.ctx, -((IPV6 + UDP) as i32)) } != 0 {
        return Err(());
    }
    if unsafe { bpf_xdp_store_bytes(ctx.ctx, 0, b as *mut c_void, (ETH + IPV6 + UDP) as u32) } != 0 {
        return Err(());
    }
    Ok(unsafe { bpf_redirect(t.ifindex, 0) } as u32)
}

/// The GTP-U header's length: 8 octets, the sequence number, N-PDU number
/// and next extension type (4), and a PDU session container of one
/// 4-octet unit, or of two when its DL PDU session information carries a
/// PPI, a DL QFI Sequence Number, or both.
const GTP: usize = 16;
const GTP_PPI: usize = 20;

/// Whether a packet with `marks` (a rule's or flow's RQI and PPI) carries a
/// Paging Policy Indicator: downlink only.
#[inline(always)]
fn ppp(marks: (u8, u8), uplink: bool) -> bool {
    !uplink && marks.1 & PPI_PRESENT != 0
}

/// The outer headers `rule` puts on a packet: over IPv4 or IPv6, with a
/// PPI (`ppp`) or not.
#[inline(always)]
fn outer_len(rule: &DownlinkRule, ppp: bool) -> usize {
    let ip = if rule.outer6 != 0 { IPV6 } else { IPV4 };
    ip + UDP + if ppp { GTP_PPI } else { GTP }
}

/// Put outer IPv4 or IPv6/UDP/GTP-U headers, as `rule` says (the tunnel's
/// TEID and far end, the outer source and DSCP), on the IP packet of
/// `inner_len` octets after the Ethernet header, with a PDU session
/// container holding `qfi` (UL PDU session information if `uplink`; DL
/// with `marks`, the RQI and PPI, otherwise, and the DL QFI Sequence
/// Number [`redundant_copy`] took if `numbered`), and redirect it to the
/// rule's next hop.
#[inline(always)]
fn encapsulate(
    ctx: &XdpContext,
    rule: &DownlinkRule,
    qfi: u8,
    marks: (u8, u8),
    uplink: bool,
    inner_len: usize,
    numbered: bool,
) -> Result<u32, ()> {
    let mut mark = u32::from(qfi) | u32::from(marks.0) << 8 | u32::from(marks.1) << 16;
    if uplink {
        mark |= UPLINK_MARK;
    }
    if numbered {
        mark |= NUMBERED;
    }
    Ok(encapsulate_out(ctx, rule, mark, inner_len as u32))
}

/// In [`encapsulate_out`]'s `mark`: an uplink packet's.
const UPLINK_MARK: u32 = 1 << 24;
/// In [`encapsulate_out`]'s `mark`: a downlink packet with the DL QFI
/// Sequence Number in `HEADERS`. Not an argument of its own:
/// `encapsulate_out`'s and `upf_n6`'s stacks together are at the
/// verifier's limit.
const NUMBERED: u32 = 1 << 25;

/// Redundant transmission (TS 29.244 §5.24.2.3): if the QoS flow `key`
/// has a second tunnel, true, with its next DL QFI Sequence Number put in
/// `HEADERS` for [`encapsulate_out`] (`layout`: bit 0 PPP, bit 1 over
/// IPv6), and the IP packet of `len` octets after the Ethernet header
/// copied, with the number and the tunnel, for userspace to send down it;
/// else false. Not inlined, so its copy of the tunnel is on its own
/// stack. A copy that does not fit, or a full ring, is counted dropped:
/// the packet still goes down the first tunnel.
#[inline(never)]
fn redundant_copy(ctx: &XdpContext, key: u64, len: u32, layout: u32) -> bool {
    let Some(r) = REDUNDANT.get_ptr_mut(&key) else {
        return false;
    };
    let Some(headers) = HEADERS.get_ptr_mut(0) else {
        return false;
    };
    // Numbered by whichever CPU gets there first.
    let sequence = take_number(r as *mut u64);
    // Where the GTP-U header goes: after IPv6's or IPv4's.
    let gtp = if layout & 2 != 0 { HEADERS_GTP } else { ETH + IPV4 + UDP };
    unsafe {
        ptr::write_unaligned(
            (headers as *mut u8).add(gtp + TAIL) as *mut [u8; 5],
            number_image(sequence, layout & 1 != 0),
        )
    };
    if len == 0 || len as usize > BUFFERED_MAX {
        count(COUNTER_DROPPED);
        return true;
    }
    let len = ((len - 1) & (BUFFERED_SPACE as u32 - 1)) + 1;
    let Some(mut entry) = REDUNDANT_COPIES.reserve::<[u8; REDUNDANT_RECORD]>(0) else {
        count(COUNTER_DROPPED);
        return true;
    };
    let record = entry.as_mut_ptr() as *mut u8;
    let mut head = unsafe { ptr::read(r) };
    head.sequence = sequence | (key as u32 & 0x3f) << 24;
    unsafe {
        ptr::write_unaligned(record as *mut Redundant, head);
        ptr::write_unaligned(record.add(size_of::<Redundant>()) as *mut u32, len);
    }
    let at = unsafe { record.add(size_of::<Redundant>() + 4) };
    if unsafe { bpf_xdp_load_bytes(ctx.ctx, ETH as u32, at as *mut c_void, len) } == 0 {
        entry.submit(0);
    } else {
        entry.discard(0);
        count(COUNTER_DROPPED);
    }
    true
}

/// Octets 15 to 19 of a DL PDU session container with DL QFI Sequence
/// Number `sequence` (TS 38.415 §5.5.2.1): after the PPI's octet (left 0
/// here) if `ppp`, else right after the QFI's; then padding.
#[inline(always)]
fn number_image(sequence: u32, ppp: bool) -> [u8; 5] {
    let [_, a, b, c] = sequence.to_be_bytes();
    if ppp { [0, a, b, c, 0] } else { [a, b, c, 0, 0] }
}

/// The next number of a [`Redundant`]'s counter, its `sequence`, taken
/// with compare-and-swap on the 64-bit word it shares with `teid` (the low
/// half: little-endian), which the swap leaves as it was. 64 bits because
/// the 32-bit atomics need ALU32 codegen (BPF CPU v3), with which LLVM
/// spills registers a helper call has clobbered and the verifier rejects
/// the program; and the BPF backend's fetch-and-add does not reliably
/// return the old value. A few tries, then, if other CPUs keep winning,
/// the number it saw.
#[inline(always)]
fn take_number(word: *mut u64) -> u32 {
    let mut seen = unsafe { ptr::read_volatile(word) };
    let mut tries = 0;
    while tries < 4 {
        let next = seen & !0xffff_ffff | u64::from((seen as u32).wrapping_add(1));
        let (now, swapped) =
            unsafe { atomic_cxchg::<u64, { AtomicOrdering::Relaxed }, { AtomicOrdering::Relaxed }>(word, seen, next) };
        if swapped {
            break;
        }
        seen = now;
        tries += 1;
    }
    seen as u32 & 0x00ff_ffff
}

/// Redundant transmission (TS 29.244 §5.24.2.4): whether an uplink packet
/// of the QoS flow `key` with UL QFI Sequence Number `sequence` is a
/// duplicate, one whose number its window already holds. Its slot is set
/// to the number with an atomic compare-and-swap, so of two copies on two
/// CPUs one wins and the other is the duplicate. A flow not eliminating
/// has none.
#[inline(never)]
fn duplicate(key: u64, sequence: u32) -> bool {
    let Some(window) = ELIMINATE.get_ptr_mut(&key) else {
        return false;
    };
    let slot = sequence as usize & (ELIMINATION_WINDOW - 1);
    let seen = u64::from(sequence | SEEN);
    let cell = unsafe { (window as *mut u64).add(slot) };
    // A plain load (BPF has no atomic one); the swap decides.
    let old = unsafe { ptr::read_volatile(cell) };
    if old == seen {
        return true;
    }
    let (now, swapped) =
        unsafe { atomic_cxchg::<u64, { AtomicOrdering::Relaxed }, { AtomicOrdering::Relaxed }>(cell, old, seen) };
    !swapped && now == seen
}

/// [`encapsulate`]: not inlined, and its headers built in `HEADERS` and
/// stored at once, so that they are on no stack (its callers' are near
/// the verifier's limit). `mark` is the QFI, RQI and PPI in its first
/// three octets, and [`UPLINK_MARK`] and [`NUMBERED`]. An error drops the
/// packet.
#[inline(never)]
fn encapsulate_out(ctx: &XdpContext, rule: &DownlinkRule, mark: u32, inner_len: u32) -> u32 {
    let marks = ((mark >> 8) as u8, (mark >> 16) as u8);
    let g = if ppp(marks, mark & UPLINK_MARK != 0) || mark & NUMBERED != 0 {
        GTP_PPI
    } else {
        GTP
    };
    let inner_len = inner_len as usize;
    let sent = match HEADERS.get_ptr_mut(0) {
        Some(b) => {
            let b = b as *mut u8;
            let ip = if rule.outer6 != 0 { IPV6 } else { IPV4 };
            unsafe { gtp_into(b.add(ETH + ip + UDP), g, rule.teid, mark, inner_len) };
            if rule.outer6 != 0 {
                encapsulate6(ctx, b, rule, g, inner_len)
            } else {
                encapsulate4(ctx, b, rule, g, inner_len)
            }
        }
        None => Err(()),
    };
    match sent {
        Ok(action) => action,
        Err(()) => {
            count(COUNTER_DROPPED);
            XDP_DROP
        }
    }
}

/// Write a GTP-U header of `g` octets ([`GTP`] or [`GTP_PPI`]) at `h`, in
/// `HEADERS`: version 1, PT, E; G-PDU; the length after the first 8 octets; the
/// TEID; then a PDU session container: its length in 4-octet units, the
/// PDU type (0 DL, 1 UL) and SNP, PPP, RQI and the QFI, the PPI, the DL
/// QFI Sequence Number (from [`TAIL`] after `h`, where [`redundant_copy`]
/// put it: copied whether or not there is one, as branches here cost
/// `encapsulate_out` stack), padding, and no further extension. `mark` as
/// for [`encapsulate_out`].
#[inline(always)]
unsafe fn gtp_into(h: *mut u8, g: usize, teid: u32, mark: u32, inner_len: usize) {
    let (qfi, rqi, ppi, uplink) = (
        mark as u8,
        (mark >> 8) as u8,
        (mark >> 16) as u8,
        mark & UPLINK_MARK != 0,
    );
    let mut flags = qfi & 0x3f;
    let mut ppi_octet = 0;
    let numbered = !uplink && mark & NUMBERED != 0;
    if !uplink {
        if rqi != 0 {
            flags |= 0x40;
        }
        if ppp((rqi, ppi), uplink) {
            flags |= 0x80;
            ppi_octet = (ppi & 0x07) << 5;
        }
    }
    unsafe {
        let tail: [u8; 5] = ptr::read_unaligned(h.add(TAIL) as *const [u8; 5]);
        ptr::write_unaligned(h.add(TAIL) as *mut [u8; 5], [0; 5]);
        ptr::write_unaligned(h as *mut [u8; 15], [0; 15]);
        ptr::write_unaligned(h.add(15) as *mut [u8; 5], tail);
        ptr::write_unaligned(h as *mut [u8; 2], [0x34, G_PDU]);
        ptr::write_unaligned(h.add(2) as *mut [u8; 2], ((g - 8 + inner_len) as u16).to_be_bytes());
        ptr::write_unaligned(h.add(4) as *mut [u8; 4], teid.to_ne_bytes());
        *h.add(11) = PDU_SESSION_CONTAINER;
        *h.add(12) = ((g - 12) / 4) as u8;
        *h.add(13) = if uplink {
            0x10
        } else if numbered {
            0x04
        } else {
            0x00
        };
        *h.add(14) = flags;
        // The PPI's octet: 0 in the tail with PPP.
        *h.add(15) |= ppi_octet;
    }
}

/// [`encapsulate_out`] over IPv4, the GTP-U header of `g` octets already
/// in `b` after room for the Ethernet, IPv4 and UDP headers.
#[inline(always)]
fn encapsulate4(ctx: &XdpContext, b: *mut u8, rule: &DownlinkRule, g: usize, inner_len: usize) -> Result<u32, ()> {
    let outer = IPV4 + UDP + g;
    let gtpu = GTPU_PORT.to_be_bytes();
    unsafe {
        let put2 = |at: usize, v: [u8; 2]| ptr::write_unaligned(b.add(at) as *mut [u8; 2], v);
        // Ethernet, to the next hop on N3.
        ptr::copy_nonoverlapping(rule.dmac.as_ptr(), b, 6);
        ptr::copy_nonoverlapping(rule.smac.as_ptr(), b.add(6), 6);
        put2(12, ETH_P_IPV4.to_be_bytes());
        // IPv4, with the FAR's transport level marking.
        put2(14, [0x45, rule.tos]);
        put2(16, ((outer + inner_len) as u16).to_be_bytes());
        put2(18, [0, 0]);
        put2(20, [0, 0]);
        put2(22, [64, IPPROTO_UDP]);
        put2(24, [0, 0]);
        ptr::write_unaligned(b.add(26) as *mut [u8; 4], rule.n3_ipv4.to_ne_bytes());
        ptr::write_unaligned(b.add(30) as *mut [u8; 4], rule.gnb_ipv4.to_ne_bytes());
        // UDP, without a checksum (allowed for IPv4, TS 29.281 §4.4.2).
        put2(34, gtpu);
        put2(36, gtpu);
        put2(38, ((UDP + g + inner_len) as u16).to_be_bytes());
        put2(40, [0, 0]);
    }
    let sum = unsafe { bpf_csum_diff(ptr::null_mut(), 0, b.add(ETH) as *mut u32, IPV4 as u32, 0) };
    if sum < 0 {
        return Err(());
    }
    let mut sum = sum as u32;
    sum = (sum & 0xffff) + (sum >> 16);
    sum = (sum & 0xffff) + (sum >> 16);
    unsafe { ptr::write_unaligned(b.add(ETH + 10) as *mut [u8; 2], (!(sum as u16)).to_ne_bytes()) };
    store_headers(ctx, b, outer, rule.ifindex)
}

/// [`encapsulate_out`] over IPv6, whose UDP checksum is mandatory (RFC 8200
/// §8.1): it covers the pseudo-header, the UDP and GTP-U headers and the
/// whole T-PDU. A packet too long to checksum is dropped.
#[inline(always)]
fn encapsulate6(ctx: &XdpContext, b: *mut u8, rule: &DownlinkRule, g: usize, inner_len: usize) -> Result<u32, ()> {
    let udp_len = (UDP + g + inner_len) as u16;
    let gtpu = GTPU_PORT.to_be_bytes();
    unsafe {
        let put2 = |at: usize, v: [u8; 2]| ptr::write_unaligned(b.add(at) as *mut [u8; 2], v);
        ptr::copy_nonoverlapping(rule.dmac.as_ptr(), b, 6);
        ptr::copy_nonoverlapping(rule.smac.as_ptr(), b.add(6), 6);
        put2(12, ETH_P_IPV6.to_be_bytes());
        // IPv6, with the FAR's transport level marking as its traffic
        // class.
        put2(14, [0x60 | (rule.tos >> 4), rule.tos << 4]);
        put2(16, [0, 0]);
        put2(18, udp_len.to_be_bytes());
        put2(20, [IPPROTO_UDP, 64]);
        ptr::copy_nonoverlapping(rule.n3_ipv6.as_ptr(), b.add(22), 16);
        ptr::copy_nonoverlapping(rule.gnb_ipv6.as_ptr(), b.add(38), 16);
        // UDP, its checksum 0 while summed.
        put2(54, gtpu);
        put2(56, gtpu);
        put2(58, udp_len.to_be_bytes());
        put2(60, [0, 0]);
        pseudo6(b, udp_len);
    }
    let sum = checksum_packet(ctx, ETH, inner_len)?;
    let sum = unsafe { bpf_csum_diff(ptr::null_mut(), 0, b.add(HEADERS_PSEUDO) as *mut u32, 48, sum) };
    if sum < 0 {
        return Err(());
    }
    let gtp = if g == GTP_PPI { GTP_PPI as u32 } else { GTP as u32 };
    let sum = unsafe { bpf_csum_diff(ptr::null_mut(), 0, b.add(HEADERS_GTP) as *mut u32, gtp, sum as u32) };
    if sum < 0 {
        return Err(());
    }
    unsafe { ptr::write_unaligned(b.add(60) as *mut [u8; 2], fold_udp6(sum as u32)) };
    store_headers(ctx, b, IPV6 + UDP + g, rule.ifindex)
}

/// Make room for `outer` octets of headers before the Ethernet header's
/// place, store the Ethernet header and them from `b`, and redirect the
/// packet out of `ifindex`.
#[inline(always)]
fn store_headers(ctx: &XdpContext, b: *mut u8, outer: usize, ifindex: u32) -> Result<u32, ()> {
    if unsafe { bpf_xdp_adjust_head(ctx.ctx, -(outer as i32)) } != 0 {
        return Err(());
    }
    if unsafe { bpf_xdp_store_bytes(ctx.ctx, 0, b as *mut c_void, (ETH + outer) as u32) } != 0 {
        return Err(());
    }
    Ok(unsafe { bpf_redirect(ifindex, 0) } as u32)
}

/// In `HEADERS`: the IPv6 pseudo-header of the IPv6 and UDP headers there
/// (source, destination, upper-layer length `udp_len`, next header UDP),
/// then a copy of the UDP header.
#[inline(always)]
unsafe fn pseudo6(b: *mut u8, udp_len: u16) {
    unsafe {
        let p = b.add(HEADERS_PSEUDO);
        ptr::copy_nonoverlapping(b.add(22), p, 32);
        ptr::write_unaligned(p.add(32) as *mut [u8; 4], (udp_len as u32).to_be_bytes());
        ptr::write_unaligned(p.add(36) as *mut [u8; 4], [0, 0, 0, IPPROTO_UDP]);
        ptr::copy_nonoverlapping(b.add(54), p.add(40), 8);
    }
}

/// A UDP checksum from `bpf_csum_diff`'s sum: folded and complemented, as
/// the octets lie in memory; a zero checksum is sent as all ones.
#[inline(always)]
fn fold_udp6(mut sum: u32) -> [u8; 2] {
    sum = (sum & 0xffff) + (sum >> 16);
    sum = (sum & 0xffff) + (sum >> 16);
    match !(sum as u16) {
        0 => 0xffff,
        c => c,
    }
    .to_ne_bytes()
}

/// The ones' complement sum (`bpf_csum_diff`'s, not folded) of `len`
/// octets of the packet from `offset`: loaded [`CHUNK`] octets at a time,
/// the last word padded with zeros. Longer than [`CHUNKS`] chunks: `Err`.
#[inline(always)]
fn checksum_packet(ctx: &XdpContext, offset: usize, len: usize) -> Result<u32, ()> {
    let buf = SCRATCH.get_ptr_mut(0).ok_or(())? as *mut u8;
    let mut sum = 0u32;
    let mut off = offset as u32;
    let mut left = len as u32;
    let mut i = 0;
    while i < CHUNKS {
        if left < CHUNK as u32 {
            break;
        }
        sum = sum_loaded(ctx, buf, off, CHUNK as u32, CHUNK as u32, sum)?;
        off += CHUNK as u32;
        left -= CHUNK as u32;
        i += 1;
    }
    if left >= CHUNK as u32 {
        return Err(());
    }
    let words = left & !3;
    if words != 0 {
        // The same length in a form whose bounds the verifier sees (see
        // `buffer`): 1 to CHUNK, and still `words`.
        let n = ((words - 1) & (CHUNK as u32 - 1)) + 1;
        sum = sum_loaded(ctx, buf, off, n, n, sum)?;
    }
    let tail = left & 3;
    if tail != 0 {
        unsafe { ptr::write_unaligned(buf as *mut u32, 0) };
        let n = ((tail - 1) & 3) + 1;
        sum = sum_loaded(ctx, buf, off + words, n, 4, sum)?;
    }
    Ok(sum)
}

/// Load `len` packet octets from `offset` into `buf` and add the sum of
/// its first `summed` octets (a multiple of 4) to `sum`.
#[inline(always)]
fn sum_loaded(ctx: &XdpContext, buf: *mut u8, offset: u32, len: u32, summed: u32, sum: u32) -> Result<u32, ()> {
    if unsafe { bpf_xdp_load_bytes(ctx.ctx, offset, buf as *mut c_void, len) } != 0 {
        return Err(());
    }
    let s = unsafe { bpf_csum_diff(ptr::null_mut(), 0, buf as *mut u32, summed, sum) };
    if s < 0 {
        return Err(());
    }
    Ok(s as u32)
}
