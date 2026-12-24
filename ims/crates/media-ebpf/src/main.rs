//! The media relay's fast path (`corus_media::relay`): a TC ingress
//! program, `media_relay`, on the relay's interfaces.
//!
//! An IPv4 (without options, not a fragment) or IPv6 UDP packet to one
//! of the relay's RTP ports with a rule (`RELAYS`, by destination address
//! and port), from a source the rule takes, gets the rule's source and
//! destination addresses and ports, its IP and UDP checksums updated,
//! and is redirected out of the rule's interface, the kernel filling in
//! the next hop's link-layer addresses (`bpf_redirect_neigh`). Its counts
//! go to `RELAY_STATS`. Everything else goes on to the kernel and the
//! relay's sockets: RTCP (also when multiplexed), media from another
//! source (a NAT that moved the sender, which userspace latches again),
//! and streams between IP versions.
//!
//! TC rather than XDP: `bpf_redirect_neigh` resolves the next hop, which
//! XDP would need `bpf_fib_lookup` for, a GPL-only helper. Only helpers
//! that are not GPL-only are used, and the object declares its licence as
//! corus does.
#![no_std]
#![no_main]

use core::ptr;

use aya_ebpf::bindings::{BPF_F_MARK_MANGLED_0, BPF_F_PSEUDO_HDR, TC_ACT_OK};
use aya_ebpf::helpers::{bpf_csum_diff, bpf_ktime_get_ns, bpf_redirect_neigh};
use aya_ebpf::macros::{classifier, map};
use aya_ebpf::maps::{HashMap, PerCpuHashMap};
use aya_ebpf::programs::TcContext;
use corus_media_common::{ENTRIES, FAMILY_V4, FAMILY_V6, FROM_ADDR, Key, Rule, Stats};

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 14] = *b"AGPL-3.0-only\0";

#[map(name = "RELAYS")]
static RELAYS: HashMap<[u8; Key::SIZE], [u8; Rule::SIZE]> = HashMap::with_max_entries(ENTRIES, 0);

#[map(name = "RELAY_STATS")]
static RELAY_STATS: PerCpuHashMap<[u8; Key::SIZE], [u8; Stats::SIZE]> = PerCpuHashMap::with_max_entries(ENTRIES, 0);

const ETH_LEN: usize = 14;
const ETH_P_IP: u16 = 0x0800;
const ETH_P_IPV6: u16 = 0x86dd;
const IPPROTO_UDP: u8 = 17;
const UDP_LEN: usize = 8;

#[classifier]
pub fn media_relay(ctx: TcContext) -> i32 {
    relay(&ctx).unwrap_or(TC_ACT_OK)
}

/// Where a packet's headers are, and what they say.
struct Packet {
    family: u8,
    /// The IP header's offset, and the UDP header's.
    ip: usize,
    udp: usize,
    src: [u8; 16],
    dst: [u8; 16],
    sport: [u8; 2],
    dport: [u8; 2],
    /// The UDP payload's length: the RTP packet's.
    len: u64,
}

fn parse(ctx: &TcContext) -> Option<Packet> {
    let ethertype = u16::from_be(ctx.load::<u16>(12).ok()?);
    let ip = ETH_LEN;
    let mut p = Packet {
        family: 0,
        ip,
        udp: 0,
        src: [0; 16],
        dst: [0; 16],
        sport: [0; 2],
        dport: [0; 2],
        len: 0,
    };
    match ethertype {
        ETH_P_IP => {
            let h = ctx.load::<[u8; 20]>(ip).ok()?;
            // No options, UDP, not a fragment (MF or an offset).
            if h[0] != 0x45 || h[9] != IPPROTO_UDP || (h[6] & 0x3f) != 0 || h[7] != 0 {
                return None;
            }
            p.family = FAMILY_V4;
            p.src[..4].copy_from_slice(&h[12..16]);
            p.dst[..4].copy_from_slice(&h[16..20]);
            p.len = u64::from(u16::from_be_bytes([h[2], h[3]])).saturating_sub(20 + UDP_LEN as u64);
            p.udp = ip + 20;
        }
        ETH_P_IPV6 => {
            let h = ctx.load::<[u8; 40]>(ip).ok()?;
            // UDP right after the fixed header.
            if h[6] != IPPROTO_UDP {
                return None;
            }
            p.family = FAMILY_V6;
            p.src.copy_from_slice(&h[8..24]);
            p.dst.copy_from_slice(&h[24..40]);
            p.len = u64::from(u16::from_be_bytes([h[4], h[5]])).saturating_sub(UDP_LEN as u64);
            p.udp = ip + 40;
        }
        _ => return None,
    }
    let u = ctx.load::<[u8; UDP_LEN]>(p.udp).ok()?;
    p.sport = [u[0], u[1]];
    p.dport = [u[2], u[3]];
    Some(p)
}

fn relay(ctx: &TcContext) -> Option<i32> {
    let p = parse(ctx)?;
    let key = Key {
        addr: p.dst,
        port: p.dport,
        family: p.family,
    }
    .to_bytes();
    // SAFETY: the value is copied out at once; userspace replaces whole
    // entries.
    let rule = Rule::from_bytes(unsafe { RELAYS.get(&key) }?);
    if rule.from_kind == FROM_ADDR && (rule.from != p.src || rule.from_port != p.sport) {
        return None;
    }
    // RTCP multiplexed on the RTP port (RFC 5761 §4) is userspace's.
    let pt = ctx.load::<u8>(p.udp + UDP_LEN + 1).ok()?;
    if (192..=223).contains(&pt) {
        return None;
    }

    let csum = p.udp + 6;
    if p.family == FAMILY_V4 {
        let word = |b: &[u8; 16]| u32::from_ne_bytes([b[0], b[1], b[2], b[3]]);
        let (old_src, new_src) = (word(&p.src), word(&rule.source));
        let (old_dst, new_dst) = (word(&p.dst), word(&rule.destination));
        ctx.l3_csum_replace(p.ip + 10, old_src.into(), new_src.into(), 4).ok()?;
        ctx.l3_csum_replace(p.ip + 10, old_dst.into(), new_dst.into(), 4).ok()?;
        let flags = u64::from(BPF_F_PSEUDO_HDR | BPF_F_MARK_MANGLED_0) | 4;
        ctx.l4_csum_replace(csum, old_src.into(), new_src.into(), flags).ok()?;
        ctx.l4_csum_replace(csum, old_dst.into(), new_dst.into(), flags).ok()?;
        ctx.store(p.ip + 12, &new_src, 0).ok()?;
        ctx.store(p.ip + 16, &new_dst, 0).ok()?;
    } else {
        // The 16-octet addresses' difference, folded into the checksum.
        for (old, new, at) in [(&p.src, &rule.source, p.ip + 8), (&p.dst, &rule.destination, p.ip + 24)] {
            // SAFETY: both are 16 octets, a multiple of 4, on the stack.
            let diff = unsafe {
                bpf_csum_diff(
                    ptr::from_ref(old).cast_mut().cast(),
                    16,
                    ptr::from_ref(new).cast_mut().cast(),
                    16,
                    0,
                )
            };
            if diff < 0 {
                return None;
            }
            ctx.l4_csum_replace(csum, 0, diff as u64, u64::from(BPF_F_PSEUDO_HDR))
                .ok()?;
            ctx.store(at, new, 0).ok()?;
        }
    }
    let port = |b: [u8; 2]| u16::from_ne_bytes(b);
    let flags = u64::from(BPF_F_MARK_MANGLED_0) | 2;
    ctx.l4_csum_replace(csum, port(p.sport).into(), port(rule.source_port).into(), flags)
        .ok()?;
    ctx.l4_csum_replace(csum, port(p.dport).into(), port(rule.destination_port).into(), flags)
        .ok()?;
    ctx.store(p.udp, &rule.source_port, 0).ok()?;
    ctx.store(p.udp + 2, &rule.destination_port, 0).ok()?;

    // Userspace creates the entry with the rule.
    if let Some(s) = RELAY_STATS.get_ptr_mut(&key) {
        // SAFETY: this CPU's value, which only this CPU writes.
        let s = unsafe { &mut *s };
        let mut stats = Stats::from_bytes(s);
        stats.packets += 1;
        stats.octets += p.len;
        stats.last_ns = unsafe { bpf_ktime_get_ns() };
        *s = stats.to_bytes();
    }
    // SAFETY: no parameters: the kernel looks the next hop up.
    Some(unsafe { bpf_redirect_neigh(rule.interface, ptr::null_mut(), 0, 0) } as i32)
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}
