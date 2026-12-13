//! IPv6 Router Advertisements to UEs (ADR 0007; TS 23.501 §5.8.2.2.3,
//! RFC 4861): how an IPv6 or IPv4v6 PDU session's UE learns its /64. The
//! SMF sends them over the user plane, through the UPF (a PDR from the CP
//! function), when the user plane comes up and every [`INTERVAL`] while it
//! is up.

use std::net::Ipv6Addr;
use std::time::Duration;

/// How often an active session gets an unsolicited Router Advertisement.
pub const INTERVAL: Duration = Duration::from_secs(300);

/// The router's link-local address: the session's link is the UE's and
/// the network's alone (the UE's interface identifier is never ::1).
pub const ROUTER: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);

/// All nodes on the link.
const ALL_NODES: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);

/// A Router Advertisement for the UE of `prefix` (a /64), as an IPv6
/// packet: on-link and autonomous (SLAAC), valid as long as the session
/// (infinite lifetimes), with the link's MTU.
pub fn router_advertisement(prefix: Ipv6Addr, mtu: u32) -> Vec<u8> {
    let mut icmp = vec![
        134, 0, 0, 0, // type, code, checksum
        64, 0, // current hop limit; no managed or other configuration
    ];
    icmp.extend_from_slice(&9000u16.to_be_bytes()); // router lifetime (s)
    icmp.extend_from_slice(&[0; 8]); // reachable time, retransmission timer
    // Prefix Information (RFC 4861 §4.6.2): /64, on-link and autonomous.
    icmp.extend_from_slice(&[3, 4, 64, 0xc0]);
    icmp.extend_from_slice(&u32::MAX.to_be_bytes());
    icmp.extend_from_slice(&u32::MAX.to_be_bytes());
    icmp.extend_from_slice(&[0; 4]);
    icmp.extend_from_slice(&prefix.octets());
    // MTU (§4.6.4).
    icmp.extend_from_slice(&[5, 1, 0, 0]);
    icmp.extend_from_slice(&mtu.to_be_bytes());
    let checksum = checksum(ROUTER, ALL_NODES, 58, &icmp);
    icmp[2..4].copy_from_slice(&checksum.to_be_bytes());

    let mut packet = Vec::with_capacity(40 + icmp.len());
    packet.extend_from_slice(&0x6000_0000u32.to_be_bytes());
    packet.extend_from_slice(&(icmp.len() as u16).to_be_bytes());
    packet.extend_from_slice(&[58, 255]); // ICMPv6; hop limit 255, as ND needs
    packet.extend_from_slice(&ROUTER.octets());
    packet.extend_from_slice(&ALL_NODES.octets());
    packet.extend_from_slice(&icmp);
    packet
}

/// The checksum of an ICMPv6 message (RFC 4443 §2.3) or UDP datagram over
/// IPv6, over the pseudo-header (RFC 8200 §8.1) with `next_header`.
pub fn checksum(src: Ipv6Addr, dst: Ipv6Addr, next_header: u8, icmp: &[u8]) -> u16 {
    let mut data = Vec::with_capacity(40 + icmp.len() + 1);
    data.extend_from_slice(&src.octets());
    data.extend_from_slice(&dst.octets());
    data.extend_from_slice(&(icmp.len() as u32).to_be_bytes());
    data.extend_from_slice(&[0, 0, 0, next_header]);
    data.extend_from_slice(icmp);
    if data.len() % 2 == 1 {
        data.push(0);
    }
    let mut sum: u32 = data
        .chunks(2)
        .map(|w| u32::from(u16::from_be_bytes([w[0], w[1]])))
        .sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn advertises_the_prefix() {
        let prefix: Ipv6Addr = "fd00:45:0:1::".parse().unwrap();
        let ra = router_advertisement(prefix, 1400);
        assert_eq!(ra[0] >> 4, 6);
        assert_eq!((ra[6], ra[7]), (58, 255));
        let icmp = &ra[40..];
        assert_eq!(icmp[0], 134, "Router Advertisement");
        assert_eq!(&icmp[16..20], &[3, 4, 64, 0xc0], "a /64, on-link, autonomous");
        assert_eq!(&icmp[32..48], &prefix.octets());
        assert_eq!(&icmp[48..56], &[5, 1, 0, 0, 0, 0, 0x05, 0x78], "MTU 1400");
        // A correct checksum sums to zero with itself in.
        assert_eq!(checksum(ROUTER, ALL_NODES, 58, icmp), 0);
    }
}
