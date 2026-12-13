//! The NW-TT's LLDP agent (IEEE 802.1AB, ADR 0015) on each TSN bridge's
//! NW-TT port: it announces the bridge to its neighbour on the data
//! network, and keeps what the neighbour announces, for the TSN AF to read
//! (TS 24.539 lldpV2Rem* parameters).
//!
//! The LLDPDUs go through a packet socket on the data network's interface.
//! The eBPF program passes frames to the reserved link-local addresses to
//! the kernel rather than to sessions, so the socket sees the neighbour's.

use std::time::{Duration, Instant};

use crate::session::tsn::{Lldp, Neighbor};

/// The nearest-bridge group address LLDPDUs go to, and LLDP's EtherType.
pub const NEAREST_BRIDGE: [u8; 6] = [0x01, 0x80, 0xc2, 0x00, 0x00, 0x0e];
pub const ETHERTYPE: u16 = 0x88cc;

/// TLV types (IEEE 802.1AB Table 8-1).
mod tlv {
    pub const END: u8 = 0;
    pub const CHASSIS_ID: u8 = 1;
    pub const PORT_ID: u8 = 2;
    pub const TTL: u8 = 3;
    pub const SYSTEM_CAPABILITIES: u8 = 7;
}

/// System capability bit for a bridge (IEEE 802.1AB Table 8-4).
const CAPABILITY_BRIDGE: u16 = 0x0004;

/// The TTL an LLDPDU carries: msgTxInterval × msgTxHold, plus one second
/// (IEEE 802.1AB clause 9.2.5.22).
pub fn ttl(lldp: &Lldp) -> u16 {
    u32::from(lldp.tx_interval)
        .saturating_mul(u32::from(lldp.tx_hold))
        .saturating_add(1)
        .min(65535) as u16
}

fn push_tlv(o: &mut Vec<u8>, ty: u8, value: &[u8]) {
    let header = u16::from(ty) << 9 | (value.len() as u16 & 0x01ff);
    o.extend_from_slice(&header.to_be_bytes());
    o.extend_from_slice(value);
}

/// An LLDPDU in its Ethernet frame, from `source`.
pub fn frame(source: [u8; 6], lldp: &Lldp, ttl: u16) -> Vec<u8> {
    let mut o = Vec::with_capacity(64);
    o.extend_from_slice(&NEAREST_BRIDGE);
    o.extend_from_slice(&source);
    o.extend_from_slice(&ETHERTYPE.to_be_bytes());
    let mut chassis = vec![lldp.chassis_subtype];
    chassis.extend_from_slice(&lldp.chassis_id);
    push_tlv(&mut o, tlv::CHASSIS_ID, &chassis);
    let mut port = vec![lldp.port_subtype];
    port.extend_from_slice(&lldp.port_id);
    push_tlv(&mut o, tlv::PORT_ID, &port);
    push_tlv(&mut o, tlv::TTL, &ttl.to_be_bytes());
    let caps = [CAPABILITY_BRIDGE.to_be_bytes(), CAPABILITY_BRIDGE.to_be_bytes()].concat();
    push_tlv(&mut o, tlv::SYSTEM_CAPABILITIES, &caps);
    push_tlv(&mut o, tlv::END, &[]);
    // The minimum Ethernet frame, without the FCS.
    if o.len() < 60 {
        o.resize(60, 0);
    }
    o
}

/// The sender's MAC address and the neighbour an LLDPDU frame announces,
/// valid until `now` plus its TTL; `None` if it is not an LLDPDU or lacks
/// one of the three mandatory TLVs first (IEEE 802.1AB clause 8.2).
pub fn parse(frame: &[u8], now: Instant) -> Option<([u8; 6], Neighbor)> {
    if frame.get(..6)? != NEAREST_BRIDGE.as_slice() && frame.get(..5)? != &NEAREST_BRIDGE[..5] {
        return None;
    }
    let source: [u8; 6] = frame.get(6..12)?.try_into().ok()?;
    // Skip one VLAN tag, if there is one.
    let mut at = 12;
    if u16::from_be_bytes(frame.get(at..at + 2)?.try_into().ok()?) == 0x8100 {
        at += 4;
    }
    if u16::from_be_bytes(frame.get(at..at + 2)?.try_into().ok()?) != ETHERTYPE {
        return None;
    }
    at += 2;
    let mut tlvs = Vec::new();
    loop {
        let header = u16::from_be_bytes(frame.get(at..at + 2)?.try_into().ok()?);
        let (ty, len) = ((header >> 9) as u8, usize::from(header & 0x01ff));
        let value = frame.get(at + 2..at + 2 + len)?;
        at += 2 + len;
        if ty == tlv::END {
            break;
        }
        tlvs.push((ty, value));
    }
    // Chassis ID, Port ID and TTL, in that order, first.
    let [(tlv::CHASSIS_ID, chassis), (tlv::PORT_ID, port), (tlv::TTL, ttl), ..] = tlvs.as_slice() else {
        return None;
    };
    if chassis.len() < 2 || port.len() < 2 || ttl.len() < 2 {
        return None;
    }
    let ttl = u16::from_be_bytes([ttl[0], ttl[1]]);
    Some((
        source,
        Neighbor {
            chassis_subtype: chassis[0],
            chassis_id: chassis[1..].to_vec(),
            port_subtype: port[0],
            port_id: port[1..].to_vec(),
            ttl,
            until: now + Duration::from_secs(u64::from(ttl)),
        },
    ))
}

/// Run the LLDP agent of each TSN bridge (Linux packet sockets), each on a
/// thread of its own.
#[cfg(target_os = "linux")]
pub fn spawn(sessions: std::sync::Arc<crate::session::Sessions>, bridges: Vec<(u32, String)>) {
    for (network, interface) in bridges {
        let sessions = sessions.clone();
        let spawned = std::thread::Builder::new()
            .name(format!("lldp-{interface}"))
            .spawn(move || {
                if let Err(e) = agent(&sessions, network, &interface) {
                    tracing::warn!(%interface, error = %e, "the NW-TT's LLDP agent stopped");
                }
            });
        if let Err(e) = spawned {
            tracing::warn!(error = %e, "starting the LLDP agent failed");
        }
    }
}

#[cfg(target_os = "linux")]
fn agent(sessions: &crate::session::Sessions, network: u32, interface: &str) -> anyhow::Result<()> {
    use pnet_datalink::Channel;
    let port = pnet_datalink::interfaces()
        .into_iter()
        .find(|i| i.name == interface)
        .ok_or_else(|| anyhow::anyhow!("no interface {interface}"))?;
    let config = pnet_datalink::Config {
        read_timeout: Some(Duration::from_secs(1)),
        ..Default::default()
    };
    let (mut tx, mut rx) = match pnet_datalink::channel(&port, config)? {
        Channel::Ethernet(tx, rx) => (tx, rx),
        _ => anyhow::bail!("not an Ethernet interface"),
    };
    tracing::info!(%interface, "NW-TT LLDP agent running");
    let mut next = Instant::now();
    loop {
        let now = Instant::now();
        let Some((lldp, address)) = sessions.with_bridge(network, |b| (b.lldp.clone(), b.address)) else {
            return Ok(());
        };
        if now >= next {
            if lldp.transmits() {
                let frame = frame(address, &lldp, ttl(&lldp));
                if let Some(Err(e)) = tx.send_to(&frame, None) {
                    tracing::debug!(%interface, error = %e, "sending an LLDPDU failed");
                }
            }
            next = now + Duration::from_secs(u64::from(lldp.tx_interval.max(1)));
        }
        match rx.next() {
            Ok(frame) => {
                let Some((source, neighbor)) = parse(frame, Instant::now()) else {
                    continue;
                };
                // Its own, looped back; or not listening.
                if source == address || !lldp.receives() {
                    continue;
                }
                sessions.with_bridge(network, |b| {
                    if b.neighbor.as_ref().is_none_or(|n| n.chassis_id != neighbor.chassis_id) {
                        tracing::info!(%interface, chassis = ?neighbor.chassis_id, "LLDP neighbour");
                    }
                    // TTL 0: the neighbour is shutting down (clause 9.2.7.7).
                    b.neighbor = (neighbor.ttl != 0).then_some(neighbor);
                });
            }
            Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {}
            Err(e) => return Err(e.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lldp() -> Lldp {
        Lldp {
            admin_status: 3,
            chassis_subtype: 4,
            chassis_id: vec![2, 0, 0, 0, 0, 7],
            tx_interval: 30,
            tx_hold: 4,
            port_subtype: 5,
            port_id: b"veth-lan".to_vec(),
        }
    }

    #[test]
    fn an_lldpdu_round_trips() {
        let l = lldp();
        assert_eq!(ttl(&l), 121);
        let f = frame([2, 0, 0, 0, 0, 7], &l, ttl(&l));
        assert_eq!(&f[..6], &NEAREST_BRIDGE);
        assert_eq!(&f[12..14], &[0x88, 0xcc]);
        // Chassis ID: type 1, length 7, subtype 4 and the address.
        assert_eq!(&f[14..16], &[0x02, 0x07]);
        let now = Instant::now();
        let (source, n) = parse(&f, now).unwrap();
        assert_eq!(source, [2, 0, 0, 0, 0, 7]);
        assert_eq!(
            (n.chassis_subtype, n.chassis_id.as_slice()),
            (4, &[2, 0, 0, 0, 0, 7][..])
        );
        assert_eq!((n.port_subtype, n.port_id.as_slice()), (5, &b"veth-lan"[..]));
        assert_eq!((n.ttl, n.until), (121, now + Duration::from_secs(121)));
    }

    #[test]
    fn not_lldpdus() {
        let f = frame([2, 0, 0, 0, 0, 7], &lldp(), 121);
        let mut ipv4 = f.clone();
        ipv4[12..14].copy_from_slice(&[0x08, 0x00]);
        assert!(parse(&ipv4, Instant::now()).is_none());
        // The TTL TLV first: out of order.
        let mut bad = f[..14].to_vec();
        push_tlv(&mut bad, tlv::TTL, &[0, 1]);
        push_tlv(&mut bad, tlv::END, &[]);
        assert!(parse(&bad, Instant::now()).is_none());
        assert!(parse(&f[..20], Instant::now()).is_none(), "truncated");
    }
}
