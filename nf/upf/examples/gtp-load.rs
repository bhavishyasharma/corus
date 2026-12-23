//! Load and latency through a UPF, for the benchmarks (bench/): any UPF
//! with a session for the UE (see `pfcp-session`), in the benchmark's network
//! namespaces.
//!
//!     gtp-load uplink <upf N3> <TEID> <UE> <DN host> <size> <seconds> <threads>
//!         G-PDUs as the gNB sends them: UDP from the UE to the DN host,
//!         port 9000, `size` octets of IP packet, as fast as it can.
//!     gtp-load downlink <UE> <size> <seconds> <threads>
//!         UDP to the UE, port 9000, from the DN host.
//!     gtp-load sink-udp <address:port> <seconds>
//!     gtp-load sink-gtp <address:port> <seconds>
//!         Count what arrives (plain UDP, or G-PDUs) until `seconds` pass
//!         or traffic stops for a second after it began.
//!     gtp-load rtt <upf N3> <TEID> <UE> <DN host> <count>
//!         ICMP echo up through the UPF and the reply back down, one at a
//!         time: round trip times (it gives up after 20 unanswered).
//!
//! Each prints one line of `key=value` results.

use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

const GTPU_PORT: u16 = 2152;

fn checksum(b: &[u8]) -> u16 {
    let mut sum = 0u32;
    for pair in b.chunks(2) {
        sum += u32::from(u16::from_be_bytes([pair[0], *pair.get(1).unwrap_or(&0)]));
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn ipv4(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, payload: &[u8]) -> Vec<u8> {
    let mut h = vec![0x45, 0];
    h.extend_from_slice(&((20 + payload.len()) as u16).to_be_bytes());
    h.extend_from_slice(&[0, 1, 0, 0, 64, proto, 0, 0]);
    h.extend_from_slice(&src.octets());
    h.extend_from_slice(&dst.octets());
    let c = checksum(&h);
    h[10..12].copy_from_slice(&c.to_be_bytes());
    h.extend_from_slice(payload);
    h
}

/// A G-PDU with a PDU session container (UL, QFI 1), as a gNB sends it.
fn g_pdu(teid: u32, inner: &[u8]) -> Vec<u8> {
    let mut g = vec![0x34, 0xff];
    g.extend_from_slice(&((8 + inner.len()) as u16).to_be_bytes());
    g.extend_from_slice(&teid.to_be_bytes());
    g.extend_from_slice(&[0, 0, 0, 0x85, 1, 0x10, 1, 0]);
    g.extend_from_slice(inner);
    g
}

fn udp(src_port: u16, dst_port: u16, payload_len: usize) -> Vec<u8> {
    let mut u = Vec::with_capacity(8 + payload_len);
    u.extend_from_slice(&src_port.to_be_bytes());
    u.extend_from_slice(&dst_port.to_be_bytes());
    u.extend_from_slice(&((8 + payload_len) as u16).to_be_bytes());
    u.extend_from_slice(&[0, 0]);
    u.resize(8 + payload_len, 0x5a);
    u
}

/// Send `packet` to `to` from a fresh socket on `threads` threads for
/// `seconds`: how many were sent.
fn blast(bind: SocketAddr, to: SocketAddr, packet: Vec<u8>, seconds: f64, threads: usize) -> u64 {
    let deadline = Instant::now() + Duration::from_secs_f64(seconds);
    let handles: Vec<_> = (0..threads)
        .map(|i| {
            let packet = packet.clone();
            let mut bind = bind;
            if bind.port() != 0 {
                // One socket can bind the port; the others take any.
                bind.set_port(if i == 0 { bind.port() } else { 0 });
            }
            std::thread::spawn(move || {
                let s = UdpSocket::bind(bind).expect("bind");
                s.connect(to).expect("connect");
                let mut n = 0u64;
                while Instant::now() < deadline {
                    for _ in 0..64 {
                        if s.send(&packet).is_ok() {
                            n += 1;
                        }
                    }
                }
                n
            })
        })
        .collect();
    handles.into_iter().map(|h| h.join().unwrap()).sum()
}

/// Count datagrams on `bind` until `seconds` pass, or for a second nothing
/// came after something did. Packets and octets (of the IP packet the UE
/// side sees), and the time from the first to the last.
fn sink(bind: SocketAddr, seconds: f64, gtp: bool) -> (u64, u64, f64) {
    let s = UdpSocket::bind(bind).expect("bind");
    // Its receive buffer is the namespace's default: the bench raises
    // net.core.rmem_default, so the sink drops less than the path does.
    s.set_read_timeout(Some(Duration::from_millis(200))).unwrap();
    let deadline = Instant::now() + Duration::from_secs_f64(seconds);
    let mut buf = vec![0u8; 65536];
    let (mut packets, mut octets) = (0u64, 0u64);
    let (mut first, mut last) = (None, Instant::now());
    while Instant::now() < deadline {
        match s.recv(&mut buf) {
            Ok(n) => {
                if gtp && (n < 8 || buf[1] != 0xff) {
                    continue;
                }
                let now = Instant::now();
                first.get_or_insert(now);
                last = now;
                packets += 1;
                // The inner IP packet for a G-PDU (16 octets of header with
                // the container); the IP packet a plain UDP datagram was.
                octets += if gtp {
                    n.saturating_sub(16) as u64
                } else {
                    (n + 28) as u64
                };
            }
            Err(_) => {
                if first.is_some() && last.elapsed() > Duration::from_secs(1) {
                    break;
                }
            }
        }
    }
    let span = first.map_or(0.0, |f| (last - f).as_secs_f64());
    (packets, octets, span)
}

fn arg<T: std::str::FromStr>(args: &[String], i: usize, what: &str) -> T {
    args.get(i)
        .and_then(|a| a.parse().ok())
        .unwrap_or_else(|| panic!("argument {i}: {what}"))
}

/// A TEID, in hex (`0x1` or `1`).
fn teid(args: &[String], i: usize) -> u32 {
    args.get(i)
        .and_then(|a| u32::from_str_radix(a.trim_start_matches("0x"), 16).ok())
        .unwrap_or_else(|| panic!("argument {i}: TEID in hex"))
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("uplink") => {
            let (upf, teid, ue, dn): (Ipv4Addr, u32, Ipv4Addr, Ipv4Addr) = (
                arg(&args, 1, "UPF"),
                teid(&args, 2),
                arg(&args, 3, "UE"),
                arg(&args, 4, "DN host"),
            );
            let (size, seconds, threads): (usize, f64, usize) = (
                arg(&args, 5, "size"),
                arg(&args, 6, "seconds"),
                arg(&args, 7, "threads"),
            );
            let inner = ipv4(ue, dn, 17, &udp(9000, 9000, size.saturating_sub(28)));
            let sent = blast(
                SocketAddr::from(([0, 0, 0, 0], 0)),
                SocketAddr::from((upf, GTPU_PORT)),
                g_pdu(teid, &inner),
                seconds,
                threads,
            );
            println!("sent={sent} size={size} seconds={seconds}");
        }
        Some("downlink") => {
            let ue: Ipv4Addr = arg(&args, 1, "UE");
            let (size, seconds, threads): (usize, f64, usize) = (
                arg(&args, 2, "size"),
                arg(&args, 3, "seconds"),
                arg(&args, 4, "threads"),
            );
            let payload = vec![0x5a; size.saturating_sub(28)];
            let sent = blast(
                SocketAddr::from(([0, 0, 0, 0], 0)),
                SocketAddr::from((ue, 9000)),
                payload,
                seconds,
                threads,
            );
            println!("sent={sent} size={size} seconds={seconds}");
        }
        Some(kind @ ("sink-udp" | "sink-gtp")) => {
            let bind: SocketAddr = arg(&args, 1, "address:port");
            let seconds: f64 = arg(&args, 2, "seconds");
            let (packets, octets, span) = sink(bind, seconds, kind == "sink-gtp");
            let (pps, mbps) = if span > 0.0 {
                (packets as f64 / span, octets as f64 * 8.0 / span / 1e6)
            } else {
                (0.0, 0.0)
            };
            println!("received={packets} octets={octets} span={span:.3} pps={pps:.0} mbps={mbps:.1}");
        }
        Some("rtt") => {
            let (upf, teid, ue, dn): (Ipv4Addr, u32, Ipv4Addr, Ipv4Addr) = (
                arg(&args, 1, "UPF"),
                teid(&args, 2),
                arg(&args, 3, "UE"),
                arg(&args, 4, "DN host"),
            );
            let count: usize = arg(&args, 5, "count");
            let s = UdpSocket::bind(SocketAddr::from(([0, 0, 0, 0], GTPU_PORT))).expect("bind 2152");
            s.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
            let mut rtts = Vec::new();
            let mut buf = [0u8; 2048];
            // Give up after this many requests in a row go unanswered.
            let mut unanswered = 0;
            for seq in 0..count {
                if unanswered >= 20 {
                    break;
                }
                let mut icmp = vec![8, 0, 0, 0, 0x12, 0x34];
                icmp.extend_from_slice(&(seq as u16).to_be_bytes());
                icmp.extend_from_slice(&[0x5a; 56]);
                let c = checksum(&icmp);
                icmp[2..4].copy_from_slice(&c.to_be_bytes());
                let packet = g_pdu(teid, &ipv4(ue, dn, 1, &icmp));
                let start = Instant::now();
                s.send_to(&packet, (upf, GTPU_PORT)).unwrap();
                unanswered += 1;
                while start.elapsed() < Duration::from_millis(500) {
                    let Ok((n, _)) = s.recv_from(&mut buf) else { break };
                    // An echo reply to this request, in a G-PDU.
                    let inner = &buf[16..n];
                    if n > 16 + 28
                        && buf[1] == 0xff
                        && inner[9] == 1
                        && inner[20] == 0
                        && inner[26..28] == (seq as u16).to_be_bytes()
                    {
                        rtts.push(start.elapsed().as_secs_f64() * 1e6);
                        unanswered = 0;
                        break;
                    }
                }
            }
            rtts.sort_by(f64::total_cmp);
            let pct = |p: f64| {
                rtts.get(((rtts.len() as f64 * p) as usize).min(rtts.len().saturating_sub(1)))
                    .copied()
                    .unwrap_or(0.0)
            };
            println!(
                "replies={} of={count} p50_us={:.0} p99_us={:.0} min_us={:.0}",
                rtts.len(),
                pct(0.5),
                pct(0.99),
                rtts.first().copied().unwrap_or(0.0)
            );
        }
        _ => {
            eprintln!("usage: see the top of nf/upf/examples/gtp-load.rs");
            std::process::exit(2);
        }
    }
}
