//! The fast path in the kernel (CI's `upf` job, as root): a relay
//! between a UE and a data network, each in a network namespace of its
//! own behind a veth pair, with the TC program on the relay's ends.
//!
//! - Once the UE's side has latched, RTP crosses both ways in the
//!   kernel: the relay's sockets see only the first packet, and the
//!   peers, which check UDP checksums (their transmit offload off),
//!   get every packet from the relay's ports.
//! - The UE's NAT moves it to another port: the fast path passes that
//!   to the relay, which latches again, and media goes to the new port.
//! - The same over IPv6.
//! - Rules go with the relay.
//!
//! Runs when `CORUS_TEST_TC` names the program's object
//! (ims/crates/media-ebpf); else it passes without doing anything.
#![cfg(target_os = "linux")]

use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::os::fd::AsFd;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use corus_media::relay::{FastPath, Latch, PortPool, Relay, Remote, Side};
use corus_media_fastpath::{Tc, ifindex};

fn ip(args: &str) {
    let ok = Command::new("ip")
        .args(args.split_whitespace())
        .status()
        .expect("ip")
        .success();
    assert!(ok, "ip {args}");
}

fn sh(cmd: &str) {
    let ok = Command::new("sh").arg("-c").arg(cmd).status().expect("sh").success();
    assert!(ok, "{cmd}");
}

/// The namespaces and links, gone when dropped.
struct Net;

impl Net {
    fn up() -> Net {
        Net::down();
        for (ns, rly, peer, v4, v6) in [("crue", "rly-a", "ue0", "1", "1"), ("crdn", "rly-b", "dn0", "2", "2")] {
            ip(&format!("netns add {ns}"));
            ip(&format!("link add {rly} type veth peer name {peer} netns {ns}"));
            ip(&format!("addr add 10.77.{v4}.1/24 dev {rly}"));
            ip(&format!("addr add fd77:{v6}::1/64 dev {rly} nodad"));
            ip(&format!("link set {rly} up"));
            ip(&format!("-n {ns} addr add 10.77.{v4}.2/24 dev {peer}"));
            ip(&format!("-n {ns} addr add fd77:{v6}::2/64 dev {peer} nodad"));
            ip(&format!("-n {ns} link set {peer} up"));
            ip(&format!("-n {ns} link set lo up"));
            // Full checksums from the peers, which they check on receipt.
            sh(&format!("ip netns exec {ns} ethtool -K {peer} tx off >/dev/null"));
        }
        Net
    }

    fn down() {
        for ns in ["crue", "crdn"] {
            let _ = Command::new("ip").args(["netns", "del", ns]).status();
        }
    }
}

impl Drop for Net {
    fn drop(&mut self) {
        Net::down();
    }
}

/// A UDP socket bound in the namespace `ns`.
fn socket_in(ns: &'static str, addr: &str) -> UdpSocket {
    let addr: SocketAddr = addr.parse().unwrap();
    std::thread::spawn(move || {
        let f = std::fs::File::open(format!("/run/netns/{ns}")).unwrap();
        rustix::thread::move_into_link_name_space(f.as_fd(), Some(rustix::thread::LinkNameSpaceType::Network)).unwrap();
        let s = UdpSocket::bind(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        s
    })
    .join()
    .unwrap()
}

fn rtp(seq: u16) -> Vec<u8> {
    let mut p = vec![0x80, 0];
    p.extend(seq.to_be_bytes());
    p.extend([0, 0, 0, 0, 1, 2, 3, 4]);
    p.extend([0xd5; 160]);
    p
}

fn pair(a: SocketAddr) -> Option<(SocketAddr, SocketAddr)> {
    Some((a, SocketAddr::new(a.ip(), a.port() + 1)))
}

/// `n` packets from `from` to `to`, each heard at `at` from `source`.
fn crosses(from: &UdpSocket, to: SocketAddr, at: &UdpSocket, source: SocketAddr, first: u16, n: u16) {
    let mut b = [0u8; 2048];
    for seq in first..first + n {
        from.send_to(&rtp(seq), to).unwrap();
        let (len, got_from) = at
            .recv_from(&mut b)
            .unwrap_or_else(|e| panic!("packet {seq} to {to}: {e}"));
        assert_eq!((&b[..len], got_from), (&rtp(seq)[..], source), "packet {seq}");
    }
}

fn stream(tc: &Arc<Tc>, ue_ip: &str, dn_ip: &str, relay_a: &str, relay_b: &str, ports: u16) {
    let a = ifindex("rly-a").unwrap();
    let b = ifindex("rly-b").unwrap();
    let pa = PortPool::new(relay_a.parse().unwrap(), ports, ports + 99).on_interface(a);
    let pb = PortPool::new(relay_b.parse().unwrap(), ports + 100, ports + 199).on_interface(b);
    let ue = socket_in("crue", &SocketAddr::new(ue_ip.parse().unwrap(), 0).to_string());
    let dn = socket_in("crdn", &SocketAddr::new(dn_ip.parse().unwrap(), 0).to_string());
    let ue_ip: IpAddr = ue_ip.parse().unwrap();
    // The UE's SDP names a port its NAT does not keep.
    let fast: Arc<dyn FastPath> = tc.clone();
    let relay = Relay::open_with(
        &pa,
        Remote::to(pair(SocketAddr::new(ue_ip, 9))).latching(Latch::Ip(ue_ip)),
        &pb,
        Remote::to(pair(dn.local_addr().unwrap())),
        Some(fast),
    )
    .unwrap();
    let (la, lb) = (relay.local(Side::A), relay.local(Side::B));

    // The first packet latches the UE's side, in user space; the rest go
    // in the kernel, both ways.
    crosses(&ue, la, &dn, lb, 0, 1);
    crosses(&ue, la, &dn, lb, 1, 50);
    let from_ue = relay.stats(Side::A);
    assert_eq!(from_ue.rtp_packets, 51, "{from_ue:?}");
    assert_eq!(from_ue.fast_packets, 50, "{from_ue:?}");
    crosses(&dn, lb, &ue, la, 100, 20);
    assert_eq!(relay.stats(Side::B).fast_packets, 20);

    // The NAT moves the UE: its new port is latched, and media goes there.
    let moved = socket_in("crue", &SocketAddr::new(ue_ip, 0).to_string());
    crosses(&moved, la, &dn, lb, 200, 1);
    crosses(&dn, lb, &moved, la, 300, 10);
    crosses(&moved, la, &dn, lb, 400, 10);
    assert!(relay.stats(Side::B).fast_packets >= 30);

    drop(relay);
    assert!(tc.stats(la).is_none(), "the rules go with the relay");
    assert!(tc.stats(lb).is_none());
}

#[test]
fn rtp_through_the_kernel() {
    let Ok(object) = std::env::var("CORUS_TEST_TC") else {
        eprintln!("CORUS_TEST_TC is not set: the fast path is not tested");
        return;
    };
    let _net = Net::up();
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let _guard = runtime.enter();
    let tc = Arc::new(Tc::load(object.as_ref(), &["rly-a".into(), "rly-b".into()]).unwrap());
    stream(&tc, "10.77.1.2", "10.77.2.2", "10.77.1.1", "10.77.2.1", 47000);
    stream(&tc, "fd77:1::2", "fd77:2::2", "fd77:1::1", "fd77:2::1", 47400);
}
