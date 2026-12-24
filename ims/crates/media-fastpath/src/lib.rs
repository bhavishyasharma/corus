//! The media relay's fast path in the kernel ([`corus_media::relay::FastPath`]):
//! the TC ingress program of `ims/crates/media-ebpf`, attached to the
//! relay's interfaces, and its rules kept as the relays settle.
//!
//! Linux only, with `CAP_BPF` and `CAP_NET_ADMIN` (or root). Elsewhere
//! [`Tc::load`] says so, and relays keep to user space.

#[cfg(target_os = "linux")]
mod linux;

#[cfg(target_os = "linux")]
pub use linux::Tc;

use std::net::SocketAddr;

use corus_media::relay::{Forward, From};
use corus_media_common::{FAMILY_V4, FAMILY_V6, FROM_ADDR, FROM_ANY, Key, Rule};

/// An interface's index, from sysfs.
pub fn ifindex(name: &str) -> anyhow::Result<u32> {
    use anyhow::Context;
    let text = std::fs::read_to_string(format!("/sys/class/net/{name}/ifindex"))
        .with_context(|| format!("no interface {name}"))?;
    text.trim()
        .parse()
        .with_context(|| format!("the index of {name}: {}", text.trim()))
}

/// The fast path elsewhere than Linux: there is none.
#[cfg(not(target_os = "linux"))]
#[derive(Debug)]
pub struct Tc;

#[cfg(not(target_os = "linux"))]
impl Tc {
    pub fn load(_object: &std::path::Path, _interfaces: &[String]) -> anyhow::Result<Tc> {
        anyhow::bail!("the media fast path needs Linux")
    }
}

/// Never made: [`Tc::load`] fails.
#[cfg(not(target_os = "linux"))]
impl corus_media::relay::FastPath for Tc {
    fn set(&self, _to: SocketAddr, _forward: &Forward) -> std::io::Result<()> {
        Err(std::io::Error::other("the media fast path needs Linux"))
    }

    fn remove(&self, _to: SocketAddr) {}

    fn stats(&self, _to: SocketAddr) -> Option<corus_media::relay::FastStats> {
        None
    }
}

fn octets(addr: SocketAddr) -> ([u8; 16], [u8; 2], u8) {
    let mut a = [0u8; 16];
    let family = match addr {
        SocketAddr::V4(v4) => {
            a[..4].copy_from_slice(&v4.ip().octets());
            FAMILY_V4
        }
        SocketAddr::V6(v6) => {
            a = v6.ip().octets();
            FAMILY_V6
        }
    };
    (a, addr.port().to_be_bytes(), family)
}

/// The key of RTP sent to the relay's `to`.
pub fn key(to: SocketAddr) -> Key {
    let (addr, port, family) = octets(to);
    Key { addr, port, family }
}

pub fn rule(f: &Forward) -> Rule {
    let (from_kind, from, from_port) = match f.from {
        From::Any => (FROM_ANY, [0; 16], [0; 2]),
        From::Addr(a) => {
            let (addr, port, _) = octets(a);
            (FROM_ADDR, addr, port)
        }
    };
    let (source, source_port, _) = octets(f.source);
    let (destination, destination_port, _) = octets(f.destination);
    Rule {
        from_kind,
        from_port,
        from,
        source,
        source_port,
        destination,
        destination_port,
        interface: f.interface,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_and_rules() {
        let k = key("10.0.0.1:40000".parse().unwrap());
        assert_eq!(
            (&k.addr[..4], k.port, k.family),
            (&[10, 0, 0, 1][..], [0x9c, 0x40], FAMILY_V4)
        );
        assert_eq!(&k.addr[4..], &[0; 12]);
        let k = key("[fd00::1]:40002".parse().unwrap());
        assert_eq!((k.addr[0], k.addr[15], k.family), (0xfd, 1, FAMILY_V6));

        let r = rule(&Forward {
            from: From::Addr("10.45.0.2:4000".parse().unwrap()),
            source: "10.42.0.32:40002".parse().unwrap(),
            destination: "10.42.0.50:30000".parse().unwrap(),
            interface: 3,
        });
        assert_eq!(
            (r.from_kind, r.from_port, r.interface),
            (FROM_ADDR, 4000u16.to_be_bytes(), 3)
        );
        assert_eq!(&r.destination[..4], &[10, 42, 0, 50]);
    }
}
