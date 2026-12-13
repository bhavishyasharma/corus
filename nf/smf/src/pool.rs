//! UE address pools: IPv4 addresses, and IPv6 /64 prefixes.

use std::collections::BTreeSet;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Mutex;

/// The usable addresses of a CIDR block: not the network or broadcast
/// address, and not the first host address, which is left for the UPF's N6
/// side.
#[derive(Debug)]
pub struct Pool {
    first: u32,
    last: u32,
    used: Mutex<BTreeSet<u32>>,
}

impl Pool {
    pub fn parse(cidr: &str) -> anyhow::Result<Self> {
        let (addr, len) = cidr
            .split_once('/')
            .ok_or_else(|| anyhow::anyhow!("pool {cidr:?} is not a.b.c.d/len"))?;
        let addr: Ipv4Addr = addr.parse()?;
        let len: u32 = len.parse()?;
        anyhow::ensure!((8..=30).contains(&len), "pool prefix length must be 8 to 30");
        let mask = u32::MAX << (32 - len);
        let network = u32::from(addr) & mask;
        Ok(Pool {
            first: network + 2,
            last: (network | !mask) - 1,
            used: Mutex::default(),
        })
    }

    /// The lowest free address.
    pub fn allocate(&self) -> Option<Ipv4Addr> {
        let mut used = self.used.lock().unwrap_or_else(|e| e.into_inner());
        let free = (self.first..=self.last).find(|a| !used.contains(a))?;
        used.insert(free);
        Some(Ipv4Addr::from(free))
    }

    /// Take a given address (a static one): `false` if it is the pool's
    /// and in use. One outside the pool is not tracked.
    pub fn claim(&self, addr: Ipv4Addr) -> bool {
        let a = u32::from(addr);
        if !(self.first..=self.last).contains(&a) {
            return true;
        }
        self.used.lock().unwrap_or_else(|e| e.into_inner()).insert(a)
    }

    pub fn release(&self, addr: Ipv4Addr) {
        self.used
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&u32::from(addr));
    }
}

/// The /64 prefixes of an IPv6 block (`a:b:c::/len`, len 16 to 64), one
/// per session (TS 23.501 §5.8.2.2.3); not the block's first, which is left
/// for the network.
#[derive(Debug)]
pub struct Pool6 {
    /// The block's first /64, as the top 64 bits of an address.
    network: u64,
    /// How many /64s it has.
    count: u64,
    used: Mutex<BTreeSet<u64>>,
}

impl Pool6 {
    pub fn parse(cidr: &str) -> anyhow::Result<Self> {
        let (addr, len) = cidr
            .split_once('/')
            .ok_or_else(|| anyhow::anyhow!("IPv6 pool {cidr:?} is not a:b::/len"))?;
        let addr: Ipv6Addr = addr.parse()?;
        let len: u32 = len.parse()?;
        anyhow::ensure!((16..=64).contains(&len), "IPv6 pool prefix length must be 16 to 64");
        let top = (u128::from(addr) >> 64) as u64;
        let mask = if len == 64 { u64::MAX } else { !(u64::MAX >> len) };
        Ok(Pool6 {
            network: top & mask,
            count: 1u64 << (64 - len).min(63),
            used: Mutex::default(),
        })
    }

    /// The lowest free /64, as its first address.
    pub fn allocate(&self) -> Option<Ipv6Addr> {
        let mut used = self.used.lock().unwrap_or_else(|e| e.into_inner());
        let free = (1..self.count).find(|i| !used.contains(i))?;
        used.insert(free);
        Some(Ipv6Addr::from(u128::from(self.network + free) << 64))
    }

    /// Take `prefix` (a session's, as kept): false if it is not the
    /// pool's or is taken.
    pub fn claim(&self, prefix: Ipv6Addr) -> bool {
        let i = ((u128::from(prefix) >> 64) as u64).wrapping_sub(self.network);
        (1..self.count).contains(&i) && self.used.lock().unwrap_or_else(|e| e.into_inner()).insert(i)
    }

    pub fn release(&self, prefix: Ipv6Addr) {
        let top = (u128::from(prefix) >> 64) as u64;
        self.used
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&top.wrapping_sub(self.network));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefixes() {
        let pool = Pool6::parse("fd00:45::/63").unwrap();
        assert_eq!(pool.allocate(), Some("fd00:45:0:1::".parse().unwrap()));
        assert_eq!(pool.allocate(), None, "a /63 has one /64 for UEs");
        pool.release("fd00:45:0:1::".parse().unwrap());
        assert_eq!(pool.allocate(), Some("fd00:45:0:1::".parse().unwrap()));
        assert!(Pool6::parse("fd00:45::/80").is_err());
    }

    #[test]
    fn allocates_and_reuses() {
        let pool = Pool::parse("10.45.0.0/30").unwrap();
        assert_eq!(pool.allocate(), Some(Ipv4Addr::new(10, 45, 0, 2)));
        assert_eq!(pool.allocate(), None, "a /30 has one address for UEs");
        pool.release(Ipv4Addr::new(10, 45, 0, 2));
        assert_eq!(pool.allocate(), Some(Ipv4Addr::new(10, 45, 0, 2)));
        assert!(Pool::parse("10.45.0.0").is_err());
    }

    #[test]
    fn claims_static_addresses() {
        let pool = Pool::parse("10.45.0.0/29").unwrap();
        assert!(pool.claim(Ipv4Addr::new(10, 45, 0, 3)));
        assert!(!pool.claim(Ipv4Addr::new(10, 45, 0, 3)), "in use");
        assert_eq!(pool.allocate(), Some(Ipv4Addr::new(10, 45, 0, 2)));
        assert_eq!(
            pool.allocate(),
            Some(Ipv4Addr::new(10, 45, 0, 4)),
            "the static one is skipped"
        );
        assert!(pool.claim(Ipv4Addr::new(192, 0, 2, 1)), "outside the pool");
        pool.release(Ipv4Addr::new(10, 45, 0, 3));
        assert!(pool.claim(Ipv4Addr::new(10, 45, 0, 3)));
    }
}
