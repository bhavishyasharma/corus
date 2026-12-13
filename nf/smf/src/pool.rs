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

/// The prefixes of an IPv6 block (`a:b:c::/len`, len 16 to 64): /64s, one
/// per session (TS 23.501 §5.8.2.2.3), or shorter ones to delegate (F1b);
/// not the block's first, which is left for the network.
#[derive(Debug)]
pub struct Pool6 {
    /// The block's first prefix, as the top 64 bits of an address.
    network: u64,
    /// The length of its prefixes.
    length: u8,
    /// How many it has.
    count: u64,
    used: Mutex<BTreeSet<u64>>,
}

impl Pool6 {
    /// A block of /64s.
    pub fn parse(cidr: &str) -> anyhow::Result<Self> {
        Self::of_length(cidr, 64)
    }

    /// A block of prefixes of `length` (its own length to 64).
    pub fn of_length(cidr: &str, length: u8) -> anyhow::Result<Self> {
        let (addr, len) = cidr
            .split_once('/')
            .ok_or_else(|| anyhow::anyhow!("IPv6 pool {cidr:?} is not a:b::/len"))?;
        let addr: Ipv6Addr = addr.parse()?;
        let len: u8 = len.parse()?;
        anyhow::ensure!((16..=64).contains(&len), "IPv6 pool prefix length must be 16 to 64");
        anyhow::ensure!(
            (len..=64).contains(&length),
            "IPv6 pool {cidr}: its prefixes must be /{len} to /64"
        );
        let top = (u128::from(addr) >> 64) as u64;
        let mask = if len == 64 { u64::MAX } else { !(u64::MAX >> len) };
        Ok(Pool6 {
            network: top & mask,
            length,
            count: 1u64 << (length - len).min(63),
            used: Mutex::default(),
        })
    }

    /// The length of its prefixes.
    pub fn length(&self) -> u8 {
        self.length
    }

    /// The prefix numbered `i`, as its first address.
    fn prefix(&self, i: u64) -> Ipv6Addr {
        let top = self.network + (i << (64 - u32::from(self.length)));
        Ipv6Addr::from(u128::from(top) << 64)
    }

    /// The number of `prefix` in the pool, if it is one of its prefixes.
    fn index(&self, prefix: Ipv6Addr) -> Option<u64> {
        let offset = ((u128::from(prefix) >> 64) as u64).wrapping_sub(self.network);
        let shift = 64 - u32::from(self.length);
        let i = offset >> shift;
        (offset & ((1u64 << shift) - 1) == 0 && i < self.count && u128::from(prefix) as u64 == 0).then_some(i)
    }

    /// The lowest free prefix, as its first address.
    pub fn allocate(&self) -> Option<Ipv6Addr> {
        let mut used = self.used.lock().unwrap_or_else(|e| e.into_inner());
        let free = (1..self.count).find(|i| !used.contains(i))?;
        used.insert(free);
        Some(self.prefix(free))
    }

    /// Take `prefix` (a session's, as kept): false if it is not the
    /// pool's or is taken.
    pub fn claim(&self, prefix: Ipv6Addr) -> bool {
        self.index(prefix)
            .is_some_and(|i| i > 0 && self.used.lock().unwrap_or_else(|e| e.into_inner()).insert(i))
    }

    /// Take a static prefix (the subscription's): false if it is the
    /// pool's and in use. One outside the pool is not tracked.
    pub fn claim_static(&self, prefix: Ipv6Addr) -> bool {
        match self.index(prefix) {
            Some(i) if i > 0 => self.used.lock().unwrap_or_else(|e| e.into_inner()).insert(i),
            _ => true,
        }
    }

    pub fn release(&self, prefix: Ipv6Addr) {
        if let Some(i) = self.index(prefix) {
            self.used.lock().unwrap_or_else(|e| e.into_inner()).remove(&i);
        }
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
    fn delegated_prefixes() {
        let pool = Pool6::of_length("fd00:46::/54", 56).unwrap();
        assert_eq!(pool.allocate(), Some("fd00:46:0:100::".parse().unwrap()));
        assert_eq!(pool.allocate(), Some("fd00:46:0:200::".parse().unwrap()));
        assert!(!pool.claim("fd00:46:0:200::".parse().unwrap()), "in use");
        assert!(!pool.claim("fd00:46:0:280::".parse().unwrap()), "not one of its /56s");
        pool.release("fd00:46:0:100::".parse().unwrap());
        assert_eq!(pool.allocate(), Some("fd00:46:0:100::".parse().unwrap()));
        assert_eq!(pool.allocate(), Some("fd00:46:0:300::".parse().unwrap()));
        assert_eq!(pool.allocate(), None);
        assert!(Pool6::of_length("fd00:46::/56", 48).is_err());
    }

    #[test]
    fn static_prefixes() {
        let pool = Pool6::parse("fd00:45::/62").unwrap();
        assert!(pool.claim_static("fd00:45:0:2::".parse().unwrap()));
        assert!(!pool.claim_static("fd00:45:0:2::".parse().unwrap()), "in use");
        assert!(pool.claim_static("2001:db8:1:2::".parse().unwrap()), "outside the pool");
        assert_eq!(pool.allocate(), Some("fd00:45:0:1::".parse().unwrap()));
        assert_eq!(pool.allocate(), Some("fd00:45:0:3::".parse().unwrap()));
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
