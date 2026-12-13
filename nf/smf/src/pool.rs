//! UE IPv4 address pools.

use std::collections::BTreeSet;
use std::net::Ipv4Addr;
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

#[cfg(test)]
mod tests {
    use super::*;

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
