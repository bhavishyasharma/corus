//! The map keys and values shared by the media relay's eBPF program
//! (`ims/crates/media-ebpf`) and its loader (`corus-media-fastpath`).
//! `no_std` and plain bytes, so both sides agree on the layout without
//! sharing a type: addresses and ports in network order, counters and
//! interface indexes in the host's.
#![no_std]

/// The program's name in the object.
pub const PROGRAM: &str = "media_relay";
/// The rules: a [`Key`] to a [`Rule`].
pub const RULES_MAP: &str = "RELAYS";
/// Per-CPU counts by [`Key`]: [`Stats`].
pub const STATS_MAP: &str = "RELAY_STATS";
/// How many streams' directions the maps hold.
pub const ENTRIES: u32 = 16384;

pub const FAMILY_V4: u8 = 4;
pub const FAMILY_V6: u8 = 6;

/// Which sources a rule takes media from.
pub const FROM_ANY: u8 = 0;
pub const FROM_ADDR: u8 = 1;

/// The relay's address and port a packet is sent to: its RTP port of one
/// side.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Key {
    /// An IPv4 address in the first four octets, the rest zero.
    pub addr: [u8; 16],
    pub port: [u8; 2],
    pub family: u8,
}

impl Key {
    pub const SIZE: usize = 20;

    #[inline(always)]
    pub fn to_bytes(&self) -> [u8; Self::SIZE] {
        let mut b = [0u8; Self::SIZE];
        b[..16].copy_from_slice(&self.addr);
        b[16..18].copy_from_slice(&self.port);
        b[18] = self.family;
        b
    }
}

/// What happens to RTP sent to a [`Key`] from a source it takes: it
/// leaves `interface` from `source` to `destination`, the other side's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Rule {
    /// [`FROM_ANY`] or [`FROM_ADDR`] (`from` and `from_port`).
    pub from_kind: u8,
    pub from_port: [u8; 2],
    pub from: [u8; 16],
    pub source: [u8; 16],
    pub source_port: [u8; 2],
    pub destination: [u8; 16],
    pub destination_port: [u8; 2],
    pub interface: u32,
}

impl Rule {
    pub const SIZE: usize = 60;

    #[inline(always)]
    pub fn to_bytes(&self) -> [u8; Self::SIZE] {
        let mut b = [0u8; Self::SIZE];
        b[0] = self.from_kind;
        b[2..4].copy_from_slice(&self.from_port);
        b[4..20].copy_from_slice(&self.from);
        b[20..36].copy_from_slice(&self.source);
        b[36..38].copy_from_slice(&self.source_port);
        b[38..40].copy_from_slice(&self.destination_port);
        b[40..56].copy_from_slice(&self.destination);
        b[56..60].copy_from_slice(&self.interface.to_ne_bytes());
        b
    }

    #[inline(always)]
    pub fn from_bytes(b: &[u8; Self::SIZE]) -> Rule {
        let mut r = Rule {
            from_kind: b[0],
            interface: u32::from_ne_bytes([b[56], b[57], b[58], b[59]]),
            ..Rule::default()
        };
        r.from_port.copy_from_slice(&b[2..4]);
        r.from.copy_from_slice(&b[4..20]);
        r.source.copy_from_slice(&b[20..36]);
        r.source_port.copy_from_slice(&b[36..38]);
        r.destination_port.copy_from_slice(&b[38..40]);
        r.destination.copy_from_slice(&b[40..56]);
        r
    }
}

/// What a rule passed, on one CPU: packets, octets (RTP packets'), and
/// the `bpf_ktime_get_ns` (CLOCK_MONOTONIC) of the last.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Stats {
    pub packets: u64,
    pub octets: u64,
    pub last_ns: u64,
}

impl Stats {
    pub const SIZE: usize = 24;

    #[inline(always)]
    pub fn to_bytes(&self) -> [u8; Self::SIZE] {
        let mut b = [0u8; Self::SIZE];
        b[..8].copy_from_slice(&self.packets.to_ne_bytes());
        b[8..16].copy_from_slice(&self.octets.to_ne_bytes());
        b[16..24].copy_from_slice(&self.last_ns.to_ne_bytes());
        b
    }

    #[inline(always)]
    pub fn from_bytes(b: &[u8; Self::SIZE]) -> Stats {
        let word = |i: usize| {
            let mut w = [0u8; 8];
            w.copy_from_slice(&b[i..i + 8]);
            u64::from_ne_bytes(w)
        };
        Stats {
            packets: word(0),
            octets: word(8),
            last_ns: word(16),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules_round_trip() {
        let r = Rule {
            from_kind: FROM_ADDR,
            from_port: 4000u16.to_be_bytes(),
            from: [1; 16],
            source: [2; 16],
            source_port: 40000u16.to_be_bytes(),
            destination: [3; 16],
            destination_port: 5000u16.to_be_bytes(),
            interface: 7,
        };
        assert_eq!(Rule::from_bytes(&r.to_bytes()), r);
        let s = Stats {
            packets: 1,
            octets: 2,
            last_ns: 3,
        };
        assert_eq!(Stats::from_bytes(&s.to_bytes()), s);
    }
}
