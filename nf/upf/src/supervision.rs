//! GTP-U path supervision (TS 29.281 §7.2.1, §20; TS 29.244 §5.12; ADR
//! 0012 step 1).
//!
//! Every remote GTP-U peer that sessions send to gets an Echo Request
//! each interval. One left unanswered is sent again after T3, up to N3
//! times. If none is answered, the path has failed; the first answer after
//! that is its recovery. The N4 task sends the echoes and reports both
//! changes to the SMFs in Node Report Requests.
//!
//! [`Supervision`] is the bookkeeping, with no sockets. Its sequence
//! numbers are the upper half of the 16-bit space; GTP-U path QoS
//! monitoring ([`crate::paths`]) uses the lower half on the same sockets.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::time::{Duration, Instant};

/// The first sequence number of path supervision's half.
pub const SEQUENCES: u16 = 0x8000;

/// A path failed or recovered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    Failed(IpAddr),
    Recovered(IpAddr),
}

#[derive(Debug)]
struct Peer {
    /// When the next Echo Request is due.
    next: Instant,
    /// The one awaiting its response: its sequence number, when to send it
    /// again, and how many more times.
    waiting: Option<(u16, Instant, u32)>,
    failed: bool,
}

#[derive(Debug)]
pub struct Supervision {
    interval: Duration,
    t3: Duration,
    n3: u32,
    peers: BTreeMap<IpAddr, Peer>,
    /// The peer each sequence number awaiting a response went to.
    outstanding: HashMap<u16, IpAddr>,
    sequence: u16,
}

impl Supervision {
    /// Echo Requests every `interval` (none if zero), each sent again
    /// after `t3` up to `n3` times.
    pub fn new(interval: Duration, t3: Duration, n3: u32) -> Self {
        Supervision {
            interval,
            t3,
            n3,
            peers: BTreeMap::new(),
            outstanding: HashMap::new(),
            sequence: SEQUENCES,
        }
    }

    pub fn enabled(&self) -> bool {
        !self.interval.is_zero()
    }

    /// The shortest wait between two checks that keeps T3.
    pub fn granularity(&self) -> Duration {
        self.t3.min(Duration::from_millis(50)).max(Duration::from_millis(10))
    }

    /// Supervise `peers` from now on: new ones get an Echo Request at
    /// once, and the others are forgotten.
    pub fn refresh(&mut self, peers: impl IntoIterator<Item = IpAddr>, now: Instant) {
        let peers: std::collections::BTreeSet<IpAddr> = peers.into_iter().collect();
        self.peers.retain(|p, _| peers.contains(p));
        self.outstanding.retain(|_, p| peers.contains(p));
        for p in peers {
            self.peers.entry(p).or_insert(Peer {
                next: now,
                waiting: None,
                failed: false,
            });
        }
    }

    fn next_sequence(&mut self) -> u16 {
        self.sequence = if self.sequence == u16::MAX {
            SEQUENCES
        } else {
            self.sequence + 1
        };
        self.sequence
    }

    /// The Echo Requests to send now (their sequence numbers and peers),
    /// and the paths that failed.
    pub fn tick(&mut self, now: Instant) -> (Vec<(u16, IpAddr)>, Vec<Change>) {
        let mut echoes = Vec::new();
        let mut changes = Vec::new();
        let addresses: Vec<IpAddr> = self.peers.keys().copied().collect();
        for address in addresses {
            let (t3, interval) = (self.t3, self.interval);
            let due_new = {
                let peer = self.peers.get_mut(&address).expect("listed");
                match peer.waiting {
                    Some((sequence, deadline, retries)) if deadline <= now => {
                        if retries > 0 {
                            peer.waiting = Some((sequence, now + t3, retries - 1));
                            echoes.push((sequence, address));
                        } else {
                            peer.waiting = None;
                            self.outstanding.remove(&sequence);
                            if !peer.failed {
                                peer.failed = true;
                                changes.push(Change::Failed(address));
                            }
                        }
                        false
                    }
                    Some(_) => false,
                    None => peer.next <= now,
                }
            };
            if due_new {
                let sequence = self.next_sequence();
                let peer = self.peers.get_mut(&address).expect("listed");
                peer.next = now + interval;
                peer.waiting = Some((sequence, now + t3, self.n3));
                self.outstanding.insert(sequence, address);
                echoes.push((sequence, address));
            }
        }
        (echoes, changes)
    }

    /// An Echo Response with `sequence` from `from`: the path's recovery,
    /// if it had failed.
    pub fn answered(&mut self, sequence: u16, from: IpAddr) -> Option<Change> {
        if self.outstanding.get(&sequence) != Some(&from) {
            return None;
        }
        self.outstanding.remove(&sequence);
        let peer = self.peers.get_mut(&from)?;
        peer.waiting = None;
        if peer.failed {
            peer.failed = false;
            return Some(Change::Recovered(from));
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: Duration = Duration::from_millis(1);

    #[test]
    fn failure_after_n3_retries_and_recovery() {
        let gnb: IpAddr = "10.200.0.2".parse().unwrap();
        let mut s = Supervision::new(1000 * MS, 100 * MS, 2);
        let t0 = Instant::now();
        s.refresh([gnb], t0);
        // At once, then again twice, T3 apart; then it has failed.
        let (echoes, changes) = s.tick(t0);
        assert_eq!((echoes.len(), changes.len()), (1, 0));
        let first = echoes[0].0;
        assert!(first >= SEQUENCES);
        assert!(s.tick(t0 + 50 * MS).0.is_empty());
        assert_eq!(s.tick(t0 + 100 * MS).0, [(first, gnb)], "the same request again");
        assert_eq!(s.tick(t0 + 200 * MS).0, [(first, gnb)]);
        let (echoes, changes) = s.tick(t0 + 300 * MS);
        assert!(echoes.is_empty());
        assert_eq!(changes, [Change::Failed(gnb)]);
        // Reported once; the next interval's echo is answered: recovered.
        let (echoes, _) = s.tick(t0 + 1000 * MS);
        assert_eq!(echoes.len(), 1);
        let (_, changes) = s.tick(t0 + 1300 * MS);
        assert!(changes.is_empty(), "failed already");
        let (echoes, _) = s.tick(t0 + 2000 * MS);
        assert_eq!(
            s.answered(echoes[0].0, "10.200.0.9".parse().unwrap()),
            None,
            "another sender"
        );
        assert_eq!(s.answered(echoes[0].0, gnb), Some(Change::Recovered(gnb)));
        // Answered while up: nothing to report.
        let (echoes, _) = s.tick(t0 + 3000 * MS);
        assert_eq!(s.answered(echoes[0].0, gnb), None);
    }

    #[test]
    fn forgotten_peers_and_off() {
        let gnb: IpAddr = "10.200.0.2".parse().unwrap();
        let mut s = Supervision::new(1000 * MS, 100 * MS, 0);
        let t0 = Instant::now();
        s.refresh([gnb], t0);
        let (echoes, _) = s.tick(t0);
        s.refresh([], t0);
        assert_eq!(s.answered(echoes[0].0, gnb), None);
        assert!(s.tick(t0 + 500 * MS).1.is_empty(), "no longer supervised");
        assert!(!Supervision::new(Duration::ZERO, 100 * MS, 3).enabled());
    }
}
