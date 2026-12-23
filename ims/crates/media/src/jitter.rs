//! A jitter buffer: packets back in sequence order, one a tick, after a
//! few have been held to absorb the network's jitter. A packet that has
//! not come by its turn is lost; one that comes after its turn is
//! dropped.

use std::collections::BTreeMap;

use crate::rtp::RtpPacket;

/// What the next tick plays.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Playout {
    Packet(RtpPacket),
    /// Its packet did not come: conceal it (silence, here).
    Lost,
    /// Filling up, or nothing received.
    Waiting,
}

#[derive(Debug, Clone)]
pub struct JitterBuffer {
    depth: usize,
    packets: BTreeMap<u64, RtpPacket>,
    /// The extended sequence number of the highest packet received.
    highest: Option<u64>,
    /// The next to play.
    next: Option<u64>,
}

impl JitterBuffer {
    /// Holding `depth` packets (at least 1) before it plays.
    pub fn new(depth: usize) -> JitterBuffer {
        JitterBuffer {
            depth: depth.max(1),
            packets: BTreeMap::new(),
            highest: None,
            next: None,
        }
    }

    /// The extended sequence number nearest the highest one so far.
    fn extend(&self, sequence: u16) -> u64 {
        let Some(highest) = self.highest else {
            // Room below for packets that come out of order at the start.
            return (1 << 16) + u64::from(sequence);
        };
        let delta = i64::from(sequence.wrapping_sub(highest as u16) as i16);
        (highest as i64 + delta).max(0) as u64
    }

    pub fn push(&mut self, packet: RtpPacket) {
        let seq = self.extend(packet.sequence);
        if self.next.is_some_and(|n| seq < n) {
            return;
        }
        if self.highest.is_none_or(|h| seq > h) {
            self.highest = Some(seq);
        }
        self.packets.insert(seq, packet);
    }

    /// The next tick's packet.
    pub fn pop(&mut self) -> Playout {
        let next = match self.next {
            Some(n) => n,
            None if self.packets.len() >= self.depth => *self.packets.keys().next().expect("not empty"),
            None => return Playout::Waiting,
        };
        if let Some(packet) = self.packets.remove(&next) {
            self.next = Some(next + 1);
            return Playout::Packet(packet);
        }
        let Some(&first) = self.packets.keys().next() else {
            // Nothing after it either: the stream has paused or ended.
            return Playout::Waiting;
        };
        if first > next + self.depth as u64 {
            // After a pause (or a long loss): on from the first that came.
            self.next = Some(first + 1);
            return Playout::Packet(self.packets.remove(&first).expect("present"));
        }
        self.next = Some(next + 1);
        Playout::Lost
    }

    pub fn len(&self) -> usize {
        self.packets.len()
    }

    pub fn is_empty(&self) -> bool {
        self.packets.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packet(sequence: u16) -> RtpPacket {
        RtpPacket {
            marker: false,
            payload_type: 0,
            sequence,
            timestamp: u32::from(sequence) * 160,
            ssrc: 1,
            csrcs: vec![],
            extension: None,
            payload: vec![],
        }
    }

    fn seq(p: Playout) -> Option<u16> {
        match p {
            Playout::Packet(p) => Some(p.sequence),
            _ => None,
        }
    }

    #[test]
    fn reorders_after_filling_up() {
        let mut j = JitterBuffer::new(3);
        j.push(packet(11));
        j.push(packet(10));
        assert_eq!(j.pop(), Playout::Waiting);
        j.push(packet(12));
        assert_eq!(seq(j.pop()), Some(10));
        assert_eq!(seq(j.pop()), Some(11));
        assert_eq!(seq(j.pop()), Some(12));
        assert_eq!(j.pop(), Playout::Waiting);
    }

    #[test]
    fn a_gap_is_lost_and_a_late_packet_dropped() {
        let mut j = JitterBuffer::new(1);
        j.push(packet(1));
        assert_eq!(seq(j.pop()), Some(1));
        j.push(packet(3));
        assert_eq!(j.pop(), Playout::Lost);
        assert_eq!(seq(j.pop()), Some(3));
        j.push(packet(2));
        assert!(j.is_empty());
    }

    #[test]
    fn on_after_a_pause() {
        let mut j = JitterBuffer::new(2);
        j.push(packet(1));
        j.push(packet(2));
        assert_eq!(seq(j.pop()), Some(1));
        assert_eq!(seq(j.pop()), Some(2));
        assert_eq!(j.pop(), Playout::Waiting);
        j.push(packet(500));
        assert_eq!(seq(j.pop()), Some(500));
    }

    #[test]
    fn across_the_wrap() {
        let mut j = JitterBuffer::new(2);
        j.push(packet(65535));
        j.push(packet(0));
        j.push(packet(1));
        assert_eq!(seq(j.pop()), Some(65535));
        assert_eq!(seq(j.pop()), Some(0));
        assert_eq!(seq(j.pop()), Some(1));
    }
}
