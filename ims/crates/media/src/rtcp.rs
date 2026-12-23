//! RTCP (RFC 3550 §6): sender and receiver reports and BYE, in compound
//! packets (§6.1), and the receiver's statistics for its report blocks
//! (Appendix A.1, A.3, A.8).

use crate::MediaError;

const VERSION: u8 = 2;
const SR: u8 = 200;
const RR: u8 = 201;
const BYE: u8 = 203;

/// A report block (§6.4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ReportBlock {
    pub ssrc: u32,
    pub fraction_lost: u8,
    /// Signed, 24 bits.
    pub cumulative_lost: i32,
    pub highest_sequence: u32,
    pub jitter: u32,
    pub last_sr: u32,
    pub delay_since_last_sr: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RtcpPacket {
    SenderReport {
        ssrc: u32,
        /// The NTP timestamp, seconds and fraction in one 64-bit word.
        ntp: u64,
        rtp_timestamp: u32,
        packets: u32,
        octets: u32,
        reports: Vec<ReportBlock>,
    },
    ReceiverReport {
        ssrc: u32,
        reports: Vec<ReportBlock>,
    },
    Bye {
        ssrcs: Vec<u32>,
    },
    /// SDES, APP and others, kept by type only.
    Other {
        packet_type: u8,
    },
}

fn word(b: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

fn blocks(b: &[u8], count: usize) -> Result<Vec<ReportBlock>, MediaError> {
    if b.len() < 24 * count {
        return Err(MediaError::Rtcp("report blocks cut short"));
    }
    Ok((0..count)
        .map(|i| {
            let at = 24 * i;
            let lost = word(b, at + 4);
            // Sign-extend the 24-bit cumulative count.
            let cumulative = ((lost << 8) as i32) >> 8;
            ReportBlock {
                ssrc: word(b, at),
                fraction_lost: (lost >> 24) as u8,
                cumulative_lost: cumulative,
                highest_sequence: word(b, at + 8),
                jitter: word(b, at + 12),
                last_sr: word(b, at + 16),
                delay_since_last_sr: word(b, at + 20),
            }
        })
        .collect())
}

fn put_blocks(out: &mut Vec<u8>, reports: &[ReportBlock]) {
    for r in reports {
        out.extend(r.ssrc.to_be_bytes());
        let lost = (u32::from(r.fraction_lost) << 24) | ((r.cumulative_lost as u32) & 0x00FF_FFFF);
        out.extend(lost.to_be_bytes());
        out.extend(r.highest_sequence.to_be_bytes());
        out.extend(r.jitter.to_be_bytes());
        out.extend(r.last_sr.to_be_bytes());
        out.extend(r.delay_since_last_sr.to_be_bytes());
    }
}

impl RtcpPacket {
    /// The packets of a compound packet.
    pub fn parse_compound(mut b: &[u8]) -> Result<Vec<RtcpPacket>, MediaError> {
        let mut out = Vec::new();
        while !b.is_empty() {
            if b.len() < 4 {
                return Err(MediaError::Rtcp("header cut short"));
            }
            if b[0] >> 6 != VERSION {
                return Err(MediaError::Rtcp("not version 2"));
            }
            let count = usize::from(b[0] & 0x1F);
            let packet_type = b[1];
            let len = 4 * (usize::from(u16::from_be_bytes([b[2], b[3]])) + 1);
            if b.len() < len {
                return Err(MediaError::Rtcp("packet cut short"));
            }
            let body = &b[4..len];
            out.push(match packet_type {
                SR => {
                    if body.len() < 24 {
                        return Err(MediaError::Rtcp("sender info cut short"));
                    }
                    RtcpPacket::SenderReport {
                        ssrc: word(body, 0),
                        ntp: (u64::from(word(body, 4)) << 32) | u64::from(word(body, 8)),
                        rtp_timestamp: word(body, 12),
                        packets: word(body, 16),
                        octets: word(body, 20),
                        reports: blocks(&body[24..], count)?,
                    }
                }
                RR => {
                    if body.len() < 4 {
                        return Err(MediaError::Rtcp("receiver report cut short"));
                    }
                    RtcpPacket::ReceiverReport {
                        ssrc: word(body, 0),
                        reports: blocks(&body[4..], count)?,
                    }
                }
                BYE => {
                    if body.len() < 4 * count {
                        return Err(MediaError::Rtcp("BYE cut short"));
                    }
                    RtcpPacket::Bye {
                        ssrcs: (0..count).map(|i| word(body, 4 * i)).collect(),
                    }
                }
                packet_type => RtcpPacket::Other { packet_type },
            });
            b = &b[len..];
        }
        Ok(out)
    }

    /// The packet, serialised; `Other` serialises to nothing.
    pub fn to_bytes(&self) -> Vec<u8> {
        let (count, packet_type, body) = match self {
            RtcpPacket::SenderReport {
                ssrc,
                ntp,
                rtp_timestamp,
                packets,
                octets,
                reports,
            } => {
                let mut body = Vec::new();
                body.extend(ssrc.to_be_bytes());
                body.extend(ntp.to_be_bytes());
                body.extend(rtp_timestamp.to_be_bytes());
                body.extend(packets.to_be_bytes());
                body.extend(octets.to_be_bytes());
                put_blocks(&mut body, &reports[..reports.len().min(31)]);
                (reports.len().min(31), SR, body)
            }
            RtcpPacket::ReceiverReport { ssrc, reports } => {
                let mut body = ssrc.to_be_bytes().to_vec();
                put_blocks(&mut body, &reports[..reports.len().min(31)]);
                (reports.len().min(31), RR, body)
            }
            RtcpPacket::Bye { ssrcs } => {
                let ssrcs = &ssrcs[..ssrcs.len().min(31)];
                (ssrcs.len(), BYE, ssrcs.iter().flat_map(|s| s.to_be_bytes()).collect())
            }
            RtcpPacket::Other { .. } => return Vec::new(),
        };
        let mut b = vec![(VERSION << 6) | count as u8, packet_type];
        b.extend(((body.len() / 4) as u16).to_be_bytes());
        b.extend(body);
        b
    }
}

/// A source's reception statistics (Appendix A.1, A.3, A.8).
#[derive(Debug, Clone, Default)]
pub struct ReceptionStats {
    started: bool,
    base_seq: u32,
    max_seq: u16,
    cycles: u32,
    received: u32,
    expected_prior: u32,
    received_prior: u32,
    transit: Option<i64>,
    /// Interarrival jitter, in timestamp units, times 16 (A.8).
    jitter: u32,
}

impl ReceptionStats {
    /// A packet received, with its arrival time in timestamp units.
    pub fn received(&mut self, sequence: u16, timestamp: u32, arrival: u32) {
        if !self.started {
            self.started = true;
            self.base_seq = u32::from(sequence);
            self.max_seq = sequence;
        } else {
            let delta = sequence.wrapping_sub(self.max_seq);
            // In order, possibly with a gap (A.1's MAX_DROPOUT).
            if delta != 0 && delta < 3000 {
                if sequence < self.max_seq {
                    self.cycles += 1 << 16;
                }
                self.max_seq = sequence;
            }
        }
        self.received += 1;
        let transit = i64::from(arrival.wrapping_sub(timestamp) as i32);
        if let Some(previous) = self.transit {
            let d = (transit - previous).unsigned_abs() as u32;
            // J += (|D| - J) / 16, kept times 16.
            self.jitter = self.jitter + d - ((self.jitter + 8) >> 4);
        }
        self.transit = Some(transit);
    }

    pub fn extended_max(&self) -> u32 {
        self.cycles + u32::from(self.max_seq)
    }

    /// The report block for `ssrc`; the fraction lost counts since the
    /// last block (A.3).
    pub fn report(&mut self, ssrc: u32) -> ReportBlock {
        let expected = self.extended_max().wrapping_sub(self.base_seq).wrapping_add(1);
        let lost = i64::from(expected) - i64::from(self.received);
        let cumulative_lost = lost.clamp(-0x80_0000, 0x7F_FFFF) as i32;
        let expected_interval = expected.wrapping_sub(self.expected_prior);
        let received_interval = self.received.wrapping_sub(self.received_prior);
        self.expected_prior = expected;
        self.received_prior = self.received;
        let lost_interval = i64::from(expected_interval) - i64::from(received_interval);
        let fraction_lost = if expected_interval == 0 || lost_interval <= 0 {
            0
        } else {
            ((lost_interval << 8) / i64::from(expected_interval)).min(255) as u8
        };
        ReportBlock {
            ssrc,
            fraction_lost,
            cumulative_lost,
            highest_sequence: self.extended_max(),
            jitter: self.jitter >> 4,
            last_sr: 0,
            delay_since_last_sr: 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compound_packets_serialise_and_parse_again() {
        let block = ReportBlock {
            ssrc: 9,
            fraction_lost: 25,
            cumulative_lost: -3,
            highest_sequence: 70000,
            jitter: 12,
            last_sr: 1,
            delay_since_last_sr: 2,
        };
        let packets = vec![
            RtcpPacket::SenderReport {
                ssrc: 1,
                ntp: 0x0102030405060708,
                rtp_timestamp: 160,
                packets: 1,
                octets: 160,
                reports: vec![block],
            },
            RtcpPacket::ReceiverReport {
                ssrc: 2,
                reports: vec![],
            },
            RtcpPacket::Bye { ssrcs: vec![1, 2] },
        ];
        let bytes: Vec<u8> = packets.iter().flat_map(RtcpPacket::to_bytes).collect();
        assert_eq!(bytes.len(), 52 + 8 + 12);
        assert!(crate::rtp::is_rtcp(&bytes));
        assert_eq!(RtcpPacket::parse_compound(&bytes).unwrap(), packets);
    }

    #[test]
    fn unknown_types_are_kept_by_type() {
        // An SDES with no chunks.
        let parsed = RtcpPacket::parse_compound(&[0x80, 202, 0, 0]).unwrap();
        assert_eq!(parsed, [RtcpPacket::Other { packet_type: 202 }]);
        assert!(RtcpPacket::parse_compound(&[0x80, 200, 0, 9, 0]).is_err());
    }

    #[test]
    fn loss_wraparound_and_jitter() {
        let mut s = ReceptionStats::default();
        // 65534, 65535, (0 lost), 1, 2: steady 160-sample spacing.
        for (i, seq) in [65534u16, 65535, 1, 2].into_iter().enumerate() {
            let ts = 160 * i as u32;
            s.received(seq, ts, ts + 1000);
        }
        let r = s.report(7);
        assert_eq!(r.highest_sequence, 65536 + 2);
        assert_eq!(r.cumulative_lost, 1);
        assert_eq!(u32::from(r.fraction_lost), 256 / 5);
        assert_eq!(r.jitter, 0);
        // Nothing new: nothing lost since.
        assert_eq!(s.report(7).fraction_lost, 0);
        // Arrivals 80 units late each time make jitter.
        s.received(3, 800, 800 + 1000 + 80);
        assert_eq!(s.report(7).jitter, 80 / 16);
    }
}
