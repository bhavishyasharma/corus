//! RTP packets (RFC 3550 §5.1), and telling them from RTCP on one port
//! (RFC 5761 §4).

use crate::MediaError;

const VERSION: u8 = 2;

/// An RTP packet. Padding is removed when parsed and not added when
/// serialised.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RtpPacket {
    pub marker: bool,
    pub payload_type: u8,
    pub sequence: u16,
    pub timestamp: u32,
    pub ssrc: u32,
    pub csrcs: Vec<u32>,
    /// The header extension: its profile-defined word and its data, a
    /// whole number of 32-bit words.
    pub extension: Option<(u16, Vec<u8>)>,
    pub payload: Vec<u8>,
}

fn word(b: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

impl RtpPacket {
    pub fn parse(b: &[u8]) -> Result<RtpPacket, MediaError> {
        if b.len() < 12 {
            return Err(MediaError::Rtp("shorter than its fixed header"));
        }
        if b[0] >> 6 != VERSION {
            return Err(MediaError::Rtp("not version 2"));
        }
        let padding = b[0] & 0x20 != 0;
        let has_extension = b[0] & 0x10 != 0;
        let csrc_count = usize::from(b[0] & 0x0F);
        let mut at = 12;
        if b.len() < at + 4 * csrc_count {
            return Err(MediaError::Rtp("CSRC list cut short"));
        }
        let csrcs = (0..csrc_count).map(|i| word(b, at + 4 * i)).collect();
        at += 4 * csrc_count;
        let extension = if has_extension {
            if b.len() < at + 4 {
                return Err(MediaError::Rtp("extension header cut short"));
            }
            let profile = u16::from_be_bytes([b[at], b[at + 1]]);
            let len = 4 * usize::from(u16::from_be_bytes([b[at + 2], b[at + 3]]));
            at += 4;
            if b.len() < at + len {
                return Err(MediaError::Rtp("extension cut short"));
            }
            let data = b[at..at + len].to_vec();
            at += len;
            Some((profile, data))
        } else {
            None
        };
        let mut end = b.len();
        if padding {
            let count = usize::from(b[b.len() - 1]);
            if count == 0 || at + count > end {
                return Err(MediaError::Rtp("bad padding"));
            }
            end -= count;
        }
        Ok(RtpPacket {
            marker: b[1] & 0x80 != 0,
            payload_type: b[1] & 0x7F,
            sequence: u16::from_be_bytes([b[2], b[3]]),
            timestamp: word(b, 4),
            ssrc: word(b, 8),
            csrcs,
            extension,
            payload: b[at..end].to_vec(),
        })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(12 + 4 * self.csrcs.len() + self.payload.len());
        let x = if self.extension.is_some() { 0x10 } else { 0 };
        b.push((VERSION << 6) | x | (self.csrcs.len().min(15) as u8));
        b.push((u8::from(self.marker) << 7) | (self.payload_type & 0x7F));
        b.extend(self.sequence.to_be_bytes());
        b.extend(self.timestamp.to_be_bytes());
        b.extend(self.ssrc.to_be_bytes());
        for c in self.csrcs.iter().take(15) {
            b.extend(c.to_be_bytes());
        }
        if let Some((profile, data)) = &self.extension {
            b.extend(profile.to_be_bytes());
            b.extend(((data.len() / 4) as u16).to_be_bytes());
            b.extend(&data[..data.len() / 4 * 4]);
        }
        b.extend(&self.payload);
        b
    }
}

/// Whether a packet on a multiplexed port is RTCP: its second octet is
/// 192 to 223 (RFC 5761 §4), which no RTP payload type in use gives.
pub fn is_rtcp(b: &[u8]) -> bool {
    b.len() >= 2 && (192..=223).contains(&b[1])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packet() -> RtpPacket {
        RtpPacket {
            marker: true,
            payload_type: 0,
            sequence: 65535,
            timestamp: 0xDEADBEEF,
            ssrc: 0x01020304,
            csrcs: vec![7, 8],
            extension: Some((0xBEDE, vec![1, 2, 3, 4])),
            payload: vec![0xFF; 160],
        }
    }

    #[test]
    fn serialises_and_parses_again() {
        let p = packet();
        let b = p.to_bytes();
        assert_eq!(b.len(), 12 + 8 + 8 + 160);
        assert_eq!(b[0], 0x80 | 0x10 | 2);
        assert_eq!(b[1], 0x80);
        assert_eq!(RtpPacket::parse(&b).unwrap(), p);
    }

    #[test]
    fn padding_is_removed() {
        let mut p = packet();
        p.csrcs.clear();
        p.extension = None;
        let mut b = p.to_bytes();
        b[0] |= 0x20;
        b.extend([0, 0, 3]);
        assert_eq!(RtpPacket::parse(&b).unwrap().payload, p.payload);
    }

    #[test]
    fn malformed_packets_are_refused() {
        assert!(RtpPacket::parse(&[0x80; 11]).is_err());
        let mut b = packet().to_bytes();
        b[0] = 0x40;
        assert!(RtpPacket::parse(&b).is_err());
        let mut b = packet().to_bytes();
        b[0] = 0x8F; // 15 CSRCs that are not there
        assert!(RtpPacket::parse(&b[..20]).is_err());
    }

    #[test]
    fn rtcp_told_apart() {
        assert!(!is_rtcp(&packet().to_bytes()));
        assert!(is_rtcp(&[0x80, 200, 0, 6]));
        assert!(is_rtcp(&[0x80, 203, 0, 1]));
    }
}
