//! The codecs this crate encodes and decodes: G.711 µ-law (PCMU) and
//! A-law (PCMA), with their static payload types (RFC 3551 §6).

use crate::g711;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Codec {
    Pcmu,
    Pcma,
}

impl Codec {
    /// The encoding name of `a=rtpmap` (RFC 3551 §4.5.14).
    pub fn name(self) -> &'static str {
        match self {
            Codec::Pcmu => "PCMU",
            Codec::Pcma => "PCMA",
        }
    }

    /// The static payload type.
    pub fn payload_type(self) -> u8 {
        match self {
            Codec::Pcmu => 0,
            Codec::Pcma => 8,
        }
    }

    /// By encoding name, any case, at 8000 Hz.
    pub fn by_name(name: &str, clock_rate: u32) -> Option<Codec> {
        if clock_rate != crate::SAMPLE_RATE {
            return None;
        }
        [Codec::Pcmu, Codec::Pcma]
            .into_iter()
            .find(|c| c.name().eq_ignore_ascii_case(name))
    }

    /// By static payload type.
    pub fn by_payload_type(pt: u8) -> Option<Codec> {
        match pt {
            0 => Some(Codec::Pcmu),
            8 => Some(Codec::Pcma),
            _ => None,
        }
    }

    pub fn encode(self, samples: &[i16]) -> Vec<u8> {
        let f = match self {
            Codec::Pcmu => g711::ulaw_encode,
            Codec::Pcma => g711::alaw_encode,
        };
        samples.iter().map(|&s| f(s)).collect()
    }

    pub fn decode(self, payload: &[u8]) -> Vec<i16> {
        let f = match self {
            Codec::Pcmu => g711::ulaw_decode,
            Codec::Pcma => g711::alaw_decode,
        };
        payload.iter().map(|&b| f(b)).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_payload_types() {
        assert_eq!(Codec::by_name("pcmu", 8000), Some(Codec::Pcmu));
        assert_eq!(Codec::by_name("PCMA", 8000), Some(Codec::Pcma));
        assert_eq!(Codec::by_name("PCMU", 16000), None);
        assert_eq!(Codec::by_name("AMR-WB", 16000), None);
        assert_eq!(Codec::by_payload_type(8), Some(Codec::Pcma));
        assert_eq!(Codec::by_payload_type(96), None);
        let frame: Vec<i16> = (0..160).map(|i| (i * 100) as i16).collect();
        assert_eq!(Codec::Pcma.encode(&frame).len(), 160);
        assert_eq!(Codec::Pcmu.decode(&Codec::Pcmu.encode(&frame)).len(), 160);
    }
}
