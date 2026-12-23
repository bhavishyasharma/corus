//! DTMF as telephone events (RFC 4733 §2.3, the events of §3.2), and
//! a detector that reports each key press once.

use crate::MediaError;

/// A telephone-event payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TelephoneEvent {
    pub event: u8,
    /// The E bit: the last packets of the event.
    pub end: bool,
    /// Power level, in -dBm0 (0 to 63).
    pub volume: u8,
    /// In timestamp units, from the event's start.
    pub duration: u16,
}

impl TelephoneEvent {
    pub fn parse(b: &[u8]) -> Result<TelephoneEvent, MediaError> {
        if b.len() < 4 {
            return Err(MediaError::Dtmf("shorter than one event"));
        }
        Ok(TelephoneEvent {
            event: b[0],
            end: b[1] & 0x80 != 0,
            volume: b[1] & 0x3F,
            duration: u16::from_be_bytes([b[2], b[3]]),
        })
    }

    pub fn to_bytes(self) -> [u8; 4] {
        let d = self.duration.to_be_bytes();
        [self.event, (u8::from(self.end) << 7) | (self.volume & 0x3F), d[0], d[1]]
    }

    /// The DTMF key: `0`–`9`, `*`, `#`, `A`–`D`.
    pub fn key(self) -> Option<char> {
        Some(match self.event {
            e @ 0..=9 => char::from(b'0' + e),
            10 => '*',
            11 => '#',
            e @ 12..=15 => char::from(b'A' + e - 12),
            _ => return None,
        })
    }
}

/// Reports each event once, by its RTP timestamp: an event's packets,
/// including the retransmitted end packets, share it (§2.5.1).
#[derive(Debug, Clone, Default)]
pub struct Detector {
    last: Option<u32>,
}

impl Detector {
    /// The key, if this packet starts an event not reported yet.
    pub fn packet(&mut self, timestamp: u32, payload: &[u8]) -> Option<char> {
        let event = TelephoneEvent::parse(payload).ok()?;
        if self.last == Some(timestamp) {
            return None;
        }
        self.last = Some(timestamp);
        event.key()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn events_serialise_and_parse_again() {
        let e = TelephoneEvent {
            event: 11,
            end: true,
            volume: 10,
            duration: 1600,
        };
        assert_eq!(e.to_bytes(), [11, 0x8A, 0x06, 0x40]);
        assert_eq!(TelephoneEvent::parse(&e.to_bytes()).unwrap(), e);
        assert_eq!(e.key(), Some('#'));
        assert_eq!(TelephoneEvent { event: 13, ..e }.key(), Some('B'));
        assert_eq!(TelephoneEvent { event: 16, ..e }.key(), None);
        assert!(TelephoneEvent::parse(&[1, 2]).is_err());
    }

    #[test]
    fn each_press_once() {
        let mut d = Detector::default();
        let five = |duration: u16, end| {
            TelephoneEvent {
                event: 5,
                end,
                volume: 10,
                duration,
            }
            .to_bytes()
        };
        assert_eq!(d.packet(1000, &five(160, false)), Some('5'));
        assert_eq!(d.packet(1000, &five(320, false)), None);
        assert_eq!(d.packet(1000, &five(480, true)), None);
        assert_eq!(d.packet(1000, &five(480, true)), None);
        // The same key again is a new event: a new timestamp.
        assert_eq!(d.packet(2600, &five(160, false)), Some('5'));
    }
}
