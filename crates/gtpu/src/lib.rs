//! GTP-U header and extension codec (TS 29.281).
//!
//! What the UPF's userspace sends and reads: downlink G-PDUs with a PDU
//! session container (TS 38.415), as its XDP program builds them, for the
//! packets it held while the UE was in CM-IDLE and for those it relays
//! during a handover (indirect data forwarding); and End Marker.

/// The GTP-U UDP port (TS 29.281 §4.4.2.3).
pub const PORT: u16 = 2152;

/// Message type G-PDU (TS 29.281 §6.1).
pub const G_PDU: u8 = 255;

/// Message type End Marker (TS 29.281 §7.3.2).
pub const END_MARKER: u8 = 254;

/// Next extension header type: PDU session container (TS 29.281 §5.2.1).
pub const PDU_SESSION_CONTAINER: u8 = 0x85;

/// End Marker for `teid`: the last packet on a path the UPF switched away
/// from (TS 29.281 §5.1, §7.3.2). No payload.
pub fn end_marker(teid: u32) -> Vec<u8> {
    let mut out = vec![0x30, END_MARKER, 0, 0];
    out.extend_from_slice(&teid.to_be_bytes());
    out
}

/// A G-PDU read from the wire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GPdu<'a> {
    pub teid: u32,
    /// The QFI of its PDU session container, if it has one.
    pub qfi: Option<u8>,
    /// The T-PDU: an IP packet.
    pub payload: &'a [u8],
}

/// Read a GTP-U G-PDU, with its optional fields and extension headers
/// (TS 29.281 §5.1, §5.2). `None` for other messages or a malformed one.
pub fn parse_g_pdu(octets: &[u8]) -> Option<GPdu<'_>> {
    let flags = *octets.first()?;
    if flags >> 5 != 1 || flags & 0x10 == 0 || *octets.get(1)? != G_PDU {
        return None;
    }
    let length = usize::from(u16::from_be_bytes([*octets.get(2)?, *octets.get(3)?]));
    let teid = u32::from_be_bytes(octets.get(4..8)?.try_into().ok()?);
    let end = 8 + length;
    if octets.len() < end {
        return None;
    }
    let mut at = 8;
    let mut qfi = None;
    if flags & 0x07 != 0 {
        // Sequence number, N-PDU number, next extension header type.
        let mut next = *octets.get(at + 3)?;
        at += 4;
        if flags & 0x04 != 0 {
            while next != 0 {
                let units = usize::from(*octets.get(at)?);
                if units == 0 {
                    return None;
                }
                let header = octets.get(at..at + 4 * units)?;
                if next == PDU_SESSION_CONTAINER {
                    qfi = header.get(2).map(|q| q & 0x3f);
                }
                next = header[4 * units - 1];
                at += 4 * units;
            }
        }
    }
    Some(GPdu {
        teid,
        qfi,
        payload: octets.get(at..end)?,
    })
}

/// A downlink G-PDU for `teid` carrying `payload` (an IP packet), with a PDU
/// session container: DL PDU session information (PDU type 0) and `qfi`.
pub fn downlink_g_pdu(teid: u32, qfi: u8, payload: &[u8]) -> Vec<u8> {
    // Version 1, PT 1, E: the header is 8 octets, then sequence number,
    // N-PDU number and next extension type (4), then the 4-octet container.
    let length = 4 + 4 + payload.len();
    let mut out = Vec::with_capacity(8 + length);
    out.extend_from_slice(&[0x34, G_PDU]);
    out.extend_from_slice(&(length as u16).to_be_bytes());
    out.extend_from_slice(&teid.to_be_bytes());
    out.extend_from_slice(&[0, 0, 0, PDU_SESSION_CONTAINER]);
    // One 4-octet unit; PDU type 0 (DL); QFI; no further extension.
    out.extend_from_slice(&[1, 0x00, qfi & 0x3f, 0]);
    out.extend_from_slice(payload);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn g_pdus_parse() {
        let pdu = downlink_g_pdu(0x77, 9, &[0x45, 0, 0, 20]);
        assert_eq!(
            parse_g_pdu(&pdu),
            Some(GPdu {
                teid: 0x77,
                qfi: Some(9),
                payload: &[0x45, 0, 0, 20]
            })
        );
        // No optional fields.
        let plain = [0x30, 0xff, 0, 2, 0, 0, 0, 5, 0x45, 0];
        assert_eq!(
            parse_g_pdu(&plain),
            Some(GPdu {
                teid: 5,
                qfi: None,
                payload: &[0x45, 0]
            })
        );
        assert_eq!(parse_g_pdu(&end_marker(5)), None);
        assert_eq!(parse_g_pdu(&pdu[..10]), None, "truncated");
        assert_eq!(end_marker(0x1234), [0x30, 0xfe, 0, 0, 0, 0, 0x12, 0x34]);
    }

    #[test]
    fn downlink_g_pdu_layout() {
        let pdu = downlink_g_pdu(0x0000_0077, 9, &[0x45, 0, 0, 20]);
        assert_eq!(
            pdu,
            [
                0x34, 0xff, 0x00, 0x0c, // flags, G-PDU, length 12
                0x00, 0x00, 0x00, 0x77, // TEID
                0x00, 0x00, 0x00, 0x85, // sequence, N-PDU, next: PDU session container
                0x01, 0x00, 0x09, 0x00, // container: DL, QFI 9, no next
                0x45, 0x00, 0x00, 0x14,
            ]
        );
    }
}
