//! GTP-U header and extension codec (TS 29.281).
//!
//! For now the one message userspace sends: a downlink G-PDU with a PDU
//! session container (TS 38.415), as the UPF's XDP program builds them, for
//! the packets the UPF held while the UE was in CM-IDLE.

/// The GTP-U UDP port (TS 29.281 §4.4.2.3).
pub const PORT: u16 = 2152;

/// Message type G-PDU (TS 29.281 §6.1).
pub const G_PDU: u8 = 255;

/// Next extension header type: PDU session container (TS 29.281 §5.2.1).
pub const PDU_SESSION_CONTAINER: u8 = 0x85;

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
