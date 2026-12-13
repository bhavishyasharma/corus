//! GTP-U header and extension codec (TS 29.281).
//!
//! What the UPF's userspace sends and reads: downlink G-PDUs with a PDU
//! session container (TS 38.415), as its XDP program builds them, for the
//! packets it held while the UE was in CM-IDLE and for those it relays
//! during a handover (indirect data forwarding); End Marker; and the
//! signalling it answers on N3: Echo Request and Response, Error
//! Indication.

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

/// Message type Echo Request (TS 29.281 §7.2.1).
pub const ECHO_REQUEST: u8 = 1;

/// Message type Echo Response (TS 29.281 §7.2.2).
pub const ECHO_RESPONSE: u8 = 2;

/// Message type Error Indication (TS 29.281 §7.3.1).
pub const ERROR_INDICATION: u8 = 26;

/// Message type Supported Extension Headers Notification (TS 29.281
/// §7.2.3).
pub const SUPPORTED_EXTENSION_HEADERS_NOTIFICATION: u8 = 31;

/// The extension headers this UPF understands as a receiver: the PDU
/// session container.
pub const SUPPORTED_EXTENSION_HEADERS: [u8; 1] = [PDU_SESSION_CONTAINER];

/// Next extension header type: UDP Port (TS 29.281 §5.2.2.1).
pub const UDP_PORT: u8 = 0x40;

/// IE types (TS 29.281 §8): Recovery and Tunnel Endpoint Identifier Data I
/// (TV), GTP-U Peer Address (TLV).
const IE_RECOVERY: u8 = 14;
const IE_TEID_DATA_I: u8 = 16;
const IE_GTPU_PEER_ADDRESS: u8 = 133;

/// The parts of a GTP-U message's header (TS 29.281 §5.1, §5.2).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Header {
    message_type: u8,
    teid: u32,
    /// The sequence number, if the S flag is set.
    sequence: Option<u16>,
    /// The QFI of a PDU session container, if there is one.
    qfi: Option<u8>,
    /// The QoS monitoring fields of an UL PDU session information with
    /// the QMP flag.
    qos_monitoring: Option<QosMonitoring>,
    /// An extension header the receiver must understand and this one does
    /// not (§5.2.1: the type's most significant bit).
    not_understood: bool,
    /// Where the IEs or the T-PDU start, and where the message ends.
    body: usize,
    end: usize,
}

/// Read a GTP-U header (version 1, PT 1), its optional fields and its
/// extension headers. `None` for anything else or a malformed one.
fn header(octets: &[u8]) -> Option<Header> {
    let flags = *octets.first()?;
    if flags >> 5 != 1 || flags & 0x10 == 0 {
        return None;
    }
    let message_type = *octets.get(1)?;
    let length = usize::from(u16::from_be_bytes([*octets.get(2)?, *octets.get(3)?]));
    let teid = u32::from_be_bytes(octets.get(4..8)?.try_into().ok()?);
    let end = 8 + length;
    if octets.len() < end {
        return None;
    }
    let mut at = 8;
    let mut qfi = None;
    let mut qos_monitoring = None;
    let mut sequence = None;
    let mut not_understood = false;
    if flags & 0x07 != 0 {
        // Sequence number, N-PDU number, next extension header type.
        if flags & 0x02 != 0 {
            sequence = Some(u16::from_be_bytes([*octets.get(8)?, *octets.get(9)?]));
        }
        let mut next = *octets.get(at + 3)?;
        at += 4;
        if flags & 0x04 != 0 {
            while next != 0 {
                if next & 0x80 != 0 && !SUPPORTED_EXTENSION_HEADERS.contains(&next) && next != UDP_PORT {
                    not_understood = true;
                }
                let units = usize::from(*octets.get(at)?);
                if units == 0 {
                    return None;
                }
                let header = octets.get(at..at + 4 * units)?;
                if next == PDU_SESSION_CONTAINER {
                    qfi = header.get(2).map(|q| q & 0x3f);
                    qos_monitoring = QosMonitoring::of_container(&header[1..4 * units - 1]);
                }
                next = header[4 * units - 1];
                at += 4 * units;
            }
        }
    }
    if at > end {
        return None;
    }
    Some(Header {
        message_type,
        teid,
        sequence,
        qfi,
        qos_monitoring,
        not_understood,
        body: at,
        end,
    })
}

/// A G-PDU read from the wire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GPdu<'a> {
    pub teid: u32,
    /// The QFI of its PDU session container, if it has one.
    pub qfi: Option<u8>,
    /// It has an extension header that must be understood and is not: it
    /// is answered with a Supported Extension Headers Notification.
    pub not_understood: bool,
    /// Its sequence number, if it has one.
    pub sequence: Option<u16>,
    /// The QoS monitoring fields of its UL PDU session information, if it
    /// has the QMP flag.
    pub qos_monitoring: Option<QosMonitoring>,
    /// The T-PDU: an IP packet; empty in a dummy QoS monitoring packet.
    pub payload: &'a [u8],
}

/// Read a GTP-U G-PDU, with its optional fields and extension headers
/// (TS 29.281 §5.1, §5.2). `None` for other messages or a malformed one.
pub fn parse_g_pdu(octets: &[u8]) -> Option<GPdu<'_>> {
    let h = header(octets)?;
    if h.message_type != G_PDU {
        return None;
    }
    Some(GPdu {
        teid: h.teid,
        qfi: h.qfi,
        not_understood: h.not_understood,
        sequence: h.sequence,
        qos_monitoring: h.qos_monitoring,
        payload: octets.get(h.body..h.end)?,
    })
}

/// A GTP-U message other than a G-PDU, as the UPF reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Signalling {
    /// Echo Request, with its sequence number (0 if it had none).
    EchoRequest { sequence: u16 },
    /// Echo Response, with its sequence number (0 if it had none).
    EchoResponse { sequence: u16 },
    /// Error Indication: the peer has no tunnel `teid` at `peer` (the
    /// address of the entity that sent the erroneous G-PDU's tunnel end).
    ErrorIndication { teid: u32, peer: std::net::IpAddr },
    /// End Marker on the tunnel `teid`.
    EndMarker { teid: u32 },
    /// Any other message type.
    Other(u8),
}

/// Read a GTP-U message that is not a G-PDU (TS 29.281 §7). `None` for a
/// G-PDU, a malformed message, or an Error Indication without its
/// mandatory IEs.
pub fn parse_signalling(octets: &[u8]) -> Option<Signalling> {
    let h = header(octets)?;
    Some(match h.message_type {
        G_PDU => return None,
        ECHO_REQUEST => Signalling::EchoRequest {
            sequence: h.sequence.unwrap_or(0),
        },
        ECHO_RESPONSE => Signalling::EchoResponse {
            sequence: h.sequence.unwrap_or(0),
        },
        END_MARKER => Signalling::EndMarker { teid: h.teid },
        ERROR_INDICATION => {
            let mut ies = octets.get(h.body..h.end)?;
            let mut teid = None;
            let mut peer = None;
            while let Some(&ty) = ies.first() {
                // TV IEs (types below 128) have fixed lengths; TLV IEs a
                // 2-octet length.
                let (value, rest) = match ty {
                    IE_RECOVERY => (ies.get(1..2)?, ies.get(2..)?),
                    IE_TEID_DATA_I => (ies.get(1..5)?, ies.get(5..)?),
                    t if t >= 128 => {
                        let len = usize::from(u16::from_be_bytes([*ies.get(1)?, *ies.get(2)?]));
                        (ies.get(3..3 + len)?, ies.get(3 + len..)?)
                    }
                    // A TV IE we do not know the length of: stop.
                    _ => break,
                };
                match ty {
                    IE_TEID_DATA_I => teid = Some(u32::from_be_bytes(value.try_into().ok()?)),
                    IE_GTPU_PEER_ADDRESS => {
                        peer = match value.len() {
                            4 => Some(std::net::IpAddr::from(<[u8; 4]>::try_from(value).ok()?)),
                            16 => Some(std::net::IpAddr::from(<[u8; 16]>::try_from(value).ok()?)),
                            _ => return None,
                        }
                    }
                    _ => {}
                }
                ies = rest;
            }
            Signalling::ErrorIndication {
                teid: teid?,
                peer: peer?,
            }
        }
        other => Signalling::Other(other),
    })
}

/// Echo Request (TS 29.281 §7.2.1): TEID 0, with `sequence`.
pub fn echo_request(sequence: u16) -> Vec<u8> {
    let mut out = vec![0x32, ECHO_REQUEST, 0, 4, 0, 0, 0, 0];
    out.extend_from_slice(&sequence.to_be_bytes());
    out.extend_from_slice(&[0, 0]);
    out
}

/// Echo Response to an Echo Request with `sequence` (TS 29.281 §7.2.2):
/// TEID 0, the request's sequence number, and Recovery 0 (§8.2).
pub fn echo_response(sequence: u16) -> Vec<u8> {
    let mut out = vec![0x32, ECHO_RESPONSE, 0, 6, 0, 0, 0, 0];
    out.extend_from_slice(&sequence.to_be_bytes());
    out.extend_from_slice(&[0, 0, IE_RECOVERY, 0]);
    out
}

/// Supported Extension Headers Notification (TS 29.281 §7.2.3): TEID 0,
/// the sequence number of the message it answers, and the Extension
/// Header Type List (§8.6: a one-octet length, then the types).
pub fn supported_extension_headers_notification(sequence: u16) -> Vec<u8> {
    let list = SUPPORTED_EXTENSION_HEADERS;
    let length = 4 + 2 + list.len();
    let mut out = vec![0x32, SUPPORTED_EXTENSION_HEADERS_NOTIFICATION];
    out.extend_from_slice(&(length as u16).to_be_bytes());
    out.extend_from_slice(&[0, 0, 0, 0]);
    out.extend_from_slice(&sequence.to_be_bytes());
    out.extend_from_slice(&[0, 0, 141, list.len() as u8]);
    out.extend_from_slice(&list);
    out
}

/// Error Indication for a G-PDU that arrived for `teid`, which has no
/// tunnel, at `local` (our address it was sent to) from UDP port
/// `source_port` (TS 29.281 §7.3.1): TEID 0, the S flag set (§5.1), a UDP
/// Port extension header with that port (§5.2.2.1), TEID Data I and GTP-U
/// Peer Address.
pub fn error_indication(teid: u32, local: impl Into<std::net::IpAddr>, source_port: u16) -> Vec<u8> {
    let local = match local.into() {
        std::net::IpAddr::V4(a) => a.octets().to_vec(),
        std::net::IpAddr::V6(a) => a.octets().to_vec(),
    };
    // Optional fields (4), UDP Port extension (4), TEID Data I (5), GTP-U
    // Peer Address (3 + 4 or 16).
    let length = (4 + 4 + 5 + 3 + local.len()) as u16;
    let mut out = vec![0x36, ERROR_INDICATION];
    out.extend_from_slice(&length.to_be_bytes());
    out.extend_from_slice(&[0, 0, 0, 0]);
    out.extend_from_slice(&[0, 0, 0, UDP_PORT]);
    out.push(1);
    out.extend_from_slice(&source_port.to_be_bytes());
    out.push(0);
    out.push(IE_TEID_DATA_I);
    out.extend_from_slice(&teid.to_be_bytes());
    out.push(IE_GTPU_PEER_ADDRESS);
    out.extend_from_slice(&(local.len() as u16).to_be_bytes());
    out.extend_from_slice(&local);
    out
}

/// An uplink G-PDU for `teid` (to a PSA over N9) carrying `payload`, with
/// a PDU session container: UL PDU session information (PDU type 1) and
/// `qfi`.
pub fn uplink_g_pdu(teid: u32, qfi: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = downlink_g_pdu(teid, qfi, payload);
    out[13] = 0x10;
    out
}

/// What an UL PDU SESSION INFORMATION frame with the QMP flag carries
/// (TS 38.415 §5.5.2.2): the time stamps (64-bit NTP, RFC 5905 §6) and the
/// delay results (ms) the NG-RAN or an I-UPF measured.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct QosMonitoring {
    /// The DL Sending Time Stamp of the UPF's QMP packet, repeated.
    pub dl_sending: u64,
    /// When the NG-RAN received that packet.
    pub dl_received: u64,
    /// When the NG-RAN sent this one.
    pub ul_sending: u64,
    pub dl_delay: Option<u32>,
    pub ul_delay: Option<u32>,
    pub n3n9_delay: Option<u32>,
}

impl QosMonitoring {
    /// From a PDU session container's contents (after its length octet,
    /// before its next extension type): `None` unless UL PDU session
    /// information with the QMP flag, or if too short.
    fn of_container(c: &[u8]) -> Option<Self> {
        let first = *c.first()?;
        if first >> 4 != 1 || first & 0x08 == 0 {
            return None;
        }
        let second = *c.get(1)?;
        let mut at = 2;
        let mut take = |n: usize| -> Option<u64> {
            let v = c.get(at..at + n)?.iter().fold(0u64, |a, b| (a << 8) | u64::from(*b));
            at += n;
            Some(v)
        };
        let mut m = QosMonitoring {
            dl_sending: take(8)?,
            dl_received: take(8)?,
            ul_sending: take(8)?,
            ..Default::default()
        };
        if first & 0x04 != 0 {
            m.dl_delay = Some(take(4)? as u32);
        }
        if first & 0x02 != 0 {
            m.ul_delay = Some(take(4)? as u32);
        }
        if first & 0x01 != 0 {
            take(3)?;
        }
        if second & 0x80 != 0 {
            m.n3n9_delay = Some(take(4)? as u32);
        }
        Some(m)
    }

    /// The UL PDU session information container (its length octet first,
    /// the next extension type last) carrying these fields and `qfi`.
    pub fn container(&self, qfi: u8) -> Vec<u8> {
        let mut c = vec![
            0,
            0x10 | 0x08
                | if self.dl_delay.is_some() { 0x04 } else { 0 }
                | if self.ul_delay.is_some() { 0x02 } else { 0 },
            (qfi & 0x3f) | if self.n3n9_delay.is_some() { 0x80 } else { 0 },
        ];
        for t in [self.dl_sending, self.dl_received, self.ul_sending] {
            c.extend_from_slice(&t.to_be_bytes());
        }
        for d in [self.dl_delay, self.ul_delay, self.n3n9_delay].into_iter().flatten() {
            c.extend_from_slice(&d.to_be_bytes());
        }
        // Padding, then the next extension type: a multiple of 4 octets.
        while (c.len() + 1) % 4 != 0 {
            c.push(0);
        }
        c.push(0);
        c[0] = (c.len() / 4) as u8;
        c
    }
}

/// A time as a 64-bit NTP time stamp (RFC 5905 §6): seconds since 1900 in
/// the high 32 bits, the fraction in the low.
pub fn ntp_timestamp(t: std::time::SystemTime) -> u64 {
    const UNIX_TO_NTP: u64 = 2_208_988_800;
    let d = t.duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
    let seconds = (d.as_secs() + UNIX_TO_NTP) & 0xffff_ffff;
    let fraction = (u64::from(d.subsec_nanos()) << 32) / 1_000_000_000;
    (seconds << 32) | fraction
}

/// The time between two NTP time stamps, `later` minus `earlier`, in
/// microseconds; `None` if negative.
pub fn ntp_micros(later: u64, earlier: u64) -> Option<u64> {
    let d = later.checked_sub(earlier)?;
    Some(((u128::from(d) * 1_000_000) >> 32) as u64)
}

/// A downlink QoS monitoring packet (TS 29.244 §5.24.4.3, TS 38.415
/// §5.5.2.1): a G-PDU with no T-PDU, whose DL PDU session information has
/// the QMP flag and the DL Sending Time Stamp `sending`.
pub fn qos_monitoring_g_pdu(teid: u32, qfi: u8, sending: u64) -> Vec<u8> {
    let mut container = vec![3, 0x08, qfi & 0x3f];
    container.extend_from_slice(&sending.to_be_bytes());
    container.push(0);
    let length = 4 + container.len();
    let mut out = Vec::with_capacity(8 + length);
    out.extend_from_slice(&[0x34, G_PDU]);
    out.extend_from_slice(&(length as u16).to_be_bytes());
    out.extend_from_slice(&teid.to_be_bytes());
    out.extend_from_slice(&[0, 0, 0, PDU_SESSION_CONTAINER]);
    out.extend_from_slice(&container);
    out
}

/// A downlink G-PDU for `teid` carrying `payload` (an IP packet), with a PDU
/// session container: DL PDU session information (PDU type 0) and `qfi`.
pub fn downlink_g_pdu(teid: u32, qfi: u8, payload: &[u8]) -> Vec<u8> {
    downlink_g_pdu_marked(teid, qfi, false, None, payload)
}

/// [`downlink_g_pdu`], its DL PDU session information also carrying the
/// RQI and a Paging Policy Indicator (TS 38.415 §5.5.2.1).
pub fn downlink_g_pdu_marked(teid: u32, qfi: u8, rqi: bool, ppi: Option<u8>, payload: &[u8]) -> Vec<u8> {
    // The container: its length in 4-octet units, the PDU type (0: DL),
    // PPP, RQI and the QFI, the PPI and padding if present, and no further
    // extension.
    let mut container = vec![1, 0x00, (qfi & 0x3f) | if rqi { 0x40 } else { 0 }];
    if let Some(ppi) = ppi {
        container[0] = 2;
        container[2] |= 0x80;
        container.extend_from_slice(&[(ppi & 0x07) << 5, 0, 0, 0]);
    }
    container.push(0);
    // Version 1, PT 1, E: the header is 8 octets, then sequence number,
    // N-PDU number and next extension type (4), then the container.
    let length = 4 + container.len() + payload.len();
    let mut out = Vec::with_capacity(8 + length);
    out.extend_from_slice(&[0x34, G_PDU]);
    out.extend_from_slice(&(length as u16).to_be_bytes());
    out.extend_from_slice(&teid.to_be_bytes());
    out.extend_from_slice(&[0, 0, 0, PDU_SESSION_CONTAINER]);
    out.extend_from_slice(&container);
    out.extend_from_slice(payload);
    out
}

/// [`downlink_g_pdu_marked`], its DL PDU session information also
/// carrying a DL QFI Sequence Number (TS 38.415 §5.5.2.1, SNP): the copy
/// of a packet of a QoS flow with redundant transmission (TS 29.244
/// §5.24.2.3), numbered as the other copy is.
pub fn downlink_g_pdu_sequenced(
    teid: u32,
    qfi: u8,
    rqi: bool,
    ppi: Option<u8>,
    sequence: u32,
    payload: &[u8],
) -> Vec<u8> {
    let mut container = vec![2, 0x04, (qfi & 0x3f) | if rqi { 0x40 } else { 0 }];
    if let Some(ppi) = ppi {
        container[2] |= 0x80;
        container.push((ppi & 0x07) << 5);
    }
    container.extend_from_slice(&sequence.to_be_bytes()[1..]);
    while container.len() < 7 {
        container.push(0);
    }
    container.push(0);
    let length = 4 + container.len() + payload.len();
    let mut out = Vec::with_capacity(8 + length);
    out.extend_from_slice(&[0x34, G_PDU]);
    out.extend_from_slice(&(length as u16).to_be_bytes());
    out.extend_from_slice(&teid.to_be_bytes());
    out.extend_from_slice(&[0, 0, 0, PDU_SESSION_CONTAINER]);
    out.extend_from_slice(&container);
    out.extend_from_slice(payload);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sequenced_g_pdus() {
        let payload = [0x45, 0, 0, 20];
        let plain = downlink_g_pdu_sequenced(9, 5, false, None, 0x0102_0304, &payload);
        assert_eq!(&plain[12..20], &[2, 0x04, 5, 0x02, 0x03, 0x04, 0, 0]);
        let marked = downlink_g_pdu_sequenced(9, 5, true, Some(3), 7, &payload);
        assert_eq!(&marked[12..20], &[2, 0x04, 0xc5, 0x60, 0, 0, 7, 0]);
        let pdu = parse_g_pdu(&marked).unwrap();
        assert_eq!((pdu.teid, pdu.qfi, pdu.payload), (9, Some(5), &payload[..]));
    }

    #[test]
    fn marked_g_pdus() {
        let payload = [0x45, 0, 0, 20];
        let rqi = downlink_g_pdu_marked(0x77, 9, true, None, &payload);
        assert_eq!(&rqi[12..16], &[1, 0x00, 0x40 | 9, 0]);
        let ppi = downlink_g_pdu_marked(0x77, 9, false, Some(5), &payload);
        assert_eq!(&ppi[12..20], &[2, 0x00, 0x80 | 9, 5 << 5, 0, 0, 0, 0]);
        assert_eq!(u16::from_be_bytes([ppi[2], ppi[3]]) as usize, ppi.len() - 8);
        let parsed = parse_g_pdu(&ppi).unwrap();
        assert_eq!((parsed.qfi, parsed.payload), (Some(9), &payload[..]));
    }

    #[test]
    fn g_pdus_parse() {
        let pdu = downlink_g_pdu(0x77, 9, &[0x45, 0, 0, 20]);
        assert_eq!(
            parse_g_pdu(&pdu),
            Some(GPdu {
                teid: 0x77,
                qfi: Some(9),
                not_understood: false,
                sequence: None,
                qos_monitoring: None,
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
                not_understood: false,
                sequence: None,
                qos_monitoring: None,
                payload: &[0x45, 0]
            })
        );
        assert_eq!(parse_g_pdu(&end_marker(5)), None);

        // QoS monitoring: the UPF's DL packet, and the gNB's UL answer
        // with a DL delay result, on a G-PDU with a T-PDU.
        let dl = qos_monitoring_g_pdu(0x77, 1, 0x1122_3344_5566_7788);
        assert_eq!(dl.len(), 8 + 4 + 12);
        assert_eq!(&dl[12..15], &[3, 0x08, 1]);
        let qmp = QosMonitoring {
            dl_sending: 1,
            dl_received: 2,
            ul_sending: 3,
            dl_delay: Some(7),
            ..Default::default()
        };
        let mut ul = vec![0x34, G_PDU, 0, 0, 0, 0, 0, 0x55, 0, 0, 0, PDU_SESSION_CONTAINER];
        ul.extend(qmp.container(5));
        ul.extend_from_slice(&[0x45, 0]);
        let length = (ul.len() - 8) as u16;
        ul[2..4].copy_from_slice(&length.to_be_bytes());
        let parsed = parse_g_pdu(&ul).unwrap();
        assert_eq!(
            (parsed.qfi, parsed.qos_monitoring, parsed.payload),
            (Some(5), Some(qmp), &[0x45, 0][..])
        );
        assert_eq!(parse_g_pdu(&uplink_g_pdu(5, 1, &[0x45])).unwrap().qos_monitoring, None);
        let t = ntp_timestamp(std::time::UNIX_EPOCH + std::time::Duration::from_millis(1500));
        assert_eq!(t >> 32, 2_208_988_801);
        assert_eq!(ntp_micros(t + (1 << 31), t), Some(500_000));
        assert_eq!(ntp_micros(t, t + 1), None);
        assert_eq!(parse_g_pdu(&pdu[..10]), None, "truncated");
        assert_eq!(end_marker(0x1234), [0x30, 0xfe, 0, 0, 0, 0, 0x12, 0x34]);
    }

    #[test]
    fn extension_headers_not_understood() {
        // A G-PDU with an extension header of type 0x81 (comprehension
        // required) before nothing else.
        let pdu = [0x36, 0xff, 0, 10, 0, 0, 0, 7, 0, 3, 0, 0x81, 1, 0, 0, 0, 0x45, 0];
        let parsed = parse_g_pdu(&pdu).unwrap();
        assert!(parsed.not_understood);
        assert_eq!(parsed.sequence, Some(3));
        // Type 0x01 need not be understood.
        let pdu = [0x34, 0xff, 0, 10, 0, 0, 0, 7, 0, 3, 0, 0x01, 1, 0, 0, 0, 0x45, 0];
        assert!(!parse_g_pdu(&pdu).unwrap().not_understood);
        assert_eq!(
            supported_extension_headers_notification(3),
            [0x32, 31, 0, 7, 0, 0, 0, 0, 0, 3, 0, 0, 141, 1, 0x85]
        );
    }

    #[test]
    fn echo() {
        let request = [0x32, ECHO_REQUEST, 0, 4, 0, 0, 0, 0, 0x12, 0x34, 0, 0];
        assert_eq!(
            parse_signalling(&request),
            Some(Signalling::EchoRequest { sequence: 0x1234 })
        );
        let response = echo_response(0x1234);
        assert_eq!(response, [0x32, 2, 0, 6, 0, 0, 0, 0, 0x12, 0x34, 0, 0, 14, 0]);
        assert_eq!(
            parse_signalling(&response),
            Some(Signalling::EchoResponse { sequence: 0x1234 })
        );
        assert_eq!(
            parse_signalling(&echo_request(7)),
            Some(Signalling::EchoRequest { sequence: 7 })
        );
        assert_eq!(parse_signalling(&downlink_g_pdu(1, 1, &[0x45])), None, "a G-PDU");
    }

    #[test]
    fn error_indication_layout() {
        let v6: std::net::Ipv6Addr = "2001:db8::1".parse().unwrap();
        assert_eq!(
            parse_signalling(&error_indication(9, v6, 2152)),
            Some(Signalling::ErrorIndication {
                teid: 9,
                peer: v6.into()
            })
        );
        let ei = error_indication(0x0102_0304, std::net::Ipv4Addr::new(10, 200, 0, 1), 0x1234);
        assert_eq!(
            ei,
            [
                0x36, 26, 0, 20, // flags (S, E), Error Indication, length
                0, 0, 0, 0, // TEID 0
                0, 0, 0, 0x40, // sequence, N-PDU, next: UDP Port
                1, 0x12, 0x34, 0, // UDP Port extension header
                16, 1, 2, 3, 4, // TEID Data I
                133, 0, 4, 10, 200, 0, 1, // GTP-U Peer Address
            ]
        );
        assert_eq!(
            parse_signalling(&ei),
            Some(Signalling::ErrorIndication {
                teid: 0x0102_0304,
                peer: std::net::Ipv4Addr::new(10, 200, 0, 1).into()
            })
        );
        assert_eq!(
            parse_signalling(&end_marker(7)),
            Some(Signalling::EndMarker { teid: 7 })
        );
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
