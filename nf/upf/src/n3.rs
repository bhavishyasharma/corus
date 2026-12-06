//! What the UPF's userspace does with the GTP-U messages the datapath
//! passes up on N3 (TS 29.281): everything but the G-PDUs it forwards
//! itself.
//!
//! - Echo Request: an Echo Response, to the port it came from (§7.2.2,
//!   §4.4.2.2).
//! - A G-PDU on an indirect data forwarding tunnel: relayed down the
//!   target gNB's tunnel, and so is an End Marker on it.
//! - A G-PDU on a TEID with no tunnel: an Error Indication to its sender's
//!   GTP-U port, with the G-PDU's source port in a UDP Port extension
//!   header (§7.3.1, §4.4.2.4), at most [`ERROR_INDICATIONS_PER_SECOND`].
//! - An Error Indication from a gNB: an [`Event`] for the N4 side, which
//!   reports it to the SMF (TS 29.244 §5.2.2.3).

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use corus_gtpu::Signalling;
use corus_upf_common::{DownlinkRule, GTPU_PORT, be_key};

use crate::datapath::Event;

/// Error Indications sent at most per second: G-PDUs on unknown TEIDs
/// should not make the UPF a traffic amplifier.
pub const ERROR_INDICATIONS_PER_SECOND: u32 = 100;

/// What to do with a message received on N3.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Received {
    /// Send these octets to this address, from the N3 address.
    Send(Vec<u8>, SocketAddr),
    /// Hand this to the N4 side.
    Event(Event),
    Nothing,
}

/// The userspace side of N3 GTP-U.
#[derive(Debug)]
pub struct N3 {
    /// The UPF's N3 address, the GTP-U Peer Address of its Error
    /// Indications.
    address: Ipv4Addr,
    /// Error Indications sent in the current second, and when it began.
    window: Mutex<(Instant, u32)>,
}

impl N3 {
    pub fn new(address: Ipv4Addr) -> Self {
        N3 {
            address,
            window: Mutex::new((Instant::now(), 0)),
        }
    }

    /// What to do with `message` from `from`. `relay` gives the target
    /// tunnel of an indirect data forwarding TEID (keyed as
    /// [`be_key`] makes it).
    pub fn receive(&self, message: &[u8], from: SocketAddr, relay: impl Fn(u32) -> Option<DownlinkRule>) -> Received {
        let target = |rule: &DownlinkRule| {
            (
                u32::from_be_bytes(rule.teid.to_ne_bytes()),
                SocketAddr::from((Ipv4Addr::from(rule.gnb_ipv4.to_ne_bytes()), GTPU_PORT)),
            )
        };
        if let Some(pdu) = corus_gtpu::parse_g_pdu(message) {
            if let Some(rule) = relay(be_key(pdu.teid.to_be_bytes())) {
                let (teid, to) = target(&rule);
                let out = corus_gtpu::downlink_g_pdu(teid, pdu.qfi.unwrap_or(rule.qfi), pdu.payload);
                return Received::Send(out, to);
            }
            if !self.error_indication_allowed() {
                return Received::Nothing;
            }
            tracing::debug!(%from, teid = pdu.teid, "G-PDU on an unknown TEID; error indication sent");
            return Received::Send(
                corus_gtpu::error_indication(pdu.teid, self.address, from.port()),
                SocketAddr::new(from.ip(), GTPU_PORT),
            );
        }
        match corus_gtpu::parse_signalling(message) {
            Some(Signalling::EchoRequest { sequence }) => Received::Send(corus_gtpu::echo_response(sequence), from),
            Some(Signalling::ErrorIndication {
                teid,
                peer: IpAddr::V4(gnb),
            }) => {
                tracing::info!(%from, %gnb, teid, "error indication from a gNB");
                Received::Event(Event::ErrorIndication { teid, gnb })
            }
            Some(Signalling::EndMarker { teid }) => match relay(be_key(teid.to_be_bytes())) {
                Some(rule) => {
                    let (teid, to) = target(&rule);
                    Received::Send(corus_gtpu::end_marker(teid), to)
                }
                None => Received::Nothing,
            },
            _ => Received::Nothing,
        }
    }

    fn error_indication_allowed(&self) -> bool {
        let mut window = self.window.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        if now.duration_since(window.0) >= Duration::from_secs(1) {
            *window = (now, 0);
        }
        if window.1 >= ERROR_INDICATIONS_PER_SECOND {
            return false;
        }
        window.1 += 1;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use corus_upf_common::ACTION_FORWARD;

    const N3_ADDRESS: Ipv4Addr = Ipv4Addr::new(10, 200, 0, 1);
    const GNB: Ipv4Addr = Ipv4Addr::new(10, 200, 0, 2);

    fn gnb(port: u16) -> SocketAddr {
        SocketAddr::from((GNB, port))
    }

    #[test]
    fn echo_request_is_answered_to_its_port() {
        let n3 = N3::new(N3_ADDRESS);
        let request = [0x32, 1, 0, 4, 0, 0, 0, 0, 0, 9, 0, 0];
        assert_eq!(
            n3.receive(&request, gnb(40000), |_| None),
            Received::Send(corus_gtpu::echo_response(9), gnb(40000))
        );
    }

    #[test]
    fn unknown_teid_gets_an_error_indication() {
        let n3 = N3::new(N3_ADDRESS);
        let pdu = corus_gtpu::downlink_g_pdu(0x77, 1, &[0x45, 0, 0, 20]);
        assert_eq!(
            n3.receive(&pdu, gnb(40000), |_| None),
            Received::Send(corus_gtpu::error_indication(0x77, N3_ADDRESS, 40000), gnb(GTPU_PORT))
        );
        // Rate limited.
        for _ in 1..ERROR_INDICATIONS_PER_SECOND {
            assert_ne!(n3.receive(&pdu, gnb(40000), |_| None), Received::Nothing);
        }
        assert_eq!(n3.receive(&pdu, gnb(40000), |_| None), Received::Nothing);
    }

    #[test]
    fn error_indication_is_an_event() {
        let n3 = N3::new(N3_ADDRESS);
        let ei = corus_gtpu::error_indication(0x55, GNB, 2152);
        assert_eq!(
            n3.receive(&ei, gnb(GTPU_PORT), |_| None),
            Received::Event(Event::ErrorIndication { teid: 0x55, gnb: GNB })
        );
    }

    #[test]
    fn relayed_g_pdu_and_end_marker() {
        let n3 = N3::new(N3_ADDRESS);
        let target = Ipv4Addr::new(10, 200, 0, 3);
        let rule = DownlinkRule {
            action: ACTION_FORWARD,
            qfi: 5,
            flows: 0,
            _pad: 0,
            teid: be_key(0x99u32.to_be_bytes()),
            gnb_ipv4: be_key(target.octets()),
            n3_ipv4: be_key(N3_ADDRESS.octets()),
            ifindex: 0,
            dmac: [0; 6],
            smac: [0; 6],
        };
        let relay = |k| (k == be_key(0x10u32.to_be_bytes())).then_some(rule);
        let to = SocketAddr::from((target, GTPU_PORT));
        let pdu = corus_gtpu::downlink_g_pdu(0x10, 7, &[0x45, 0, 0, 20]);
        assert_eq!(
            n3.receive(&pdu, gnb(GTPU_PORT), relay),
            Received::Send(corus_gtpu::downlink_g_pdu(0x99, 7, &[0x45, 0, 0, 20]), to)
        );
        assert_eq!(
            n3.receive(&corus_gtpu::end_marker(0x10), gnb(GTPU_PORT), relay),
            Received::Send(corus_gtpu::end_marker(0x99), to)
        );
        assert_eq!(
            n3.receive(&corus_gtpu::end_marker(0x11), gnb(GTPU_PORT), relay),
            Received::Nothing
        );
    }
}
