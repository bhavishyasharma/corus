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
//! - A G-PDU with an extension header it must understand and does not: a
//!   Supported Extension Headers Notification (§7.2.3).
//! - A G-PDU on an uplink tunnel that reached userspace whole (the kernel
//!   reassembled its fragments): the inner packet, for userspace to send
//!   to N6.
//! - A G-PDU whose UL PDU session container has the QMP flag (the XDP
//!   program passes these up): the gNB's QoS monitoring fields, as an
//!   [`Event`], and its T-PDU, if any, as above.
//! - A G-PDU on an MA PDU session's uplink tunnel carrying UDP to the PMF
//!   (ATSSS, ADR 0014): its packet, as an [`Event`].

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use corus_gtpu::Signalling;
use corus_upf_common::{ACCESS_MULTI, ACTION_FORWARD, DownlinkRule, GTPU_PORT, UplinkRule, be_key};

use crate::datapath::Event;

/// Error Indications sent at most per second: G-PDUs on unknown TEIDs
/// should not make the UPF a traffic amplifier.
pub const ERROR_INDICATIONS_PER_SECOND: u32 = 100;

/// What to do with a message received on N3.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Received {
    /// Answer: send these octets to this address, from where the message
    /// came to.
    Send(Vec<u8>, SocketAddr),
    /// Send these octets on down a tunnel, from the N3 address.
    Relay(Vec<u8>, SocketAddr),
    /// Hand this to the N4 side.
    Event(Event),
    /// Hand the event (QoS monitoring) to the N4 side, then do the rest.
    Monitored(Event, Box<Received>),
    /// Send this uplink IP packet from the UE `ue` (as [`be_key`] makes
    /// it) to N6.
    Forward {
        ue: u32,
        packet: Vec<u8>,
    },
    Nothing,
}

/// The PMF's addresses (ATSSS, ADR 0014), shared with the datapath that
/// sets them.
pub type PmfAddresses = Arc<Mutex<(Option<Ipv4Addr>, Option<Ipv6Addr>)>>;

/// The userspace side of N3 GTP-U.
#[derive(Debug)]
pub struct N3 {
    /// The UPF's N3 address, the GTP-U Peer Address of its Error
    /// Indications.
    address: IpAddr,
    /// Error Indications sent in the current second, and when it began.
    window: Mutex<(Instant, u32)>,
    pmf: PmfAddresses,
}

impl N3 {
    pub fn new(address: impl Into<IpAddr>) -> Self {
        N3 {
            address: address.into(),
            window: Mutex::new((Instant::now(), 0)),
            pmf: PmfAddresses::default(),
        }
    }

    /// The PMF's addresses: an MA PDU session's UDP to them is the PMF's.
    pub fn with_pmf(mut self, pmf: PmfAddresses) -> Self {
        self.pmf = pmf;
        self
    }

    /// Whether IP packet `ip` is UDP to the PMF.
    fn to_pmf(&self, ip: &[u8]) -> bool {
        let Some(d) = crate::pmf::Datagram::parse(ip) else {
            return false;
        };
        let (v4, v6) = *self.pmf.lock().unwrap_or_else(|e| e.into_inner());
        match d.destination {
            IpAddr::V4(a) => v4 == Some(a),
            IpAddr::V6(a) => v6 == Some(a),
        }
    }

    /// What to do with `message` from `from`. `relay` gives the target
    /// tunnel of an indirect data forwarding TEID (keyed as
    /// [`be_key`] makes it).
    /// `uplink` gives the uplink rule of a TEID.
    pub fn receive(
        &self,
        message: &[u8],
        from: SocketAddr,
        relay: impl Fn(u32) -> Option<DownlinkRule>,
        uplink: impl Fn(u32) -> Option<UplinkRule>,
    ) -> Received {
        let monitoring = corus_gtpu::parse_g_pdu(message).and_then(|p| Some((p.teid, p.qfi?, p.qos_monitoring?)));
        let Some((teid, qfi, fields)) = monitoring else {
            return self.receive_message(message, from, relay, uplink);
        };
        let received = corus_gtpu::ntp_timestamp(std::time::SystemTime::now());
        if uplink(be_key(teid.to_be_bytes())).is_none() {
            return Received::Nothing;
        }
        let event = Event::QosMonitoring {
            teid,
            qfi,
            fields,
            received,
        };
        match self.receive_message(message, from, relay, uplink) {
            Received::Nothing => Received::Event(event),
            rest => Received::Monitored(event, Box::new(rest)),
        }
    }

    fn receive_message(
        &self,
        message: &[u8],
        from: SocketAddr,
        relay: impl Fn(u32) -> Option<DownlinkRule>,
        uplink: impl Fn(u32) -> Option<UplinkRule>,
    ) -> Received {
        let target = |rule: &DownlinkRule| {
            (
                u32::from_be_bytes(rule.teid.to_ne_bytes()),
                SocketAddr::new(rule.far_end(), GTPU_PORT),
            )
        };
        if let Some(pdu) = corus_gtpu::parse_g_pdu(message) {
            if pdu.not_understood {
                return Received::Send(
                    corus_gtpu::supported_extension_headers_notification(pdu.sequence.unwrap_or(0)),
                    from,
                );
            }
            let key = be_key(pdu.teid.to_be_bytes());
            if let Some(rule) = uplink(key) {
                if rule.access & ACCESS_MULTI != 0 && self.to_pmf(pdu.payload) {
                    return Received::Event(Event::Pmf {
                        teid: pdu.teid,
                        qfi: pdu.qfi.unwrap_or(rule.qfi),
                        packet: pdu.payload.to_vec(),
                    });
                }
                if rule.action != ACTION_FORWARD {
                    // A tunnel that drops, or relays (handled below).
                    if relay(key).is_none() {
                        return Received::Nothing;
                    }
                } else {
                    // As the XDP program would: IPv4 from the UE.
                    let source = pdu
                        .payload
                        .get(12..16)
                        .map(|a| u32::from_ne_bytes(a.try_into().expect("4")));
                    let ipv4 = pdu.payload.first().is_some_and(|v| v >> 4 == 4);
                    return match source {
                        Some(ue) if ipv4 && (rule.ue_ipv4 == 0 || ue == rule.ue_ipv4) => Received::Forward {
                            ue,
                            packet: pdu.payload.to_vec(),
                        },
                        _ => Received::Nothing,
                    };
                }
            }
            if let Some(rule) = relay(key) {
                let (teid, to) = target(&rule);
                let qfi = pdu.qfi.unwrap_or(rule.qfi);
                // Up to a PSA, or down toward the UE.
                let out = if uplink(key).is_some_and(|r| r.toward_ue == 0) {
                    corus_gtpu::uplink_g_pdu(teid, qfi, pdu.payload)
                } else {
                    corus_gtpu::downlink_g_pdu(teid, qfi, pdu.payload)
                };
                return Received::Relay(out, to);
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
            Some(Signalling::ErrorIndication { teid, peer: gnb }) => {
                tracing::info!(%from, %gnb, teid, "error indication from a gNB");
                Received::Event(Event::ErrorIndication { teid, gnb })
            }
            Some(Signalling::EndMarker { teid }) => match relay(be_key(teid.to_be_bytes())) {
                Some(rule) => {
                    let (teid, to) = target(&rule);
                    Received::Relay(corus_gtpu::end_marker(teid), to)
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
    use std::net::Ipv4Addr;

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
            n3.receive(&request, gnb(40000), |_| None, |_| None),
            Received::Send(corus_gtpu::echo_response(9), gnb(40000))
        );
    }

    #[test]
    fn unknown_teid_gets_an_error_indication() {
        let n3 = N3::new(N3_ADDRESS);
        let pdu = corus_gtpu::downlink_g_pdu(0x77, 1, &[0x45, 0, 0, 20]);
        assert_eq!(
            n3.receive(&pdu, gnb(40000), |_| None, |_| None),
            Received::Send(corus_gtpu::error_indication(0x77, N3_ADDRESS, 40000), gnb(GTPU_PORT))
        );
        // Rate limited.
        for _ in 1..ERROR_INDICATIONS_PER_SECOND {
            assert_ne!(n3.receive(&pdu, gnb(40000), |_| None, |_| None), Received::Nothing);
        }
        assert_eq!(n3.receive(&pdu, gnb(40000), |_| None, |_| None), Received::Nothing);
    }

    #[test]
    fn error_indication_is_an_event() {
        let n3 = N3::new(N3_ADDRESS);
        let ei = corus_gtpu::error_indication(0x55, GNB, 2152);
        assert_eq!(
            n3.receive(&ei, gnb(GTPU_PORT), |_| None, |_| None),
            Received::Event(Event::ErrorIndication {
                teid: 0x55,
                gnb: GNB.into()
            })
        );
    }

    #[test]
    fn qos_monitoring_answers() {
        let n3 = N3::new(N3_ADDRESS);
        let ue = Ipv4Addr::new(10, 45, 0, 2);
        let rule = UplinkRule {
            ue_ipv4: be_key(ue.octets()),
            action: ACTION_FORWARD,
            qfi: 1,
            flows: 0,
            toward_ue: 0,
            session: 1,
            ethernet: 0,
            ue_ipv6: 0,
            n6_tunnel: 0,
            access: 0,
            _pad: [0; 3],
        };
        let uplink = |k| (k == be_key(0x10u32.to_be_bytes())).then_some(rule);
        let fields = corus_gtpu::QosMonitoring {
            dl_sending: 1,
            dl_received: 2,
            ul_sending: 3,
            ..Default::default()
        };
        let answer = |teid: u32, payload: &[u8]| {
            let mut out = vec![0x34, 0xff, 0, 0];
            out.extend_from_slice(&teid.to_be_bytes());
            out.extend_from_slice(&[0, 0, 0, corus_gtpu::PDU_SESSION_CONTAINER]);
            out.extend(fields.container(1));
            out.extend_from_slice(payload);
            let length = (out.len() - 8) as u16;
            out[2..4].copy_from_slice(&length.to_be_bytes());
            out
        };
        let event = |r: &Received| match r {
            Received::Event(Event::QosMonitoring {
                teid, qfi, fields: f, ..
            })
            | Received::Monitored(
                Event::QosMonitoring {
                    teid, qfi, fields: f, ..
                },
                _,
            ) => {
                assert_eq!((*teid, *qfi, *f), (0x10, 1, fields));
                true
            }
            _ => false,
        };
        // A dummy packet: only the event.
        let dummy = n3.receive(&answer(0x10, &[]), gnb(GTPU_PORT), |_| None, uplink);
        assert!(matches!(dummy, Received::Event(_)) && event(&dummy), "{dummy:?}");
        // With a T-PDU: the event, and the packet forwarded.
        let mut inner = vec![0x45, 0, 0, 20, 0, 0, 0, 0, 64, 1, 0, 0];
        inner.extend_from_slice(&ue.octets());
        inner.extend_from_slice(&[10, 201, 0, 2]);
        let with = n3.receive(&answer(0x10, &inner), gnb(GTPU_PORT), |_| None, uplink);
        assert!(event(&with));
        let Received::Monitored(_, rest) = with else { panic!() };
        assert!(matches!(*rest, Received::Forward { .. }));
        // On a TEID with no tunnel: nothing.
        assert_eq!(
            n3.receive(&answer(0x11, &[]), gnb(GTPU_PORT), |_| None, uplink),
            Received::Nothing
        );
    }

    #[test]
    fn whole_g_pdus_and_unknown_extension_headers() {
        let n3 = N3::new(N3_ADDRESS);
        let ue = Ipv4Addr::new(10, 45, 0, 2);
        let rule = UplinkRule {
            ue_ipv4: be_key(ue.octets()),
            action: ACTION_FORWARD,
            qfi: 1,
            flows: 0,
            toward_ue: 0,
            session: 1,
            ethernet: 0,
            ue_ipv6: 0,
            n6_tunnel: 0,
            access: 0,
            _pad: [0; 3],
        };
        let uplink = |k| (k == be_key(0x10u32.to_be_bytes())).then_some(rule);
        let mut inner = vec![0x45, 0, 0, 20, 0, 0, 0, 0, 64, 1, 0, 0];
        inner.extend_from_slice(&ue.octets());
        inner.extend_from_slice(&[10, 201, 0, 2]);
        let pdu = corus_gtpu::downlink_g_pdu(0x10, 1, &inner);
        assert_eq!(
            n3.receive(&pdu, gnb(GTPU_PORT), |_| None, uplink),
            Received::Forward {
                ue: be_key(ue.octets()),
                packet: inner.clone()
            }
        );
        // Spoofed: not from the UE.
        inner[12] = 99;
        let pdu = corus_gtpu::downlink_g_pdu(0x10, 1, &inner);
        assert_eq!(n3.receive(&pdu, gnb(GTPU_PORT), |_| None, uplink), Received::Nothing);
        // An extension header of type 0x81, which must be understood.
        let pdu = [0x36, 0xff, 0, 10, 0, 0, 0, 0x10, 0, 3, 0, 0x81, 1, 0, 0, 0, 0x45, 0];
        assert_eq!(
            n3.receive(&pdu, gnb(40000), |_| None, uplink),
            Received::Send(corus_gtpu::supported_extension_headers_notification(3), gnb(40000))
        );
    }

    #[test]
    fn relayed_g_pdu_and_end_marker() {
        let n3 = N3::new(N3_ADDRESS);
        let target = Ipv4Addr::new(10, 200, 0, 3);
        let rule = DownlinkRule {
            action: ACTION_FORWARD,
            qfi: 5,
            teid: be_key(0x99u32.to_be_bytes()),
            gnb_ipv4: be_key(target.octets()),
            n3_ipv4: be_key(N3_ADDRESS.octets()),
            session: 1,
            ..Default::default()
        };
        let relay = |k| (k == be_key(0x10u32.to_be_bytes())).then_some(rule);
        let to = SocketAddr::from((target, GTPU_PORT));
        let pdu = corus_gtpu::downlink_g_pdu(0x10, 7, &[0x45, 0, 0, 20]);
        assert_eq!(
            n3.receive(&pdu, gnb(GTPU_PORT), relay, |_| None),
            Received::Relay(corus_gtpu::downlink_g_pdu(0x99, 7, &[0x45, 0, 0, 20]), to)
        );
        assert_eq!(
            n3.receive(&corus_gtpu::end_marker(0x10), gnb(GTPU_PORT), relay, |_| None),
            Received::Relay(corus_gtpu::end_marker(0x99), to)
        );
        assert_eq!(
            n3.receive(&corus_gtpu::end_marker(0x11), gnb(GTPU_PORT), relay, |_| None),
            Received::Nothing
        );
    }
}
