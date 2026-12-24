//! The P-CSCF as IMS-AGW (TS 23.334; ADR 0021 build order step 8): the
//! media of UEs' sessions relayed through it ([`corus_media::relay`]),
//! the IMS-AGW collocated with its P-CSCF, so no Iq (H.248) crosses
//! the network.
//!
//! - Which sessions: by `media.anchor`, none, those of UEs behind a NAT
//!   (the contact they registered is not the address their requests
//!   come from), or all. It is decided at the session's initial INVITE,
//!   from the UE's registration.
//! - Each RTP stream over UDP (`m=` line) of an anchored session gets a
//!   relay: side A towards the UE, side B towards the network. Every SDP
//!   body the P-CSCF passes on the session (requests, responses and
//!   ACKs, offers and answers alike) is rewritten: what the UE sends
//!   names side B, what it receives names side A. Other media, and
//!   streams over TCP, are left alone.
//! - The UE's side latches when the UE is behind a NAT: media comes
//!   from the UE's signalling address at whatever port its NAT gave,
//!   and goes back there. The network's side sends where its SDP says.
//! - The gates follow the direction attributes: no RTP to a party that
//!   said it does not receive.
//! - The relays go with the session: at a BYE, a failed initial INVITE,
//!   or when the UE's registration ends.
//!
//! N5 sees the UE's side ([`crate::n5`]): its flows run between the UE
//! and side A, so the media components describe the SDP the UE sent
//! and the one it received, rewritten.
//!
//! Not yet: a session forked to several early dialogs shares one relay
//! per stream (the last answer wins), and a session without a BYE keeps
//! its relays until the UE's registration ends.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Mutex, MutexGuard};

use corus_media::negotiate;
use corus_media::relay::{Latch, PortPool, Relay, Remote, Side, rewrite};
use corus_sip::sdp::Direction;
use corus_sip::{Headers, Host, Method, Request, Uri};

use crate::config::{Anchor, MediaConfig};
use crate::n5::{Key, sdp};
use crate::registry::UeRegistration;

#[derive(Debug)]
struct Session {
    /// The UE's signalling address, which its side latches on, if it is
    /// behind a NAT.
    nat: Option<IpAddr>,
    /// One relay per `m=` line, by position.
    relays: Vec<Option<Relay>>,
    /// Whether the initial INVITE succeeded: a failure after does not
    /// end the session.
    established: bool,
}

#[derive(Debug)]
pub struct Agw {
    anchor: Anchor,
    access: PortPool,
    core: PortPool,
    sessions: Mutex<HashMap<Key, Session>>,
}

/// Whether a UE is behind a NAT: the contact it registered names
/// another address than the one its requests come from.
pub fn behind_nat(ue: &UeRegistration) -> bool {
    let contact = match &ue.contact {
        Uri::Sip(u) => match &u.host {
            Host::V4(a) => IpAddr::from(*a),
            Host::V6(a) => IpAddr::from(*a),
            // A name: whatever it resolves to, the UE chose it.
            Host::Name(_) => return false,
        },
        _ => return false,
    };
    contact != ue.flow.ip()
}

impl Agw {
    /// The IMS-AGW of `config`; `gm` is where UEs reach the P-CSCF, the
    /// address UEs are given when the relay binds every address.
    pub fn new(config: &MediaConfig, gm: IpAddr) -> Agw {
        let pool = |bind: IpAddr, advertised: Option<IpAddr>, fallback: IpAddr| {
            let pool = PortPool::new(bind, config.port_min, config.port_max);
            match advertised.or((bind.is_unspecified() && !fallback.is_unspecified()).then_some(fallback)) {
                Some(ip) => pool.advertising(ip),
                None => pool,
            }
        };
        let access = pool(config.access, config.access_address, gm);
        let core = pool(
            config.core.unwrap_or(config.access),
            config.core_address.or(config.core.is_none().then_some(access.ip())),
            gm,
        );
        Agw {
            anchor: config.anchor,
            access,
            core,
            sessions: Mutex::default(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<Key, Session>> {
        self.sessions.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// How many sessions are anchored.
    pub fn count(&self) -> usize {
        self.lock().len()
    }

    /// The relays' addresses of an anchored session, A then B, for each
    /// `m=` line relayed.
    pub fn relays(&self, key: &Key) -> Vec<(SocketAddr, SocketAddr)> {
        self.lock().get(key).map_or_else(Vec::new, |s| {
            s.relays
                .iter()
                .flatten()
                .map(|r| (r.local(Side::A), r.local(Side::B)))
                .collect()
        })
    }

    /// A request on a served UE's session, before it is forwarded: an
    /// initial INVITE anchors the session if the policy says so, a BYE
    /// ends it, and an SDP body is rewritten. `from_ue` if the UE sent it.
    pub fn request(&self, key: &Key, ue: &UeRegistration, request: &mut Request, from_ue: bool) {
        let initial = request.method == Method::Invite && request.to().is_ok_and(|t| t.tag().is_none());
        if request.method == Method::Bye {
            self.end(key);
            return;
        }
        if initial && !self.lock().contains_key(key) {
            let nat = behind_nat(ue);
            let anchored = match self.anchor {
                Anchor::Never => false,
                Anchor::Nat => nat,
                Anchor::Always => true,
            };
            if !anchored {
                return;
            }
            tracing::debug!(call_id = %key.0, ue = %key.1, nat, "media anchored");
            self.lock().insert(
                key.clone(),
                Session {
                    nat: nat.then_some(ue.flow.ip()),
                    relays: Vec::new(),
                    established: false,
                },
            );
        }
        if let Some(body) = self.rewritten(key, &request.headers, &request.body, from_ue) {
            request.set_body(Some("application/sdp"), body);
        }
    }

    /// A response on a served UE's session, as received: its SDP body
    /// rewritten; a failed initial INVITE ends the session.
    pub fn response(&self, key: &Key, response: &mut corus_sip::Response, from_ue: bool) {
        let Ok(cseq) = response.cseq() else { return };
        if cseq.method == Method::Invite {
            let mut sessions = self.lock();
            let Some(session) = sessions.get_mut(key) else { return };
            if (200..300).contains(&response.status) {
                session.established = true;
            } else if response.status >= 300 && !session.established {
                sessions.remove(key);
                return;
            }
        }
        if let Some(body) = self.rewritten(key, &response.headers, &response.body, from_ue) {
            response.set_body(Some("application/sdp"), body);
        }
    }

    /// An ACK on a served UE's session: its SDP (the answer to an offer
    /// in a 2xx) rewritten.
    pub fn ack(&self, key: &Key, ack: &mut Request, from_ue: bool) {
        if let Some(body) = self.rewritten(key, &ack.headers, &ack.body, from_ue) {
            ack.set_body(Some("application/sdp"), body);
        }
    }

    /// The session is over: its relays stop.
    pub fn end(&self, key: &Key) {
        if self.lock().remove(key).is_some() {
            tracing::debug!(call_id = %key.0, ue = %key.1, "media released");
        }
    }

    /// The sessions of a UE that is gone.
    pub fn forget(&self, flow: SocketAddr) {
        self.lock().retain(|(_, f), _| *f != flow);
    }

    /// The SDP of a message on an anchored session, naming the relay:
    /// side B for what the UE sent, side A for what it receives.
    fn rewritten(&self, key: &Key, headers: &Headers, body: &[u8], from_ue: bool) -> Option<Vec<u8>> {
        let mut sd = sdp(headers, body)?;
        let mut sessions = self.lock();
        let session = sessions.get_mut(key)?;
        let (side, other) = if from_ue {
            (Side::A, Side::B)
        } else {
            (Side::B, Side::A)
        };
        session
            .relays
            .resize_with(session.relays.len().max(sd.media.len()), || None);
        for i in 0..sd.media.len() {
            let media = &sd.media[i];
            if media.port == 0 {
                session.relays[i] = None;
                continue;
            }
            if !media.is_rtp() || media.is_tcp() {
                continue;
            }
            let receives = matches!(sd.direction(i), Direction::SendRecv | Direction::RecvOnly);
            let latch = match session.nat {
                Some(ip) if from_ue => Latch::Ip(ip),
                _ => Latch::Off,
            };
            let remote = Remote::to(negotiate::remote(&sd, i)).latching(latch).gate(receives);
            let relay = match &mut session.relays[i] {
                Some(relay) => relay,
                slot @ None => {
                    let (a, b) = match side {
                        Side::A => (remote, Remote::to(None)),
                        Side::B => (Remote::to(None), remote),
                    };
                    match Relay::open(&self.access, a, &self.core, b) {
                        Ok(relay) => slot.insert(relay),
                        Err(e) => {
                            // The stream goes unrelayed, end to end.
                            tracing::warn!(call_id = %key.0, error = %e, "no relay for a media stream");
                            continue;
                        }
                    }
                }
            };
            relay.update(side, remote);
            rewrite(&mut sd, i, relay.local(other));
        }
        Some(sd.to_string().into_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    fn ue(contact: &str, flow: &str) -> UeRegistration {
        UeRegistration {
            flow: flow.parse().unwrap(),
            impi: None,
            impu: "sip:alice@ims.example.org".into(),
            associated: Vec::new(),
            service_route: Vec::new(),
            contact: Uri::parse(contact).unwrap(),
            expires: Instant::now(),
            security: None,
            subscription: None,
        }
    }

    #[test]
    fn a_ue_behind_a_nat() {
        assert!(!behind_nat(&ue("sip:alice@10.45.0.2:5060", "10.45.0.2:5060")));
        assert!(!behind_nat(&ue("sip:alice@10.45.0.2:5060", "10.45.0.2:40123")));
        assert!(behind_nat(&ue("sip:alice@192.168.1.20:5060", "203.0.113.7:40123")));
        assert!(!behind_nat(&ue("sip:alice@ue.example.org", "203.0.113.7:40123")));
    }

    #[test]
    fn the_addresses_sdp_gives() {
        let gm: IpAddr = "10.210.6.30".parse().unwrap();
        // Bound to every address: UEs and the network are given the Gm one.
        let config = MediaConfig {
            access: "0.0.0.0".parse().unwrap(),
            ..Default::default()
        };
        let agw = Agw::new(&config, gm);
        assert_eq!((agw.access.ip(), agw.core.ip()), (gm, gm));
        // Two networks, each side its own address.
        let config = MediaConfig {
            access: "0.0.0.0".parse().unwrap(),
            access_address: Some(gm),
            core: Some("0.0.0.0".parse().unwrap()),
            core_address: Some("10.201.0.1".parse().unwrap()),
            ..Default::default()
        };
        let agw = Agw::new(&config, gm);
        assert_eq!(agw.core.ip(), "10.201.0.1".parse::<IpAddr>().unwrap());
        // Bound to a specific address, it gives that one.
        let agw = Agw::new(&MediaConfig::default(), gm);
        assert_eq!(agw.access.ip(), IpAddr::from([127, 0, 0, 1]));
    }
}
