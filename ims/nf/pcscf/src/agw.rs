//! The P-CSCF as IMS-AGW (TS 23.334; ADR 0021 build order step 8): the
//! media of UEs' sessions relayed through it ([`corus_media::relay`]),
//! the IMS-AGW collocated with its P-CSCF, so no Iq (H.248) crosses
//! the network.
//!
//! - Which sessions: by `media.anchor`, none, those that need it, or
//!   all. A session needs it if its UE is behind a NAT (the contact it
//!   registered is not the address its requests come from), if the
//!   UE's IP version is not the network's (IPv4–IPv6 interworking), or
//!   if the UE's offer asks for media security (below). It is decided at
//!   the session's initial INVITE.
//! - The relay has an address for each IP version it serves on each
//!   side. The UE's side takes the UE's version; the network's side the
//!   version of the network's offer when the network offers first, else
//!   the first network address's.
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
//! - Media security with the access edge (e2ae, TS 33.328): a stream the
//!   UE sends `RTP/SAVP` with SDES keys and `a=3ge2ae:requested` gets
//!   SRTP between the UE and the relay. The network is given plain
//!   `RTP/AVP`; the UE, in what comes back, this IMS-AGW's key with the
//!   tag it offered and `a=3ge2ae:applied`. Such streams stay off the
//!   fast path.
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
use std::sync::{Arc, Mutex, MutexGuard};

use corus_media::negotiate;
use corus_media::relay::{FastPath, Latch, PortPool, Relay, Remote, Side, Srtp, rewrite};
use corus_media::sdes::{self, Crypto};
use corus_media::srtp::MasterKey;
use corus_sip::sdp::{Attribute, Direction};
use corus_sip::{Headers, Host, Method, Request, Uri};

use crate::config::{Anchor, MediaAddress, MediaConfig};
use crate::n5::{Key, sdp};
use crate::registry::UeRegistration;

/// The SDP attribute of media security with the access edge: `requested`
/// by the UE, `applied` by the P-CSCF (TS 24.229, TS 33.328).
const E2AE: &str = "3ge2ae";

/// The UE's key for a stream it asks e2ae for: SRTP with SDES, in a
/// suite this IMS-AGW has.
fn e2ae(media: &corus_sip::sdp::Media, session_requested: bool) -> Option<Crypto> {
    let requested = session_requested
        || media
            .attributes
            .iter()
            .any(|a| a.name == E2AE && a.value.as_deref() == Some("requested"));
    (requested && matches!(media.proto.as_str(), "RTP/SAVP" | "RTP/SAVPF"))
        .then(|| sdes::offered(media))
        .flatten()
}

#[derive(Debug)]
struct Session {
    /// The UE's signalling address, which its side latches on, if it is
    /// behind a NAT.
    nat: Option<IpAddr>,
    /// The pools of its sides, by position in `Agw::access` and
    /// `Agw::core`.
    access: usize,
    core: usize,
    /// One relay per `m=` line, by position.
    relays: Vec<Option<Relay>>,
    /// The SRTP key this IMS-AGW gives the UE for each `m=` line with
    /// media security (e2ae), and the `a=crypto` tag it answers.
    keys: Vec<Option<(u32, MasterKey)>>,
    /// Whether the initial INVITE succeeded: a failure after does not
    /// end the session.
    established: bool,
}

#[derive(Debug)]
pub struct Agw {
    anchor: Anchor,
    /// One pool for each IP version the relay has towards UEs, and
    /// towards the network (the first is the network's by default).
    access: Vec<PortPool>,
    core: Vec<PortPool>,
    /// The fast path, if configured.
    fast: Option<Arc<dyn FastPath>>,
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
    /// address UEs are given when the relay binds every address. With a
    /// fast path, its program is loaded on the addresses' interfaces.
    pub fn new(config: &MediaConfig, gm: IpAddr) -> anyhow::Result<Agw> {
        let core = if config.core.is_empty() {
            &config.access
        } else {
            &config.core
        };
        let fast: Option<Arc<dyn FastPath>> = match &config.fast_path {
            Some(object) => {
                let mut interfaces: Vec<String> = config
                    .access
                    .iter()
                    .chain(core)
                    .filter_map(|a| a.interface.clone())
                    .collect();
                interfaces.sort();
                interfaces.dedup();
                anyhow::ensure!(
                    !interfaces.is_empty(),
                    "media.fast-path: no media address names its interface"
                );
                Some(Arc::new(corus_media_fastpath::Tc::load(object, &interfaces)?))
            }
            None => None,
        };
        let pool = |a: &MediaAddress| -> anyhow::Result<PortPool> {
            let mut pool = PortPool::new(a.bind, config.port_min, config.port_max);
            let fallback =
                (a.bind.is_unspecified() && !gm.is_unspecified() && gm.is_ipv6() == a.bind.is_ipv6()).then_some(gm);
            if let Some(ip) = a.address.or(fallback) {
                pool = pool.advertising(ip);
            }
            if let (Some(_), Some(name)) = (&fast, &a.interface) {
                pool = pool.on_interface(corus_media_fastpath::ifindex(name)?);
            }
            Ok(pool)
        };
        Ok(Agw {
            anchor: config.anchor,
            access: config.access.iter().map(pool).collect::<anyhow::Result<_>>()?,
            core: core.iter().map(pool).collect::<anyhow::Result<_>>()?,
            fast,
            sessions: Mutex::default(),
        })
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
            let ue_v6 = ue.flow.ip().is_ipv6();
            // The network's version: its offer's, if this is it, else
            // the first core address's.
            let offered = (!from_ue)
                .then(|| sdp(&request.headers, &request.body))
                .flatten()
                .and_then(|sd| (0..sd.media.len()).find_map(|i| sd.connection(i)?.ip()))
                .map(|ip| ip.is_ipv6());
            let core = offered
                .and_then(|v6| self.core.iter().position(|p| p.ip().is_ipv6() == v6))
                .unwrap_or(0);
            let core_v6 = self.core[core].ip().is_ipv6();
            let interworking = offered.unwrap_or(core_v6) != ue_v6;
            // The UE's offer asks for media security with the access edge.
            let secured = from_ue
                && sdp(&request.headers, &request.body).is_some_and(|sd| {
                    let whole = sd
                        .attributes
                        .iter()
                        .any(|a| a.name == E2AE && a.value.as_deref() == Some("requested"));
                    sd.media.iter().any(|m| e2ae(m, whole).is_some())
                });
            let anchored = match self.anchor {
                Anchor::Never => false,
                Anchor::Needed => nat || interworking || secured,
                Anchor::Always => true,
            };
            if !anchored {
                return;
            }
            let Some(access) = self.access.iter().position(|p| p.ip().is_ipv6() == ue_v6) else {
                tracing::warn!(call_id = %key.0, ue = %key.1, "no relay address of the UE's IP version: media not anchored");
                return;
            };
            tracing::debug!(call_id = %key.0, ue = %key.1, nat, interworking, secured, "media anchored");
            self.lock().insert(
                key.clone(),
                Session {
                    nat: nat.then_some(ue.flow.ip()),
                    access,
                    core,
                    relays: Vec::new(),
                    keys: Vec::new(),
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
        let Some(session) = self.lock().remove(key) else { return };
        let (mut packets, mut fast, mut dropped) = (0, 0, 0);
        for relay in session.relays.iter().flatten() {
            for side in [Side::A, Side::B] {
                let s = relay.stats(side);
                packets += s.rtp_packets;
                fast += s.fast_packets;
                dropped += s.dropped;
            }
        }
        tracing::info!(call_id = %key.0, ue = %key.1, packets, fast, dropped, "media released");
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
        let len = session.relays.len().max(sd.media.len());
        session.relays.resize_with(len, || None);
        session.keys.resize(len, None);
        // The UE asks for media security with the access edge for the
        // whole description, or one stream.
        let session_e2ae = sd
            .attributes
            .iter()
            .any(|a| a.name == E2AE && a.value.as_deref() == Some("requested"));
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
            let mut remote = Remote::to(negotiate::remote(&sd, i)).latching(latch).gate(receives);
            // e2ae (TS 33.328): SRTP from the UE's offer or answer, keyed
            // with its key and this IMS-AGW's.
            let secured = from_ue.then(|| e2ae(media, session_e2ae)).flatten().map(|theirs| {
                let ours = match session.keys[i] {
                    Some((_, k)) if k.suite == theirs.key.suite => k,
                    _ => MasterKey::random(theirs.key.suite),
                };
                session.keys[i] = Some((theirs.tag, ours));
                Srtp {
                    theirs: theirs.key,
                    ours,
                }
            });
            if from_ue && secured.is_none() {
                session.keys[i] = None;
            }
            if let Some(srtp) = secured {
                remote = remote.secured(srtp);
            }
            let relay = match &mut session.relays[i] {
                Some(relay) => relay,
                slot @ None => {
                    let (a, b) = match side {
                        Side::A => (remote, Remote::to(None)),
                        Side::B => (Remote::to(None), remote),
                    };
                    match Relay::open_with(
                        &self.access[session.access],
                        a,
                        &self.core[session.core],
                        b,
                        self.fast.clone(),
                    ) {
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
            let media = &mut sd.media[i];
            if from_ue && secured.is_some() {
                // The network is given plain RTP.
                media.proto = media.proto.replace("RTP/SAVP", "RTP/AVP");
                media.attributes.retain(|a| a.name != "crypto" && a.name != E2AE);
            } else if !from_ue
                && let Some((tag, ours)) = session.keys[i]
                && matches!(media.proto.as_str(), "RTP/AVP" | "RTP/AVPF")
            {
                // The UE is given SRTP with this IMS-AGW's key.
                media.proto = media.proto.replace("RTP/AVP", "RTP/SAVP");
                media.attributes.retain(|a| a.name != "crypto" && a.name != E2AE);
                media.attributes.push(Crypto { tag, key: ours }.attribute());
                media.attributes.push(Attribute::value(E2AE, "applied"));
            }
        }
        if from_ue {
            sd.attributes.retain(|a| a.name != E2AE);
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
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let addr = |bind: &str, address: Option<&str>| MediaAddress {
            bind: ip(bind),
            address: address.map(ip),
            interface: None,
        };
        let gm = ip("10.210.6.30");
        // Bound to every address: UEs and the network are given the Gm one;
        // of another version, the bound one, as no other is known.
        let config = MediaConfig {
            access: vec![addr("0.0.0.0", None), addr("::", None)],
            ..Default::default()
        };
        let agw = Agw::new(&config, gm).unwrap();
        assert_eq!((agw.access[0].ip(), agw.core[0].ip()), (gm, gm));
        assert_eq!(agw.access[1].ip(), ip("::"));
        // Two networks, each side its own addresses.
        let config = MediaConfig {
            access: vec![addr("0.0.0.0", Some("10.210.6.30")), addr("::", Some("fd00:6::30"))],
            core: vec![addr("0.0.0.0", Some("10.201.0.1"))],
            ..Default::default()
        };
        let agw = Agw::new(&config, gm).unwrap();
        assert_eq!(agw.access[1].ip(), ip("fd00:6::30"));
        assert_eq!(agw.core.len(), 1);
        assert_eq!(agw.core[0].ip(), ip("10.201.0.1"));
        // Bound to a specific address, it gives that one.
        let agw = Agw::new(&MediaConfig::default(), gm).unwrap();
        assert_eq!(agw.access[0].ip(), IpAddr::from([127, 0, 0, 1]));
    }

    fn message(text: String) -> corus_sip::Message {
        corus_sip::Message::parse_datagram(text.replace('\n', "\r\n").as_bytes()).unwrap()
    }

    fn invite(sdp_addr: &str, port: u16) -> Request {
        let (kind, addr) = if sdp_addr.contains(':') {
            ("IP6", sdp_addr)
        } else {
            ("IP4", sdp_addr)
        };
        let body = format!(
            "v=0\no=- 1 1 IN {kind} {addr}\ns=-\nc=IN {kind} {addr}\nt=0 0\nm=audio {port} RTP/AVP 0\na=rtcp-mux\n"
        )
        .replace('\n', "\r\n");
        let text = "INVITE sip:bob@ims.example.org SIP/2.0\nVia: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK1\n\
             From: <sip:alice@ims.example.org>;tag=1\nTo: <sip:bob@ims.example.org>\nCall-ID: v6\n\
             CSeq: 1 INVITE\nContent-Length: 0\n\n"
            .to_string();
        let corus_sip::Message::Request(mut r) = message(text) else {
            panic!()
        };
        r.set_body(Some("application/sdp"), body.into_bytes());
        r
    }

    fn ok_to(invite: &Request, body: &Request) -> corus_sip::Response {
        let mut ok = invite.response(200, "OK");
        ok.headers.set("To", "<sip:bob@ims.example.org>;tag=2");
        ok.set_body(Some("application/sdp"), body.body.clone());
        ok
    }

    fn named(body: &[u8]) -> SocketAddr {
        let sd = sdp(
            &{
                let mut h = Headers::default();
                h.push("Content-Type", "application/sdp");
                h
            },
            body,
        )
        .unwrap();
        negotiate::remote(&sd, 0).unwrap().0
    }

    /// An IPv6 UE calls into an IPv4 network: the network is offered the
    /// relay's IPv4 address, the UE answered with its IPv6 one, and RTP
    /// crosses.
    #[tokio::test]
    async fn ipv6_ue_to_ipv4_network() {
        let Ok(ue_media) = tokio::net::UdpSocket::bind("[::1]:0").await else {
            return; // no IPv6 loopback here
        };
        let net_media = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let config = MediaConfig {
            anchor: Anchor::Needed,
            access: vec![MediaAddress::new(ip("127.0.0.1")), MediaAddress::new(ip("::1"))],
            core: vec![MediaAddress::new(ip("127.0.0.1"))],
            port_min: 46000,
            port_max: 46999,
            fast_path: None,
        };
        let agw = Agw::new(&config, ip("127.0.0.1")).unwrap();

        // An IPv4 UE behind no NAT does not need it.
        let v4 = ue("sip:carol@127.0.0.1:5070", "127.0.0.1:5070");
        let key4: Key = ("v4".into(), v4.flow);
        let mut req = invite("127.0.0.1", 4000);
        agw.request(&key4, &v4, &mut req, true);
        assert_eq!(agw.count(), 0);

        let alice = ue("sip:alice@[::1]:5060", "[::1]:5060");
        let key: Key = ("v6".into(), alice.flow);
        let mut req = invite("::1", ue_media.local_addr().unwrap().port());
        let original = req.clone();
        agw.request(&key, &alice, &mut req, true);
        assert_eq!(agw.count(), 1, "IPv6 to an IPv4 network needs the relay");
        let offered = named(&req.body);
        assert!(offered.is_ipv4(), "{offered}");

        let answer = invite("127.0.0.1", net_media.local_addr().unwrap().port());
        let mut ok = ok_to(&original, &answer);
        agw.response(&key, &mut ok, false);
        let answered = named(&ok.body);
        assert!(answered.is_ipv6(), "{answered}");
        assert!(String::from_utf8_lossy(&ok.body).contains("c=IN IP6 ::1"));

        let mut b = [0u8; 256];
        let rtp = [0x80u8, 0, 0, 1, 0, 0, 0, 0, 1, 2, 3, 4, 0xff];
        ue_media.send_to(&rtp, answered).await.unwrap();
        let (n, from) = net_media.recv_from(&mut b).await.unwrap();
        assert_eq!((&b[..n], from), (&rtp[..], offered));
        net_media.send_to(&rtp, offered).await.unwrap();
        let (n, from) = ue_media.recv_from(&mut b).await.unwrap();
        assert_eq!((&b[..n], from), (&rtp[..], answered));
    }

    #[test]
    fn a_fast_path_needs_an_interface() {
        let config = MediaConfig {
            fast_path: Some("/usr/local/lib/corus/corus-media-ebpf".into()),
            ..Default::default()
        };
        let e = Agw::new(&config, IpAddr::from([127, 0, 0, 1])).unwrap_err();
        assert!(e.to_string().contains("interface"), "{e}");
    }

    #[test]
    fn addresses_checked() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert!(MediaConfig::default().check().is_ok());
        let two_v4 = MediaConfig {
            access: vec![MediaAddress::new(ip("10.0.0.1")), MediaAddress::new(ip("10.0.0.2"))],
            ..Default::default()
        };
        assert!(two_v4.check().unwrap_err().contains("more than one IPv4"));
        let mixed = MediaConfig {
            core: vec![MediaAddress {
                bind: ip("::"),
                address: Some(ip("10.0.0.1")),
                interface: None,
            }],
            ..Default::default()
        };
        assert!(mixed.check().unwrap_err().contains("another IP version"));
        let none = MediaConfig {
            access: Vec::new(),
            ..Default::default()
        };
        assert!(none.check().is_err());
    }
}
