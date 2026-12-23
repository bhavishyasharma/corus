//! Conferencing (TS 24.605) through an S-CSCF, with the AS as the focus
//! and a real MRF mixing: Alice creates a conference, subscribes to it,
//! brings Bob in with a REFER, they hear each other, and the conference
//! ends when both have hung up.

mod common;

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::time::Duration;

use common::{WAIT, start_with};
use corus_cscf::{new_tag, reply};
use corus_ims_test::{Subscriber, Ue};
use corus_media::negotiate;
use corus_media::session::{Received, RtpReceiver, RtpSocket};
use corus_media::tone::{Tone, share};
use corus_sip::sdp::SessionDescription;
use corus_sip::{ClientEvent, Dialog, Inbound, Message, Method, Peer, Request, Response, Transport, Uri};
use tokio::sync::mpsc;
use tokio::time::timeout;

async fn mrf(port_min: u16) -> SocketAddr {
    let any: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let (endpoint, inbound) = corus_sip::Endpoint::bind(corus_sip::Config::new(any)).await.unwrap();
    let sip = endpoint.local_addr(Transport::Udp).unwrap();
    let config = corus_mrf::Config {
        name: format!("sip:{sip}"),
        media: corus_mrf::config::MediaConfig {
            port_min,
            port_max: port_min + 99,
            ..Default::default()
        },
        announcements: BTreeMap::new(),
        ..Default::default()
    };
    let mrf = corus_mrf::Mrf::new(endpoint, config).unwrap();
    tokio::spawn(corus_mrf::serve(mrf, inbound, std::future::pending()));
    sip
}

/// What reaches a phone: requests (answered: an INVITE with an offer,
/// anything else with 200) and ACKs.
#[derive(Debug)]
enum Heard {
    Request(Request, Option<Response>),
    Ack(Request),
}

/// A registered UE that is its own P-CSCF, with an RTP socket.
struct Phone {
    ue: Ue,
    rtp: RtpSocket,
    scscf: SocketAddr,
    heard: mpsc::UnboundedReceiver<Heard>,
}

impl Phone {
    async fn new(s: Subscriber, scscf: SocketAddr) -> Phone {
        let mut ue = Ue::new(s, scscf).await;
        let me = ue.endpoint.local_addr(Transport::Udp).unwrap();
        ue.extra.push(("Path".into(), format!("<sip:{me};lr>")));
        assert_eq!(ue.register(600_000).await.status, 200);
        let rtp = RtpSocket::bind("127.0.0.1:0".parse().unwrap(), None).await.unwrap();
        let offer = offer(&rtp);
        let contact = ue.contact();
        let (_, empty) = mpsc::channel(1);
        let mut inbound = std::mem::replace(&mut ue.inbound, empty);
        let (tx, heard) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Some(item) = inbound.recv().await {
                match item {
                    Inbound::Request(server) => {
                        let request = server.request().clone();
                        let response = if request.method == Method::Invite {
                            let mut ok = reply(&request, 200, "OK");
                            for v in request.headers.get_all("Record-Route") {
                                ok.headers.push("Record-Route", v);
                            }
                            ok.headers.push("Contact", contact.clone());
                            ok.set_body(Some("application/sdp"), offer.clone().into_bytes());
                            ok
                        } else {
                            reply(&request, 200, "OK")
                        };
                        server.respond(response.clone());
                        let _ = tx.send(Heard::Request(request, Some(response)));
                    }
                    Inbound::Ack(ack, _) => {
                        let _ = tx.send(Heard::Ack(ack));
                    }
                    Inbound::Response(..) => {}
                }
            }
        });
        Phone { ue, rtp, scscf, heard }
    }

    /// A request outside a dialog, along the Service-Route.
    fn request(&self, method: Method, to: &str, extra: &str, sdp: Option<String>) -> Request {
        let text = format!(
            "{method} {to} SIP/2.0\r\nRoute: <sip:{scscf};lr;orig>\r\nMax-Forwards: 70\r\n\
             From: <{me}>;tag={tag}\r\nTo: <{to}>\r\nCall-ID: {tag}@phone\r\nCSeq: 1 {method}\r\n\
             P-Asserted-Identity: <{me}>\r\nContact: {contact}\r\n{extra}Content-Length: 0\r\n\r\n",
            scscf = self.scscf,
            me = self.ue.subscriber.impu(),
            tag = new_tag(),
            contact = self.ue.contact(),
        );
        let Message::Request(mut r) = Message::parse_datagram(text.as_bytes()).unwrap() else {
            unreachable!()
        };
        if let Some(sdp) = sdp {
            r.set_body(Some("application/sdp"), sdp.into_bytes());
        }
        r
    }

    /// Sends a request to the S-CSCF, or in a dialog to its next hop; its
    /// final response.
    async fn send(&self, request: Request) -> Response {
        let peer = match request.name_addrs("Route").unwrap().first() {
            Some(r) => hop(&r.uri),
            None => hop(&request.uri),
        };
        let mut handle = self.ue.endpoint.send_request(request, peer);
        loop {
            match timeout(WAIT, handle.next()).await.expect("an answer in time") {
                Some(ClientEvent::Response(r)) if r.status >= 200 => return r,
                Some(ClientEvent::Response(_)) => {}
                other => panic!("no final answer: {other:?}"),
            }
        }
    }

    async fn ack(&self, dialog: &mut Dialog) {
        let mut ack = dialog.request(Method::Ack);
        let peer = hop(dialog.next_hop());
        ack.headers.push_front("Via", self.ue.endpoint.via_to(&peer));
        self.ue.endpoint.send(&Message::Request(ack), &peer).await.unwrap();
    }

    /// The next request (or ACK) that reaches the phone, NOTIFYs of
    /// `skip` passed over.
    async fn next(&mut self, skip: Option<&str>) -> Heard {
        loop {
            let heard = timeout(WAIT, self.heard.recv()).await.expect("a request").unwrap();
            if let (Some(skip), Heard::Request(r, _)) = (skip, &heard)
                && r.headers.get("Event") == Some(skip)
            {
                continue;
            }
            return heard;
        }
    }

    /// Waits for a conference NOTIFY with `count` users connected; its
    /// Subscription-State.
    async fn conference_with(&mut self, count: usize) -> String {
        loop {
            let Heard::Request(n, _) = self.next(Some("refer")).await else {
                continue;
            };
            assert_eq!(n.method, Method::Notify, "{n:?}");
            assert_eq!(n.headers.get("Event"), Some("conference"));
            let body = String::from_utf8(n.body.clone()).unwrap();
            if body.contains(&format!("<user-count>{count}</user-count>")) && !body.contains("dialing-out") {
                return n.headers.get("Subscription-State").unwrap().to_owned();
            }
        }
    }
}

fn offer(rtp: &RtpSocket) -> String {
    let addr = rtp.local_addr().unwrap();
    let mut sd = SessionDescription::new("-", "1", addr.ip());
    sd.media.push(negotiate::offer(addr.port()));
    sd.to_string()
}

fn hop(uri: &Uri) -> Peer {
    let Uri::Sip(u) = uri else { panic!("{uri}") };
    Peer::udp(format!("{}:{}", u.host, u.port.unwrap()).parse().unwrap())
}

/// The audio for an SDP answer, from `rtp`.
fn media(rtp: &RtpSocket, answer: &[u8]) -> (corus_media::session::RtpSender, RtpReceiver) {
    let answer = SessionDescription::parse(std::str::from_utf8(answer).unwrap()).unwrap();
    let negotiated = negotiate::accept(&answer.media[0]).unwrap();
    let (remote, remote_rtcp) = negotiate::remote(&answer, 0).unwrap();
    rtp.split(negotiated, remote, remote_rtcp)
}

async fn listen(receiver: &mut RtpReceiver, long: Duration) -> Vec<i16> {
    let mut heard = Vec::new();
    let _ = timeout(long, async {
        loop {
            if let Received::Audio(p) = receiver.recv().await.unwrap() {
                heard.extend(receiver.decode(&p));
            }
        }
    })
    .await;
    heard
}

#[tokio::test]
async fn a_conference_created_joined_by_refer_and_ended() {
    let (a, b) = (Subscriber::numbered(1), Subscriber::numbered(2));
    let mrf = mrf(43200).await;
    let net = start_with(&[a.clone(), b.clone()], |c, scscf| {
        c.conference.mrf = Some(format!("sip:{mrf}"));
        c.conference.outbound = Some(format!("sip:{scscf}"));
    })
    .await;
    let mut alice = Phone::new(a, net.scscf).await;
    let mut bob = Phone::new(b.clone(), net.scscf).await;

    // Alice calls the factory: a new conference, whose URI is the
    // Contact.
    let factory = format!("sip:conference-factory@{}", net.as_addr);
    let invite = alice.request(Method::Invite, &factory, "", Some(offer(&alice.rtp)));
    let ok = alice.send(invite.clone()).await;
    assert_eq!(ok.status, 200, "{ok:?}");
    let Some(corus_sip::Contacts::List(contacts)) = ok.contacts().unwrap() else {
        panic!("no Contact")
    };
    assert!(contacts[0].params.has("isfocus"));
    let conference = contacts[0].uri.to_string();
    let id = conference
        .strip_prefix("sip:conf-")
        .and_then(|r| r.split('@').next())
        .unwrap()
        .to_owned();
    let mut call = Dialog::as_uac(&invite, &ok).unwrap();
    alice.ack(&mut call).await;
    let (alice_says, mut alice_hears) = media(&alice.rtp, &ok.body);
    assert_eq!(net.mmtel.focus.participants(&id).unwrap().len(), 1);

    // Alice subscribes to who is in.
    let subscribe = alice.request(
        Method::Subscribe,
        &conference,
        "Event: conference\r\nExpires: 600\r\n",
        None,
    );
    assert_eq!(alice.send(subscribe).await.status, 200);
    assert!(alice.conference_with(1).await.starts_with("active"));

    // Alice brings Bob in.
    let mut refer = call.request(Method::Refer);
    refer.headers.push("Refer-To", format!("<{}>", b.impu()));
    refer.headers.push("Contact", alice.ue.contact());
    assert_eq!(alice.send(refer).await.status, 202);
    let (bob_invite, bob_ok) = match bob.next(None).await {
        Heard::Request(r, Some(ok)) if r.method == Method::Invite => (r, ok),
        other => panic!("{other:?}"),
    };
    assert!(bob_invite.body.is_empty(), "no offer: Bob's 200 has it");
    let bob_ack = match bob.next(None).await {
        Heard::Ack(ack) => ack,
        other => panic!("{other:?}"),
    };
    let (bob_says, mut bob_hears) = media(&bob.rtp, &bob_ack.body);
    let mut bob_call = Dialog::as_uas(&bob_invite, &bob_ok).unwrap();
    // The REFER went well, and both are in.
    let (mut referred, mut both) = (false, false);
    while !(referred && both) {
        let Heard::Request(n, _) = alice.next(None).await else {
            continue;
        };
        let body = String::from_utf8_lossy(&n.body).into_owned();
        match n.headers.get("Event") {
            Some("refer") if body.starts_with("SIP/2.0 200") => {
                assert!(n.headers.get("Subscription-State").unwrap().starts_with("terminated"));
                referred = true;
            }
            Some("conference") => {
                both |= body.contains("<user-count>2</user-count>") && !body.contains("dialing-out");
            }
            _ => {}
        }
    }

    // They hear each other, not themselves.
    let speak = |mut sender: corus_media::session::RtpSender, f: f32| {
        tokio::spawn(async move {
            sender.play(&Tone::new(f, 0.2).frame(8000 * 2)).await.unwrap();
        })
    };
    let (sa, sb) = (speak(alice_says, 400.0), speak(bob_says, 1000.0));
    let (heard_a, heard_b) = tokio::join!(
        listen(&mut alice_hears, Duration::from_millis(1800)),
        listen(&mut bob_hears, Duration::from_millis(1800))
    );
    let _ = tokio::join!(sa, sb);
    let middle = |h: &[i16]| h[4000..h.len().min(12000)].to_vec();
    let (ma, mb) = (middle(&heard_a), middle(&heard_b));
    assert!(share(&ma, 1000.0) > 0.3, "Alice hears Bob: {}", share(&ma, 1000.0));
    assert!(share(&ma, 400.0) < 0.05, "Alice hears herself: {}", share(&ma, 400.0));
    assert!(share(&mb, 400.0) > 0.3, "Bob hears Alice: {}", share(&mb, 400.0));

    // Bob hangs up; then Alice, and the conference ends.
    let bye = bob_call.request(Method::Bye);
    assert_eq!(bob.send(bye).await.status, 200);
    alice.conference_with(1).await;
    assert_eq!(net.mmtel.focus.participants(&id).unwrap().len(), 1);
    let bye = call.request(Method::Bye);
    assert_eq!(alice.send(bye).await.status, 200);
    assert_eq!(alice.conference_with(0).await, "terminated;reason=noresource");
    assert!(net.mmtel.focus.conferences().is_empty());
}

#[tokio::test]
async fn refusals() {
    let a = Subscriber::numbered(1);
    let mrf = mrf(43400).await;
    let net = start_with(std::slice::from_ref(&a), |c, _| {
        c.conference.mrf = Some(format!("sip:{mrf}"));
    })
    .await;
    let alice = Phone::new(a, net.scscf).await;
    // No conference of that URI.
    let gone = format!("sip:conf-nothing@{}", net.as_addr);
    let invite = alice.request(Method::Invite, &gone, "", Some(offer(&alice.rtp)));
    assert_eq!(alice.send(invite).await.status, 404);
    // No offer for the MRF.
    let factory = format!("sip:conference-factory@{}", net.as_addr);
    let invite = alice.request(Method::Invite, &factory, "", None);
    assert_eq!(alice.send(invite).await.status, 488);
    // Another event package.
    let subscribe = alice.request(Method::Subscribe, &gone, "Event: presence\r\n", None);
    assert_eq!(alice.send(subscribe).await.status, 489);
    assert!(net.mmtel.focus.conferences().is_empty());
}
