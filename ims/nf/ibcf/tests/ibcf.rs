//! Requests across the IBCF, both ways. Everything here is on
//! 127.0.0.1, so each test makes it either the home network or a peer.

use std::net::SocketAddr;
use std::time::Duration;

use corus_ibcf::Config;
use corus_ibcf::config::Peer;
use corus_sip::transaction::Timers;
use corus_sip::{ClientEvent, Endpoint, Inbound, Message, Peer as SipPeer, Request, Response, Transport};
use tokio::sync::{mpsc, oneshot};

async fn endpoint() -> (Endpoint, mpsc::Receiver<Inbound>) {
    let mut config = corus_sip::Config::new("127.0.0.1:0".parse().unwrap());
    config.timers = Timers {
        t1: Duration::from_millis(50),
        ..Timers::default()
    };
    Endpoint::bind(config).await.unwrap()
}

/// A next hop that answers every request 200 with `headers`; the
/// requests come out.
async fn next_hop(headers: &'static [(&'static str, &'static str)]) -> (SocketAddr, mpsc::UnboundedReceiver<Request>) {
    let (e, mut inbound) = endpoint().await;
    let addr = e.local_addr(Transport::Udp).unwrap();
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        let _keep = e;
        while let Some(item) = inbound.recv().await {
            if let Inbound::Request(server) = item {
                let r = server.request();
                let _ = tx.send(r.clone());
                let mut response = corus_cscf::reply(r, 200, "OK");
                response
                    .headers
                    .set("To", format!("{};tag=far", r.headers.get("To").unwrap()));
                for (name, value) in headers {
                    response.headers.push(name, *value);
                }
                server.respond(response);
            }
        }
    });
    (addr, rx)
}

struct Net {
    ibcf: SocketAddr,
    caller: Endpoint,
    _stop: oneshot::Sender<()>,
}

async fn start(home: &str, icscf: SocketAddr, peers: Vec<Peer>) -> Net {
    let (e, inbound) = endpoint().await;
    let ibcf = e.local_addr(Transport::Udp).unwrap();
    let (stop, stopped) = oneshot::channel::<()>();
    let config = Config {
        name: format!("sip:{ibcf}"),
        home: vec![home.into()],
        icscf: format!("sip:{icscf}"),
        peers,
        ..Default::default()
    };
    tokio::spawn(corus_ibcf::serve(e, inbound, config, async move {
        let _ = stopped.await;
    }));
    let (caller, _) = endpoint().await;
    Net {
        ibcf,
        caller,
        _stop: stop,
    }
}

fn peer(uri: SocketAddr, addresses: &str, trusted: bool) -> Peer {
    Peer {
        name: "trunk".into(),
        uri: format!("sip:{uri}"),
        addresses: vec![addresses.into()],
        numbers: vec!["+44".into()],
        domains: vec!["example.net".into()],
        trusted,
        screen: vec!["User-Agent".into()],
    }
}

impl Net {
    /// Sends `method` to `uri` with `route` and `extra` headers through
    /// the IBCF; returns the final response.
    async fn send(&self, method: &str, uri: &str, route: Option<String>, extra: &str) -> Response {
        let route = route.map(|r| format!("Route: {r}\r\n")).unwrap_or_default();
        let text = format!(
            "{method} {uri} SIP/2.0\r\n{route}Max-Forwards: 70\r\n\
             From: <sip:+15551230001@ims.example;user=phone>;tag=i1\r\nTo: <{uri}>\r\n\
             Call-ID: ibcf-{}\r\nCSeq: 1 {method}\r\n\
             Contact: <sip:caller@127.0.0.1>\r\n{extra}Content-Length: 0\r\n\r\n",
            corus_cscf::new_tag()
        );
        let Message::Request(request) = Message::parse_datagram(text.as_bytes()).unwrap() else {
            unreachable!()
        };
        let mut h = self.caller.send_request(request, SipPeer::udp(self.ibcf));
        loop {
            match tokio::time::timeout(Duration::from_secs(10), h.next()).await.unwrap() {
                Some(ClientEvent::Response(r)) if r.status >= 200 => return r,
                Some(_) => continue,
                None => panic!("no final response"),
            }
        }
    }
}

const INSIDE: &str = "P-Asserted-Identity: <sip:+15551230001@ims.example;user=phone>\r\n\
     P-Charging-Vector: icid-value=abc\r\n\
     P-Charging-Function-Addresses: ccf=chf.example\r\n\
     P-Access-Network-Info: 3GPP-NR-FDD; nrcgi=001010000000001\r\n\
     Feature-Caps: *;+g.3gpp.home-visited\r\n\
     User-Agent: corus-test\r\n";

/// Out to an untrusted peer: by number, the Request-URI as it came;
/// what may not leave the trust domain stays, screened headers go; what
/// the peer asserts in its response is not believed.
#[tokio::test]
async fn out_to_a_peer() {
    let (icscf, _) = next_hop(&[]).await;
    let (trunk, mut at_trunk) = next_hop(&[("P-Asserted-Identity", "<sip:+442079460000@example.net>")]).await;
    let net = start("127.0.0.1", icscf, vec![peer(trunk, "192.0.2.0/24", false)]).await;

    let answer = net.send("INVITE", "tel:+442079460000", None, INSIDE).await;
    assert_eq!(answer.status, 200);
    assert!(
        !answer.headers.contains("P-Asserted-Identity"),
        "not believed from outside"
    );
    let out = at_trunk.recv().await.unwrap();
    assert_eq!(out.uri.to_string(), "tel:+442079460000");
    assert_eq!(out.headers.get("Route"), Some(format!("<sip:{trunk};lr>").as_str()));
    assert!(out.headers.get("Record-Route").unwrap().contains(&net.ibcf.to_string()));
    assert!(
        out.headers.contains("P-Asserted-Identity"),
        "who calls, without Privacy: id"
    );
    for gone in [
        "P-Charging-Vector",
        "P-Charging-Function-Addresses",
        "P-Access-Network-Info",
        "User-Agent",
    ] {
        assert!(!out.headers.contains(gone), "{gone} left");
    }

    assert_eq!(
        net.send("MESSAGE", "sip:bob@eu.example.net", None, "").await.status,
        200
    );
    assert_eq!(at_trunk.recv().await.unwrap().uri.to_string(), "sip:bob@eu.example.net");
    assert_eq!(net.send("MESSAGE", "tel:+33140000000", None, "").await.status, 404);
    assert_eq!(net.send("REGISTER", "sip:example.net", None, "").await.status, 403);
}

/// In from an untrusted peer: to the I-CSCF, without what only the
/// trust domain may assert; not with originating services, nor along
/// Routes into the network.
#[tokio::test]
async fn in_from_an_untrusted_peer() {
    let (icscf, mut at_icscf) = next_hop(&[("P-Charging-Vector", "icid-value=xyz")]).await;
    let net = start("192.0.2.0/24", icscf, vec![peer(icscf, "127.0.0.1", false)]).await;

    let answer = net.send("INVITE", "tel:+15551230002", None, INSIDE).await;
    assert_eq!(answer.status, 200);
    assert!(
        !answer.headers.contains("P-Charging-Vector"),
        "does not leave the trust domain"
    );
    let got = at_icscf.recv().await.unwrap();
    assert_eq!(got.uri.to_string(), "tel:+15551230002");
    assert_eq!(got.headers.get("Route"), Some(format!("<sip:{icscf};lr>").as_str()));
    assert!(got.headers.get("Record-Route").unwrap().contains(&net.ibcf.to_string()));
    for gone in [
        "P-Asserted-Identity",
        "P-Charging-Vector",
        "P-Charging-Function-Addresses",
        "Feature-Caps",
        "User-Agent",
    ] {
        assert!(!got.headers.contains(gone), "{gone} came in");
    }

    let orig = Some(format!("<sip:{};lr;orig>", net.ibcf));
    assert_eq!(net.send("INVITE", "tel:+15551230002", orig, "").await.status, 403);
    let onward = Some(format!("<sip:{};lr>, <sip:scscf.ims.example;lr>", net.ibcf));
    assert_eq!(net.send("INVITE", "tel:+15551230002", onward, "").await.status, 403);
    assert!(at_icscf.try_recv().is_err());
}

/// A trusted peer's assertions are believed, and its originating
/// requests reach the I-CSCF with `orig`.
#[tokio::test]
async fn in_from_a_trusted_peer() {
    let (icscf, mut at_icscf) = next_hop(&[]).await;
    let net = start("192.0.2.0/24", icscf, vec![peer(icscf, "127.0.0.1", true)]).await;
    let orig = Some(format!("<sip:{};lr;orig>", net.ibcf));
    assert_eq!(net.send("MESSAGE", "tel:+15551230002", orig, INSIDE).await.status, 200);
    let got = at_icscf.recv().await.unwrap();
    assert_eq!(
        got.headers.get("Route"),
        Some(format!("<sip:{icscf};lr;orig>").as_str())
    );
    assert!(got.headers.contains("P-Asserted-Identity"));
    assert!(got.headers.contains("P-Charging-Vector"));
    assert!(!got.headers.contains("User-Agent"), "screened all the same");
}

/// From neither the home network nor a peer: refused.
#[tokio::test]
async fn strangers_are_refused() {
    let (icscf, mut at_icscf) = next_hop(&[]).await;
    let net = start("192.0.2.0/24", icscf, vec![peer(icscf, "198.51.100.0/24", false)]).await;
    assert_eq!(net.send("MESSAGE", "tel:+15551230002", None, "").await.status, 403);
    assert!(at_icscf.try_recv().is_err());
}
