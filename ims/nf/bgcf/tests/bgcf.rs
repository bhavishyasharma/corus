//! Requests through the BGCF to the next hop its routes name.

use std::net::SocketAddr;
use std::time::Duration;

use corus_bgcf::Config;
use corus_bgcf::config::{NextHop, Route};
use corus_sip::transaction::Timers;
use corus_sip::{ClientEvent, Endpoint, Inbound, Message, Peer, Request, Transport};
use tokio::sync::{mpsc, oneshot};

async fn endpoint() -> (Endpoint, mpsc::Receiver<Inbound>) {
    let mut config = corus_sip::Config::new("127.0.0.1:0".parse().unwrap());
    config.timers = Timers {
        t1: Duration::from_millis(50),
        ..Timers::default()
    };
    Endpoint::bind(config).await.unwrap()
}

/// What the next hop received: its Request-URI, top Route and whether
/// it had P-Served-User.
#[derive(Debug)]
struct Received {
    uri: String,
    route: Option<String>,
    served_user: bool,
}

/// A next hop that answers every request with `status`, reporting what
/// it received.
async fn next_hop(status: u16) -> (SocketAddr, mpsc::UnboundedReceiver<Received>) {
    let (e, mut inbound) = endpoint().await;
    let addr = e.local_addr(Transport::Udp).unwrap();
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        let _keep = e;
        while let Some(item) = inbound.recv().await {
            if let Inbound::Request(server) = item {
                let r = server.request();
                let _ = tx.send(Received {
                    uri: r.uri.to_string(),
                    route: r.headers.get("Route").map(str::to_owned),
                    served_user: r.headers.contains("P-Served-User"),
                });
                let response = corus_cscf::reply(r, status, "Answer");
                server.respond(response);
            }
        }
    });
    (addr, rx)
}

struct Net {
    bgcf: SocketAddr,
    _stop: oneshot::Sender<()>,
}

async fn start(routes: Vec<Route>) -> Net {
    let (e, inbound) = endpoint().await;
    let bgcf = e.local_addr(Transport::Udp).unwrap();
    let (stop, stopped) = oneshot::channel::<()>();
    let config = Config {
        name: format!("sip:{bgcf}"),
        routes,
        ..Default::default()
    };
    tokio::spawn(corus_bgcf::serve(e, inbound, config, async move {
        let _ = stopped.await;
    }));
    Net { bgcf, _stop: stop }
}

fn route(numbers: &[&str], domains: &[&str], to: SocketAddr, kind: NextHop) -> Route {
    Route {
        numbers: numbers.iter().map(|s| s.to_string()).collect(),
        domains: domains.iter().map(|s| s.to_string()).collect(),
        next_hop: format!("sip:{to}"),
        kind,
    }
}

impl Net {
    /// Sends `method` to `uri` through the BGCF; returns the final status.
    async fn send(&self, method: &str, uri: &str) -> u16 {
        let (caller, _rx) = endpoint().await;
        let text = format!(
            "{method} {uri} SIP/2.0\r\nMax-Forwards: 70\r\n\
             From: <sip:+15551230001@ims.example;user=phone>;tag=b1\r\nTo: <{uri}>\r\n\
             Call-ID: bgcf-{}\r\nCSeq: 1 {method}\r\n\
             P-Served-User: <sip:+15551230001@ims.example;user=phone>;sescase=orig\r\n\
             Contact: <sip:caller@127.0.0.1>\r\nContent-Length: 0\r\n\r\n",
            corus_cscf::new_tag()
        );
        let Message::Request(request) = Message::parse_datagram(text.as_bytes()).unwrap() else {
            unreachable!()
        };
        final_status(&caller, request, Peer::udp(self.bgcf)).await
    }
}

async fn final_status(e: &Endpoint, request: Request, peer: Peer) -> u16 {
    let mut h = e.send_request(request, peer);
    loop {
        match tokio::time::timeout(Duration::from_secs(10), h.next()).await.unwrap() {
            Some(ClientEvent::Response(r)) if r.status >= 200 => return r.status,
            Some(_) => continue,
            None => panic!("no final response"),
        }
    }
}

/// A number goes to the route with the longest prefix, the Request-URI
/// as it came and the next hop as the Route; P-Served-User only to a
/// BGCF.
#[tokio::test]
async fn numbers_go_to_their_next_hop() {
    let (ibcf, mut at_ibcf) = next_hop(200).await;
    let (bgcf2, mut at_bgcf2) = next_hop(486).await;
    let net = start(vec![
        route(&["+"], &[], ibcf, NextHop::Ibcf),
        route(&["+33"], &[], bgcf2, NextHop::Bgcf),
    ])
    .await;

    assert_eq!(net.send("MESSAGE", "tel:+442079460000").await, 200);
    let got = at_ibcf.recv().await.unwrap();
    assert_eq!(got.uri, "tel:+442079460000");
    assert_eq!(got.route.as_deref(), Some(format!("<sip:{ibcf};lr>").as_str()));
    assert!(!got.served_user, "P-Served-User only to a BGCF");

    // The callee's busy: the BGCF relays the INVITE's final response.
    assert_eq!(net.send("INVITE", "sip:+33140000000@ims.example;user=phone").await, 486);
    let got = at_bgcf2.recv().await.unwrap();
    assert_eq!(got.uri, "sip:+33140000000@ims.example;user=phone");
    assert!(got.served_user, "kept for another BGCF");
}

/// What no route takes is answered 404: a local number, unless a route
/// for local numbers takes it; a domain no route names. No REGISTER.
#[tokio::test]
async fn what_no_route_takes() {
    let (peer, mut at_peer) = next_hop(200).await;
    let net = start(vec![
        route(&["+"], &[], peer, NextHop::Ibcf),
        route(&["116"], &["example.com"], peer, NextHop::Ibcf),
    ])
    .await;
    assert_eq!(net.send("MESSAGE", "tel:0123456;phone-context=+44").await, 404);
    assert_eq!(net.send("MESSAGE", "sip:bob@elsewhere.example").await, 404);
    assert_eq!(net.send("REGISTER", "sip:ims.example").await, 403);
    assert!(at_peer.try_recv().is_err());

    assert_eq!(net.send("MESSAGE", "tel:116123;phone-context=+44").await, 200);
    assert_eq!(at_peer.recv().await.unwrap().uri, "tel:116123;phone-context=+44");
    assert_eq!(net.send("MESSAGE", "sip:bob@eu.example.com").await, 200);
    assert_eq!(at_peer.recv().await.unwrap().uri, "sip:bob@eu.example.com");
}
