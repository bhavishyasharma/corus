//! Requests across the IBCF, both ways. Everything here is on
//! 127.0.0.1, so each test makes it either the home network or a peer.

use std::net::SocketAddr;
use std::time::Duration;

use corus_ibcf::Config;
use corus_ibcf::config::{Peer, Thig};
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

/// A next hop that answers every request 200, with the request's
/// Record-Route (as a UAS does, RFC 3261 §12.1.1) and `headers`; the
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
                for rr in r.headers.get_all("Record-Route") {
                    response.headers.push("Record-Route", rr);
                }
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
    start_with(home, icscf, peers, None).await
}

/// Topology hiding for `home1.net`, whose hosts resolve here.
fn thig() -> Thig {
    Thig {
        network: "home1.net".into(),
        domains: vec!["home1.net".into()],
        key: "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff".into(),
    }
}

async fn start_with(home: &str, icscf: SocketAddr, peers: Vec<Peer>, thig: Option<Thig>) -> Net {
    let (e, inbound) = endpoint().await;
    let ibcf = e.local_addr(Transport::Udp).unwrap();
    let (stop, stopped) = oneshot::channel::<()>();
    let mut config = Config {
        name: format!("sip:{ibcf}"),
        home: vec![home.into()],
        icscf: format!("sip:{icscf}"),
        peers,
        thig,
        ..Default::default()
    };
    for host in ["scscf1.home1.net", "pcscf1.home1.net"] {
        config.sip.hosts.insert(host.into(), vec!["127.0.0.1".parse().unwrap()]);
    }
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
        self.send_to(method, uri, route, extra, "").await
    }

    /// [`Self::send`], with `to_params` on To (`;tag=…` for a request
    /// within a dialog).
    async fn send_to(&self, method: &str, uri: &str, route: Option<String>, extra: &str, to_params: &str) -> Response {
        let route = route.map(|r| format!("Route: {r}\r\n")).unwrap_or_default();
        let text = format!(
            "{method} {uri} SIP/2.0\r\n{route}Max-Forwards: 70\r\n\
             From: <sip:+15551230001@ims.example;user=phone>;tag=i1\r\nTo: <{uri}>{to_params}\r\n\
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

/// A peer inside the home network's prefixes (another tenant of its
/// cluster) is told apart by its longer prefix: its request goes in, to
/// the I-CSCF.
#[tokio::test]
async fn a_peer_inside_the_home_prefixes() {
    let (icscf, mut at_icscf) = next_hop(&[]).await;
    let net = start("127.0.0.0/8", icscf, vec![peer(icscf, "127.0.0.1/32", false)]).await;

    let answer = net.send("INVITE", "tel:+15551230002", None, INSIDE).await;
    assert_eq!(answer.status, 200);
    let got = at_icscf.recv().await.unwrap();
    assert_eq!(got.headers.get("Route"), Some(format!("<sip:{icscf};lr>").as_str()));
    assert!(!got.headers.contains("P-Asserted-Identity"), "from an untrusted peer");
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

/// Out to a peer with topology hiding (TS 24.229 §5.10.4): the home
/// network's Via and Record-Route entries leave as tokens, after the
/// IBCF's own, and the response comes back with them opened.
#[tokio::test]
async fn topology_hidden_on_the_way_out() {
    let (icscf, _) = next_hop(&[]).await;
    let (trunk, mut at_trunk) = next_hop(&[]).await;
    let net = start_with(
        "127.0.0.1",
        icscf,
        vec![peer(trunk, "192.0.2.0/24", false)],
        Some(thig()),
    )
    .await;

    let inside = "Via: SIP/2.0/UDP pcscf1.home1.net;branch=z9hG4bKpcscf\r\n\
                  Record-Route: <sip:scscf1.home1.net;lr>, <sip:pcscf1.home1.net;lr>\r\n";
    let answer = net.send("INVITE", "tel:+442079460000", None, inside).await;
    // Reached the caller: its Via came back.
    assert_eq!(answer.status, 200);
    let ibcf_rr = format!("<sip:{};lr>", net.ibcf);
    assert_eq!(
        answer.headers.list("Record-Route").collect::<Vec<_>>(),
        [
            ibcf_rr.as_str(),
            "<sip:scscf1.home1.net;lr>",
            "<sip:pcscf1.home1.net;lr>"
        ]
    );

    let out = at_trunk.recv().await.unwrap();
    let vias: Vec<&str> = out.headers.list("Via").collect();
    assert_eq!(vias.len(), 2, "{vias:?}");
    assert!(vias[0].contains(&net.ibcf.to_string()));
    assert!(vias[1].contains("thig-") && vias[1].ends_with(";tokenized-by=home1.net"));
    let rr: Vec<&str> = out.headers.list("Record-Route").collect();
    assert_eq!(rr.len(), 2, "{rr:?}");
    assert_eq!(rr[0], ibcf_rr);
    assert!(rr[1].starts_with("<sip:thig-"));
    for h in out.headers.iter() {
        assert!(
            !h.value.contains("pcscf1") && !h.value.contains("scscf1."),
            "{}: {}",
            h.name,
            h.value
        );
    }
}

/// In from a peer with topology hiding: a token in the Route (a route set
/// made from a hidden Record-Route) opens into the home network's
/// entries; the home network's Record-Route leaves in the response as a
/// token.
#[tokio::test]
async fn tokens_open_on_the_way_in() {
    let (icscf, mut at_icscf) = next_hop(&[("Record-Route", "<sip:pcscf1.home1.net;lr>")]).await;
    let net = start_with(
        "192.0.2.0/24",
        icscf,
        vec![peer(icscf, "127.0.0.1", false)],
        Some(thig()),
    )
    .await;

    let answer = net.send("INVITE", "tel:+15551230002", None, "").await;
    assert_eq!(answer.status, 200);
    let rr: Vec<&str> = answer.headers.list("Record-Route").collect();
    assert!(rr.iter().any(|r| r.contains("thig-")), "{rr:?}");
    assert!(!answer.headers.get("Record-Route").unwrap().contains("pcscf1"));
    at_icscf.recv().await.unwrap();

    // The S-CSCF's Record-Route, as the IBCF hid it, in the peer's route set.
    let hider = corus_ibcf::thig::Thig::new(&thig()).unwrap();
    let mut headers = corus_sip::Headers::default();
    headers.push("Record-Route", format!("<sip:scscf1.home1.net:{};lr>", icscf.port()));
    let me = corus_sip::NameAddr::parse(&format!("<sip:{};lr>", net.ibcf)).unwrap();
    hider.hide(&mut headers, false, &|_| false, &|_| false, &me);
    let token = headers
        .get("Record-Route")
        .unwrap()
        .split(";tokenized-by")
        .next()
        .unwrap()
        .to_string();
    assert!(token.contains("thig-"));

    let route = Some(format!("{me}, {token}"));
    let answer = net.send_to("BYE", "sip:caller@127.0.0.1", route, "", ";tag=far").await;
    assert_eq!(answer.status, 200);
    let got = at_icscf.recv().await.unwrap();
    assert_eq!(
        got.headers.get("Route"),
        Some(format!("<sip:scscf1.home1.net:{};lr>", icscf.port()).as_str())
    );
}

/// Another network calls in through the IBCF and hangs up (as the Kubernetes
/// test's peer does): nothing it gets shows the home network's hosts, and its
/// ACK and BYE reach the home side along the route it was given hidden,
/// in the caller's order (the Record-Route reversed). The other network
/// is inside the home network's prefixes, as in a cluster: its own Via is
/// no home entry to hide, or the responses would not reach it.
#[tokio::test]
async fn a_peer_network_calls_in() {
    let (e, mut inbound) = endpoint().await;
    let home = e.local_addr(Transport::Udp).unwrap();
    let (tx, mut at_home) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        let _keep = e;
        while let Some(item) = inbound.recv().await {
            match item {
                Inbound::Request(server) => {
                    let r = server.request();
                    let _ = tx.send((r.method.clone(), r.headers.list("Route").collect::<Vec<_>>().join(", ")));
                    let mut response = corus_cscf::reply(r, 200, "OK");
                    let to = r.headers.get("To").unwrap();
                    if !to.contains("tag=") {
                        response.headers.set("To", format!("{to};tag=far"));
                    }
                    for rr in r.headers.get_all("Record-Route") {
                        response.headers.push("Record-Route", rr);
                    }
                    // Two home proxies', nearer the callee than the IBCF's.
                    for proxy in ["scscf1", "pcscf1"] {
                        response
                            .headers
                            .push_front("Record-Route", format!("<sip:{proxy}.home1.net:{};lr>", home.port()));
                    }
                    response.headers.push("Contact", format!("<sip:callee@{home}>"));
                    server.respond(response);
                }
                Inbound::Ack(ack, _) => {
                    let _ = tx.send((
                        corus_sip::Method::Ack,
                        ack.headers.list("Route").collect::<Vec<_>>().join(", "),
                    ));
                }
                _ => {}
            }
        }
    });
    let net = start_with(
        "127.0.0.0/8",
        home,
        vec![peer(home, "127.0.0.1/32", false)],
        Some(thig()),
    )
    .await;
    let mut other = corus_ims_test::peer::Network::at(
        "127.0.0.1:0".parse().unwrap(),
        net.ibcf,
        vec!["scscf1".into(), "pcscf1".into(), "home1".into()],
        "example.net".into(),
    )
    .await;
    let said = std::sync::Mutex::new(Vec::new());
    let say = |line: &str| said.lock().unwrap().push(line.to_string());
    other
        .call(
            "+442079460000",
            "tel:+15551230002",
            Duration::from_millis(100),
            Duration::from_secs(10),
            &say,
        )
        .await
        .unwrap();
    let said = said.into_inner().unwrap();
    assert!(said.contains(&"call answered, 1 tokens".to_string()), "{said:?}");
    assert!(said.contains(&"call ended".to_string()), "{said:?}");
    let (invite, _) = at_home.recv().await.unwrap();
    assert_eq!(invite.to_string(), "INVITE");
    for method in ["ACK", "BYE"] {
        let (got, route) = at_home.recv().await.unwrap();
        assert_eq!(got.to_string(), method);
        assert!(route.starts_with("<sip:scscf1.home1.net:"), "{method} Route: {route}");
        assert!(route.contains("pcscf1.home1.net"), "{method} Route: {route}");
    }
}
