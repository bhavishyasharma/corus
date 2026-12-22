//! A UE registering through the I-CSCF to an S-CSCF it chooses through
//! the HSS, and requests to users routed to their S-CSCF.

use std::net::SocketAddr;
use std::time::Duration;

use corus_icscf::Config;
use corus_icscf::config::HssConfig;
use corus_ims_test::{Core, DOMAIN, Subscriber, Ue};
use corus_sbi::client::SbiClient;
use corus_sip::transaction::Timers;
use corus_sip::{ClientEvent, Endpoint, Inbound, Message, Peer, Request, Transport};
use serde_json::Value;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};

struct Net {
    core: Core,
    icscf: SocketAddr,
    scscf_name: String,
    _stops: Vec<oneshot::Sender<()>>,
}

async fn endpoint(t1: Duration) -> (Endpoint, mpsc::Receiver<Inbound>) {
    let mut config = corus_sip::Config::new("127.0.0.1:0".parse().unwrap());
    config.timers = Timers {
        t1,
        ..Timers::default()
    };
    Endpoint::bind(config).await.unwrap()
}

/// The HSS offers `dead` S-CSCFs (nobody listens) before the live one.
async fn start(subscribers: &[Subscriber], dead: usize) -> Net {
    start_with(subscribers, dead, None).await
}

/// [`start`], with a BGCF for the numbers the HSS does not know.
async fn start_with(subscribers: &[Subscriber], dead: usize, bgcf: Option<String>) -> Net {
    let mut stops = Vec::new();
    let mut stop = || {
        let (tx, rx) = oneshot::channel::<()>();
        stops.push(tx);
        async move {
            let _ = rx.await;
        }
    };

    let (s_endpoint, s_inbound) = endpoint(Duration::from_millis(10)).await;
    let scscf_name = format!("sip:{}", s_endpoint.local_addr(Transport::Udp).unwrap());
    let mut names: Vec<String> = (0..dead)
        .map(|_| {
            let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            format!("sip:{}", socket.local_addr().unwrap())
        })
        .collect();
    names.push(scscf_name.clone());
    let name_refs: Vec<&str> = names.iter().map(String::as_str).collect();
    let core = Core::start(subscribers, &name_refs).await;

    let scscf_config = corus_scscf::Config {
        name: scscf_name.clone(),
        hss: corus_scscf::config::HssConfig {
            api_root: Some(core.hss.clone()),
        },
        domains: vec![DOMAIN.into()],
        ..Default::default()
    };
    let sbi = TcpListener::bind("127.0.0.1:0").await.unwrap();
    tokio::spawn(corus_scscf::serve(s_endpoint, s_inbound, sbi, scscf_config, stop()));

    // The I-CSCF's Timer F (640 ms) ends before the UE's (3.2 s).
    let (i_endpoint, i_inbound) = endpoint(Duration::from_millis(10)).await;
    let icscf = i_endpoint.local_addr(Transport::Udp).unwrap();
    let config = Config {
        name: format!("sip:{icscf}"),
        hss: HssConfig {
            api_root: Some(core.hss.clone()),
        },
        domains: vec![DOMAIN.into()],
        bgcf,
        ..Default::default()
    };
    tokio::spawn(corus_icscf::serve(i_endpoint, i_inbound, config, stop()));
    Net {
        core,
        icscf,
        scscf_name,
        _stops: stops,
    }
}

impl Net {
    async fn hss_get(&self, path: &str) -> Option<Value> {
        let url = format!("{}/nhss-ims-sdm/v1/{path}", self.core.hss);
        SbiClient::new().unwrap().get::<Value>(&url).await.ok()?.body
    }

    async fn serving(&self, impu: &str) -> Option<String> {
        let v = self
            .hss_get(&format!("{impu}/ims-data/location-data/server-name"))
            .await?;
        v["scscfName"].as_str().map(str::to_owned)
    }

    /// Sends a MESSAGE to `uri` through the I-CSCF; returns the status.
    async fn message(&self, uri: &str) -> u16 {
        let (caller, _rx) = endpoint(Duration::from_millis(50)).await;
        let text = format!(
            "MESSAGE {uri} SIP/2.0\r\nMax-Forwards: 70\r\n\
             From: <sip:someone@elsewhere.example>;tag=m1\r\nTo: <{uri}>\r\n\
             Call-ID: msg-{}\r\nCSeq: 1 MESSAGE\r\nContent-Length: 0\r\n\r\n",
            corus_cscf::new_tag()
        );
        let Message::Request(request) = Message::parse_datagram(text.as_bytes()).unwrap() else {
            unreachable!()
        };
        final_status(&caller, request, Peer::udp(self.icscf)).await
    }
}

async fn final_status(e: &Endpoint, request: Request, peer: Peer) -> u16 {
    let mut h = e.send_request(request, peer);
    loop {
        match tokio::time::timeout(Duration::from_secs(10), h.next()).await.unwrap() {
            Some(ClientEvent::Response(r)) if r.status >= 200 => return r.status,
            Some(ClientEvent::Response(_)) => continue,
            other => panic!("no final response: {other:?}"),
        }
    }
}

#[tokio::test]
async fn registration_through_the_icscf() {
    let s = Subscriber::numbered(11);
    let net = start(std::slice::from_ref(&s), 0).await;
    let mut ue = Ue::new(s.clone(), net.icscf).await;

    let ok = ue.register(600_000).await;
    assert_eq!(ok.status, 200, "the challenge and the 200 came back through the I-CSCF");
    assert_eq!(ok.vias().unwrap().len(), 1);
    assert_eq!(net.serving(&s.impu()).await.as_deref(), Some(net.scscf_name.as_str()));

    // Subsequent registration: the HSS names the assigned S-CSCF.
    assert_eq!(ue.register(600_000).await.status, 200);
    assert_eq!(ue.register(0).await.status, 200);
    assert_eq!(net.serving(&s.impu()).await, None);
}

#[tokio::test]
async fn another_scscf_when_the_first_is_dead() {
    let s = Subscriber::numbered(12);
    let net = start(std::slice::from_ref(&s), 2).await;
    let mut ue = Ue::new(s.clone(), net.icscf).await;
    assert_eq!(ue.register(600_000).await.status, 200);
    assert_eq!(net.serving(&s.impu()).await.as_deref(), Some(net.scscf_name.as_str()));
}

#[tokio::test]
async fn unknown_users() {
    let net = start(&[Subscriber::numbered(13)], 0).await;
    let mut stranger = Ue::new(Subscriber::numbered(98), net.icscf).await;
    assert_eq!(stranger.register(600_000).await.status, 403);
    assert_eq!(net.message(&format!("sip:nobody@{DOMAIN}")).await, 404);
    assert_eq!(net.message("sip:someone@elsewhere.example").await, 404);
}

#[tokio::test]
async fn requests_to_users_reach_their_scscf() {
    let s = Subscriber::numbered(14);
    let net = start(std::slice::from_ref(&s), 0).await;
    // An S-CSCF chosen for the unregistered user, which has no services
    // for it yet: 480 from the S-CSCF.
    assert_eq!(net.message(&s.tel()).await, 480);

    let mut ue = Ue::new(s.clone(), net.icscf).await;
    assert_eq!(ue.register(600_000).await.status, 200);
    // The S-CSCF serving the user delivers to its contact; the UE answers.
    let mut inbound = std::mem::replace(&mut ue.inbound, mpsc::channel(1).1);
    tokio::spawn(async move {
        while let Some(Inbound::Request(server)) = inbound.recv().await {
            server.respond(corus_cscf::reply(server.request(), 200, "OK"));
        }
    });
    assert_eq!(net.message(&s.tel()).await, 200);
    assert_eq!(net.message(&s.impu()).await, 200);
}

/// A tel URI the HSS does not know goes to the BGCF, the Request-URI as
/// it came (TS 24.229 §5.3.2.1); a SIP URI does not, nor a number
/// without a BGCF.
#[tokio::test]
async fn unknown_numbers_go_to_the_bgcf() {
    let (bgcf, mut at_bgcf) = endpoint(Duration::from_millis(10)).await;
    let bgcf_addr = bgcf.local_addr(Transport::Udp).unwrap();
    let (seen, mut seen_rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        let _keep = bgcf;
        while let Some(Inbound::Request(server)) = at_bgcf.recv().await {
            let r = server.request();
            let _ = seen.send((r.uri.to_string(), r.headers.get("Route").map(str::to_owned)));
            server.respond(corus_cscf::reply(r, 200, "OK"));
        }
    });
    let net = start_with(&[Subscriber::numbered(15)], 0, Some(format!("sip:{bgcf_addr}"))).await;
    assert_eq!(net.message("tel:+442079460000").await, 200);
    let (uri, route) = seen_rx.recv().await.unwrap();
    assert_eq!(uri, "tel:+442079460000");
    assert_eq!(route.as_deref(), Some(format!("<sip:{bgcf_addr};lr>").as_str()));
    assert_eq!(net.message(&format!("sip:nobody@{DOMAIN}")).await, 404);
    assert!(seen_rx.try_recv().is_err());

    let without = start(&[Subscriber::numbered(16)], 0).await;
    assert_eq!(without.message("tel:+442079460000").await, 404);
}
