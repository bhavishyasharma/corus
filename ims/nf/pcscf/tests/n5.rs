//! The P-CSCF as AF on N5: a call between two of its UEs gets QoS for
//! each UE's media from the PCF the BSF names (a fake of both here), and
//! is released when the PCF terminates one side's context.

mod common;

use std::sync::{Arc, Mutex};

use axum::extract::{Path, RawQuery, State};
use axum::routing::{get, post};
use common::*;
use corus_ims_test::{Subscriber, Ue};
use corus_sip::{Dialog, Inbound, Message, Method, Peer, Transport};
use http::StatusCode;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio::time::timeout;

/// What the fake BSF and PCF were asked: method, path (and query), body.
type Asked = mpsc::UnboundedReceiver<(String, String, Value)>;

#[derive(Clone)]
struct Fake {
    root: String,
    asked: mpsc::UnboundedSender<(String, String, Value)>,
    next: Arc<Mutex<u32>>,
}

/// A BSF binding every address to a PCF at the same root, and that PCF.
async fn fake_bsf_and_pcf() -> (String, Asked) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let root = format!("http://{addr}");
    let (tx, rx) = mpsc::unbounded_channel();
    let fake = Fake {
        root: root.clone(),
        asked: tx,
        next: Arc::default(),
    };
    let app = axum::Router::new()
        .route(
            "/nbsf-management/v1/pcfBindings",
            get(|State(f): State<Fake>, RawQuery(q): RawQuery| async move {
                let _ = f
                    .asked
                    .send(("GET".into(), format!("bsf?{}", q.unwrap_or_default()), Value::Null));
                let port = f.root.rsplit(':').next().unwrap().parse::<u16>().unwrap();
                axum::Json(json!({ "pcfIpEndPoints": [{ "ipv4Address": "127.0.0.1", "port": port }], "dnn": "ims" }))
            }),
        )
        .route(
            "/npcf-policyauthorization/v1/app-sessions",
            post(
                |State(f): State<Fake>, axum::Json(body): axum::Json<Value>| async move {
                    let n = {
                        let mut next = f.next.lock().unwrap();
                        *next += 1;
                        *next
                    };
                    let _ = f.asked.send(("POST".into(), "app-sessions".into(), body.clone()));
                    let location = format!("{}/npcf-policyauthorization/v1/app-sessions/{n}", f.root);
                    (
                        StatusCode::CREATED,
                        [(http::header::LOCATION, location)],
                        axum::Json(body),
                    )
                },
            ),
        )
        .route(
            "/npcf-policyauthorization/v1/app-sessions/pcscf-restoration",
            post(
                |State(f): State<Fake>, axum::Json(body): axum::Json<Value>| async move {
                    let _ = f.asked.send(("POST".into(), "pcscf-restoration".into(), body));
                    StatusCode::NO_CONTENT
                },
            ),
        )
        .route(
            "/npcf-policyauthorization/v1/app-sessions/{id}",
            axum::routing::patch(
                |State(f): State<Fake>, Path(id): Path<String>, axum::Json(body): axum::Json<Value>| async move {
                    let _ = f.asked.send(("PATCH".into(), id, body.clone()));
                    axum::Json(body)
                },
            ),
        )
        .route(
            "/npcf-policyauthorization/v1/app-sessions/{id}/delete",
            post(|State(f): State<Fake>, Path(id): Path<String>| async move {
                let _ = f.asked.send(("DELETE".into(), id, Value::Null));
                StatusCode::NO_CONTENT
            }),
        )
        .with_state(fake);
    tokio::spawn(async move { axum::serve(listener, app).await });
    (root, rx)
}

async fn asked(rx: &mut Asked) -> (String, String, Value) {
    timeout(WAIT, rx.recv())
        .await
        .expect("a request to the BSF or PCF")
        .unwrap()
}

#[tokio::test]
async fn a_call_with_qos_and_its_release_by_the_pcf() {
    let (fake, mut rx) = fake_bsf_and_pcf().await;
    let a = Subscriber::numbered(51);
    let b = Subscriber::numbered(52);
    let net = start_with(&[a.clone(), b.clone()], |c| {
        c.n5 = Some(corus_pcscf::config::N5Config {
            bind: "127.0.0.1:0".parse().unwrap(),
            bsf: Some(fake.clone()),
            ..Default::default()
        });
    })
    .await;
    let mut alice = Ue::new(a, net.pcscf).await;
    let mut bob = Ue::new(b, net.pcscf).await;
    assert_eq!(alice.register(600_000).await.status, 200);
    assert_eq!(bob.register(600_000).await.status, 200);

    // Alice calls with an offer; Bob rings, then answers.
    let mut call = alice
        .endpoint
        .send_request(invite(&alice, &bob.subscriber.tel(), net.pcscf), Peer::udp(net.pcscf));
    let ringing = next_request(&mut bob.inbound).await;
    let got = ringing.request().clone();
    ringing.respond(answer(&got, 180, "callee-n5", &bob, None));
    let ok = answer(&got, 200, "callee-n5", &bob, Some(sdp(5000)));
    let bob_dialog = Dialog::as_uas(&got, &ok).unwrap();
    ringing.respond(ok);
    let ok = final_of(&mut call).await;
    assert_eq!(ok.status, 200);

    // Each UE's side: the BSF asked by the UE's address and the IMS DNN,
    // then an application session context with the media.
    let mut created = Vec::new();
    while created.len() < 2 {
        let (method, path, body) = asked(&mut rx).await;
        match method.as_str() {
            "GET" => assert_eq!(path, "bsf?ipv4Addr=127.0.0.1&dnn=ims"),
            "POST" => created.push(body),
            other => panic!("unexpected {other} {path}"),
        }
    }
    let codecs = |c: &Value| {
        c["ascReqData"]["medComponents"]["1"]["codecs"][0]
            .as_str()
            .unwrap()
            .to_string()
    };
    let alice_side = created
        .iter()
        .find(|c| codecs(c).starts_with("uplink\noffer"))
        .expect("Alice's side");
    let bob_side = created
        .iter()
        .find(|c| codecs(c).starts_with("downlink\noffer"))
        .expect("Bob's side");
    for side in [alice_side, bob_side] {
        let req = &side["ascReqData"];
        assert_eq!(req["ueIpv4"], "127.0.0.1");
        assert_eq!(req["dnn"], "ims");
        let audio = &req["medComponents"]["1"];
        assert_eq!(audio["medType"], "AUDIO");
        assert_eq!(audio["fStatus"], "ENABLED");
        assert_eq!(audio["medSubComps"]["1"]["fDescs"].as_array().unwrap().len(), 2);
    }
    assert_eq!(alice_side["ascReqData"]["medComponents"]["1"]["marBwDl"], "41000 bps");
    assert_eq!(net.nf.n5.as_ref().unwrap().count(), 2);

    // Alice acknowledges.
    let mut alice_dialog = Dialog::as_uac(call.request(), &ok).unwrap();
    let mut ack = alice_dialog.request(Method::Ack);
    ack.headers.push_front("Via", alice.endpoint.via(Transport::Udp));
    alice
        .endpoint
        .send(&Message::Request(ack), &peer_of(alice_dialog.next_hop()))
        .await
        .unwrap();
    assert!(matches!(
        timeout(WAIT, bob.inbound.recv()).await.unwrap().unwrap(),
        Inbound::Ack(..)
    ));

    // Alice's PDU session ends: the PCF terminates her side's context.
    let notif_uri = alice_side["ascReqData"]["notifUri"].as_str().unwrap();
    let client = corus_sbi::client::SbiClient::new().unwrap();
    client
        .post::<_, Value>(
            &format!("{notif_uri}/terminate"),
            &json!({ "termCause": "PDU_SESSION_TERMINATION", "resUri": "x" }),
        )
        .await
        .unwrap();

    // Her P-CSCF releases the call towards Bob, with the reason.
    let bye = next_request(&mut bob.inbound).await;
    assert_eq!(bye.request().method, Method::Bye);
    assert_eq!(
        bye.request().headers.get("Reason"),
        Some("SIP;cause=503;text=\"Service Unavailable\"")
    );
    assert_eq!(bye.request().call_id().unwrap(), got.call_id().unwrap());
    assert_eq!(bye.request().cseq().unwrap().seq, 2, "after Alice's INVITE");
    bye.respond(corus_cscf::reply(bye.request(), 200, "OK"));
    let mut deleted = 0;
    while deleted < 2 {
        let (method, _, _) = asked(&mut rx).await;
        assert_eq!(method, "DELETE");
        deleted += 1;
    }

    // Alice's own BYE on the released dialog: 481.
    let bye = alice_dialog.request(Method::Bye);
    let response = final_response(&alice.endpoint, bye, peer_of(alice_dialog.next_hop())).await;
    assert_eq!(response.status, 481);
    drop(bob_dialog);
}

/// As the alternative P-CSCF of PCF based P-CSCF restoration (TS 23.380
/// §5.8.5.2): an INVITE with the IMSI in `Restoration-Info` for a UE
/// without a binding here is answered 404, and the PCF of the UE's PDU
/// session is asked to restore it.
#[tokio::test]
async fn restoration_through_the_pcf() {
    let (fake, mut rx) = fake_bsf_and_pcf().await;
    let net = start_with(&[], |c| {
        c.n5 = Some(corus_pcscf::config::N5Config {
            bind: "127.0.0.1:0".parse().unwrap(),
            bsf: Some(fake.clone()),
            ..Default::default()
        });
    })
    .await;
    // The S-CSCF's side: inside the trust domain.
    let (scscf, _rx) = endpoint().await;
    let request = |extra: &str| {
        parse(format!(
            "INVITE sip:001010000000077@127.0.0.1:5077 SIP/2.0\r\nMax-Forwards: 70\r\n\
             From: <sip:caller@ims>;tag=c-{tag}\r\nTo: <sip:callee@ims>\r\nCall-ID: r-{tag}\r\n\
             CSeq: 1 INVITE\r\nContact: <sip:caller@127.0.0.1>\r\n{extra}Content-Length: 0\r\n\r\n",
            tag = corus_cscf::new_tag(),
        ))
    };

    // Without Restoration-Info: 404 only.
    let r = final_response(&scscf, request(""), Peer::udp(net.pcscf)).await;
    assert_eq!(r.status, 404);
    let restoring = request("Restoration-Info: IMSI=\"001010000000077\"\r\n");
    let r = final_response(&scscf, restoring, Peer::udp(net.pcscf)).await;
    assert_eq!(r.status, 404);
    let (method, path, _) = asked(&mut rx).await;
    assert_eq!(
        (method.as_str(), path.as_str()),
        ("GET", "bsf?ipv4Addr=127.0.0.1&dnn=ims")
    );
    let (method, path, body) = asked(&mut rx).await;
    assert_eq!((method.as_str(), path.as_str()), ("POST", "pcscf-restoration"));
    assert_eq!(
        body,
        json!({ "ueIpv4": "127.0.0.1", "dnn": "ims", "supi": "imsi-001010000000077" })
    );
    assert!(rx.try_recv().is_err(), "asked once: {:?}", rx.try_recv());
}

/// With the IMS-AGW, N5 describes the UE's flows to the relay, not to
/// the other party.
#[tokio::test]
async fn qos_for_the_flows_to_the_ims_agw() {
    let (fake, mut rx) = fake_bsf_and_pcf().await;
    let a = Subscriber::numbered(53);
    let b = Subscriber::numbered(54);
    let net = start_with(&[a.clone(), b.clone()], |c| {
        c.n5 = Some(corus_pcscf::config::N5Config {
            bind: "127.0.0.1:0".parse().unwrap(),
            bsf: Some(fake.clone()),
            ..Default::default()
        });
        c.media = Some(corus_pcscf::config::MediaConfig {
            anchor: corus_pcscf::config::Anchor::Always,
            port_min: 45000,
            port_max: 45999,
            ..Default::default()
        });
    })
    .await;
    let mut alice = Ue::new(a, net.pcscf).await;
    let mut bob = Ue::new(b, net.pcscf).await;
    assert_eq!(alice.register(600_000).await.status, 200);
    assert_eq!(bob.register(600_000).await.status, 200);

    let mut call = alice
        .endpoint
        .send_request(invite(&alice, &bob.subscriber.tel(), net.pcscf), Peer::udp(net.pcscf));
    let ringing = next_request(&mut bob.inbound).await;
    let got = ringing.request().clone();
    ringing.respond(answer(&got, 200, "callee-agw", &bob, Some(sdp(5000))));
    assert_eq!(final_of(&mut call).await.status, 200);

    let mut created = Vec::new();
    while created.len() < 2 {
        let (method, _, body) = asked(&mut rx).await;
        if method == "POST" {
            created.push(body);
        }
    }
    for side in &created {
        let flows = side["ascReqData"]["medComponents"]["1"]["medSubComps"]["1"]["fDescs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f.as_str().unwrap().to_string())
            .collect::<Vec<_>>();
        let codecs = side["ascReqData"]["medComponents"]["1"]["codecs"][0].as_str().unwrap();
        // The UE's own port, and the relay's in place of the other UE's.
        let own = if codecs.starts_with("uplink\noffer") {
            " 4000"
        } else {
            " 5000"
        };
        let other = if own == " 4000" { " 5000" } else { " 4000" };
        // (A flow's source port is not always in it.)
        assert!(flows.iter().any(|f| f.ends_with(own)), "{flows:?}");
        assert!(flows.iter().any(|f| f.contains(" 45")), "a relay port: {flows:?}");
        assert!(flows.iter().all(|f| !f.contains(other)), "{flows:?}");
    }
}
