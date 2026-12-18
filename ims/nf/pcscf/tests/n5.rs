//! The P-CSCF as AF on N5: a call between two of its UEs gets QoS for
//! each UE's media from the PCF the BSF names (a fake of both here), and
//! is released when the PCF terminates one side's context.

mod common;

use std::sync::{Arc, Mutex};

use axum::extract::{Path, RawQuery, State};
use axum::routing::{get, post};
use common::*;
use corus_ims_test::{Subscriber, Ue};
use corus_sip::{ClientEvent, ClientHandle, Dialog, Inbound, Message, Method, Peer, Request, Response, Transport};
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

fn sdp(port: u16) -> String {
    format!(
        "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n\
         m=audio {port} RTP/AVP 96\r\nb=AS:41\r\na=rtpmap:96 AMR-WB/16000\r\n"
    )
}

fn invite(from: &Ue, to: &str, pcscf: std::net::SocketAddr) -> Request {
    let body = sdp(4000);
    let mut request = parse(format!(
        "INVITE {to} SIP/2.0\r\nMax-Forwards: 70\r\nRoute: <sip:{pcscf};lr>\r\n\
         From: <{}>;tag=caller-{}\r\nTo: <{to}>\r\nCall-ID: n5-{}\r\nCSeq: 1 INVITE\r\n\
         Contact: {}\r\nContent-Length: 0\r\n\r\n",
        from.subscriber.impu(),
        corus_cscf::new_tag(),
        corus_cscf::new_tag(),
        from.contact(),
    ));
    request.set_body(Some("application/sdp"), body.into_bytes());
    request
}

/// The callee's answer, with the Record-Route of the request.
fn answer(request: &Request, status: u16, tag: &str, ue: &Ue, body: Option<String>) -> Response {
    let mut r = request.response(status, if status == 200 { "OK" } else { "Ringing" });
    let mut to = request.to().unwrap();
    to.params.set("tag", Some(tag));
    r.headers.set("To", to.to_string());
    r.headers.push("Contact", ue.contact());
    for v in request.headers.get_all("Record-Route") {
        r.headers.push("Record-Route", v);
    }
    if let Some(body) = body {
        r.set_body(Some("application/sdp"), body.into_bytes());
    }
    r
}

async fn final_of(h: &mut ClientHandle) -> Response {
    loop {
        match timeout(WAIT, h.next()).await.unwrap() {
            Some(ClientEvent::Response(r)) if r.status >= 200 => return r,
            Some(ClientEvent::Response(_)) => continue,
            other => panic!("no final response: {other:?}"),
        }
    }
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
