//! The P-CSCF as AF with a real BSF and PCF: a call's media become GBR
//! PCC rules on the UEs' PDU session, which go with the call; and when the
//! PDU session ends, the PCF ends the call's application sessions and the
//! P-CSCF releases the call. Only the SMF is a fake, taking the PCF's
//! decisions.

mod common;

use std::sync::Arc;
use std::time::Duration;

use axum::extract::State;
use common::*;
use corus_ims_test::{Subscriber, Ue};
use corus_sbi::client::SbiClient;
use corus_sip::{Dialog, Inbound, Message, Method, Peer, Transport};
use http::{StatusCode, header};
use serde_json::{Map, Value, json};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};
use tokio::time::timeout;

/// The PCF's notifications to the SMF: path and body.
type Notified = mpsc::UnboundedReceiver<(String, Value)>;

async fn fake_smf() -> (String, Notified) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let root = format!("http://{}", listener.local_addr().unwrap());
    let (tx, rx) = mpsc::unbounded_channel();
    let app = axum::Router::new()
        .fallback(
            |State(tx): State<mpsc::UnboundedSender<(String, Value)>>,
             uri: http::Uri,
             axum::Json(body): axum::Json<Value>| async move {
                let _ = tx.send((uri.path().to_string(), body));
                StatusCode::NO_CONTENT
            },
        )
        .with_state(tx);
    tokio::spawn(async move { axum::serve(listener, app).await });
    (root, rx)
}

/// A BSF and a PCF binding its sessions there.
async fn bsf_and_pcf(stops: &mut Vec<oneshot::Sender<()>>) -> (String, String, Arc<corus_pcf::Pcf>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bsf = format!("http://{}", listener.local_addr().unwrap());
    let (stop, stopped) = oneshot::channel::<()>();
    stops.push(stop);
    tokio::spawn(corus_bsf::serve(listener, corus_bsf::Config::default(), async {
        let _ = stopped.await;
    }));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pcf_root = format!("http://{}", listener.local_addr().unwrap());
    let (stop, stopped) = oneshot::channel::<()>();
    stops.push(stop);
    let (started, pcf) = oneshot::channel();
    let config = corus_pcf::Config::from_toml(&format!("[bsf]\napi-root = \"{bsf}\"")).unwrap();
    tokio::spawn(corus_pcf::serve_with(
        listener,
        config,
        async {
            let _ = stopped.await;
        },
        move |p| {
            let _ = started.send(p);
        },
    ));
    (bsf, pcf_root, pcf.await.unwrap())
}

async fn notified(rx: &mut Notified) -> (String, Value) {
    timeout(WAIT, rx.recv())
        .await
        .expect("a notification to the SMF")
        .unwrap()
}

/// The PCC rules the SMF holds, with each one's QoS data, by rule.
type Rules = Map<String, Value>;

/// The SMF's rules once the PCF's decisions leave `n` of them.
async fn rules_until(rx: &mut Notified, rules: &mut Rules, n: usize) {
    while rules.len() != n {
        let (path, notification) = notified(rx).await;
        assert_eq!(path, "/sm/1/update");
        let decision = &notification["smPolicyDecision"];
        for (id, rule) in decision["pccRules"].as_object().unwrap() {
            if rule.is_null() {
                rules.remove(id);
            } else {
                let qos = &decision["qosDecs"][rule["refQosData"][0].as_str().unwrap()];
                rules.insert(id.clone(), json!({ "rule": rule, "qos": qos }));
            }
        }
    }
}

/// Alice calls Bob, who answers; Alice acknowledges. The dialogs of each.
async fn call(alice: &mut Ue, bob: &mut Ue, pcscf: std::net::SocketAddr, tag: &str) -> (Dialog, Dialog) {
    let mut call = alice
        .endpoint
        .send_request(invite(alice, &bob.subscriber.tel(), pcscf), Peer::udp(pcscf));
    let incoming = next_request(&mut bob.inbound).await;
    let got = incoming.request().clone();
    let ok = answer(&got, 200, tag, bob, Some(sdp(5000)));
    let bob_dialog = Dialog::as_uas(&got, &ok).unwrap();
    incoming.respond(ok);
    let ok = final_of(&mut call).await;
    assert_eq!(ok.status, 200);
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
    (alice_dialog, bob_dialog)
}

#[tokio::test]
async fn a_call_gets_gbr_rules_until_it_or_the_pdu_session_ends() {
    let mut stops = Vec::new();
    let (bsf, pcf_root, pcf) = bsf_and_pcf(&mut stops).await;
    let (smf, mut to_smf) = fake_smf().await;

    // The UEs' PDU session on the IMS DNN (both UEs are on loopback, so
    // one session stands for both): the PCF binds it at the BSF.
    let client = SbiClient::new().unwrap();
    let created = client
        .post::<_, Value>(
            &format!("{pcf_root}/npcf-smpolicycontrol/v1/sm-policies"),
            &json!({
                "supi": "imsi-001010000000051",
                "pduSessionId": 1,
                "pduSessionType": "IPV4",
                "dnn": "ims",
                "notificationUri": format!("{smf}/sm/1"),
                "sliceInfo": { "sst": 1 },
                "ipv4Address": "127.0.0.1",
            }),
        )
        .await
        .unwrap();
    assert_eq!(created.status, StatusCode::CREATED);
    let sm_policy = created.headers[header::LOCATION].to_str().unwrap().to_string();

    let a = Subscriber::numbered(53);
    let b = Subscriber::numbered(54);
    let net = start_with(&[a.clone(), b.clone()], |c| {
        c.n5 = Some(corus_pcscf::config::N5Config {
            bind: "127.0.0.1:0".parse().unwrap(),
            bsf: Some(bsf.clone()),
            ..Default::default()
        });
    })
    .await;
    let mut alice = Ue::new(a, net.pcscf).await;
    let mut bob = Ue::new(b, net.pcscf).await;
    assert_eq!(alice.register(600_000).await.status, 200);
    assert_eq!(bob.register(600_000).await.status, 200);

    // A call: each UE's side has its application session, and the SMF a
    // GBR voice rule for each.
    let (mut alice_dialog, bob_dialog) = call(&mut alice, &mut bob, net.pcscf, "callee-qos-1").await;
    let mut rules = Rules::new();
    rules_until(&mut to_smf, &mut rules, 2).await;
    assert_eq!(pcf.app_sessions.count(), 2);
    for (id, set) in &rules {
        let (rule, qos) = (&set["rule"], &set["qos"]);
        assert_eq!(qos["5qi"], 1, "{id}: voice");
        assert!(qos["gbrUl"].is_string() && qos["gbrDl"].is_string(), "{id}: GBR: {qos}");
        assert_eq!(qos["gbrDl"], qos["maxbrDl"], "{id}");
        let flows = rule["flowInfos"].as_array().unwrap();
        assert!(!flows.is_empty(), "{id}");
        for flow in flows {
            let description = flow["flowDescription"].as_str().unwrap();
            assert!(description.starts_with("permit out 17 from 127.0.0.1"), "{description}");
        }
    }

    // Alice hangs up: both application sessions, and their rules, go.
    let bye = alice_dialog.request(Method::Bye);
    let mut hangup = alice.endpoint.send_request(bye, peer_of(alice_dialog.next_hop()));
    let bye = next_request(&mut bob.inbound).await;
    assert_eq!(bye.request().method, Method::Bye);
    bye.respond(corus_cscf::reply(bye.request(), 200, "OK"));
    assert_eq!(final_of(&mut hangup).await.status, 200);
    rules_until(&mut to_smf, &mut rules, 0).await;
    assert_eq!(pcf.app_sessions.count(), 0);
    eventually("the P-CSCF forgets the call", || {
        net.nf.n5.as_ref().unwrap().count() == 0
    })
    .await;
    drop(bob_dialog);

    // Another call; then the PDU session ends. The PCF ends both sides'
    // application sessions, and the P-CSCF releases each side with a BYE
    // towards the other. Whichever side is released first, the BYE from
    // the other meets a dialog already released and gets 481 (TS 24.229
    // §5.2.8.1.3); so does a UE's own request on it later.
    let (alice_dialog, bob_dialog) = call(&mut alice, &mut bob, net.pcscf, "callee-qos-2").await;
    rules_until(&mut to_smf, &mut rules, 2).await;
    assert_eq!(pcf.app_sessions.count(), 2);
    client
        .post::<_, Value>(&format!("{sm_policy}/delete"), &json!({}))
        .await
        .unwrap();
    eventually("the PCF ends the application sessions", || {
        pcf.app_sessions.count() == 0
    })
    .await;
    let n5 = net.nf.n5.clone().unwrap();
    for (ue, dialog) in [(&alice, &alice_dialog), (&bob, &bob_dialog)] {
        let key = (dialog.call_id.clone(), ue.endpoint.local_addr(Transport::Udp).unwrap());
        let deadline = tokio::time::Instant::now() + WAIT;
        while n5.context(&key).await.is_some() {
            assert!(tokio::time::Instant::now() < deadline, "the P-CSCF keeps its context");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
    for (ue, mut dialog) in [(&mut alice, alice_dialog), (&mut bob, bob_dialog)] {
        let mut released = false;
        while let Ok(Some(Inbound::Request(r))) = timeout(Duration::from_millis(300), ue.inbound.recv()).await {
            assert_eq!(r.request().method, Method::Bye);
            assert_eq!(
                r.request().headers.get("Reason"),
                Some("SIP;cause=503;text=\"Service Unavailable\"")
            );
            r.respond(corus_cscf::reply(r.request(), 200, "OK"));
            released = true;
        }
        if !released {
            let bye = dialog.request(Method::Bye);
            let response = final_response(&ue.endpoint, bye, peer_of(dialog.next_hop())).await;
            assert_eq!(response.status, 481, "{} on a released dialog", ue.subscriber.impu());
        }
    }
    drop(stops);
}
