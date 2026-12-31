//! Two PLMNs' SEPPs with one roaming intermediary between, or two, each a
//! PLMN's own (ADR 0026, step 3).

mod common;

use std::sync::Arc;

use common::ri::{Act, Fault, Ri, idle};
use common::{Network, Nf, Running, Scratch, network, until};
use corus_sepp::config::{Config, Mismatch, Peer};
use corus_sepp::handshake::{context, renew};
use corus_sepp::modify::{Modifiable, Parts};
use http::{Method, StatusCode};
use serde_json::{Value, json};

const SUPI: &str = "imsi-999700000000001";
const REGISTRATIONS: &str = "/nudm-uecm/v1/{ueId}/registrations/amf-3gpp-access";

fn path() -> String {
    REGISTRATIONS.replace("{ueId}", SUPI)
}

/// What the RIs of the tests may change: a header and one part of the body
/// of the request, and a header and another part of the response.
fn modifiable() -> Vec<Modifiable> {
    vec![Modifiable {
        operation: Some(format!("PUT {REGISTRATIONS}")),
        request: Parts {
            headers: vec!["X-Ri".into()],
            body: vec!["/initialRegistrationInd".into()],
            ..Default::default()
        },
        response: Parts {
            headers: vec!["X-Ri".into()],
            body: vec!["/method".into()],
            ..Default::default()
        },
        ..Default::default()
    }]
}

/// `of`'s configuration, with its RI.
fn config(of: &Network, partner: &Network, ri: &Ri) -> Config {
    let mut config = of.config(partner);
    config.intermediaries = vec![ri.intermediary()];
    config.peers[0] = Peer {
        prins: true,
        intermediary: Some(ri.fqdn.clone()),
        modifiable: modifiable(),
        ..config.peers[0].clone()
    };
    config
}

struct Between {
    a: Network,
    b: Network,
    sepp_a: Running,
    sepp_b: Running,
    ri_a: Arc<Ri>,
    /// The same if there is one.
    ri_b: Arc<Ri>,
    _scratch: Scratch,
}

/// Two networks, and the RIs. `change` is of the two configurations.
async fn between(mncs: [&'static str; 2], ris: &[&str], change: impl FnOnce(&mut Config, &mut Config)) -> Between {
    let scratch = Scratch::new();
    let (mut a, mut b) = (network(mncs[0], &scratch).await, network(mncs[1], &scratch).await);
    let first = idle(ris[0]).await;
    let (ri_a, ri_b) = match ris.get(1) {
        None => {
            let ri = first.start(&scratch, [&a, &b], None);
            (ri.clone(), ri)
        }
        Some(fqdn) => {
            let second = idle(fqdn).await;
            let to = |i: &common::ri::Idle| (i.fqdn.clone(), i.port, i.ca.certificate());
            let ((first_fqdn, first_port, first_ca), (fqdn, port, ca)) = (to(&first), to(&second));
            (
                first.start(&scratch, [&a, &b], Some((&fqdn, port, ca))),
                second.start(&scratch, [&b, &a], Some((&first_fqdn, first_port, first_ca))),
            )
        }
    };
    let (mut ca, mut cb) = (config(&a, &b, &ri_a), config(&b, &a, &ri_b));
    cb.peers[0].initiate = false;
    change(&mut ca, &mut cb);
    let (sepp_a, sepp_b) = tokio::join!(a.start(ca), b.start(cb));
    Between {
        a,
        b,
        sepp_a,
        sepp_b,
        ri_a,
        ri_b,
        _scratch: scratch,
    }
}

async fn put(from: &Network, to: &Network) -> (StatusCode, http::HeaderMap, Value) {
    let body = json!({ "amfInstanceId": "x", "initialRegistrationInd": true, "pei": "imei-350000000000006" });
    let body = Some(("application/json", body.to_string().into_bytes()));
    Nf::new(from, to).send(Method::PUT, &path(), &[], body).await
}

/// What the producer got: the echo's body.
fn got(answer: &Value) -> Value {
    serde_json::from_str(answer["body"].as_str().unwrap()).unwrap()
}

/// The index of what is at `pointer` in the body, as [`put`] sends it. The
/// members come in the order of their names.
const REGISTRATION: &str = "/payload/1/value";

#[tokio::test]
async fn one_intermediary_changes_what_it_may() {
    let t = between(["110", "120"], &["ri1.one.example"], |_, _| {}).await;
    context(&t.sepp_a.sepp, t.sepp_a.peer()).await.unwrap();
    {
        let connects = t.ri_a.connects.lock().unwrap();
        let (authority, info) = &connects[0];
        assert_eq!(*authority, format!("{}:{}", t.b.fqdn(), t.b.n32_port));
        let expected = format!(
            "connect-purpose=n32c;originating-network-id=999-110;sender-fqdn={};intended-n32-purpose=ROAMING;intended-n32-purpose=INTER_PLMN_MOBILITY",
            t.a.fqdn()
        );
        assert_eq!(*info, expected);
    }
    // Both ways, and after new keys, by which nothing else changes.
    for renewed in [false, true] {
        if renewed {
            renew(&t.sepp_a.sepp, t.sepp_a.peer()).await;
        }
        for (from, to) in [(&t.a, &t.b), (&t.b, &t.a)] {
            t.ri_a.does(Act::default());
            let (status, _, answer) = put(from, to).await;
            assert_eq!(status, StatusCode::OK, "{answer}");
            assert_eq!(
                (&answer["uri"], &got(&answer)["initialRegistrationInd"]),
                (&json!(path()), &json!(true))
            );
            assert!(answer["headers"].get("x-ri").is_none());

            t.ri_a.does(Act {
                request: Some(json!([
                    { "op": "test", "path": REGISTRATION, "value": true },
                    { "op": "replace", "path": REGISTRATION, "value": false },
                    { "op": "add", "path": "/headers/-", "value": { "header": "X-Ri", "value": "here" } },
                ])),
                response: Some(json!([
                    { "op": "add", "path": "/headers/0", "value": { "header": "x-ri", "value": "back" } },
                ])),
                ..Default::default()
            });
            let (status, headers, answer) = put(from, to).await;
            assert_eq!(status, StatusCode::OK, "{answer}");
            assert_eq!(got(&answer)["initialRegistrationInd"], false);
            assert_eq!(got(&answer)["pei"], "imei-350000000000006");
            assert_eq!(answer["headers"]["x-ri"], "here");
            assert_eq!(headers["x-ri"], "back");
        }
    }
    let read = t.ri_a.read.lock().unwrap().concat();
    assert!(read.contains("initialRegistrationInd") && read.contains("one.example"));
    assert!(!read.contains(SUPI) && !read.contains("350000000000006"), "{read}");
}

#[tokio::test]
async fn an_intermediary_changes_no_more() {
    let t = between(["210", "220"], &["ri1.two.example"], |_, _| {}).await;
    context(&t.sepp_a.sepp, t.sepp_a.peer()).await.unwrap();
    let (status, _, answer) = put(&t.a, &t.b).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let faults = [
        Fault::Unsigned,
        Fault::OtherKey,
        Fault::OtherTag,
        Fault::OtherName,
        Fault::InPlace,
    ];
    let mut acts: Vec<(String, Act)> = Vec::new();
    for fault in faults {
        let act = Act {
            fault: Some(fault),
            ..Default::default()
        };
        acts.push((format!("{fault:?}"), act));
    }
    for operation in [
        json!({ "op": "replace", "path": "/requestLine/authority", "value": "x" }),
        json!({ "op": "replace", "path": "/requestLine/path", "value": "/nudm-uecm/v1/x/registrations/amf-3gpp-access" }),
        json!({ "op": "replace", "path": "/metaData/messageId", "value": "1" }),
        json!({ "op": "add", "path": "/headers/-", "value": { "header": "x-other", "value": "x" } }),
        json!({ "op": "replace", "path": "/payload/0/value", "value": "y" }),
        json!({ "op": "remove", "path": "/payload/2" }),
        // An encrypted value, seen where it may write.
        json!({ "op": "copy", "from": "/payload/2/value", "path": REGISTRATION }),
        json!({ "op": "replace", "path": REGISTRATION, "value": { "a": { "encBlockIndex": 0 } } }),
        json!({ "op": "remove", "path": "/nowhere" }),
    ] {
        let act = Act {
            request: Some(json!([operation])),
            ..Default::default()
        };
        acts.push((operation.to_string(), act));
    }
    for (what, act) in acts {
        t.ri_a.does(act);
        let (status, _, answer) = put(&t.a, &t.b).await;
        assert_eq!(
            (status.as_u16(), &answer["cause"]),
            (403, &json!("UNSPECIFIED")),
            "{what}: {answer}"
        );
        until("the report's end", || !t.sepp_b.peer().is_being_told()).await;
    }
    // The answer, which is good only for the SEPP that asked.
    t.ri_a.does(Act {
        response: Some(json!([{ "op": "replace", "path": "/statusLine", "value": "HTTP/2 404" }])),
        ..Default::default()
    });
    let (status, _, answer) = put(&t.a, &t.b).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{answer}");
    t.ri_a.does(Act::default());
    assert_eq!(put(&t.a, &t.b).await.0, StatusCode::OK);
}

/// Each RI changes by its own SEPP's policy, the second what the first left.
#[tokio::test]
async fn two_intermediaries() {
    let t = between(["310", "320"], &["ri1.three.example", "ri1.four.example"], |a, b| {
        // Only the first PLMN's lets change the body of requests.
        b.peers[0].modifiable[0].request.body.clear();
        // What a partner's may is agreed.
        a.peers[0].partner_modifiable = Some(b.peers[0].modifiable.clone());
        b.peers[0].partner_modifiable = Some(a.peers[0].modifiable.clone());
    })
    .await;
    context(&t.sepp_a.sepp, t.sepp_a.peer()).await.unwrap();
    let info = t.ri_b.connects.lock().unwrap()[0].1.clone();
    assert!(
        info.contains("sender-fqdn=ri1.three.example") && info.contains("999-310"),
        "{info}"
    );

    let header =
        |value: &str| json!({ "op": "add", "path": "/headers/0", "value": { "header": "x-ri", "value": value } });
    let body = json!({ "op": "replace", "path": REGISTRATION, "value": false });
    t.ri_a.does(Act {
        request: Some(json!([header("a"), body])),
        ..Default::default()
    });
    t.ri_b.does(Act {
        request: Some(json!([
            { "op": "test", "path": "/headers/0/value", "value": "a" },
            { "op": "replace", "path": "/headers/0/value", "value": "b" },
        ])),
        response: Some(json!([header("back")])),
        ..Default::default()
    });
    let (status, headers, answer) = put(&t.a, &t.b).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(
        (&answer["headers"]["x-ri"], &got(&answer)["initialRegistrationInd"]),
        (&json!("b"), &json!(false))
    );
    assert_eq!(headers["x-ri"], "back");

    // The second takes away what the first signed, or changes what only the
    // first may, whoever's request it is.
    for act in [
        Act {
            fault: Some(Fault::TakesAway),
            ..Default::default()
        },
        Act {
            fault: Some(Fault::Twice),
            ..Default::default()
        },
        Act {
            request: Some(json!([body])),
            ..Default::default()
        },
    ] {
        let (first, second) = (Act::default(), act);
        t.ri_a.does(first);
        t.ri_b.does(second);
        let (status, _, answer) = put(&t.a, &t.b).await;
        assert_eq!(
            (status.as_u16(), &answer["cause"]),
            (403, &json!("UNSPECIFIED")),
            "{answer}"
        );
        until("the report's end", || !t.sepp_b.peer().is_being_told()).await;
    }
    // One that changes nothing need not sign, if it is this SEPP's own.
    t.ri_b.does(Act {
        fault: Some(Fault::Unsigned),
        ..Default::default()
    });
    let (status, _, answer) = put(&t.a, &t.b).await;
    // But the answer's first is the partner's, which must.
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{answer}");
}

#[tokio::test]
async fn partners_agree_on_what_intermediaries_may_change() {
    for (mncs, ri, mismatch) in [
        (["410", "420"], "ri1.five.example", Mismatch::Refuse),
        (["430", "440"], "ri1.six.example", Mismatch::Warn),
    ] {
        let t = between(mncs, &[ri], |_, b| {
            b.peers[0].partner_modifiable = Some(vec![]);
            b.peers[0].policy_mismatch = mismatch;
        })
        .await;
        let refuses = mismatch == Mismatch::Refuse;
        assert_eq!(context(&t.sepp_a.sepp, t.sepp_a.peer()).await.is_err(), refuses);
        if refuses {
            continue;
        }
        assert_eq!(put(&t.a, &t.b).await.0, StatusCode::OK);
        // What was agreed holds, not what is said.
        t.ri_a.does(Act {
            request: Some(json!([{ "op": "remove", "path": "/payload/1" }])),
            ..Default::default()
        });
        assert_eq!(put(&t.a, &t.b).await.0, StatusCode::FORBIDDEN);
    }
}

/// The partner's SEPP has lost the context. This intermediary does not pass
/// on who says so.
#[tokio::test]
async fn a_lost_context_is_found_out_through_one() {
    let scratch = Scratch::new();
    let (mut a, mut b) = (network("910", &scratch).await, network("920", &scratch).await);
    let ri = idle("ri1.twelve.example").await.start(&scratch, [&a, &b], None);
    let (ca, mut cb) = (config(&a, &b, &ri), config(&b, &a, &ri));
    cb.peers[0].initiate = false;
    let _a = a.start(ca).await;
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let sepp_b = b.start_on(runtime.handle(), cb.clone()).await;
    assert_eq!(put(&a, &b).await.0, StatusCode::OK);
    runtime.shutdown_background();
    assert!(sepp_b.task.await.is_err());
    let _b = b.start(cb).await;
    let (status, _, answer) = put(&a, &b).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
}

/// It does not connect the SEPPs, or not to the one that is meant.
#[tokio::test]
async fn an_intermediary_refuses() {
    let scratch = Scratch::new();
    let (mut a, b) = (network("510", &scratch).await, network("520", &scratch).await);
    let ri = idle("ri1.seven.example").await.start(&scratch, [&a, &b], None);
    let problem = json!({ "cause": "CONTRACTUAL_REASON", "detail": "no contract" });
    ri.does(Act {
        refuse: Some((403, problem)),
        ..Default::default()
    });
    let sepp = a.start(config(&a, &b, &ri)).await;
    let why = async || {
        let error = context(&sepp.sepp, sepp.peer()).await.unwrap_err();
        error.problem.detail.unwrap()
    };
    let refusal = why().await;
    for part in ["RI-ri1.seven.example", "403", "CONTRACTUAL_REASON", "no contract"] {
        assert!(refusal.contains(part), "{refusal}");
    }
    let (status, _, answer) = put(&a, &b).await;
    assert_eq!(
        (status.as_u16(), &answer["cause"]),
        (504, &json!("TARGET_PLMN_NOT_REACHABLE"))
    );
    assert!(!ri.connects.lock().unwrap().is_empty());
    ri.does(Act {
        allows: Some("p-sepp-fqdn=sepp2.5gc.mnc520.mcc999.3gppnetwork.org"),
        ..Default::default()
    });
    assert!(why().await.contains("leads to sepp2"));
}

#[tokio::test]
async fn an_intermediary_answers_itself() {
    let t = between(["610", "620"], &["ri1.eight.example"], |_, _| {}).await;
    context(&t.sepp_a.sepp, t.sepp_a.peer()).await.unwrap();
    // On N32-f: with what it suggests, or as it is.
    let mut problem = json!({ "status": 403, "cause": "NO_CONNECTION_DUE_TO_CONTRACT" });
    t.ri_a.does(Act {
        error: Some((403, problem.clone())),
        ..Default::default()
    });
    let (status, _, answer) = put(&t.a, &t.b).await;
    assert_eq!(
        (status.as_u16(), &answer["cause"]),
        (403, &json!("NO_CONNECTION_DUE_TO_CONTRACT"))
    );
    problem["suggestedStatusCode"] = json!(504);
    problem["suggestedProblemDetails"] = json!({ "cause": "TARGET_PLMN_NOT_REACHABLE" });
    t.ri_a.does(Act {
        error: Some((403, problem)),
        ..Default::default()
    });
    let (status, _, answer) = put(&t.a, &t.b).await;
    assert_eq!(status, StatusCode::GATEWAY_TIMEOUT);
    assert_eq!(answer, json!({ "cause": "TARGET_PLMN_NOT_REACHABLE", "status": 504 }));

    // In place of the partner's NF: only to refuse, and signed.
    let answers = |status: &str| {
        json!([
            { "op": "add", "path": "/statusLine", "value": format!("HTTP/2 {status}") },
            { "op": "add", "path": "/headers", "value": [{ "header": "content-type", "value": "application/problem+json" }] },
            { "op": "add", "path": "/payload", "value": [{ "iePath": "/cause", "ieValueLocation": "BODY", "value": "ROAMING_NOT_ALLOWED" }] },
        ])
    };
    for (status, fault, expected) in [
        ("403", None, 403),
        ("200", None, 502),
        ("403", Some(Fault::OtherKey), 502),
        ("403", Some(Fault::OtherName), 502),
    ] {
        t.ri_a.does(Act {
            answer: Some(answers(status)),
            fault,
            ..Default::default()
        });
        let (status, _, answer) = put(&t.a, &t.b).await;
        assert_eq!(status.as_u16(), expected, "{fault:?} {answer}");
        assert_eq!(answer["cause"] == "ROAMING_NOT_ALLOWED", expected == 403);
    }
}

#[tokio::test]
async fn an_intermediary_reports_errors_and_ends_contexts() {
    let t = between(["710", "720"], &["ri1.nine.example"], |_, _| {}).await;
    context(&t.sepp_a.sepp, t.sepp_a.peer()).await.unwrap();
    let id = |sepp: &Running| Some(sepp.peer().context()?.prins.as_ref()?.current()?.our_id.clone());
    let meta = |id: &str| json!({ "n32fContextId": id, "messageId": "AB", "authorizedIpxId": "", "riFqdn": "ri1.nine.example" });
    let request = |path: &str, info: Option<Value>| {
        let mut payload = vec![
            json!({ "iePath": "/n32fMessageId", "ieValueLocation": "BODY", "value": "AB" }),
            json!({ "iePath": "/n32fErrorType", "ieValueLocation": "BODY", "value": "NETWORK_MAINTENANCE" }),
        ];
        payload.extend(info.map(
            |i| json!({ "iePath": "/riErrorInformation/n32fContextRelInd", "ieValueLocation": "BODY", "value": i }),
        ));
        let line = json!({
            "method": "POST", "scheme": "https", "authority": "n32c.x.example:443", "path": path,
            "protocolVersion": "2",
        });
        json!([
            { "op": "add", "path": "/requestLine", "value": line },
            { "op": "add", "path": "/payload", "value": payload },
        ])
    };
    const ERROR: &str = "/n32c-handshake/v1/n32f-error";
    let first = id(&t.sepp_b).unwrap();
    let (status, answer) = t.ri_b.originate(&t.b, meta(&first), request(ERROR, None), None).await;
    assert_eq!(status, 200, "{answer}");
    // It is told so in no message that the partner would take for one.
    assert!(answer["reformattedData"].get("tag").is_none());

    let refused = [
        (request(ERROR, None), Some(Fault::OtherKey), "INVALID_RI_JWS_SIGNATURE"),
        // A request to an NF, for the partner.
        (
            request("/namf-comm/v1/ue-contexts/x/release", None),
            None,
            "UNSPECIFIED",
        ),
    ];
    for (patch, fault, cause) in refused {
        let (status, answer) = t.ri_b.originate(&t.b, meta(&first), patch, fault).await;
        assert_eq!((status, &answer["cause"]), (403, &json!(cause)));
    }
    assert_eq!(id(&t.sepp_b), Some(first.clone()));
    let unknown = meta("0000000000000000");
    let (status, answer) = t.ri_b.originate(&t.b, unknown, request(ERROR, None), None).await;
    assert_eq!((status, &answer["cause"]), (403, &json!("CONTEXT_NOT_FOUND")));

    // The context ends, for both; the first SEPP begins again.
    let end = request(ERROR, Some(json!("RELEASE_REESTABLISHMENT_ALLOWED")));
    let (status, _) = t.ri_b.originate(&t.b, meta(&first), end, None).await;
    assert_eq!(status, 200);
    until("the end", || t.sepp_a.peer().context().is_none()).await;
    assert_eq!(put(&t.a, &t.b).await.0, StatusCode::OK);
    let second = id(&t.sepp_a).unwrap();
    let again = request(ERROR, Some(json!("REESTABLISH")));
    assert_eq!(t.ri_a.originate(&t.a, meta(&second), again, None).await.0, 200);
    until("a new context", || id(&t.sepp_a).is_some_and(|i| i != second)).await;

    // Or it does not, until the partner does.
    let third = id(&t.sepp_a).unwrap();
    let never = request(ERROR, Some(json!("RELEASE_REESTABLISHMENT_NOT_ALLOWED")));
    assert_eq!(t.ri_a.originate(&t.a, meta(&third), never, None).await.0, 200);
    until("the end", || t.sepp_b.peer().context().is_none()).await;
    let (status, _, answer) = put(&t.a, &t.b).await;
    assert_eq!(
        (status.as_u16(), &answer["cause"]),
        (504, &json!("TARGET_PLMN_NOT_REACHABLE"))
    );
}

/// An RI may narrow what N32 is for; nothing comes past it.
#[tokio::test]
async fn an_intermediarys_connections() {
    let scratch = Scratch::new();
    let mut a = network("830", &scratch).await;
    let mut b = network("840", &scratch).await;
    let ri = idle("ri1.eleven.example").await.start(&scratch, [&a, &b], None);
    let (ca, mut cb) = (config(&a, &b, &ri), config(&b, &a, &ri));
    cb.peers[0].initiate = false;
    ri.does(Act {
        allows: Some("allowed-n32-purpose=ROAMING; other=x"),
        ..Default::default()
    });
    // The partner's SEPP is not reached but through its RI.
    let mut direct = ca.clone();
    direct.peers[0].intermediary = None;
    direct.peers[0].modifiable.clear();
    let (sepp_a, _b) = tokio::join!(a.start(ca), b.start(cb.clone()));
    let context_a = context(&sepp_a.sepp, sepp_a.peer()).await.unwrap();
    assert_eq!(context_a.purposes, ["ROAMING"]);
    assert_eq!(put(&a, &b).await.0, StatusCode::OK);
    sepp_a.stop().await;
    let _a = a.start(direct).await;
    let (status, _, answer) = put(&a, &b).await;
    assert_eq!((status.as_u16(), &answer["cause"]), (403, &json!("CONTEXT_NOT_FOUND")));
}
