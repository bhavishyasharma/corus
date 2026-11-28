//! The PCF over HTTP/2, as the SMF and AMF use it.

use std::sync::Arc;

use corus_pcf::{Config, Pcf};
use corus_sbi::client::{ClientError, SbiClient};
use http::{StatusCode, header};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

async fn start(config: &str) -> (String, Arc<Pcf>, oneshot::Sender<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let root = format!("http://{}", listener.local_addr().unwrap());
    let (stop, stopped) = oneshot::channel::<()>();
    let (started, pcf) = oneshot::channel();
    let config = Config::from_toml(config).unwrap();
    tokio::spawn(corus_pcf::serve_with(
        listener,
        config,
        async {
            let _ = stopped.await;
        },
        move |pcf| {
            let _ = started.send(pcf);
        },
    ));
    (root, pcf.await.unwrap(), stop)
}

const CONFIG: &str = r#"
[[sm-policies]]
dnn = "internet"
max-session-ambr-downlink = "100 Mbps"
5qi = 8

[am-policy]
rfsp = 3
max-ue-ambr-uplink = "50 Mbps"
"#;

fn context() -> Value {
    json!({
        "supi": "imsi-001010000000001",
        "pduSessionId": 1,
        "pduSessionType": "IPV4",
        "dnn": "internet",
        "notificationUri": "http://127.0.0.1:7782/nsmf-callback/v1/sm-policy-notify/1",
        "sliceInfo": { "sst": 1 },
        "subsSessAmbr": { "uplink": "200 Mbps", "downlink": "500 Mbps" },
        "subsDefQos": { "5qi": 9, "arp": { "priorityLevel": 8, "preemptCap": "NOT_PREEMPT", "preemptVuln": "NOT_PREEMPTABLE" } },
        "suppFeat": "0",
    })
}

#[tokio::test]
async fn sm_policy_association() {
    let (root, pcf, _stop) = start(CONFIG).await;
    let client = SbiClient::new().unwrap();
    let url = format!("{root}/npcf-smpolicycontrol/v1/sm-policies");
    let created = client.post::<_, Value>(&url, &context()).await.unwrap();
    assert_eq!(created.status, StatusCode::CREATED);
    let location = created.headers[header::LOCATION].to_str().unwrap().to_string();
    assert!(location.starts_with(&url), "{location}");
    let decision = created.body.unwrap();
    let rule = &decision["sessRules"]["session-rule-1"];
    assert_eq!(
        rule["authSessAmbr"],
        json!({ "uplink": "200 Mbps", "downlink": "100 Mbps" })
    );
    assert_eq!(rule["authDefQos"]["5qi"], 8);
    assert_eq!(rule["authDefQos"]["arp"]["priorityLevel"], 8);
    assert_eq!(decision["suppFeat"], "0");
    assert_eq!(pcf.sm_policies.count(), 1);

    let read = client.get::<Value>(&location).await.unwrap().body.unwrap();
    assert_eq!(read["context"]["supi"], "imsi-001010000000001");
    assert_eq!(read["policy"], decision);

    // A lower subscribed Session-AMBR.
    let update = json!({ "subsSessAmbr": { "uplink": "10 Mbps", "downlink": "20 Mbps" } });
    let updated = client
        .post::<_, Value>(&format!("{location}/update"), &update)
        .await
        .unwrap()
        .body
        .unwrap();
    assert_eq!(
        updated["sessRules"]["session-rule-1"]["authSessAmbr"],
        json!({ "uplink": "10 Mbps", "downlink": "20 Mbps" })
    );

    let deleted = client
        .post::<_, Value>(&format!("{location}/delete"), &json!({}))
        .await
        .unwrap();
    assert_eq!(deleted.status, StatusCode::NO_CONTENT);
    assert_eq!(pcf.sm_policies.count(), 0);
    let Err(ClientError::Problem(p)) = client.get::<Value>(&location).await else {
        panic!("expected 404")
    };
    assert_eq!(p.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn sm_policy_needs_its_mandatory_ies() {
    let (root, _pcf, _stop) = start("").await;
    let client = SbiClient::new().unwrap();
    let mut body = context();
    body.as_object_mut().unwrap().remove("sliceInfo");
    let Err(ClientError::Problem(p)) = client
        .post::<_, Value>(&format!("{root}/npcf-smpolicycontrol/v1/sm-policies"), &body)
        .await
    else {
        panic!("expected an error")
    };
    assert_eq!(p.status, StatusCode::BAD_REQUEST);
    assert_eq!(p.cause(), Some("MANDATORY_IE_MISSING"));
}

#[tokio::test]
async fn am_policy_association() {
    let (root, pcf, _stop) = start(CONFIG).await;
    let client = SbiClient::new().unwrap();
    let request = json!({
        "notificationUri": "http://127.0.0.1:7781/namf-callback/v1/am-policy/1",
        "supi": "imsi-001010000000001",
        "accessType": "3GPP_ACCESS",
        "ueAmbr": { "uplink": "100 Mbps", "downlink": "1 Gbps" },
        "suppFeat": "",
    });
    let url = format!("{root}/npcf-am-policy-control/v1/policies");
    let created = client.post::<_, Value>(&url, &request).await.unwrap();
    assert_eq!(created.status, StatusCode::CREATED);
    let location = created.headers[header::LOCATION].to_str().unwrap().to_string();
    let policy = created.body.unwrap();
    assert_eq!(policy["rfsp"], 3);
    assert_eq!(policy["ueAmbr"], json!({ "uplink": "50 Mbps", "downlink": "1 Gbps" }));
    assert_eq!(policy["request"]["supi"], "imsi-001010000000001");
    assert_eq!(pcf.am_policies.count(), 1);

    let read = client.get::<Value>(&location).await.unwrap().body.unwrap();
    assert_eq!(read["rfsp"], 3);

    let update = json!({ "ueAmbr": { "uplink": "10 Mbps", "downlink": "10 Mbps" } });
    let updated = client
        .post::<_, Value>(&format!("{location}/update"), &update)
        .await
        .unwrap()
        .body
        .unwrap();
    assert_eq!(updated["ueAmbr"], json!({ "uplink": "10 Mbps", "downlink": "10 Mbps" }));

    let deleted = client.delete::<Value>(&location).await.unwrap();
    assert_eq!(deleted.status, StatusCode::NO_CONTENT);
    assert_eq!(pcf.am_policies.count(), 0);
}
