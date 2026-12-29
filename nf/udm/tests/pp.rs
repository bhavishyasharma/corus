//! Parameter provisioning (TS 29.503 §5.6) against a running UDM and UDR:
//! what an AF provisions for a UE is part of the data the AMF and SMF get,
//! and they are notified of it.

use std::time::Duration;

use chrono::{SecondsFormat, Utc};
use corus_sbi::client::{ClientError, SbiClient};
use corus_udm::Config;
use corus_udr::SubscriberStore;
use corus_udr::provision::{Profile, set_profile};
use corus_udr::store::Key;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};

const SUPI: &str = "imsi-001010000000001";
const GPSI: &str = "msisdn-15550000001";

struct Lab {
    root: String,
    client: SbiClient,
    store: SubscriberStore,
    callback: String,
    notified: UnboundedReceiver<Value>,
}

type Answer = Result<Value, (u16, String)>;

fn answer(r: Result<corus_sbi::client::SbiResponse<Value>, ClientError>) -> Answer {
    match r {
        Ok(r) => Ok(r.body.unwrap_or_default()),
        Err(ClientError::Problem(p)) => Err((p.status.as_u16(), p.cause().unwrap_or_default().to_string())),
        Err(e) => panic!("{e:?}"),
    }
}

fn error(status: u16, cause: &str) -> Answer {
    Err((status, cause.into()))
}

/// A UTC time so far from now.
fn time(from_now: Duration) -> String {
    (Utc::now() + from_now).to_rfc3339_opts(SecondsFormat::Millis, true)
}

impl Lab {
    async fn start() -> Lab {
        let store = SubscriberStore::memory();
        let profile = Profile {
            msisdn: Some("15550000001".into()),
            dnns: vec!["internet".into(), "ims".into()],
            ..Default::default()
        };
        set_profile(&store, SUPI, &profile).await.unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut config = Config::default();
        config.udr.api_root = Some(format!("http://{}", listener.local_addr().unwrap()));
        tokio::spawn(corus_udr::serve(listener, store.clone(), std::future::pending()));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let root = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(corus_udm::serve(listener, config, std::future::pending()));
        let (tx, notified) = unbounded_channel();
        let app = axum::Router::new().fallback(move |axum::Json(body): axum::Json<Value>| {
            let tx = tx.clone();
            async move {
                let _ = tx.send(body);
                http::StatusCode::NO_CONTENT
            }
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let callback = format!("http://{}/change", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await });
        Lab {
            root,
            client: SbiClient::new().unwrap(),
            store,
            callback,
            notified,
        }
    }

    fn pp(&self, path: &str) -> String {
        format!("{}/nudm-pp/v1/{path}", self.root)
    }

    async fn patch(&self, path: &str, patch: Value) -> Answer {
        answer(self.client.merge_patch(&self.pp(path), &patch).await)
    }

    async fn get(&self, path: &str) -> Answer {
        answer(self.client.get(&self.pp(path)).await)
    }

    async fn put(&self, path: &str, body: Value) -> Answer {
        answer(self.client.put(&self.pp(path), &body).await)
    }

    async fn sdm(&self, path: &str) -> Value {
        let at = format!("{}/nudm-sdm/v2/{SUPI}/{path}", self.root);
        self.client.get::<Value>(&at).await.unwrap().body.unwrap()
    }

    async fn subscribe(&self, resource: &str) {
        let sdm = format!("{}/nudm-sdm/v2/{SUPI}", self.root);
        let body = json!({
            "nfInstanceId": "5f8e7c1a-0000-4000-8000-00000000000a",
            "callbackReference": self.callback,
            "monitoredResourceUris": [format!("{sdm}/{resource}")],
        });
        self.client
            .post::<_, Value>(&format!("{sdm}/sdm-subscriptions"), &body)
            .await
            .unwrap();
    }

    /// The data of the next notification.
    async fn next(&mut self) -> Value {
        let mut body = tokio::time::timeout(Duration::from_secs(5), self.notified.recv())
            .await
            .expect("a notification")
            .unwrap();
        body["notifyItems"][0]["changes"][0]["newValue"].take()
    }
}

fn latency(seconds: i64) -> Value {
    json!({ "communicationCharacteristics": {
        "ppMaximumLatency": { "maximumLatency": seconds, "afInstanceId": "af1", "referenceId": 1 },
    } })
}

fn behaviour() -> Value {
    json!({ "expectedUeBehaviourParameters": {
        "afInstanceId": "af1", "referenceId": 2,
        "stationaryIndication": "STATIONARY", "periodicTime": 3600,
        "expectedUmts": [{ "nwAreaInfo": { "tais": [{ "plmnId": { "mcc": "001", "mnc": "01" }, "tac": "000001" }] } }],
    } })
}

#[tokio::test]
async fn expected_behaviour_for_the_amf_and_smf() {
    let mut lab = Lab::start().await;
    lab.subscribe("am-data").await;
    assert_eq!(lab.get(&format!("{GPSI}/pp-data")).await, error(404, "DATA_NOT_FOUND"));
    assert_eq!(
        lab.patch(&format!("{GPSI}/pp-data"), behaviour()).await,
        Ok(Value::Null)
    );
    assert_eq!(lab.get(&format!("{SUPI}/pp-data")).await, Ok(behaviour()));

    let am = lab.next().await;
    let expected = &am["expectedUeBehaviourList"];
    assert_eq!(expected["stationaryIndication"], "STATIONARY");
    assert!(expected["expectedUmts"].is_array());
    // Not who said so.
    assert!(expected.get("afInstanceId").is_none());
    assert_eq!(lab.sdm("am-data").await["expectedUeBehaviourList"], *expected);
    // For each DNN, without the UE's movement.
    let sm = lab.sdm("sm-data").await;
    for dnn in ["internet", "ims"] {
        assert_eq!(
            sm[0]["expectedUeBehavioursList"][dnn],
            json!({ "stationaryIndication": "STATIONARY", "periodicTime": 3600 })
        );
    }

    // One of them changed, one deleted.
    let change = json!({ "expectedUeBehaviourParameters": {
        "afInstanceId": "af1", "referenceId": 2, "periodicTime": 60, "expectedUmts": null,
    } });
    lab.patch(&format!("{SUPI}/pp-data"), change).await.unwrap();
    assert_eq!(
        lab.next().await["expectedUeBehaviourList"],
        json!({ "stationaryIndication": "STATIONARY", "periodicTime": 60 })
    );
    // All deleted.
    let none = json!({ "expectedUeBehaviourParameters": null });
    lab.patch(&format!("{SUPI}/pp-data"), none).await.unwrap();
    assert!(lab.next().await.get("expectedUeBehaviourList").is_none());
    assert_eq!(lab.get(&format!("{SUPI}/pp-data")).await, error(404, "DATA_NOT_FOUND"));
}

#[tokio::test]
async fn behaviour_with_confidence() {
    let lab = Lab::start().await;
    let at = format!("{SUPI}/pp-data");
    let with = |level: &str| {
        json!({ "expectedUeBehaviourExtension": {
            "afInstanceId": "af1", "referenceId": 1,
            "expectedUeBehaviourData": { "a": { "periodicTime": 5, "confidenceLevel": level } },
        } })
    };
    for level in ["1.01", "0.5", "-0.10", "2"] {
        assert_eq!(
            lab.patch(&at, with(level)).await,
            error(400, "CONFIDENCE_LEVEL_OUT_OF_RANGE"),
            "{level}"
        );
    }
    lab.patch(&at, with("0.80")).await.unwrap();
    // For consumers with ExpectedBehaviourMap, feature 17 of Nudm_SDM.
    let am = lab.sdm("am-data?supported-features=10000").await;
    assert_eq!(
        am["expectedUeBehaviourData"]["a"],
        json!({ "periodicTime": 5, "confidenceLevel": "0.80" })
    );
    let sm = lab.sdm("sm-data?supported-features=10000").await;
    assert_eq!(sm[0]["expectedUeBehaviourData"]["ims"]["a"]["periodicTime"], 5);
    assert!(lab.sdm("am-data").await.get("expectedUeBehaviourData").is_none());
}

#[tokio::test]
async fn communication_characteristics_of_several_afs() {
    let mut lab = Lab::start().await;
    lab.subscribe("am-data").await;
    lab.patch(&format!("{SUPI}/pp-data"), latency(7200)).await.unwrap();
    assert_eq!(lab.next().await["subsRegTimer"], 7200);

    let entry = json!({ "referenceId": 7, "communicationCharacteristics": {
        "maximumLatency": 1800, "maximumResponseTime": 30, "ppDlPacketCount": 5,
    } });
    let at = format!("{GPSI}/pp-data-store/af%402");
    assert_eq!(lab.get(&at).await, error(404, "CONTEXT_NOT_FOUND"));
    let created = lab.client.put::<_, Value>(&lab.pp(&at), &entry).await.unwrap();
    assert_eq!(created.status, 201);
    assert_eq!(created.headers["location"].to_str().unwrap(), lab.pp(&at));
    // The lowest latency.
    let am = lab.next().await;
    assert_eq!((&am["subsRegTimer"], &am["activeTime"]), (&json!(1800), &json!(30)));
    assert_eq!(
        lab.sdm("sm-data").await[0]["suggestedPacketNumDlList"]["internet"],
        json!({ "suggestedPacketNumDl": 5 })
    );
    assert_eq!(lab.get(&at).await, Ok(entry.clone()));
    let updated = lab.client.put::<_, Value>(&lab.pp(&at), &entry).await.unwrap();
    assert_eq!(updated.status, 204);
    lab.next().await;

    lab.client.delete::<Value>(&lab.pp(&at)).await.unwrap();
    let am = lab.next().await;
    assert_eq!(am["subsRegTimer"], 7200);
    assert!(am.get("activeTime").is_none());
    assert_eq!(
        answer(lab.client.delete(&lab.pp(&at)).await),
        error(404, "CONTEXT_NOT_FOUND")
    );
}

#[tokio::test]
async fn parameters_expire() {
    let mut lab = Lab::start().await;
    lab.subscribe("am-data").await;
    let mut patch = latency(600);
    patch["communicationCharacteristics"]["ppMaximumLatency"]["validityTime"] = json!(time(Duration::from_millis(700)));
    lab.patch(&format!("{SUPI}/pp-data"), patch).await.unwrap();
    assert_eq!(lab.next().await["subsRegTimer"], 600);
    // Told when they no longer count, and they are deleted.
    assert!(lab.next().await.get("subsRegTimer").is_none());
    let kept = lab.store.get(&Key::new(SUPI, "pp-data")).await.unwrap();
    assert_eq!(kept, Some(json!({})));

    let entry = json!({ "referenceId": 7, "validityTime": time(Duration::from_millis(700)),
        "communicationCharacteristics": { "maximumLatency": 60 } });
    lab.put(&format!("{SUPI}/pp-data-store/af1"), entry).await.unwrap();
    assert_eq!(lab.next().await["subsRegTimer"], 60);
    assert!(lab.next().await.get("subsRegTimer").is_none());
}

#[tokio::test]
async fn who_may_and_what() {
    let lab = Lab::start().await;
    let at = format!("{SUPI}/pp-data");
    let profile = json!({ "allowedMtcProviders": {
        "COMMUNICATION_CHARACTERISTICS": [{ "afId": "af1" }],
    } });
    lab.store
        .put(&Key::new(SUPI, "pp-profile-data"), profile)
        .await
        .unwrap();
    lab.patch(&at, latency(60)).await.unwrap();
    // For this part, no AF; and as the request says, another AF.
    assert_eq!(lab.patch(&at, behaviour()).await, error(403, "AF_NOT_ALLOWED"));
    let other = format!("{at}?af-instance-id=af2");
    assert_eq!(lab.patch(&other, latency(70)).await, error(403, "AF_NOT_ALLOWED"));
    assert_eq!(lab.get(&other).await, error(403, "AF_NOT_ALLOWED"));
    let entry = json!({ "referenceId": 1, "communicationCharacteristics": {} });
    assert_eq!(
        lab.put(&format!("{SUPI}/pp-data-store/af2"), entry.clone()).await,
        error(403, "AF_NOT_ALLOWED")
    );

    // What cannot be: a priority the UE has no subscription to, a latency
    // of nothing, a packet count's DNN without the count.
    let of = |c: Value| json!({ "communicationCharacteristics": c });
    assert_eq!(
        lab.patch(&at, of(json!({ "ppMpsMsgIndication": true }))).await,
        error(403, "MODIFICATION_NOT_ALLOWED")
    );
    assert_eq!(lab.patch(&at, latency(0)).await, error(400, "OPTIONAL_IE_INCORRECT"));
    let ext = json!({ "ppDlPacketCountExt": { "afInstanceId": "af1", "referenceId": 1, "dnn": "ims" } });
    assert_eq!(lab.patch(&at, of(ext)).await, error(400, "OPTIONAL_IE_INCORRECT"));
    let unnamed = json!({ "ppMaximumLatency": { "maximumLatency": 5 } });
    assert_eq!(lab.patch(&at, of(unnamed)).await, error(400, "MANDATORY_IE_MISSING"));

    // What is not supported is reported to a consumer that can be told.
    let mut some = latency(90);
    some["stnSr"] = json!("15551234567");
    let result = lab
        .patch(&format!("{at}?supported-features=1"), some.clone())
        .await
        .unwrap();
    assert_eq!(result["report"][0]["path"], "/stnSr");
    assert_eq!(lab.patch(&at, some).await, Ok(Value::Null));
    assert_eq!(lab.sdm("am-data").await["subsRegTimer"], 90);
    let mut ecs = entry;
    ecs["ecRestriction"] = json!({ "afInstanceId": "af1", "referenceId": 1 });
    assert_eq!(lab.put(&format!("{SUPI}/pp-data-store/af1"), ecs).await, error(501, ""));

    for (ue, status, cause) in [
        ("msisdn-1", 404, "USER_NOT_FOUND"),
        ("extgroupid-cars@af", 404, "GROUP_IDENTIFIER_NOT_FOUND"),
        ("anyUE", 501, ""),
    ] {
        assert_eq!(
            lab.patch(&format!("{ue}/pp-data"), latency(60)).await,
            error(status, cause)
        );
    }
}

/// The parameters are not in the operator's own data.
#[tokio::test]
async fn the_operators_data_stays() {
    let lab = Lab::start().await;
    let key = Key::new(SUPI, "am-data");
    let mut am = lab.store.get(&key).await.unwrap().unwrap();
    am["subsRegTimer"] = json!(3600);
    lab.store.put(&key, am.clone()).await.unwrap();
    lab.patch(&format!("{SUPI}/pp-data"), latency(60)).await.unwrap();
    assert_eq!(lab.sdm("am-data").await["subsRegTimer"], 60);
    assert_eq!(lab.store.get(&key).await.unwrap(), Some(am));
    let none = json!({ "communicationCharacteristics": { "ppMaximumLatency": null } });
    lab.patch(&format!("{SUPI}/pp-data"), none).await.unwrap();
    assert_eq!(lab.sdm("am-data").await["subsRegTimer"], 3600);
}
