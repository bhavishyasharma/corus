//! Nudm_MT (TS 29.503 §5.8) against a running UDM and UDR, without an AMF
//! to ask: what the UDM knows itself, and what is not found. With an AMF
//! it is in the AMF's tests.

use corus_sbi::client::{ClientError, SbiClient};
use corus_udm::Config;
use corus_udr::SubscriberStore;
use corus_udr::provision::{Profile, set_profile};
use corus_udr::store::Key;
use serde_json::{Value, json};
use tokio::net::TcpListener;

const SUPI: &str = "imsi-001010000000001";
const AMF: &str = "5f8e7c1a-0000-4000-8000-00000000000a";

struct Lab {
    root: String,
    client: SbiClient,
    store: SubscriberStore,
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

impl Lab {
    async fn start() -> Lab {
        let store = SubscriberStore::memory();
        let profile = Profile {
            msisdn: Some("15550000001".into()),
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
        Lab {
            root,
            client: SbiClient::new().unwrap(),
            store,
        }
    }

    async fn info(&self, ue: &str, query: &str) -> Answer {
        answer(self.client.get(&format!("{}/nudm-mt/v1/{ue}{query}", self.root)).await)
    }

    async fn locate(&self, ue: &str, request: Value) -> Answer {
        let at = format!("{}/nudm-mt/v1/{ue}/loc-info/provide-loc-info", self.root);
        answer(self.client.post(&at, &request).await)
    }

    async fn register(&self) {
        let body = json!({
            "amfInstanceId": AMF, "deregCallbackUri": "http://127.0.0.1:1/dereg", "ratType": "NR",
            "guami": { "plmnId": { "mcc": "001", "mnc": "02" }, "amfId": "cafe00" },
            "initialRegistrationInd": true, "ueSrvccCapability": true,
        });
        let at = format!("{}/nudm-uecm/v1/{SUPI}/registrations/amf-3gpp-access", self.root);
        self.client.put::<_, Value>(&at, &body).await.unwrap();
    }
}

#[tokio::test]
async fn ue_information() {
    let lab = Lab::start().await;
    assert_eq!(lab.info(SUPI, "").await, error(400, "MANDATORY_QUERY_PARAM_MISSING"));
    assert_eq!(lab.info(SUPI, "?fields=other").await, error(400, "INVALID_QUERY_PARAM"));
    for unknown in ["imsi-001010000000009", "msisdn-15550000001"] {
        assert_eq!(
            lab.info(unknown, "?fields=userState").await,
            error(404, "USER_NOT_FOUND")
        );
    }

    // Not registered.
    assert_eq!(
        lab.info(SUPI, "?fields=tadsInfo,userState,5gSrvccInfo").await,
        Ok(json!({ "userState": "DEREGISTERED" }))
    );
    assert_eq!(lab.info(SUPI, "?fields=tadsInfo").await, error(404, "DATA_NOT_FOUND"));

    // Registered, with an AMF that cannot be asked.
    lab.register().await;
    let key = lab
        .store
        .all(SUPI)
        .await
        .unwrap()
        .into_iter()
        .find(|(k, _)| k.resource == "am-data")
        .unwrap();
    let (key, mut am): (Key, Value) = key;
    am["stnSr"] = json!("15551234567");
    lab.store.put(&key, am).await.unwrap();
    assert_eq!(
        lab.info(SUPI, "?fields=%2FtadsInfo,%2FuserState,%2F5gSrvccInfo").await,
        Ok(json!({
            "userState": "NOT_PROVIDED_FROM_AMF",
            "5gSrvccInfo": { "ue5GSrvccCapability": true, "stnSr": "15551234567" },
        }))
    );
}

#[tokio::test]
async fn location_information() {
    let lab = Lab::start().await;
    let nodes = json!({ "reqServingNode": true });
    assert_eq!(
        lab.locate("imsi-001010000000009", nodes.clone()).await,
        error(404, "USER_NOT_FOUND")
    );
    assert_eq!(lab.locate(SUPI, nodes.clone()).await, error(404, "DATA_NOT_FOUND"));
    assert_eq!(
        lab.locate(SUPI, json!({ "req5gsLoc": "yes" })).await,
        error(400, "MANDATORY_IE_INCORRECT")
    );

    lab.register().await;
    let serving = json!({ "vPlmnId": { "mcc": "001", "mnc": "02" }, "amfInstanceId": AMF });
    assert_eq!(lab.locate(SUPI, nodes).await, Ok(serving));
    // The AMF cannot be asked.
    assert_eq!(
        lab.locate(SUPI, json!({ "req5gsLoc": true })).await,
        error(404, "DATA_NOT_FOUND")
    );
}
