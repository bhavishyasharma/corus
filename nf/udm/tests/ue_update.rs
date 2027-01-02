//! Steering of roaming and UE parameters update in the access and mobility
//! data, against a running UDM and UDR and a stand-in AUSF.

use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::{Path, State};
use axum::routing::post;
use corus_sbi::client::SbiClient;
use corus_udm::Config;
use corus_udr::SubscriberStore;
use corus_udr::provision::{Profile, set_profile};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

const SUPI: &str = "imsi-001010000000001";
const XMAC: &str = "00112233445566778899aabbccddeeff";

/// What the stand-in AUSF was asked to protect.
type Asked = Arc<Mutex<Vec<(String, Value)>>>;

/// An AUSF that answers every request with fixed MACs and counter 1.
async fn ausf(asked: Asked) -> String {
    async fn protect(
        State(asked): State<Asked>,
        Path((service, _supi, op)): Path<(String, String, String)>,
        axum::Json(body): axum::Json<Value>,
    ) -> axum::Json<Value> {
        asked.lock().unwrap().push((op.clone(), body));
        axum::Json(match service.as_str() {
            "nausf-sorprotection" => {
                json!({ "sorMacIausf": "aa".repeat(16), "counterSor": "0001", "sorXmacIue": XMAC })
            }
            _ => json!({ "upuMacIausf": "bb".repeat(16), "counterUpu": "0001", "upuXmacIue": XMAC }),
        })
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let root = format!("http://{}", listener.local_addr().unwrap());
    let app = Router::new()
        .route("/{service}/v1/{supi}/{op}", post(protect))
        .with_state(asked);
    tokio::spawn(async move { axum::serve(listener, app).await });
    root
}

struct Core {
    sdm: String,
    udr: String,
    store: SubscriberStore,
    client: SbiClient,
    asked: Asked,
    _stops: Vec<oneshot::Sender<()>>,
}

async fn start() -> Core {
    let store = SubscriberStore::memory();
    set_profile(&store, SUPI, &Profile::default()).await.unwrap();
    let udr_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let udr_root = format!("http://{}", udr_listener.local_addr().unwrap());
    let (udr_stop, udr_stopped) = oneshot::channel();
    tokio::spawn(corus_udr::serve(udr_listener, store.clone(), async {
        let _ = udr_stopped.await;
    }));
    let asked = Asked::default();
    let mut config = Config::default();
    config.udr.api_root = Some(udr_root.clone());
    config.ausf.api_root = Some(ausf(asked.clone()).await);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sdm = format!("http://{}/nudm-sdm/v2", listener.local_addr().unwrap());
    let (stop, stopped) = oneshot::channel();
    tokio::spawn(corus_udm::serve(listener, config, async {
        let _ = stopped.await;
    }));
    Core {
        sdm,
        udr: format!("{udr_root}/nudr-dr/v2/subscription-data/{SUPI}"),
        store,
        client: SbiClient::new().unwrap(),
        asked,
        _stops: vec![udr_stop, stop],
    }
}

impl Core {
    /// Provision attributes of the UE's access and mobility data.
    async fn provision(&self, fields: Value) {
        let key = corus_udr::store::Key::new(SUPI, "am-data");
        let mut am = self.store.get(&key).await.unwrap().unwrap();
        for (k, v) in fields.as_object().unwrap() {
            am[k] = v.clone();
        }
        self.store.put(&key, am).await.unwrap();
    }

    async fn am_data(&self, plmn: Option<(&str, &str)>) -> Value {
        let url = match plmn {
            Some((mcc, mnc)) => format!(
                "{}/{SUPI}/am-data?plmn-id=%7B%22mcc%22%3A%22{mcc}%22%2C%22mnc%22%3A%22{mnc}%22%7D",
                self.sdm
            ),
            None => format!("{}/{SUPI}/am-data", self.sdm),
        };
        self.client.get::<Value>(&url).await.unwrap().body.unwrap()
    }

    async fn sent(&self, what: &str) -> Value {
        let url = format!("{}/ue-update-confirmation-data/{what}", self.udr);
        self.client.get::<Value>(&url).await.unwrap().body.unwrap()
    }

    async fn ack(&self, what: &str, body: Value) {
        let url = format!("{}/{SUPI}/am-data/{what}", self.sdm);
        let response = self.client.put::<_, Value>(&url, &body).await.unwrap();
        assert_eq!(response.status, http::StatusCode::NO_CONTENT);
    }

    fn asked(&self) -> Vec<(String, Value)> {
        std::mem::take(&mut *self.asked.lock().unwrap())
    }
}

const TIME: &str = "2026-12-23T10:00:00Z";

#[tokio::test]
async fn steering_of_roaming() {
    let core = start().await;
    let steering = json!([{ "plmnId": { "mcc": "001", "mnc": "02" }, "accessTechList": ["NR"] }]);
    core.provision(json!({
        "sorInfo": { "ackInd": true, "provisioningTime": TIME, "steeringContainer": steering },
        "sorInfoExpectInd": true,
        "sorUpdateIndicatorList": ["INITIAL_REGISTRATION"],
    }))
    .await;

    // In the HPLMN: none of it.
    let home = core.am_data(Some(("001", "01"))).await;
    for field in ["sorInfo", "sorInfoExpectInd", "sorUpdateIndicatorList"] {
        assert!(home.get(field).is_none(), "{field} in the HPLMN");
    }
    // Nor in an SNPN, where no UE roams (TS 23.501 §5.30.2.9.3).
    let snpn = "%7B%22mcc%22%3A%22001%22%2C%22mnc%22%3A%2202%22%2C%22nid%22%3A%22000007ed9d5%22%7D";
    let url = format!("{}/{SUPI}/am-data?plmn-id={snpn}", core.sdm);
    let in_snpn = core.client.get::<Value>(&url).await.unwrap().body.unwrap();
    for field in ["sorInfo", "sorInfoExpectInd", "sorUpdateIndicatorList"] {
        assert!(in_snpn.get(field).is_none(), "{field} in an SNPN");
    }
    assert!(core.asked().is_empty());

    // In a VPLMN: protected by the AUSF.
    let visiting = core.am_data(Some(("001", "02"))).await;
    let sor = &visiting["sorInfo"];
    assert_eq!(sor["sorMacIausf"], "aa".repeat(16));
    assert_eq!(sor["countersor"], "0001");
    assert_eq!(sor["ackInd"], true);
    assert_eq!(sor["steeringContainer"], steering);
    assert_eq!(visiting["sorUpdateIndicatorList"], json!(["INITIAL_REGISTRATION"]));
    assert!(visiting.get("sorInfoExpectInd").is_none());
    let asked = core.asked();
    assert_eq!(asked[0].0, "ue-sor");
    assert_eq!(asked[0].1, json!({ "ackInd": true, "steeringContainer": steering }));
    let sent = core.sent("sor-data").await;
    assert_eq!(sent["ueUpdateStatus"], "WAITING_FOR_ACK");
    assert_eq!(sent["sorXmacIue"], XMAC);

    // A wrong MAC from the UE, then the right one.
    core.ack(
        "sor-ack",
        json!({ "provisioningTime": TIME, "sorMacIue": "ff".repeat(16) }),
    )
    .await;
    assert_eq!(core.sent("sor-data").await["ueUpdateStatus"], "NEGATIVE_ACK_RECEIVED");
    core.ack(
        "sor-ack",
        json!({ "provisioningTime": TIME, "sorMacIue": XMAC.to_uppercase() }),
    )
    .await;
    assert_eq!(core.sent("sor-data").await["ueUpdateStatus"], "ACK_RECEIVED");
    // An acknowledgement of earlier information changes nothing.
    core.ack(
        "sor-ack",
        json!({ "provisioningTime": "2026-12-01T00:00:00Z", "sorMacIue": "00".repeat(16) }),
    )
    .await;
    assert_eq!(core.sent("sor-data").await["ueUpdateStatus"], "ACK_RECEIVED");

    // The AMF asks again for the UE registering anew.
    let url = format!("{}/{SUPI}/am-data/update-sor", core.sdm);
    let updated = core
        .client
        .post::<_, Value>(&url, &json!({ "vplmnId": { "mcc": "001", "mnc": "02" } }))
        .await
        .unwrap()
        .body
        .unwrap();
    assert_eq!(updated["steeringContainer"], steering);
    assert_eq!(core.asked().len(), 1);

    // Nothing provisioned, but the UE expects it: 'no change'.
    core.provision(json!({ "sorInfo": null })).await;
    let key = corus_udr::store::Key::new(SUPI, "am-data");
    let mut am = core.store.get(&key).await.unwrap().unwrap();
    am.as_object_mut().unwrap().remove("sorInfo");
    core.store.put(&key, am).await.unwrap();
    let visiting = core.am_data(Some(("001", "02"))).await;
    assert_eq!(visiting["sorInfo"]["ackInd"], false);
    assert!(visiting["sorInfo"].get("steeringContainer").is_none());
    assert_eq!(core.asked()[0].1, json!({ "ackInd": false }));
    assert_eq!(core.sent("sor-data").await["ueUpdateStatus"], "SENT_NO_ACK_REQUIRED");
}

#[tokio::test]
async fn ue_parameters_update() {
    let core = start().await;
    let list = json!([{ "routingId": "12" }]);
    core.provision(json!({
        "upuInfo": { "upuDataList": list, "upuAckInd": true, "upuRegInd": false, "provisioningTime": TIME },
    }))
    .await;

    let am = core.am_data(None).await;
    let upu = &am["upuInfo"];
    assert_eq!(upu["upuMacIausf"], "bb".repeat(16));
    assert_eq!(upu["counterUpu"], "0001");
    assert_eq!(upu["upuDataList"], list);
    assert_eq!(
        core.asked()[0],
        ("ue-upu".to_string(), json!({ "upuAckInd": true, "upuDataList": list }))
    );

    // Until the UE acknowledges it, the AMF gets it again.
    assert!(core.am_data(None).await.get("upuInfo").is_some());
    core.ack("upu-ack", json!({ "provisioningTime": TIME, "upuMacIue": XMAC }))
        .await;
    assert_eq!(core.sent("upu-data").await["ueUpdateStatus"], "ACK_RECEIVED");
    core.asked();
    assert!(core.am_data(None).await.get("upuInfo").is_none());
    assert!(core.asked().is_empty());
}
