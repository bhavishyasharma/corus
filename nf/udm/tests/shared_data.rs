//! Shared data (TS 29.503 §5.2.2.2.15, §5.2.2.3.3) against a running UDM and
//! UDR: read by reference or combined with a subscriber's own, and
//! subscriptions to it.

use std::time::Duration;

use corus_sbi::client::{ClientError, SbiClient};
use corus_sbi::nrf::percent;
use corus_udm::Config;
use corus_udr::SubscriberStore;
use corus_udr::provision::{Profile, delete_shared_data, set_profile, set_shared_data};
use corus_udr::store::Key;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};

const SUPI: &str = "imsi-001010000000001";
const NF: &str = "5f8e7c1a-0000-4000-8000-00000000000a";

struct Lab {
    root: String,
    client: SbiClient,
    store: SubscriberStore,
    callback: String,
    notified: UnboundedReceiver<Value>,
}

/// A subscriber whose slices, RAT restrictions and `internet` DNN are
/// shared, and whose UE-AMBR and `ims` DNN are its own.
async fn provision(store: &SubscriberStore) {
    let profile = Profile {
        dnns: vec!["internet".into(), "ims".into()],
        ..Default::default()
    };
    set_profile(store, SUPI, &profile).await.unwrap();
    let get = |resource: &'static str| async move { store.get(&Key::new(SUPI, resource)).await.unwrap().unwrap() };
    let mut am = get("am-data").await;
    let nssai = am.as_object_mut().unwrap().remove("nssai").unwrap();
    am["sharedAmDataIds"] = json!(["00101-gold"]);
    let mut sm = get("sm-data").await;
    let internet = sm[0]["dnnConfigurations"]
        .as_object_mut()
        .unwrap()
        .remove("internet")
        .unwrap();
    sm[0]["sharedDnnConfigurationsId"] = json!("00101-dnn");
    let selection = get("smf-selection-subscription-data").await;
    for doc in [
        json!({ "sharedDataId": "00101-gold", "sharedAmData": {
            "nssai": nssai, "ratRestrictions": ["EUTRA"],
            "subscribedUeAmbr": { "uplink": "9 Gbps", "downlink": "9 Gbps" },
        } }),
        json!({ "sharedDataId": "00101-dnn", "sharedDnnConfigurations": { "internet": internet } }),
        json!({ "sharedDataId": "00101-sel", "sharedSnssaiInfos": selection["subscribedSnssaiInfos"] }),
    ] {
        set_shared_data(store, doc).await.unwrap();
    }
    for (resource, doc) in [
        ("am-data", am),
        ("sm-data", sm),
        (
            "smf-selection-subscription-data",
            json!({ "sharedSnssaiInfosId": "00101-sel" }),
        ),
    ] {
        store.put(&Key::new(SUPI, resource), doc).await.unwrap();
    }
}

fn gold(rfsp: u16) -> Value {
    json!({ "sharedDataId": "00101-gold", "sharedAmData": { "rfspIndex": rfsp } })
}

impl Lab {
    async fn start() -> Lab {
        let store = SubscriberStore::memory();
        provision(&store).await;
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
        let callback = format!("http://{}/sdm-change", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await });
        Lab {
            root,
            client: SbiClient::new().unwrap(),
            store,
            callback,
            notified,
        }
    }

    fn sdm(&self, path: &str) -> String {
        format!("{}/nudm-sdm/v2/{path}", self.root)
    }

    async fn get(&self, path: &str) -> Value {
        self.client.get::<Value>(&self.sdm(path)).await.unwrap().body.unwrap()
    }

    /// Subscribe in the collection `at`: the subscription's URI, and the
    /// answer.
    async fn subscribe(&self, at: &str, resources: &[&str], more: Value) -> Result<(String, Value), ClientError> {
        let mut body = json!({
            "nfInstanceId": NF,
            "callbackReference": self.callback,
            "monitoredResourceUris": resources.iter().map(|r| self.sdm(r)).collect::<Vec<_>>(),
        });
        body.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        let r = self.client.post::<_, Value>(&self.sdm(at), &body).await?;
        assert_eq!(r.status.as_u16(), 201);
        Ok((r.headers["location"].to_str().unwrap().to_string(), r.body.unwrap()))
    }

    async fn next(&mut self) -> Value {
        tokio::time::timeout(Duration::from_secs(5), self.notified.recv())
            .await
            .expect("a notification")
            .unwrap()
    }

    /// Nothing more is notified.
    async fn silent(&mut self) {
        let more = tokio::time::timeout(Duration::from_millis(300), self.notified.recv()).await;
        assert!(more.is_err(), "{more:?}");
    }
}

fn problem(e: ClientError) -> (u16, Option<String>) {
    match e {
        ClientError::Problem(p) => (p.status.as_u16(), p.cause().map(str::to_string)),
        other => panic!("expected a problem, got {other:?}"),
    }
}

fn dnns(entry: &Value) -> Vec<&String> {
    let mut dnns: Vec<_> = entry["dnnConfigurations"].as_object().unwrap().keys().collect();
    dnns.sort();
    dnns
}

#[tokio::test]
async fn data_with_shared_data() {
    let lab = Lab::start().await;
    let am = lab.get(&format!("{SUPI}/am-data")).await;
    assert_eq!(am["nssai"]["defaultSingleNssais"], json!([{ "sst": 1 }]));
    assert_eq!(am["subscribedUeAmbr"]["uplink"], "1 Gbps", "its own");
    assert!(am.get("sharedAmDataIds").is_none() && am.get("supportedFeatures").is_none());
    assert_eq!(lab.get(&format!("{SUPI}/nssai")).await, am["nssai"]);
    let selection = lab.get(&format!("{SUPI}/smf-select-data")).await;
    assert_eq!(
        selection["subscribedSnssaiInfos"]["01"]["dnnInfos"][0]["dnn"],
        "internet"
    );
    let sm = lab.get(&format!("{SUPI}/sm-data?dnn=internet")).await;
    assert_eq!(dnns(&sm[0]), ["internet"]);
    let sets = lab.get(&format!("{SUPI}?dataset-names=AM,SM")).await;
    assert_eq!(sets["amData"], am);
    assert_eq!(dnns(&sets["smData"][0]), ["ims", "internet"]);

    // To a consumer that supports shared data, the references.
    let feature = "supported-features=1";
    let am = lab.get(&format!("{SUPI}/am-data?{feature}")).await;
    assert_eq!(am["sharedAmDataIds"], json!(["00101-gold"]));
    assert_eq!(am["supportedFeatures"], "1");
    assert!(am.get("nssai").is_none() && am.get("sharedDataList").is_none());
    let am = lab
        .get(&format!("{SUPI}/am-data?{feature}&shared-data-ids=00101-x"))
        .await;
    assert_eq!(am["sharedDataList"][0]["sharedDataId"], "00101-gold");
    let am = lab
        .get(&format!("{SUPI}/am-data?{feature}&shared-data-ids=00101-gold"))
        .await;
    assert!(am.get("sharedDataList").is_none(), "it has it");
    let sm = lab.get(&format!("{SUPI}/sm-data?{feature}&dnn=internet")).await;
    assert_eq!(sm[0]["sharedDnnConfigurationsId"], "00101-dnn");

    let both = lab
        .get("shared-data?shared-data-ids=00101-gold,00101-none,00101-dnn")
        .await;
    let ids: Vec<_> = both
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["sharedDataId"].as_str().unwrap())
        .collect();
    assert_eq!(ids, ["00101-dnn", "00101-gold"]);
    assert_eq!(lab.get("shared-data/00101-gold").await, both[1]);
    let odd = "00101-a b/é";
    set_shared_data(&lab.store, json!({ "sharedDataId": odd }))
        .await
        .unwrap();
    assert_eq!(
        lab.get(&format!("shared-data/{}", percent(odd))).await["sharedDataId"],
        odd
    );
    for (path, status, cause) in [
        ("shared-data?shared-data-ids=00101-none", 404, "DATA_NOT_FOUND"),
        ("shared-data/00101-none", 404, "DATA_NOT_FOUND"),
        ("shared-data", 400, "MANDATORY_QUERY_PARAM_MISSING"),
    ] {
        let e = lab.client.get::<Value>(&lab.sdm(path)).await.unwrap_err();
        assert_eq!(problem(e), (status, Some(cause.into())), "{path}");
    }

    // Shared restrictions hold.
    let url = format!("{}/nudm-uecm/v1/{SUPI}/registrations/amf-3gpp-access", lab.root);
    let registration = json!({
        "amfInstanceId": NF, "deregCallbackUri": "http://127.0.0.1:1/dereg", "ratType": "EUTRA",
        "guami": { "plmnId": { "mcc": "001", "mnc": "01" }, "amfId": "cafe00" },
    });
    let e = lab.client.put::<_, Value>(&url, &registration).await.unwrap_err();
    assert_eq!(problem(e), (403, Some("RAT_NOT_ALLOWED".into())));
}

#[tokio::test]
async fn subscriptions_to_shared_data() {
    let mut lab = Lab::start().await;
    let at = "shared-data-subscriptions";
    let (uri, created) = lab
        .subscribe(at, &["shared-data/00101-gold"], json!({ "immediateReport": true }))
        .await
        .unwrap();
    let id = created["subscriptionId"].as_str().unwrap();
    assert_eq!(uri, lab.sdm(&format!("{at}/{id}")));
    assert_eq!(created["report"], json!([lab.get("shared-data/00101-gold").await]));

    set_shared_data(&lab.store, gold(3)).await.unwrap();
    let n = lab.next().await;
    assert_eq!(n["subscriptionId"], id);
    assert_eq!(n["notifyItems"][0]["resourceId"], lab.sdm("shared-data/00101-gold"));
    assert_eq!(n["notifyItems"][0]["changes"][0]["newValue"], gold(3));

    // Other shared data instead, named as a list.
    let list = lab.sdm("shared-data?shared-data-ids=00101-dnn,00101-sel");
    let r = lab
        .client
        .merge_patch::<_, Value>(&uri, &json!({ "monitoredResourceUris": [list] }))
        .await
        .unwrap();
    assert_eq!(r.status.as_u16(), 200);
    set_shared_data(&lab.store, gold(4)).await.unwrap();
    delete_shared_data(&lab.store, "00101-sel").await.unwrap();
    let n = lab.next().await;
    assert_eq!(n["notifyItems"][0]["resourceId"], "/nudm-sdm/v2/shared-data/00101-sel");
    assert_eq!(n["notifyItems"][0]["changes"][0]["op"], "REMOVE");

    // Not a UE's subscription, nor a UE's one here.
    let missing = (404, Some("SUBSCRIPTION_NOT_FOUND".to_string()));
    let e = lab
        .client
        .delete::<Value>(&lab.sdm(&format!("{SUPI}/sdm-subscriptions/{id}")))
        .await;
    assert_eq!(problem(e.unwrap_err()), missing);
    let of_ue = format!("{SUPI}/sdm-subscriptions");
    let (_, body) = lab
        .subscribe(&of_ue, &[&format!("{SUPI}/sms-data")], json!({}))
        .await
        .unwrap();
    let other = lab.sdm(&format!("{at}/{}", body["subscriptionId"].as_str().unwrap()));
    assert_eq!(problem(lab.client.delete::<Value>(&other).await.unwrap_err()), missing);

    lab.client.delete::<Value>(&uri).await.unwrap();
    assert_eq!(problem(lab.client.delete::<Value>(&uri).await.unwrap_err()), missing);
    set_shared_data(&lab.store, json!({ "sharedDataId": "00101-dnn" }))
        .await
        .unwrap();
    lab.silent().await;

    for (resource, expected) in [
        ("shared-data/00101-none", (404, "DATA_NOT_FOUND")),
        (&*format!("{SUPI}/am-data"), (400, "MANDATORY_IE_INCORRECT")),
    ] {
        let e = lab.subscribe(at, &[resource], json!({})).await.unwrap_err();
        assert_eq!(problem(e), (expected.0, Some(expected.1.into())), "{resource}");
    }
}

#[tokio::test]
async fn a_ues_data_changes_with_the_shared_data() {
    let mut lab = Lab::start().await;
    let at = format!("{SUPI}/sdm-subscriptions");
    let (am, nssai) = (format!("{SUPI}/am-data"), format!("{SUPI}/nssai"));
    // One that supports shared data is not notified of it.
    let (by_reference, _) = lab
        .subscribe(&at, &[&am], json!({ "supportedFeatures": "1" }))
        .await
        .unwrap();
    let (_, combined) = lab.subscribe(&at, &[&am, &nssai], json!({})).await.unwrap();
    set_shared_data(&lab.store, gold(3)).await.unwrap();
    let n = lab.next().await;
    assert_eq!(n["subscriptionId"], combined["subscriptionId"]);
    let items = n["notifyItems"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    assert_eq!(items[0]["resourceId"], lab.sdm(&am));
    let value = &items[0]["changes"][0]["newValue"];
    assert_eq!(value["rfspIndex"], 3);
    assert_eq!(value["subscribedUeAmbr"]["uplink"], "1 Gbps");
    assert!(value.get("sharedAmDataIds").is_none());
    assert_eq!(items[1]["resourceId"], lab.sdm(&nssai));
    assert_eq!(items[1]["changes"][0]["op"], "REMOVE");
    lab.silent().await;

    // The UE's data refers to other shared data: that is followed.
    lab.client.delete::<Value>(&by_reference).await.unwrap();
    let silver = |rfsp: u16| json!({ "sharedDataId": "00101-silver", "sharedAmData": { "rfspIndex": rfsp } });
    set_shared_data(&lab.store, silver(5)).await.unwrap();
    let own = json!({ "sharedAmDataIds": ["00101-silver"] });
    lab.store.put(&Key::new(SUPI, "am-data"), own).await.unwrap();
    let uri = lab.sdm(&am);
    let rfsp = |n: Value| {
        let items = n["notifyItems"].as_array().unwrap().clone();
        let am = items.iter().find(|i| i["resourceId"] == uri.as_str()).unwrap();
        am["changes"][0]["newValue"]["rfspIndex"].clone()
    };
    let n = lab.next().await;
    assert_eq!(rfsp(n), 5);
    set_shared_data(&lab.store, silver(6)).await.unwrap();
    let n = lab.next().await;
    assert_eq!(rfsp(n), 6);
    set_shared_data(&lab.store, gold(7)).await.unwrap();
    lab.silent().await;
}
