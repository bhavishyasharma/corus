//! Feature negotiation (TS 29.500 §6.6.2, TS 29.503 §6.1.8, §6.2.8),
//! conditional GET and trace data, against a running UDM and UDR.

use std::time::Duration;

use corus_sbi::client::{ClientError, SbiClient};
use corus_sbi::nrf::percent;
use corus_udm::Config;
use corus_udr::SubscriberStore;
use corus_udr::provision::{Profile, set_profile, set_shared_data, set_trace};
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

impl Lab {
    /// A subscriber of two slices, one of them subject to slice-specific
    /// authentication.
    async fn start() -> Lab {
        let store = SubscriberStore::memory();
        let profile = Profile {
            slices: vec!["1".into(), "1:000001".into()],
            nssaa_slices: vec!["1:000001".into()],
            ..Default::default()
        };
        set_profile(&store, SUPI, &profile).await.unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut config = Config::default();
        config.udr.api_root = Some(format!("http://{}", listener.local_addr().unwrap()));
        config.sdm.cache_max_age = 30;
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

    fn uecm(&self, path: &str) -> String {
        format!("{}/nudm-uecm/v1/{SUPI}/registrations/{path}", self.root)
    }

    async fn get(&self, path: &str) -> Value {
        self.client.get::<Value>(&self.sdm(path)).await.unwrap().body.unwrap()
    }

    async fn subscribe(&self, resources: &[&str], more: Value) -> (String, Value) {
        let mut body = json!({
            "nfInstanceId": NF,
            "callbackReference": self.callback,
            "monitoredResourceUris": resources.iter().map(|r| self.sdm(&format!("{SUPI}/{r}"))).collect::<Vec<_>>(),
        });
        body.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        let at = self.sdm(&format!("{SUPI}/sdm-subscriptions"));
        let r = self.client.post::<_, Value>(&at, &body).await.unwrap();
        (r.headers["location"].to_str().unwrap().to_string(), r.body.unwrap())
    }

    async fn next(&mut self) -> Value {
        tokio::time::timeout(Duration::from_secs(5), self.notified.recv())
            .await
            .expect("a notification")
            .unwrap()
    }

    async fn change(&self, resource: &'static str, change: impl FnOnce(&mut Value)) {
        let key = Key::new(SUPI, resource);
        let mut doc = self.store.get(&key).await.unwrap().unwrap();
        change(&mut doc);
        self.store.put(&key, doc).await.unwrap();
    }
}

fn problem(e: ClientError) -> (u16, Option<String>) {
    match e {
        ClientError::Problem(p) => (p.status.as_u16(), p.cause().map(str::to_string)),
        other => panic!("expected a problem, got {other:?}"),
    }
}

fn registration() -> Value {
    json!({
        "amfInstanceId": NF, "deregCallbackUri": "http://127.0.0.1:1/dereg", "ratType": "NR",
        "guami": { "plmnId": { "mcc": "001", "mnc": "01" }, "amfId": "cafe00" },
    })
}

#[tokio::test]
async fn slices_to_authenticate_are_for_consumers_that_can() {
    let mut lab = Lab::start().await;
    let (open, both) = (
        json!([{ "sst": 1 }]),
        json!([{ "sst": 1 }, { "sst": 1, "sd": "000001" }]),
    );
    let marked = json!({ "01-000001": { "requiredAuthnAuthz": true } });
    let am = lab.get(&format!("{SUPI}/am-data")).await;
    assert_eq!(am["nssai"], json!({ "defaultSingleNssais": open }));
    assert!(am.get("supportedFeatures").is_none());
    assert_eq!(lab.get(&format!("{SUPI}/nssai")).await, am["nssai"]);
    // Features 4 and 40: only the first is one the UDM knows.
    let am = lab.get(&format!("{SUPI}/am-data?supported-features=8000000008")).await;
    assert_eq!(am["supportedFeatures"], "8");
    assert_eq!(
        am["nssai"],
        json!({ "defaultSingleNssais": both, "additionalSnssaiData": marked })
    );
    let nssai = lab.get(&format!("{SUPI}/nssai?supported-features=8")).await;
    assert_eq!(nssai["supportedFeatures"], "8");
    assert_eq!(nssai["defaultSingleNssais"], both);
    let sets = lab
        .get(&format!("{SUPI}?dataset-names=AM,SM&supported-features=8"))
        .await;
    assert_eq!(sets["amData"], am);

    // So in reports and notifications, by the subscription's features.
    for (features, slices) in [(None, &open), (Some("8"), &both)] {
        let mut more = json!({ "immediateReport": true });
        if let Some(features) = features {
            more["supportedFeatures"] = json!(features);
        }
        let (uri, body) = lab.subscribe(&["am-data", "nssai"], more).await;
        assert_eq!(body["supportedFeatures"].as_str(), features);
        assert_eq!(body["report"]["amData"]["nssai"]["defaultSingleNssais"], *slices);
        lab.change("am-data", |am| am["rfspIndex"] = json!(3)).await;
        let n = lab.next().await;
        let values: Vec<_> = n["notifyItems"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| &i["changes"][0]["newValue"])
            .collect();
        assert_eq!(values[0]["defaultSingleNssais"], *slices);
        assert_eq!(values[1]["nssai"]["defaultSingleNssais"], *slices);
        lab.client.delete::<Value>(&uri).await.unwrap();
    }
}

#[tokio::test]
async fn shared_data_as_far_as_the_consumer_supports_it() {
    let lab = Lab::start().await;
    for (id, rfsp) in [("00101-a", 3), ("00101-b", 4)] {
        let doc = json!({
            "sharedDataId": id,
            "sharedAmData": { "rfspIndex": rfsp },
            "treatmentInstructions": { "/sharedAmData/rfspIndex": "OVERWRITE" },
        });
        set_shared_data(&lab.store, doc).await.unwrap();
    }
    let dnn = json!({ "sharedDataId": "00101-d", "sharedDnnConfigurations": {} });
    set_shared_data(&lab.store, dnn).await.unwrap();
    // Treatment instructions only to one that follows them.
    for (features, treated) in [("1", false), ("21", true)] {
        for path in ["shared-data/00101-a", "shared-data?shared-data-ids=00101-a"] {
            let sign = if path.contains('?') { '&' } else { '?' };
            let doc = lab.get(&format!("{path}{sign}supported-features={features}")).await;
            let doc = if doc.is_array() { doc[0].clone() } else { doc };
            assert_eq!(doc["sharedAmData"]["rfspIndex"], 3);
            assert_eq!(
                doc.get("treatmentInstructions").is_some(),
                treated,
                "{path} with {features}"
            );
        }
    }
    // More than one reference in session management data is a feature too.
    lab.change("sm-data", |sm| {
        sm[0]["sharedDnnConfigurationsId"] = json!("00101-d");
        sm[0]["additionalSharedDnnConfigurationsIds"] = json!(["00101-e"]);
    })
    .await;
    let sm = lab.get(&format!("{SUPI}/sm-data?supported-features=1")).await;
    assert_eq!(sm[0]["supportedFeatures"], "1");
    assert!(sm[0].get("sharedDnnConfigurationsId").is_none());
    let sm = lab.get(&format!("{SUPI}/sm-data?supported-features=20001")).await;
    assert_eq!(sm[0]["additionalSharedDnnConfigurationsIds"], json!(["00101-e"]));
}

#[tokio::test]
async fn a_patch_reports_what_it_discards() {
    let lab = Lab::start().await;
    let (uri, _) = lab.subscribe(&["am-data"], json!({})).await;
    let patch = json!({ "expires": "2100-01-01T00:00:00Z", "nfInstanceId": "5f8e7c1a-0000-4000-8000-00000000000b" });
    let r = lab.client.merge_patch::<_, Value>(&uri, &patch).await.unwrap();
    let body = r.body.unwrap();
    assert_eq!(body["nfInstanceId"], NF, "as it is now");
    let reporting = format!("{uri}?supported-features=4");
    let r = lab.client.merge_patch::<_, Value>(&reporting, &patch).await.unwrap();
    assert_eq!(r.body.unwrap()["report"][0]["path"], "/nfInstanceId");

    let url = lab.uecm("amf-3gpp-access");
    let mut amf = registration();
    amf["supportedFeatures"] = json!("F2");
    let r = lab.client.put::<_, Value>(&url, &amf).await.unwrap();
    assert_eq!(r.body.unwrap()["supportedFeatures"], "2", "of both");
    let patch = json!({ "guami": amf["guami"], "pei": "imeisv-1234567890123456", "ratType": "EUTRA" });
    let r = lab.client.merge_patch::<_, Value>(&url, &patch).await.unwrap();
    assert_eq!(r.status.as_u16(), 204);
    let reporting = format!("{url}?supported-features=2");
    let r = lab.client.merge_patch::<_, Value>(&reporting, &patch).await.unwrap();
    assert_eq!(r.status.as_u16(), 200);
    assert_eq!(r.body.unwrap()["report"].as_array().unwrap().len(), 1);
    let whole = json!({ "guami": amf["guami"], "pei": "imeisv-1234567890123456" });
    let r = lab.client.merge_patch::<_, Value>(&reporting, &whole).await.unwrap();
    assert_eq!(r.status.as_u16(), 204, "nothing to report");
    let now = lab.client.get::<Value>(&url).await.unwrap().body.unwrap();
    assert_eq!((&now["pei"], &now["ratType"]), (&whole["pei"], &json!("NR")));

    let url = lab.uecm("smsf-3gpp-access");
    let smsf = json!({ "smsfInstanceId": NF, "plmnId": { "mcc": "001", "mnc": "01" } });
    lab.client.put::<_, Value>(&url, &smsf).await.unwrap();
    let patch = json!({ "smsfInstanceId": NF, "plmnId": { "mcc": "001", "mnc": "02" } });
    let r = lab
        .client
        .merge_patch::<_, Value>(&format!("{url}?supported-features=2"), &patch)
        .await
        .unwrap();
    assert_eq!(r.body.unwrap()["report"][0]["path"], "/plmnId");
}

#[tokio::test]
async fn a_subscriber_of_cag_cells_only_needs_an_amf_that_knows_them() {
    let lab = Lab::start().await;
    lab.change("am-data", |am| {
        am["cagData"] =
            json!({ "cagInfos": { "001-01": { "allowedCagList": ["00000001"], "cagOnlyIndicator": true } } });
    })
    .await;
    assert!(lab.get(&format!("{SUPI}/am-data")).await.get("cagData").is_none());
    let am = lab.get(&format!("{SUPI}/am-data?supported-features=10")).await;
    assert_eq!(am["cagData"]["cagInfos"]["001-01"]["cagOnlyIndicator"], true);
    let url = lab.uecm("amf-3gpp-access");
    let mut amf = registration();
    let e = lab.client.put::<_, Value>(&url, &amf).await.unwrap_err();
    assert_eq!(problem(e), (403, Some("ACCESS_NOT_ALLOWED".into())));
    amf["supportedFeatures"] = json!("8");
    assert_eq!(
        lab.client.put::<_, Value>(&url, &amf).await.unwrap().status.as_u16(),
        201
    );
}

#[tokio::test]
async fn a_get_is_conditional() {
    let lab = Lab::start().await;
    set_shared_data(&lab.store, json!({ "sharedDataId": "00101-a" }))
        .await
        .unwrap();
    // The other data sets, and with other features another representation.
    let paths = [
        SUPI.to_string() + "?dataset-names=AM,SM",
        format!("{SUPI}/am-data"),
        format!("{SUPI}/am-data?supported-features=8"),
        format!("{SUPI}/nssai"),
        format!("{SUPI}/smf-select-data"),
        format!("{SUPI}/sm-data"),
        format!("{SUPI}/sms-data"),
        format!("{SUPI}/sms-mng-data"),
        "shared-data/00101-a".into(),
        "shared-data?shared-data-ids=00101-a".into(),
    ];
    let client = reqwest::Client::builder().http2_prior_knowledge().build().unwrap();
    let get = |path: &str, etag: &str| {
        let request = client.get(lab.sdm(path)).header("if-none-match", etag);
        async move { request.send().await.unwrap() }
    };
    let mut etags = Vec::new();
    for path in &paths {
        let r = get(path, "\"none\"").await;
        assert_eq!(r.status().as_u16(), 200, "{path}");
        assert_eq!(r.headers()["cache-control"], "max-age=30");
        let etag = r.headers()["etag"].to_str().unwrap().to_string();
        let r = get(path, &etag).await;
        assert_eq!(r.status().as_u16(), 304, "{path}");
        assert!(r.bytes().await.unwrap().is_empty());
        etags.push(etag);
    }
    assert_ne!(etags[1], etags[2]);
    lab.change("am-data", |am| am["rfspIndex"] = json!(3)).await;
    assert_eq!(get(&paths[1], &etags[1]).await.status().as_u16(), 200);
    assert_eq!(
        get(&paths[3], &etags[3]).await.status().as_u16(),
        304,
        "the NSSAI is the same"
    );
    // The UE context is not to be kept.
    let r = get(&format!("{SUPI}/ue-context-in-smf-data"), "*").await;
    assert_eq!(r.status().as_u16(), 200);
    assert!(!r.headers().contains_key("etag"));
}

#[tokio::test]
async fn trace_data() {
    let mut lab = Lab::start().await;
    let path = format!("{SUPI}/trace-data");
    let none = (404, Some("DATA_NOT_FOUND".to_string()));
    assert_eq!(
        problem(lab.client.get::<Value>(&lab.sdm(&path)).await.unwrap_err()),
        none
    );
    let trace = |id: &str| json!({ "traceRef": format!("00101-{id}"), "traceDepth": "MINIMUM", "neTypeList": "0800", "eventList": "01" });
    let (uri, _) = lab.subscribe(&["trace-data"], json!({})).await;
    set_trace(&lab.store, SUPI, Some(trace("00000A"))).await.unwrap();
    let whole = json!({ "traceData": trace("00000A") });
    let n = lab.next().await;
    assert_eq!(n["notifyItems"][0]["resourceId"], lab.sdm(&path));
    assert_eq!(n["notifyItems"][0]["changes"][0]["newValue"], whole);
    assert_eq!(lab.get(&path).await, whole);
    assert_eq!(
        lab.get(&format!("{SUPI}/am-data")).await["traceData"],
        whole["traceData"]
    );
    let sets = lab.get(&format!("{SUPI}?dataset-names=AM,TRACE")).await;
    assert_eq!(sets["traceData"], whole["traceData"]);

    // Not in another PLMN.
    let abroad = percent(&json!({ "mcc": "001", "mnc": "02" }).to_string());
    let e = lab
        .client
        .get::<Value>(&lab.sdm(&format!("{path}?plmn-id={abroad}")))
        .await;
    assert_eq!(problem(e.unwrap_err()), none);
    for data in ["am-data", "sm-data"] {
        let doc = lab.get(&format!("{SUPI}/{data}?plmn-id={abroad}")).await;
        let doc = if doc.is_array() { doc[0].clone() } else { doc };
        assert!(doc.get("traceData").is_none(), "{data}");
    }

    // From shared data: followed for a subscriber without the feature.
    let shared = |id: &str| json!({ "sharedDataId": "00101-t", "sharedTraceData": trace(id) });
    set_shared_data(&lab.store, shared("00000B")).await.unwrap();
    set_trace(&lab.store, SUPI, Some(json!("00101-t"))).await.unwrap();
    let n = lab.next().await;
    assert_eq!(
        n["notifyItems"][0]["changes"][0]["newValue"]["traceData"],
        trace("00000B")
    );
    assert_eq!(
        lab.get(&format!("{path}?supported-features=1")).await,
        json!({ "sharedTraceDataId": "00101-t" })
    );
    assert_eq!(lab.get(&path).await["traceData"], trace("00000B"));
    // The UDM changes what it monitors after it notifies.
    tokio::time::sleep(Duration::from_millis(200)).await;
    set_shared_data(&lab.store, shared("00000C")).await.unwrap();
    let n = lab.next().await;
    assert_eq!(
        n["notifyItems"][0]["changes"][0]["newValue"]["traceData"],
        trace("00000C")
    );

    set_trace(&lab.store, SUPI, None).await.unwrap();
    let n = lab.next().await;
    assert_eq!(n["notifyItems"][0]["changes"][0]["op"], "REMOVE");
    assert_eq!(
        problem(lab.client.get::<Value>(&lab.sdm(&path)).await.unwrap_err()),
        none
    );
    lab.client.delete::<Value>(&uri).await.unwrap();
}
