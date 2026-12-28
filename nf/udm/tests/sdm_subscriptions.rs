//! SDM subscriptions (TS 29.503 §5.2.2.3–5.2.2.5) against a running UDM
//! and UDR: what they monitor, and when they end.

use std::time::Duration;

use chrono::{SecondsFormat, Utc};
use corus_sbi::client::{ClientError, SbiClient};
use corus_udm::Config;
use corus_udr::SubscriberStore;
use corus_udr::provision::{Profile, set_profile};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};

const SUPI: &str = "imsi-001010000000001";
const GPSI: &str = "msisdn-15550000001";
const A: &str = "5f8e7c1a-0000-4000-8000-00000000000a";
const B: &str = "5f8e7c1a-0000-4000-8000-00000000000b";

fn profile(slices: &[&str]) -> Profile {
    Profile {
        slices: slices.iter().map(|s| s.to_string()).collect(),
        dnns: vec!["internet".into(), "ims".into()],
        msisdn: Some(GPSI.trim_start_matches("msisdn-").into()),
        ..Default::default()
    }
}

/// A UDM with its UDR, and a subscriber's callback.
struct Lab {
    root: String,
    udr: String,
    client: SbiClient,
    store: SubscriberStore,
    callback: String,
    notified: UnboundedReceiver<Value>,
}

impl Lab {
    async fn start() -> Lab {
        let store = SubscriberStore::memory();
        set_profile(&store, SUPI, &profile(&["1"])).await.unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let udr = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(corus_udr::serve(listener, store.clone(), std::future::pending()));
        let mut config = Config::default();
        config.udr.api_root = Some(udr.clone());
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
            udr,
            client: SbiClient::new().unwrap(),
            store,
            callback,
            notified,
        }
    }

    fn sdm(&self, path: &str) -> String {
        format!("{}/nudm-sdm/v2/{path}", self.root)
    }

    fn registration(&self, path: &str) -> String {
        format!("{}/nudm-uecm/v1/{SUPI}/registrations/{path}", self.root)
    }

    fn body(&self, nf: &str, resources: &[&str], more: Value) -> Value {
        let mut body = json!({
            "nfInstanceId": nf,
            "callbackReference": self.callback,
            "monitoredResourceUris": resources.iter().map(|r| self.sdm(&format!("{SUPI}/{r}"))).collect::<Vec<_>>(),
        });
        body.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        body
    }

    /// Subscribe as `ue`: the subscription's URI, and the answer.
    async fn try_subscribe(&self, ue: &str, body: &Value) -> Result<(String, Value), ClientError> {
        let url = self.sdm(&format!("{ue}/sdm-subscriptions"));
        let r = self.client.post::<_, Value>(&url, body).await?;
        assert_eq!(r.status.as_u16(), 201);
        Ok((r.headers["location"].to_str().unwrap().to_string(), r.body.unwrap()))
    }

    /// Subscribe `nf` to `am-data`: the subscription's ID.
    async fn subscribe(&self, nf: &str, more: Value) -> String {
        let body = self.body(nf, &["am-data"], more);
        let (_, body) = self.try_subscribe(SUPI, &body).await.unwrap();
        body["subscriptionId"].as_str().unwrap().to_string()
    }

    /// The IDs of the UE's SDM subscriptions at the UDR.
    async fn ids(&self) -> Vec<String> {
        let url = format!("{}/nudr-dr/v2/subscription-data/subs-to-notify?ue-id={SUPI}", self.udr);
        let list = self.client.get::<Value>(&url).await.unwrap().body.unwrap();
        list.as_array()
            .unwrap()
            .iter()
            .filter(|s| s["sdmSubscription"].is_object())
            .map(|s| s["subscriptionId"].as_str().unwrap().to_string())
            .collect()
    }

    /// Whether exactly these subscriptions are there.
    async fn assert_ids(&self, expected: &[&String], what: &str) {
        let mut ids = self.ids().await;
        ids.sort();
        let mut expected: Vec<String> = expected.iter().map(|s| s.to_string()).collect();
        expected.sort();
        assert_eq!(ids, expected, "{what}");
    }

    async fn put(&self, path: &str, body: Value) {
        self.client
            .put::<_, Value>(&self.registration(path), &body)
            .await
            .unwrap();
    }

    async fn next(&mut self) -> Value {
        tokio::time::timeout(Duration::from_secs(5), self.notified.recv())
            .await
            .expect("a notification")
            .unwrap()
    }
}

fn problem(e: ClientError) -> (u16, Option<String>) {
    match e {
        ClientError::Problem(p) => (p.status.as_u16(), p.cause().map(str::to_string)),
        other => panic!("expected a problem, got {other:?}"),
    }
}

fn after(ms: i64) -> String {
    (Utc::now() + chrono::Duration::milliseconds(ms)).to_rfc3339_opts(SecondsFormat::Millis, true)
}

fn amf(nf: &str, amf_id: &str) -> Value {
    json!({
        "amfInstanceId": nf,
        "deregCallbackUri": "http://127.0.0.1:1/dereg",
        "guami": { "plmnId": { "mcc": "001", "mnc": "01" }, "amfId": amf_id },
        "ratType": "NR",
    })
}

#[tokio::test]
async fn expiry_and_modification() {
    let mut lab = Lab::start().await;
    let expires = after(600_000);
    let body = lab.body(A, &["smf-select-data"], json!({ "expires": expires }));
    let (uri, created) = lab.try_subscribe(SUPI, &body).await.unwrap();
    assert_eq!(created["expires"], expires.as_str());

    // Other data, and a later expiry.
    let later = after(1_200_000);
    let patch = json!({ "expires": later, "monitoredResourceUris": [lab.sdm(&format!("{SUPI}/am-data"))] });
    let r = lab.client.merge_patch::<_, Value>(&uri, &patch).await.unwrap();
    assert_eq!(r.status.as_u16(), 200);
    let modified = r.body.unwrap();
    assert_eq!(modified["expires"], later.as_str());
    assert_eq!(modified["nfInstanceId"], A);
    assert_eq!(modified["subscriptionId"], created["subscriptionId"]);
    set_profile(&lab.store, SUPI, &profile(&["1", "2"])).await.unwrap();
    let n = lab.next().await;
    assert_eq!(n["notifyItems"].as_array().unwrap().len(), 1);
    assert_eq!(n["notifyItems"][0]["resourceId"], patch["monitoredResourceUris"][0]);

    // What cannot be: a time gone by, data not monitored, another UE's.
    for (patch, cause) in [
        (json!({ "expires": after(-1000) }), "OPTIONAL_IE_INCORRECT"),
        (
            json!({ "monitoredResourceUris": [lab.sdm(&format!("{SUPI}/v2x-data"))] }),
            "MANDATORY_IE_INCORRECT",
        ),
    ] {
        let e = lab.client.merge_patch::<_, Value>(&uri, &patch).await.unwrap_err();
        assert_eq!(problem(e), (400, Some(cause.into())));
    }
    let missing = (404, Some("SUBSCRIPTION_NOT_FOUND".to_string()));
    let others = uri.replace(SUPI, "imsi-001010000000002");
    let e = lab.client.delete::<Value>(&others).await.unwrap_err();
    assert_eq!(problem(e), missing);
    let past = lab.body(A, &["am-data"], json!({ "expires": after(-1000) }));
    let e = lab.try_subscribe(SUPI, &past).await.unwrap_err();
    assert_eq!(problem(e), (400, Some("OPTIONAL_IE_INCORRECT".into())));

    // It ends when it expires; without an expiry it does not.
    lab.client
        .merge_patch::<_, Value>(&uri, &json!({ "expires": after(300) }))
        .await
        .unwrap();
    let lasting = lab.subscribe(B, json!({ "expires": after(300) })).await;
    let url = lab.sdm(&format!("{SUPI}/sdm-subscriptions/{lasting}"));
    let r = lab
        .client
        .merge_patch::<_, Value>(&url, &json!({ "expires": null }))
        .await
        .unwrap();
    assert!(r.body.unwrap().get("expires").is_none());
    tokio::time::sleep(Duration::from_millis(400)).await;
    lab.assert_ids(&[&lasting], "the other has expired").await;
    let e = lab
        .client
        .merge_patch::<_, Value>(&uri, &json!({ "expires": after(1000) }))
        .await
        .unwrap_err();
    assert_eq!(problem(e), missing);
}

#[tokio::test]
async fn immediate_report_by_gpsi() {
    let lab = Lab::start().await;
    let body = lab.body(
        A,
        &["am-data", "sm-data", "ue-context-in-amf-data"],
        json!({ "immediateReport": true, "singleNssai": { "sst": 1 }, "dnn": "ims" }),
    );
    let (uri, created) = lab.try_subscribe(GPSI, &body).await.unwrap();
    assert!(uri.contains(&format!("/{GPSI}/sdm-subscriptions/")), "{uri}");
    let report = &created["report"];
    let am = lab
        .client
        .get::<Value>(&lab.sdm(&format!("{SUPI}/am-data")))
        .await
        .unwrap()
        .body;
    assert_eq!(Some(&report["amData"]), am.as_ref());
    assert_eq!(report["uecAmfData"], json!({}));
    let configs = report["smData"][0]["dnnConfigurations"].as_object().unwrap();
    assert_eq!(configs.keys().collect::<Vec<_>>(), ["ims"]);
    assert_eq!(lab.ids().await.len(), 1, "for the SUPI");
    lab.client.delete::<Value>(&uri).await.unwrap();
    lab.assert_ids(&[], "unsubscribed by GPSI").await;

    let nssai = lab.body(A, &["nssai"], json!({ "immediateReport": true }));
    let (_, created) = lab.try_subscribe(SUPI, &nssai).await.unwrap();
    assert_eq!(
        created["report"],
        json!({ "amData": { "nssai": am.unwrap()["nssai"] } })
    );

    // The user is checked before what is monitored.
    let unsupported = lab.body(A, &["v2x-data"], json!({}));
    let e = lab
        .try_subscribe("imsi-001019999999999", &unsupported)
        .await
        .unwrap_err();
    assert_eq!(problem(e), (404, Some("USER_NOT_FOUND".into())));
    let e = lab.try_subscribe(SUPI, &unsupported).await.unwrap_err();
    assert_eq!(problem(e), (400, Some("MANDATORY_IE_INCORRECT".into())));
}

#[tokio::test]
async fn nssai_and_ue_context_in_amf_data_are_monitored() {
    let mut lab = Lab::start().await;
    let body = lab.body(A, &["nssai", "ue-context-in-amf-data"], json!({}));
    lab.try_subscribe(SUPI, &body).await.unwrap();

    set_profile(&lab.store, SUPI, &profile(&["1", "2"])).await.unwrap();
    let n = lab.next().await;
    let items = n["notifyItems"].as_array().unwrap();
    assert_eq!(items.len(), 1, "not am-data, which is not monitored");
    assert_eq!(items[0]["resourceId"], body["monitoredResourceUris"][0]);
    assert_eq!(
        items[0]["changes"][0]["newValue"]["defaultSingleNssais"],
        json!([{ "sst": 1 }, { "sst": 2 }])
    );

    lab.put("amf-3gpp-access", amf(B, "cafe00")).await;
    let n = lab.next().await;
    let item = &n["notifyItems"][0];
    assert_eq!(item["resourceId"], body["monitoredResourceUris"][1]);
    assert_eq!(item["changes"][0]["newValue"]["amfInfo"][0]["amfInstanceId"], B);
}

#[tokio::test]
async fn a_unique_subscription_replaces_the_subscribers_others() {
    let lab = Lab::start().await;
    lab.subscribe(A, json!({})).await;
    lab.subscribe(A, json!({ "uniqueSubscription": true })).await;
    let other = lab.subscribe(B, json!({})).await;
    let last = lab.subscribe(A, json!({ "uniqueSubscription": true })).await;
    lab.assert_ids(&[&other, &last], "only the last of A's").await;
}

#[tokio::test]
async fn implicit_subscriptions_end_with_the_registration() {
    let lab = Lab::start().await;
    let implicit = || json!({ "implicitUnsubscribe": true });
    let guami = |id: &str| amf(A, id)["guami"].clone();
    let lasting = lab.subscribe(A, json!({})).await;

    // Another AMF of the same set takes it over with the UE; one of
    // another set does not.
    lab.put("amf-3gpp-access", amf(A, "cafe01")).await;
    let of_amf = lab.subscribe(A, implicit()).await;
    lab.put("amf-3gpp-access", amf(A, "cafe01")).await;
    lab.put("amf-3gpp-access", amf(B, "cafe02")).await;
    lab.assert_ids(&[&lasting, &of_amf], "the same set").await;
    lab.put("amf-3gpp-access", amf(A, "beef01")).await;
    lab.assert_ids(&[&lasting], "another set").await;

    // The AMF purges the UE.
    lab.subscribe(A, implicit()).await;
    lab.client
        .merge_patch::<_, Value>(
            &lab.registration("amf-3gpp-access"),
            &json!({ "guami": guami("beef01"), "purgeFlag": true }),
        )
        .await
        .unwrap();
    lab.assert_ids(&[&lasting], "purged").await;

    // The UDM deregisters the AMF.
    lab.put("amf-3gpp-access", amf(A, "beef01")).await;
    lab.subscribe(A, implicit()).await;
    let dereg = json!({ "deregReason": "UE_INITIAL_REGISTRATION" });
    lab.client
        .post::<_, Value>(&lab.registration("amf-3gpp-access/dereg-amf"), &dereg)
        .await
        .unwrap();
    lab.assert_ids(&[&lasting], "deregistered").await;

    // An SMF's: with its last PDU session, or replaced by another SMF.
    let plmn = json!({ "mcc": "001", "mnc": "01" });
    let session = |smf: &str, psi: u8| {
        json!({
            "smfInstanceId": smf, "pduSessionId": psi, "singleNssai": { "sst": 1 },
            "dnn": "internet", "plmnId": plmn,
        })
    };
    lab.put("smf-registrations/5", session(A, 5)).await;
    lab.put("smf-registrations/6", session(A, 6)).await;
    let of_smf = lab.subscribe(A, implicit()).await;
    let leave = |psi: u8| {
        let (client, url) = (
            lab.client.clone(),
            lab.registration(&format!("smf-registrations/{psi}")),
        );
        async move { client.delete::<Value>(&url).await.unwrap() }
    };
    leave(5).await;
    lab.assert_ids(&[&lasting, &of_smf], "a PDU session left").await;
    lab.put("smf-registrations/6", session(B, 6)).await;
    lab.assert_ids(&[&lasting], "replaced by another SMF").await;
    let of_smf = lab.subscribe(B, implicit()).await;
    lab.assert_ids(&[&lasting, &of_smf], "of the new SMF").await;
    leave(6).await;
    lab.assert_ids(&[&lasting], "no PDU session left").await;

    // An SMSF's.
    let smsf = |nf: &str, set: &str| json!({ "smsfInstanceId": nf, "smsfSetId": set, "plmnId": plmn });
    lab.put("smsf-3gpp-access", smsf(A, "set1.smsfset.5gc.mnc001.mcc001"))
        .await;
    let of_smsf = lab.subscribe(A, implicit()).await;
    lab.put("smsf-3gpp-access", smsf(B, "set1.smsfset.5gc.mnc001.mcc001"))
        .await;
    lab.assert_ids(&[&lasting, &of_smsf], "the same SMSF set").await;
    lab.client
        .delete::<Value>(&lab.registration("smsf-3gpp-access"))
        .await
        .unwrap();
    lab.assert_ids(&[&lasting], "SMSF deregistered").await;
}
