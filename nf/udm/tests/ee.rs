//! Event exposure (TS 29.503 §5.5, §6.4) against a running UDM and UDR: the
//! events the UDM detects itself, how many are reported and for how long,
//! who may monitor, and changes of a subscription. The events an AMF
//! detects are in the AMF's tests.

use std::time::Duration;

use corus_sbi::client::{ClientError, SbiClient};
use corus_udm::Config;
use corus_udr::provision::{Profile, set_profile};
use corus_udr::store::Key;
use corus_udr::{SubscriberStore, groups};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};

const SUPI: &str = "imsi-001010000000001";
const NF: &str = "5f8e7c1a-0000-4000-8000-00000000000a";
const OLD_PEI: &str = "imeisv-3550000000000010";

struct Lab {
    root: String,
    client: SbiClient,
    store: SubscriberStore,
    callback: String,
    notified: UnboundedReceiver<Value>,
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
        let (tx, notified) = unbounded_channel();
        let app = axum::Router::new().fallback(move |axum::Json(body): axum::Json<Value>| {
            let tx = tx.clone();
            async move {
                let _ = tx.send(body);
                http::StatusCode::NO_CONTENT
            }
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let callback = format!("http://{}/events", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await });
        Lab {
            root,
            client: SbiClient::new().unwrap(),
            store,
            callback,
            notified,
        }
    }

    fn at(&self, ue: &str) -> String {
        format!("{}/nudm-ee/v1/{ue}/ee-subscriptions", self.root)
    }

    async fn try_subscribe(&self, configs: Value, more: Value) -> Result<(String, Value), ClientError> {
        let mut body = json!({ "callbackReference": self.callback, "monitoringConfigurations": configs });
        body.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        let r = self.client.post::<_, Value>(&self.at(SUPI), &body).await?;
        Ok((r.headers["location"].to_str().unwrap().to_string(), r.body.unwrap()))
    }

    async fn subscribe(&self, configs: Value, more: Value) -> (String, Value) {
        self.try_subscribe(configs, more).await.unwrap()
    }

    /// An AMF of the PLMN registers.
    async fn register(&self, mnc: &str, pei: &str, initial: bool) {
        self.register_ue(SUPI, mnc, pei, initial).await;
    }

    async fn register_ue(&self, supi: &str, mnc: &str, pei: &str, initial: bool) {
        let body = json!({
            "amfInstanceId": NF, "deregCallbackUri": "http://127.0.0.1:1/dereg", "ratType": "NR",
            "guami": { "plmnId": { "mcc": "001", "mnc": mnc }, "amfId": "cafe00" },
            "pei": pei, "initialRegistrationInd": initial,
        });
        let at = format!("{}/nudm-uecm/v1/{supi}/registrations/amf-3gpp-access", self.root);
        self.client.put::<_, Value>(&at, &body).await.unwrap();
    }

    fn uecm(&self, path: &str) -> String {
        format!("{}/nudm-uecm/v1/{SUPI}/registrations/{path}", self.root)
    }

    async fn next(&mut self) -> Value {
        tokio::time::timeout(Duration::from_secs(5), self.notified.recv())
            .await
            .expect("a notification")
            .unwrap()
    }

    async fn quiet(&mut self) {
        tokio::time::sleep(Duration::from_millis(200)).await;
        if let Ok(more) = self.notified.try_recv() {
            panic!("unexpected {more}");
        }
    }

    async fn kept(&self) -> Vec<Value> {
        let all = self.store.all(SUPI).await.unwrap();
        all.into_iter()
            .filter(|(k, _)| k.resource == "context-ee-subscription")
            .map(|(_, v)| v)
            .collect()
    }
}

fn problem(e: ClientError) -> (u16, Option<String>) {
    match e {
        ClientError::Problem(p) => (p.status.as_u16(), p.cause().map(str::to_string)),
        other => panic!("expected a problem, got {other:?}"),
    }
}

#[tokio::test]
async fn roaming_status() {
    let mut lab = Lab::start().await;
    let configs = json!({ "7": { "eventType": "ROAMING_STATUS", "immediateFlag": true, "peiRequested": true } });
    let options = json!({ "reportingOptions": { "maxNumOfReports": 3 } });
    let (_, created) = lab.subscribe(configs.clone(), options.clone()).await;
    assert_eq!(created["currentStatusNotAvailableList"], json!(["ROAMING_STATUS"]));
    lab.register("01", OLD_PEI, true).await;
    let n = lab.next().await;
    assert_eq!(n.as_array().unwrap().len(), 1);
    assert_eq!(n[0]["referenceId"], 7);
    assert_eq!(n[0]["eventType"], "ROAMING_STATUS");
    assert_eq!(n[0]["pei"], OLD_PEI);
    assert_eq!(
        n[0]["report"],
        json!({ "roaming": false, "newServingPlmn": { "mcc": "001", "mnc": "01" }, "accessType": "3GPP_ACCESS" })
    );
    // The same PLMN again.
    lab.register("01", OLD_PEI, false).await;
    lab.quiet().await;
    lab.register("02", OLD_PEI, false).await;
    assert_eq!(lab.next().await[0]["report"]["roaming"], true);

    // Another subscriber, by GPSI, that gets it at once: its only report.
    let once = json!({
        "callbackReference": lab.callback, "monitoringConfigurations": configs,
        "reportingOptions": { "maxNumOfReports": 1 },
    });
    let created = lab
        .client
        .post::<_, Value>(&lab.at("msisdn-15550000001"), &once)
        .await
        .unwrap()
        .body
        .unwrap();
    assert_eq!(created["eventReports"][0]["report"]["roaming"], true);
    assert_eq!(created["eventReports"][0]["gpsi"], "msisdn-15550000001");
    let subscription = &created["eeSubscription"];
    assert!(subscription["reportingOptions"]["expiry"].is_string());
    assert!(subscription.get("gpsi").is_none() && subscription.get("contextInfo").is_none());
    assert_eq!(lab.kept().await.len(), 1);

    // The third report of the first is its last.
    lab.register("01", OLD_PEI, false).await;
    assert_eq!(lab.next().await[0]["report"]["roaming"], false);
    assert!(lab.kept().await.is_empty());
    lab.register("02", OLD_PEI, false).await;
    lab.quiet().await;
}

#[tokio::test]
async fn pei_and_core_network() {
    let mut lab = Lab::start().await;
    lab.register("01", OLD_PEI, true).await;
    let configs = json!({
        "1": { "eventType": "CHANGE_OF_SUPI_PEI_ASSOCIATION", "associationType": "IMEI_CHANGE", "immediateFlag": true },
        "2": { "eventType": "CHANGE_OF_SUPI_PEI_ASSOCIATION" },
        "3": { "eventType": "CN_TYPE_CHANGE", "immediateFlag": true },
    });
    let (_, created) = lab.subscribe(configs, json!({})).await;
    let reports = created["eventReports"].as_array().unwrap();
    assert_eq!(reports.len(), 2);
    assert_eq!(reports[0]["report"], json!({ "newPei": OLD_PEI }));
    assert_eq!(reports[1]["report"], json!({ "newCnType": "SINGLE_5G" }));

    // Another software version: of interest to the second only.
    let update = json!({ "pei": "imeisv-3550000000000011" });
    let at = lab.uecm("amf-3gpp-access/pei-update");
    lab.client.post::<_, Value>(&at, &update).await.unwrap();
    let n = lab.next().await;
    assert_eq!(n.as_array().unwrap().len(), 1);
    assert_eq!(n[0]["referenceId"], 2);
    assert_eq!(n[0]["report"]["previousPei"], OLD_PEI);
    assert_eq!(n[0]["report"]["previousPeiTimestamp"], reports[0]["timeStamp"]);
    lab.register("01", "imeisv-9990000000000010", false).await;
    assert_eq!(lab.next().await.as_array().unwrap().len(), 2);

    // To the EPC, as the HSS says, and back.
    let away = json!({ "deregReason": "5GS_TO_EPS_MOBILITY" });
    let at = lab.uecm("amf-3gpp-access/dereg-amf");
    lab.client.post::<_, Value>(&at, &away).await.unwrap();
    let to = |old: &str, new: &str| json!({ "oldCnType": old, "newCnType": new });
    assert_eq!(lab.next().await[0]["report"], to("SINGLE_5G", "SINGLE_4G"));
    lab.register("01", "imeisv-9990000000000010", false).await;
    assert_eq!(lab.next().await[0]["report"], to("SINGLE_4G", "SINGLE_5G"));
}

#[tokio::test]
async fn sms() {
    let mut lab = Lab::start().await;
    let configs = json!({
        "1": { "eventType": "UE_REACHABILITY_FOR_SMS" },
        "2": { "eventType": "UE_MEMORY_AVAILABLE_FOR_SMS" },
        "3": { "eventType": "UE_REACHABILITY_FOR_SMS", "reachabilityForSmsCfg": "REACHABILITY_FOR_SMS_OVER_IP" },
    });
    lab.subscribe(configs, json!({})).await;
    let at = lab.uecm("smsf-3gpp-access");
    let smsf = json!({ "smsfInstanceId": NF, "plmnId": { "mcc": "001", "mnc": "01" } });
    lab.client.put::<_, Value>(&at, &smsf).await.unwrap();
    let n = lab.next().await;
    assert_eq!(n.as_array().unwrap().len(), 1);
    assert_eq!(
        n[0]["reachabilityForSmsReport"],
        json!({ "smsfAccessType": "3GPP_ACCESS" })
    );
    // Once.
    lab.client.put::<_, Value>(&at, &smsf).await.unwrap();
    lab.quiet().await;
    let memory = json!({ "smsfInstanceId": NF, "ueMemoryAvailableInd": true });
    lab.client.merge_patch::<_, Value>(&at, &memory).await.unwrap();
    assert_eq!(lab.next().await[0]["eventType"], "UE_MEMORY_AVAILABLE_FOR_SMS");
    lab.register("01", OLD_PEI, true).await;
    assert_eq!(lab.next().await[0]["reachabilityReport"]["amfInstanceId"], NF);
    let kept = lab.kept().await;
    let left = kept[0]["monitoringConfigurations"].as_object().unwrap();
    assert_eq!(left.keys().collect::<Vec<_>>(), ["2"]);
}

#[tokio::test]
async fn what_cannot_be_monitored() {
    let lab = Lab::start().await;
    let refused = async |configs: Value, options: Value| {
        let e = lab
            .try_subscribe(configs, json!({ "reportingOptions": options }))
            .await
            .unwrap_err();
        let (status, cause) = problem(e);
        (status, cause.unwrap())
    };
    let one = |event: &str| json!({ "1": { "eventType": event } });
    assert_eq!(
        refused(one("QOS_MON"), json!({})).await,
        (501, "UNSUPPORTED_MONITORING_EVENT_TYPE".into())
    );
    // Events of the AMF are to end some time.
    assert_eq!(
        refused(one("LOSS_OF_CONNECTIVITY"), json!({})).await,
        (400, "MANDATORY_IE_MISSING".into())
    );
    let periodic = json!({ "reportMode": "PERIODIC", "reportPeriod": 60, "maxNumOfReports": 3 });
    assert_eq!(
        refused(one("ROAMING_STATUS"), periodic.clone()).await,
        (400, "OPTIONAL_IE_INCORRECT".into())
    );
    assert_eq!(
        refused(one("LOCATION_REPORTING"), periodic).await,
        (501, "UNSUPPORTED_MONITORING_REPORT_OPTIONS".into())
    );
    assert_eq!(
        refused(one("ROAMING_STATUS"), json!({ "expiry": "2020-01-01T00:00:00Z" })).await,
        (400, "OPTIONAL_IE_INCORRECT".into())
    );
    let group = lab
        .client
        .post::<_, Value>(
            &lab.at("extgroupid-g@corus.example"),
            &json!({ "callbackReference": lab.callback, "monitoringConfigurations": one("ROAMING_STATUS") }),
        )
        .await;
    assert_eq!(problem(group.unwrap_err()), (404, Some("USER_NOT_FOUND".into())));
    // There is no group whose members could change.
    assert_eq!(
        refused(one("GROUP_MEMBER_LIST_CHANGE"), json!({})).await,
        (501, "UNSUPPORTED_MONITORING_EVENT_TYPE".into())
    );

    // As the UE's profile has it.
    let profile = json!({
        "restrictedEventTypes": ["CN_TYPE_CHANGE"],
        "allowedMtcProvider": {
            "ALL": [{ "afId": "af1" }],
            "ROAMING_STATUS": [{ "afId": "af2" }],
        },
    });
    lab.store
        .put(&Key::new(SUPI, "ee-profile-data"), profile)
        .await
        .unwrap();
    assert_eq!(
        refused(one("CN_TYPE_CHANGE"), json!({})).await,
        (403, "MONITORING_NOT_ALLOWED".into())
    );
    let by = |event: &str, af: &str| json!({ "eventType": event, "afId": af });
    assert_eq!(
        refused(json!({ "1": by("ROAMING_STATUS", "af3") }), json!({})).await,
        (403, "AF_NOT_ALLOWED".into())
    );
    // Those that can be, are.
    let configs = json!({
        "1": by("ROAMING_STATUS", "af2"),
        "2": by("CHANGE_OF_SUPI_PEI_ASSOCIATION", "af2"),
        "3": by("CHANGE_OF_SUPI_PEI_ASSOCIATION", "af1"),
        "4": by("QOS_MON", "af1"),
    });
    let (_, created) = lab.subscribe(configs, json!({ "epcAppliedInd": true })).await;
    let served = created["eeSubscription"]["monitoringConfigurations"]
        .as_object()
        .unwrap();
    assert_eq!(served.len(), 2);
    assert!(served.contains_key("1") && served.contains_key("3"));
    let failed = &created["failedMonitoringConfigs"];
    assert_eq!(failed["2"]["failedCause"], "AF_NOT_ALLOWED");
    assert_eq!(failed["4"]["failedCause"], "UNSUPPORTED_MONITORING_EVENT_TYPE");
    assert_eq!(created["epcStatusInd"], false);
}

#[tokio::test]
async fn modification_and_expiry() {
    let mut lab = Lab::start().await;
    lab.register("01", OLD_PEI, true).await;
    let configs = json!({ "1": { "eventType": "ROAMING_STATUS" } });
    let (link, _) = lab
        .subscribe(configs, json!({ "reportingOptions": { "maxNumOfReports": 2 } }))
        .await;
    lab.register("02", OLD_PEI, false).await;
    lab.next().await;

    // One more configuration, whose state is notified; the first keeps its
    // count.
    let add = json!([
        { "op": "add", "path": "/monitoringConfigurations/2",
          "value": { "eventType": "CHANGE_OF_SUPI_PEI_ASSOCIATION", "immediateFlag": true } },
        { "op": "add", "path": "/gpsi", "value": "msisdn-1" },
    ]);
    let r = lab.client.patch::<_, Value>(&link, &add).await.unwrap();
    assert_eq!(r.status.as_u16(), 204);
    let n = lab.next().await;
    assert_eq!(n[0]["referenceId"], 2);
    lab.register("01", OLD_PEI, false).await;
    assert_eq!(lab.next().await[0]["referenceId"], 1);
    let kept = lab.kept().await;
    let left = kept[0]["monitoringConfigurations"].as_object().unwrap();
    assert_eq!(left.keys().collect::<Vec<_>>(), ["2"]);
    assert!(kept[0].get("gpsi").is_none());

    // What was discarded, for who wants to know.
    let expiry = (chrono::Utc::now() + chrono::Duration::milliseconds(700)).to_rfc3339();
    let change = json!([
        { "op": "add", "path": "/reportingOptions/expiry", "value": expiry },
        { "op": "add", "path": "/subscriptionId", "value": "x" },
    ]);
    let r = lab
        .client
        .patch::<_, Value>(&format!("{link}?supported-features=1"), &change)
        .await
        .unwrap();
    assert_eq!(r.status.as_u16(), 200);
    assert_eq!(r.body.unwrap()["report"][0]["path"], "/subscriptionId");
    lab.quiet().await;

    let client = lab.client.clone();
    let refused = async |ops: Value| problem(client.patch::<_, Value>(&link, &ops).await.unwrap_err());
    assert_eq!(
        refused(json!([{ "op": "add", "path": "/gpsi", "value": "msisdn-1" }])).await,
        (403, Some("MODIFICATION_NOT_ALLOWED".into()))
    );
    assert_eq!(
        refused(json!([{ "op": "add", "path": "/monitoringConfigurations/3", "value": { "eventType": "QOS_MON" } }]))
            .await,
        (403, Some("UNSUPPORTED_MONITORING_EVENT_TYPE".into()))
    );

    // Expired: nothing is reported, and it is gone.
    tokio::time::sleep(Duration::from_millis(700)).await;
    lab.register("01", "imeisv-9990000000000010", false).await;
    lab.quiet().await;
    assert!(lab.kept().await.is_empty());
    let gone = (404, Some("SUBSCRIPTION_NOT_FOUND".to_string()));
    assert_eq!(
        refused(json!([{ "op": "remove", "path": "/reportingOptions" }])).await,
        gone
    );
    assert_eq!(problem(lab.client.delete::<Value>(&link).await.unwrap_err()), gone);
}

const GROUP: &str = "extgroupid-meters@corus.example";

/// UEs 2 and 3, the second with an MSISDN; UEs 1 and 2 are in a group.
async fn with_group(lab: &Lab) -> [String; 2] {
    let ues = [2, 3].map(|n| format!("imsi-00101000000000{n}"));
    for (n, supi) in [(2, &ues[0]), (3, &ues[1])] {
        let profile = Profile {
            msisdn: (n == 2).then(|| "15550000002".into()),
            ..Default::default()
        };
        set_profile(&lab.store, supi, &profile).await.unwrap();
    }
    groups::set(&lab.store, GROUP, "0000000a-001-01-0a", &[]).await.unwrap();
    for supi in [SUPI, ues[0].as_str()] {
        groups::set_member(&lab.store, GROUP, supi, true).await.unwrap();
    }
    ues
}

#[tokio::test]
async fn a_group_and_any_ue() {
    let mut lab = Lab::start().await;
    let [second, third] = with_group(&lab).await;
    let subscribe = |ue: &str, reference: &str, max: u8| {
        let body = json!({
            "callbackReference": lab.callback, "supportedFeatures": "F",
            "monitoringConfigurations": { reference: { "eventType": "ROAMING_STATUS", "immediateFlag": true } },
            "reportingOptions": { "maxNumOfReports": max },
        });
        let (client, at) = (lab.client.clone(), lab.at(ue));
        async move { client.post::<_, Value>(&at, &body).await.unwrap() }
    };
    let of_group = subscribe(GROUP, "1", 1).await;
    let link = of_group.headers["location"].to_str().unwrap().to_string();
    let created = of_group.body.unwrap();
    assert_eq!(created["numberOfUes"], 2);
    assert_eq!(created["currentStatusNotAvailableList"], json!(["ROAMING_STATUS"]));
    assert_eq!(created["eeSubscription"]["supportedFeatures"], "d");
    let any = subscribe("anyUE", "2", 5).await;
    let any_link = any.headers["location"].to_str().unwrap().to_string();
    assert!(any.body.unwrap().get("numberOfUes").is_none());

    // Each member's one report, by GPSI; and any UE's.
    for (supi, gpsi) in [(SUPI, "msisdn-15550000001"), (&second, "msisdn-15550000002")] {
        lab.register_ue(supi, "01", OLD_PEI, true).await;
        for reference in [1, 2] {
            let n = lab.next().await;
            assert_eq!(n[0]["referenceId"], reference);
            assert_eq!(n[0]["gpsi"], gpsi);
        }
        lab.register_ue(supi, "02", OLD_PEI, true).await;
        assert_eq!(lab.next().await[0]["referenceId"], 2);
    }
    lab.quiet().await;
    // One in no group, but without a GPSI to report it by.
    lab.register_ue(&third, "01", OLD_PEI, true).await;
    lab.quiet().await;

    lab.client.delete::<Value>(&any_link).await.unwrap();
    // Counted anew for everyone.
    let more = json!([{ "op": "replace", "path": "/reportingOptions/maxNumOfReports", "value": 3 }]);
    lab.client.patch::<_, Value>(&link, &more).await.unwrap();
    lab.register_ue(&second, "01", OLD_PEI, true).await;
    assert_eq!(lab.next().await[0]["gpsi"], "msisdn-15550000002");
    // The subscription can be ended when the group is gone.
    groups::delete(&lab.store, GROUP).await.unwrap();
    lab.register_ue(&second, "02", OLD_PEI, true).await;
    lab.quiet().await;
    lab.client.delete::<Value>(&link).await.unwrap();
    for of in [GROUP, "anyUE"] {
        assert!(lab.store.all(of).await.unwrap().is_empty(), "{of}");
    }
}

#[tokio::test]
async fn members_that_come_and_go() {
    let mut lab = Lab::start().await;
    let [second, _] = with_group(&lab).await;
    let (one, two) = ("msisdn-15550000001", "msisdn-15550000002");
    let body = |features: &str, excluded: &str| {
        json!({
            "callbackReference": lab.callback, "secondCallbackRef": lab.callback, "supportedFeatures": features,
            "excludeGpsiList": [excluded],
            "monitoringConfigurations": {
                "1": { "eventType": "ROAMING_STATUS" },
                "2": { "eventType": "GROUP_MEMBER_LIST_CHANGE" },
            },
        })
    };
    let e = lab
        .client
        .post::<_, Value>(&lab.at(GROUP), &body("4", "msisdn-1"))
        .await
        .unwrap_err();
    assert_eq!(problem(e), (400, Some("OPTIONAL_IE_INCORRECT".into())));
    // Without the feature there is no such list.
    let plain = lab
        .client
        .post::<_, Value>(&lab.at(GROUP), &body("1", two))
        .await
        .unwrap();
    assert!(plain.body.unwrap()["eeSubscription"].get("excludeGpsiList").is_none());
    let link = plain.headers["location"].to_str().unwrap().to_string();
    lab.client.delete::<Value>(&link).await.unwrap();

    let created = lab
        .client
        .post::<_, Value>(&lab.at(GROUP), &body("4", two))
        .await
        .unwrap();
    let link = created.headers["location"].to_str().unwrap().to_string();
    lab.register_ue(&second, "01", OLD_PEI, true).await;
    lab.quiet().await;
    lab.register("01", OLD_PEI, true).await;
    assert_eq!(lab.next().await[0]["gpsi"], one);
    // The other way around.
    let swap = json!([
        { "op": "replace", "path": "/excludeGpsiList", "value": [one] },
        { "op": "add", "path": "/includeGpsiList", "value": [two] },
    ]);
    lab.client.patch::<_, Value>(&link, &swap).await.unwrap();
    lab.register("02", OLD_PEI, true).await;
    lab.quiet().await;
    lab.register_ue(&second, "02", OLD_PEI, true).await;
    assert_eq!(lab.next().await[0]["gpsi"], two);
    let stranger = json!([{ "op": "add", "path": "/includeGpsiList/-", "value": "msisdn-1" }]);
    let e = lab.client.patch::<_, Value>(&link, &stranger).await.unwrap_err();
    assert_eq!(problem(e), (403, Some("MODIFICATION_NOT_ALLOWED".into())));

    // One leaves: reported, and no longer monitored. Of the one that was
    // left out already, only the change.
    groups::set_member(&lab.store, GROUP, &second, false).await.unwrap();
    let n = lab.next().await;
    assert_eq!(n[0]["eventType"], "GROUP_MEMBER_LIST_CHANGE");
    assert_eq!(n[0]["report"], json!({ "removedUEs": [two] }));
    assert_eq!(
        lab.next().await,
        json!({
            "revokedMonitoringEventList": {
                "1": { "eventType": "ROAMING_STATUS", "revokedCause": "EXCLUDED_FROM_GROUP" },
            },
            "excludeGpsiList": [two],
        })
    );
    corus_udr::provision::delete(&lab.store, SUPI).await.unwrap();
    assert_eq!(lab.next().await[0]["report"], json!({ "removedUEs": [one] }));
    groups::set_member(&lab.store, GROUP, &second, true).await.unwrap();
    assert_eq!(lab.next().await[0]["report"], json!({ "addedUEs": [two] }));
    lab.quiet().await;
}
