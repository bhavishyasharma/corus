//! Monitoring events for an AF, end to end: the AF subscribes at the NEF
//! (T8 MonitoringEvent), the NEF at the UDM (Nudm_EE), the UDM at the AMF
//! serving the UE (Namf_EventExposure), which the AMF registered as at the
//! UDM (Nudm_UECM); the reports come back to the AF.

mod common;

use std::sync::Arc;
use std::time::Duration;

use axum::routing::post;
use common::*;
use corus_sbi::client::{ClientError, SbiClient};
use corus_subscriber_store::Key;
use corus_subscriber_store::resource::{CONTEXT_AMF_3GPP_ACCESS, CONTEXT_EE_SUBSCRIPTION};
use http::StatusCode;
use serde_json::{Value, json};
use tokio::sync::{mpsc, oneshot};

/// A NEF, and an AF that collects its notifications.
struct Exposure {
    nef: String,
    nef_state: Arc<corus_nef::Nef>,
    af: String,
    notifications: mpsc::UnboundedReceiver<Value>,
}

async fn exposure(core: &mut Core) -> Exposure {
    let (l, nef) = listener().await;
    let config = corus_nef::Config {
        nrf: Some(core.nrf.clone()),
        ..Default::default()
    };
    let (started, state) = oneshot::channel();
    tokio::spawn(corus_nef::serve_with(l, config, stopper(&mut core._stops), move |n| {
        let _ = started.send(n);
    }));
    let nef_state = state.await.unwrap();

    let (tx, notifications) = mpsc::unbounded_channel();
    let app = axum::Router::new().route(
        "/af/notify",
        post(move |axum::Json(body): axum::Json<Value>| {
            let tx = tx.clone();
            async move {
                let _ = tx.send(body);
                StatusCode::NO_CONTENT
            }
        }),
    );
    let (l, af) = listener().await;
    tokio::spawn(async move { axum::serve(l, app).await });
    Exposure {
        nef,
        nef_state,
        af: format!("{af}/af/notify"),
        notifications,
    }
}

impl Exposure {
    fn subscriptions(&self) -> String {
        format!("{}/3gpp-monitoring-event/v1/af1/subscriptions", self.nef)
    }

    async fn next(&mut self) -> Value {
        tokio::time::timeout(Duration::from_secs(5), self.notifications.recv())
            .await
            .expect("a notification in time")
            .unwrap()
    }
}

async fn until(what: &str, mut done: impl AsyncFnMut() -> bool) {
    for _ in 0..300 {
        if done().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("timed out waiting for {what}");
}

#[tokio::test]
async fn monitoring_events_for_an_af() {
    let mut core = Core::start("000000000000", 6).await;
    let mut x = exposure(&mut core).await;
    let af = SbiClient::new().unwrap();

    // Reachability of a UE not registered yet: nothing to report at once.
    let reachability = json!({
        "msisdn": MSISDN,
        "notificationDestination": x.af,
        "monitoringType": "UE_REACHABILITY",
        "reachabilityType": "DATA",
        "maximumNumberOfReports": 5,
    });
    let created = af.post::<_, Value>(&x.subscriptions(), &reachability).await.unwrap();
    assert_eq!(created.status, StatusCode::CREATED);
    let link = created.headers[http::header::LOCATION].to_str().unwrap().to_string();
    assert_eq!(created.body.unwrap()["self"], link.as_str());
    assert_eq!(x.nef_state.subscription_count(), 1);
    let stored = core.store.all(SUPI).await.unwrap();
    assert!(
        stored.iter().any(|(k, _)| k.resource == CONTEXT_EE_SUBSCRIPTION),
        "kept in the UDR"
    );

    // The UE registers: the AMF registers at the UDM, the UDM takes the
    // subscription to it, and the UE, connected, is reported reachable.
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;
    let notification = x.next().await;
    assert_eq!(notification["subscription"], link.as_str());
    let report = &notification["monitoringEventReports"][0];
    assert_eq!(report["monitoringType"], "UE_REACHABILITY");
    assert_eq!(report["reachabilityType"], "DATA");
    assert_eq!(report["msisdn"], MSISDN);
    let registration = core
        .store
        .get(&Key::new(SUPI, CONTEXT_AMF_3GPP_ACCESS))
        .await
        .unwrap()
        .expect("the AMF's UECM registration");
    assert_eq!(registration["amfInstanceId"], core.amf.nf_instance_id.to_string());

    // The UE's location, once: 200 with the report, no subscription kept.
    let location = json!({
        "msisdn": MSISDN,
        "notificationDestination": x.af,
        "monitoringType": "LOCATION_REPORTING",
        "locationType": "CURRENT_LOCATION",
        "maximumNumberOfReports": 1,
    });
    let answer = af.post::<_, Value>(&x.subscriptions(), &location).await.unwrap();
    assert_eq!(answer.status, StatusCode::OK);
    let report = answer.body.unwrap();
    assert_eq!(report["monitoringType"], "LOCATION_REPORTING");
    let info = &report["locationInfo"];
    assert_eq!(info["plmnId"], "00101");
    assert_eq!(info["trackingAreaId"], "000001");
    assert_eq!(info["cellId"], "000000000");
    assert_eq!(x.nef_state.subscription_count(), 1);

    // To CM-IDLE: no longer reachable, which UE_REACHABILITY does not report.
    gnb.ue_context_release_request(amf_id, RAN_ID).await;
    gnb.expect_release().await;
    gnb.ue_context_release_complete(amf_id, RAN_ID).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(x.notifications.try_recv().is_err(), "unreachable is not reported");

    // The AF ends the subscription, at the UDM too.
    let read = af.get::<Value>(&link).await.unwrap();
    assert_eq!(read.body.unwrap()["monitoringType"], "UE_REACHABILITY");
    assert_eq!(af.delete::<Value>(&link).await.unwrap().status, StatusCode::NO_CONTENT);
    assert_eq!(x.nef_state.subscription_count(), 0);
    let store = core.store.clone();
    until("the EE subscription gone from the UDR", async || {
        !store
            .all(SUPI)
            .await
            .unwrap()
            .iter()
            .any(|(k, _)| k.resource == CONTEXT_EE_SUBSCRIPTION)
    })
    .await;
    assert!(matches!(
        af.get::<Value>(&link).await,
        Err(ClientError::Problem(p)) if p.status == StatusCode::NOT_FOUND
    ));
}

#[tokio::test]
async fn location_reporting_while_registered() {
    let mut core = Core::start("000000000000", 6).await;
    let mut x = exposure(&mut core).await;
    let af = SbiClient::new().unwrap();
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    register(&mut gnb, &mut ue).await;

    // Subscribed while the UE is registered: the current location comes in
    // the response, and the subscription stays for more.
    let location = json!({
        "externalId": "ue1@corus.example",
        "notificationDestination": x.af,
        "monitoringType": "LOCATION_REPORTING",
        "maximumNumberOfReports": 3,
    });
    // The UE has no external ID.
    assert!(matches!(
        af.post::<_, Value>(&x.subscriptions(), &location).await,
        Err(ClientError::Problem(p)) if p.status == StatusCode::NOT_FOUND
    ));
    let mut location = location;
    location.as_object_mut().unwrap().remove("externalId");
    location["msisdn"] = json!(MSISDN);
    let created = af.post::<_, Value>(&x.subscriptions(), &location).await.unwrap();
    assert_eq!(created.status, StatusCode::CREATED);
    let body = created.body.unwrap();
    assert_eq!(
        body["monitoringEventReports"][0]["locationInfo"]["trackingAreaId"],
        "000001"
    );
    assert_eq!(x.nef_state.subscription_count(), 1);
    assert!(x.notifications.try_recv().is_err());

    // At the UDM itself, for a consumer without IERSR (TS 29.503 §6.4.8):
    // the current location is notified, not in the answer.
    let udm = corus_sbi::nrf::NrfClient::new(SbiClient::new().unwrap(), &core.nrf.api_root)
        .discover_api_root("UDM", "NEF", "nudm-ee")
        .await
        .unwrap()
        .expect("the UDM");
    let mut ee = json!({
        "callbackReference": x.af,
        "monitoringConfigurations": { "7": {
            "eventType": "LOCATION_REPORTING",
            "immediateFlag": true,
            "locationReportingConfiguration": { "currentLocation": true },
        } },
        "reportingOptions": { "maxNumOfReports": 5 },
    });
    let at = format!("{udm}/nudm-ee/v1/{SUPI}/ee-subscriptions");
    let created = af.post::<_, Value>(&at, &ee).await.unwrap().body.unwrap();
    assert!(created.get("eventReports").is_none());
    assert!(created["eeSubscription"].get("supportedFeatures").is_none());
    let notified = x.next().await;
    assert_eq!(notified[0]["referenceId"], 7);
    assert_eq!(notified[0]["eventType"], "LOCATION_REPORTING");
    ee["supportedFeatures"] = json!("F");
    let created = af.post::<_, Value>(&at, &ee).await.unwrap().body.unwrap();
    assert_eq!(created["eeSubscription"]["supportedFeatures"], "d");
    assert_eq!(created["eventReports"][0]["referenceId"], 7);
    assert!(x.notifications.try_recv().is_err());

    // Unsupported monitoring.
    let mut other = location.clone();
    other["monitoringType"] = json!("ROAMING_STATUS");
    assert!(matches!(
        af.post::<_, Value>(&x.subscriptions(), &other).await,
        Err(ClientError::Problem(p)) if p.status == StatusCode::BAD_REQUEST
    ));
}

/// Reachability the UDM reports itself, from the UE's activity that the AMF
/// tells it; with a report by the AMF of its own.
#[tokio::test]
async fn ue_activity_through_the_udm() {
    let mut core = Core::start("000000000000", 6).await;
    let mut x = exposure(&mut core).await;
    let consumer = SbiClient::new().unwrap();
    let udm = corus_sbi::nrf::NrfClient::new(SbiClient::new().unwrap(), &core.nrf.api_root)
        .discover_api_root("UDM", "NEF", "nudm-ee")
        .await
        .unwrap()
        .expect("the UDM");
    let at = format!("{udm}/nudm-ee/v1/{SUPI}/ee-subscriptions");
    let ee = json!({
        "callbackReference": x.af,
        "supportedFeatures": "8",
        "monitoringConfigurations": {
            "1": { "eventType": "UE_REACHABILITY_FOR_SMS", "reachabilityForSmsCfg": "REACHABILITY_FOR_SMS_OVER_IP" },
            "2": { "eventType": "UE_REACHABILITY_FOR_DATA", "reachabilityForDataCfg": { "reportCfg": "INDIRECT_REPORT" } },
            "3": { "eventType": "LOSS_OF_CONNECTIVITY", "immediateFlag": true },
        },
        "reportingOptions": { "maxNumOfReports": 5 },
    });
    let created = consumer.post::<_, Value>(&at, &ee).await.unwrap();
    let link = created.headers[http::header::LOCATION].to_str().unwrap().to_string();
    let created = created.body.unwrap();
    assert!(created.get("eventReports").is_none());
    assert_eq!(
        created["currentStatusNotAvailableList"],
        json!(["LOSS_OF_CONNECTIVITY"])
    );

    // The registration means the UE is reachable: for SMS that is the only
    // report.
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;
    let reports = x.next().await;
    let references: Vec<&Value> = reports.as_array().unwrap().iter().map(|r| &r["referenceId"]).collect();
    assert_eq!(references, [&json!(1), &json!(2)]);
    assert_eq!(
        reports[0]["reachabilityReport"]["amfInstanceId"],
        core.amf.nf_instance_id.to_string()
    );
    let store = core.store.clone();
    let subscribed = async || {
        let all = store.all(SUPI).await.unwrap();
        let infos = all
            .iter()
            .find(|(k, _)| k.resource == corus_subscriber_store::resource::CONTEXT_EE_AMF_SUBSCRIPTIONS);
        infos.map_or(0, |(_, v)| v.as_array().unwrap().len())
    };
    until("the subscriptions at the AMF", async || subscribed().await == 2).await;

    // The AMF may also say that the UE became active, just after.
    tokio::time::sleep(Duration::from_millis(300)).await;
    while let Ok(reports) = x.notifications.try_recv() {
        assert_eq!(reports[0]["referenceId"], 2, "{reports}");
    }

    // One more for a UE that is reachable now, and asked about anew.
    let patch = json!([{ "op": "add", "path": "/monitoringConfigurations/2/immediateFlag", "value": true }]);
    let changed = consumer.patch::<_, Value>(&link, &patch).await.unwrap();
    assert_eq!(changed.status, StatusCode::NO_CONTENT);
    let reports = x.next().await;
    assert_eq!(reports[0]["referenceId"], 2);
    assert_eq!(reports[0]["reachabilityReport"]["reachability"], "REACHABLE");
    assert_eq!(subscribed().await, 2);

    // Idle: nothing.
    gnb.ue_context_release_request(amf_id, RAN_ID).await;
    gnb.expect_release().await;
    gnb.ue_context_release_complete(amf_id, RAN_ID).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    if let Ok(more) = x.notifications.try_recv() {
        panic!("unexpected {more}");
    }
    assert_eq!(
        consumer.delete::<Value>(&link).await.unwrap().status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(subscribed().await, 0);
}

#[tokio::test]
async fn loss_of_connectivity_and_changes() {
    use corus_nas::gmm::{GmmBody, GmmMessage, iei};
    use corus_nas::security::header_type;
    use corus_nas::types::{MobileIdentity, Ngksi};

    let mut core = Core::start("000000000000", 6).await;
    let mut x = exposure(&mut core).await;
    let af = SbiClient::new().unwrap();
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, accept) = register(&mut gnb, &mut ue).await;
    let MobileIdentity::Guti(guti) = MobileIdentity::decode(accept.ies.get(iei::GUTI).unwrap()).unwrap() else {
        panic!()
    };

    // Subscribed to reachability, then changed (PATCH, a JSON Patch) to
    // location reporting: the answer has the current location.
    let reachability = json!({
        "msisdn": MSISDN,
        "notificationDestination": x.af,
        "monitoringType": "UE_REACHABILITY",
        "maximumNumberOfReports": 5,
    });
    let created = af.post::<_, Value>(&x.subscriptions(), &reachability).await.unwrap();
    let link = created.headers[http::header::LOCATION].to_str().unwrap().to_string();
    let patch = json!([{ "op": "replace", "path": "/monitoringType", "value": "LOCATION_REPORTING" }]);
    let changed = af.patch::<_, Value>(&link, &patch).await.unwrap();
    assert_eq!(changed.status, StatusCode::OK);
    let body = changed.body.unwrap();
    assert_eq!(body["self"], link.as_str());
    assert_eq!(
        body["monitoringEventReports"][0]["locationInfo"]["trackingAreaId"],
        "000001"
    );
    // A change to what corus cannot monitor is refused, and the
    // subscription stays as it was.
    let bad = json!([{ "op": "replace", "path": "/monitoringType", "value": "ROAMING_STATUS" }]);
    assert!(matches!(
        af.patch::<_, Value>(&link, &bad).await,
        Err(ClientError::Problem(p)) if p.status == StatusCode::BAD_REQUEST
    ));
    assert_eq!(
        af.get::<Value>(&link).await.unwrap().body.unwrap()["monitoringType"],
        "LOCATION_REPORTING"
    );

    // Replaced (PUT) with loss of connectivity: nothing to report yet.
    let loss = json!({
        "msisdn": MSISDN,
        "notificationDestination": x.af,
        "monitoringType": "LOSS_OF_CONNECTIVITY",
        "maximumNumberOfReports": 1,
    });
    let replaced = af.put::<_, Value>(&link, &loss).await.unwrap();
    assert_eq!(replaced.status, StatusCode::OK);
    assert!(replaced.body.unwrap()["monitoringEventReports"].is_null());
    assert_eq!(x.nef_state.subscription_count(), 1);

    // The UE deregisters: the AF is told, and the subscription is done.
    let request = GmmMessage::new(GmmBody::DeregistrationRequestUeOriginating {
        deregistration_type: 0x01,
        ngksi: Ngksi { mapped: false, ksi: 0 },
        mobile_identity: MobileIdentity::Guti(guti),
    });
    let nas = ue.protect(header_type::INTEGRITY_PROTECTED_AND_CIPHERED, &request);
    gnb.uplink_nas(amf_id, RAN_ID, nas).await;
    gnb.downlink().await;
    gnb.expect_release().await;
    gnb.ue_context_release_complete(amf_id, RAN_ID).await;
    let notification = x.next().await;
    assert_eq!(notification["subscription"], link.as_str());
    assert_eq!(notification["cancelInd"], true);
    let report = &notification["monitoringEventReports"][0];
    assert_eq!(report["monitoringType"], "LOSS_OF_CONNECTIVITY");
    assert_eq!(report["lossOfConnectReason"], 6, "detached");
    assert_eq!(x.nef_state.subscription_count(), 0);
}

/// A group's events: subscribed at the AMF before any member registers, by
/// the group's internal ID, and reported by member.
#[tokio::test]
async fn events_of_a_group() {
    use corus_udr::groups;
    let mut core = Core::start("000000000000", 6).await;
    let mut x = exposure(&mut core).await;
    let consumer = SbiClient::new().unwrap();
    let group = "extgroupid-meters@corus.example";
    groups::set(&core.store, group, "0000000a-001-01-0a", &[])
        .await
        .unwrap();
    groups::set_member(&core.store, group, SUPI, true).await.unwrap();
    let nrf = corus_sbi::nrf::NrfClient::new(SbiClient::new().unwrap(), &core.nrf.api_root);
    let udm = nrf.discover_api_root("UDM", "NEF", "nudm-ee").await.unwrap().unwrap();
    until("the AMF at the NRF", async || {
        nrf.discover_api_root("AMF", "NEF", "namf-evts")
            .await
            .unwrap()
            .is_some()
    })
    .await;
    let ee = json!({
        "callbackReference": x.af,
        "supportedFeatures": "4",
        "monitoringConfigurations": {
            "1": { "eventType": "LOCATION_REPORTING", "locationReportingConfiguration": { "currentLocation": false } },
            "2": { "eventType": "UE_REACHABILITY_FOR_DATA", "reachabilityForDataCfg": { "reportCfg": "INDIRECT_REPORT" } },
        },
        "reportingOptions": { "maxNumOfReports": 1 },
    });
    let at = format!("{udm}/nudm-ee/v1/{group}/ee-subscriptions");
    let created = consumer.post::<_, Value>(&at, &ee).await.unwrap();
    let link = created.headers[http::header::LOCATION].to_str().unwrap().to_string();
    assert_eq!(created.body.unwrap()["numberOfUes"], 1);
    let of_group = core.store.all(group).await.unwrap();
    let infos = of_group
        .iter()
        .find(|(k, _)| k.resource == corus_subscriber_store::resource::CONTEXT_EE_AMF_SUBSCRIPTIONS)
        .expect("subscribed at the AMF");
    assert_eq!(infos.1.as_array().unwrap().len(), 2);

    // Of any UE, as if the AMF had come later: it gets the subscription when
    // a UE registers there.
    let any = json!({
        "callbackReference": x.af,
        "monitoringConfigurations": { "3": { "eventType": "LOSS_OF_CONNECTIVITY" } },
        "reportingOptions": { "maxNumOfReports": 1 },
    });
    let at = format!("{udm}/nudm-ee/v1/anyUE/ee-subscriptions");
    consumer.post::<_, Value>(&at, &any).await.unwrap();
    let infos = async || {
        let all = core.store.all("anyUE").await.unwrap();
        let resource = corus_subscriber_store::resource::CONTEXT_EE_AMF_SUBSCRIPTIONS;
        all.into_iter().map(|(k, _)| k).find(|k| k.resource == resource)
    };
    let at_amf = infos().await.expect("subscribed at the AMF");
    core.store.delete(&at_amf).await.unwrap();

    // The AMF reports the location to the subscriber itself; the UDM, that
    // the UE is active.
    let mut gnb = core.connect().await;
    assert!(is_ng_setup_response(&gnb.ng_setup("001", "01").await));
    let mut ue = Ue::new(0);
    let (amf_id, _) = register(&mut gnb, &mut ue).await;
    let gpsi = format!("msisdn-{MSISDN}");
    let (mut location, mut active) = (0, 0);
    for _ in 0..2 {
        let n = x.next().await;
        if let Some(report) = n["reportList"].get(0) {
            assert_eq!(
                (&report["type"], &report["refId"]),
                (&json!("LOCATION_REPORT"), &json!(1))
            );
            assert_eq!(report["gpsi"], gpsi.as_str());
            location += 1;
        } else {
            assert_eq!((&n[0]["referenceId"], &n[0]["gpsi"]), (&json!(2), &json!(gpsi)), "{n}");
            active += 1;
        }
    }
    assert_eq!((location, active), (1, 1));
    until("the subscription of any UE at the AMF", async || {
        infos().await.is_some()
    })
    .await;

    // It had its last reports. Counted anew, but left out of it: nothing.
    let patch = json!([
        { "op": "replace", "path": "/reportingOptions/maxNumOfReports", "value": 9 },
        { "op": "add", "path": "/excludeGpsiList", "value": [gpsi] },
    ]);
    consumer.patch::<_, Value>(&link, &patch).await.unwrap();
    gnb.location_report(amf_id, RAN_ID, 1, 0x42).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    if let Ok(more) = x.notifications.try_recv() {
        panic!("unexpected {more}");
    }
    let patch = json!([{ "op": "remove", "path": "/excludeGpsiList" }]);
    consumer.patch::<_, Value>(&link, &patch).await.unwrap();
    gnb.location_report(amf_id, RAN_ID, 1, 0x43).await;
    assert_eq!(x.next().await["reportList"][0]["type"], "LOCATION_REPORT");

    // Out of the group, once the AMF has the UE's data again.
    groups::set_member(&core.store, group, SUPI, false).await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    gnb.location_report(amf_id, RAN_ID, 1, 0x44).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    if let Ok(more) = x.notifications.try_recv() {
        panic!("unexpected {more}");
    }
    consumer.delete::<Value>(&link).await.unwrap();
    assert!(core.store.all(group).await.unwrap().is_empty());
}
