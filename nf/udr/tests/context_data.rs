//! Identity data and context data (TS 29.505): the SUPI of a GPSI, the
//! AMF registered for a UE, and its event exposure subscriptions with their
//! AMF subscriptions.
//!
//! Runs against the in-memory store, and also against PostgreSQL when
//! `CORUS_TEST_DATABASE_URL` is set.

use corus_sbi::client::{ClientError, SbiClient};
use corus_udr::SubscriberStore;
use corus_udr::provision::{self, Profile};
use http::{StatusCode, header};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

async fn stores() -> Vec<(&'static str, SubscriberStore)> {
    let mut stores = vec![("memory", SubscriberStore::memory())];
    match std::env::var("CORUS_TEST_DATABASE_URL") {
        Ok(url) => stores.push(("postgres", SubscriberStore::postgres(&url, 4).await.unwrap())),
        Err(_) => eprintln!("CORUS_TEST_DATABASE_URL is not set; testing the in-memory store only"),
    }
    stores
}

fn not_found<T: std::fmt::Debug>(r: Result<T, ClientError>) -> bool {
    matches!(r, Err(ClientError::Problem(p)) if p.status == StatusCode::NOT_FOUND)
}

#[tokio::test]
async fn identity_and_context_data() {
    for (name, store) in stores().await {
        let n = uuid::Uuid::new_v4().as_u128() % 10_000_000_000;
        let supi = format!("imsi-00101{n:010}");
        let msisdn = format!("1555{n:010}");
        provision::set_profile(
            &store,
            &supi,
            &Profile {
                msisdn: Some(msisdn.clone()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}/nudr-dr/v2/subscription-data", l.local_addr().unwrap());
        let (stop, stopped) = oneshot::channel::<()>();
        tokio::spawn(corus_udr::serve(l, store.clone(), async {
            let _ = stopped.await;
        }));
        let c = SbiClient::new().unwrap();

        // GPSI to SUPI, and back.
        let ids = c
            .get::<Value>(&format!("{base}/msisdn-{msisdn}/identity-data"))
            .await
            .unwrap()
            .body
            .unwrap();
        assert_eq!(ids["supiList"], json!([supi]), "{name}");
        let ids = c
            .get::<Value>(&format!("{base}/{supi}/identity-data"))
            .await
            .unwrap()
            .body
            .unwrap();
        assert_eq!(ids["gpsiList"], json!([format!("msisdn-{msisdn}")]), "{name}");
        assert!(
            not_found(c.get::<Value>(&format!("{base}/msisdn-1/identity-data")).await),
            "{name}"
        );

        // What an AF knows the UE by.
        let extid = format!("extid-{n}@af.example");
        let identity = json!({ "allowedAfIds": ["af1"], "afIdGpsis": { "af1": extid } });
        let key = corus_subscriber_store::Key::new(&supi, "identity-data");
        store.put(&key, identity).await.unwrap();
        let get = async |ue: &str| {
            let at = format!("{base}/{ue}/identity-data");
            c.get::<Value>(&at).await.unwrap().body.unwrap()
        };
        assert_eq!(
            get(&supi).await,
            json!({
                "supiList": [supi], "gpsiList": [format!("msisdn-{msisdn}")],
                "allowedAfIds": ["af1"], "afIdGpsis": { "af1": extid },
            }),
            "{name}"
        );
        assert_eq!(get(&extid).await, json!({ "supiList": [supi], "gpsiList": [extid] }));
        // The AFs allowed are no GPSIs.
        assert_eq!(store.ue_ids_with_gpsi("af1").await.unwrap(), Vec::<String>::new());

        // The AMF's registration: created, then replaced.
        let amf = format!("{base}/{supi}/context-data/amf-3gpp-access");
        let registration = json!({
            "amfInstanceId": uuid::Uuid::new_v4().to_string(),
            "deregCallbackUri": "http://amf/dereg",
            "guami": { "plmnId": { "mcc": "001", "mnc": "01" }, "amfId": "010040" },
            "ratType": "NR",
        });
        assert_eq!(
            c.put::<_, Value>(&amf, &registration).await.unwrap().status,
            StatusCode::CREATED
        );
        assert_eq!(
            c.put::<_, Value>(&amf, &registration).await.unwrap().status,
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            c.get::<Value>(&amf).await.unwrap().body.unwrap(),
            registration,
            "{name}"
        );
        assert!(matches!(
            c.put::<_, Value>(&amf, &json!({ "ratType": "NR" })).await,
            Err(ClientError::Problem(p)) if p.status == StatusCode::BAD_REQUEST
        ));

        // The SMSF's: created, replaced, deleted.
        let smsf = format!("{base}/{supi}/context-data/smsf-3gpp-access");
        assert!(not_found(c.get::<Value>(&smsf).await), "{name}");
        let registration = json!({
            "smsfInstanceId": uuid::Uuid::new_v4().to_string(),
            "plmnId": { "mcc": "001", "mnc": "01" },
        });
        for status in [StatusCode::CREATED, StatusCode::NO_CONTENT] {
            assert_eq!(c.put::<_, Value>(&smsf, &registration).await.unwrap().status, status);
        }
        assert_eq!(c.get::<Value>(&smsf).await.unwrap().body.unwrap(), registration);
        c.delete::<Value>(&smsf).await.unwrap();
        assert!(not_found(c.get::<Value>(&smsf).await), "{name}");

        // The PEI, read with other sets; two or more.
        let pei = json!({ "pei": "imei-355000000000010", "lastPeiChangeTimestamp": "2026-12-29T10:00:00Z" });
        let at = format!("{base}/{supi}/context-data/pei-info");
        for status in [StatusCode::CREATED, StatusCode::NO_CONTENT] {
            assert_eq!(c.put::<_, Value>(&at, &pei).await.unwrap().status, status);
        }
        let sets = format!("{base}/{supi}/context-data?context-dataset-names=PEI_INFO");
        assert!(c.get::<Value>(&sets).await.is_err());
        let sets = c
            .get::<Value>(&format!("{sets},AMF_3GPP,SMSF_3GPP"))
            .await
            .unwrap()
            .body
            .unwrap();
        assert_eq!(sets["peiInfo"], pei, "{name}");
        assert_eq!(sets["amf3Gpp"]["ratType"], "NR");
        assert_eq!(sets.as_object().unwrap().len(), 2);

        // Whose events may be monitored.
        let at = format!("{base}/{supi}/ee-profile-data");
        assert!(not_found(c.get::<Value>(&at).await), "{name}");
        let profile = json!({ "restrictedEventTypes": ["ROAMING_STATUS"] });
        let key = corus_subscriber_store::Key::new(&supi, "ee-profile-data");
        store.put(&key, profile.clone()).await.unwrap();
        assert_eq!(c.get::<Value>(&at).await.unwrap().body.unwrap(), profile);

        // What AFs provisioned: made by the first patch, and by AF.
        let at = format!("{base}/{supi}/pp-data");
        assert!(not_found(c.get::<Value>(&at).await), "{name}");
        let mps = json!({ "ppMpsMsgIndication": false });
        let ops = json!([{ "op": "add", "path": "/communicationCharacteristics", "value": mps }]);
        c.patch::<_, Value>(&at, &ops).await.unwrap();
        c.patch::<_, Value>(&at, &ops).await.unwrap();
        assert_eq!(
            c.get::<Value>(&at).await.unwrap().body.unwrap(),
            json!({ "communicationCharacteristics": mps })
        );
        let wrong = json!([{ "op": "add", "path": "/communicationCharacteristics", "value": 1 }]);
        assert!(c.patch::<_, Value>(&at, &wrong).await.is_err());
        let entries = format!("{base}/{supi}/pp-data-store");
        let entry = json!({ "referenceId": 1 });
        for status in [201, 204] {
            let r = c.put::<_, Value>(&format!("{entries}/af%2F1"), &entry).await.unwrap();
            assert_eq!(r.status, status, "{name}");
        }
        assert_eq!(
            c.get::<Value>(&entries).await.unwrap().body.unwrap(),
            json!({ "ppDataEntryList": [entry] })
        );
        c.delete::<Value>(&format!("{entries}/af%2F1")).await.unwrap();
        assert!(not_found(c.get::<Value>(&format!("{entries}/af%2F1")).await));
        assert!(not_found(
            c.get::<Value>(&format!("{base}/{supi}/pp-profile-data")).await
        ));

        // An EE subscription, with its AMF subscriptions.
        let ees = format!("{base}/{supi}/context-data/ee-subscriptions");
        assert!(not_found(c.get::<Value>(&ees).await), "{name}");
        let ee = json!({
            "callbackReference": "http://nef/cb",
            "monitoringConfigurations": { "1": { "eventType": "LOCATION_REPORTING" } },
        });
        let created = c.post::<_, Value>(&ees, &ee).await.unwrap();
        assert_eq!(created.status, StatusCode::CREATED);
        let location = created.headers[header::LOCATION].to_str().unwrap().to_string();
        let id = location.rsplit('/').next().unwrap().to_string();
        assert_eq!(created.body.unwrap()["subscriptionId"], id.as_str());
        let infos = json!([{ "amfInstanceId": uuid::Uuid::new_v4().to_string(), "subscriptionId": "http://amf/s/1" }]);
        let amf_subs = format!("{location}/amf-subscriptions");
        assert_eq!(
            c.put::<_, Value>(&amf_subs, &infos).await.unwrap().status,
            StatusCode::CREATED
        );
        let list = c.get::<Value>(&ees).await.unwrap().body.unwrap();
        assert_eq!(list[0]["subscriptionId"], id.as_str(), "{name}");
        assert_eq!(list[0]["amfSubscriptionInfoList"], infos, "{name}");
        assert!(not_found(
            c.put::<_, Value>(&format!("{ees}/nope/amf-subscriptions"), &infos)
                .await
        ));

        // Deleted with its AMF subscriptions.
        assert_eq!(
            c.delete::<Value>(&location).await.unwrap().status,
            StatusCode::NO_CONTENT
        );
        assert!(not_found(c.get::<Value>(&location).await), "{name}");
        assert!(not_found(c.get::<Value>(&amf_subs).await), "{name}");
        assert!(not_found(c.delete::<Value>(&location).await), "{name}");

        provision::delete(&store, &supi).await.unwrap();
        let _ = stop.send(());
    }
}

#[tokio::test]
async fn groups() {
    for (name, store) in stores().await {
        let n = uuid::Uuid::new_v4().as_u128() % 10_000_000_000;
        let (supi, ext) = (format!("imsi-00101{n:010}"), format!("extgroupid-{n}@corus.example"));
        let int = format!("{:08x}-001-01-0a", n % 0xffff_ffff);
        provision::set_profile(&store, &supi, &Profile::default())
            .await
            .unwrap();
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!(
            "http://{}/nudr-dr/v2/subscription-data/group-data",
            l.local_addr().unwrap()
        );
        tokio::spawn(corus_udr::serve(l, store.clone(), std::future::pending()));
        let c = SbiClient::new().unwrap();

        let ids = format!("{base}/group-identifiers");
        assert!(not_found(c.get::<Value>(&format!("{ids}?ext-group-id={ext}")).await));
        assert!(matches!(
            c.get::<Value>(&ids).await,
            Err(ClientError::Problem(p)) if p.status == StatusCode::BAD_REQUEST
        ));
        corus_udr::groups::set(&store, &ext, &int, &["af1".into()])
            .await
            .unwrap();
        let get = async |query: String| c.get::<Value>(&format!("{ids}?{query}")).await.unwrap().body.unwrap();
        let group = json!({ "extGroupId": ext, "intGroupId": int, "allowedAfIds": ["af1"] });
        assert_eq!(get(format!("int-group-id={int}&ue-id-ind=true")).await, group, "{name}");
        corus_udr::groups::set_member(&store, &ext, &supi, true).await.unwrap();
        assert_eq!(get(format!("ext-group-id={ext}")).await, group, "{name}");
        assert_eq!(
            get(format!("ext-group-id={ext}&ue-id-ind=true")).await["ueIdList"],
            json!([{ "supi": supi }]),
            "{name}"
        );

        // Its EE profile and subscriptions, which no UE's are.
        let profile = json!({ "restrictedEventTypes": ["ROAMING_STATUS"] });
        let at = format!("{base}/{ext}/ee-profile-data");
        assert!(not_found(c.get::<Value>(&at).await));
        let key = corus_subscriber_store::Key::new(&ext, "ee-profile-data");
        store.put(&key, profile.clone()).await.unwrap();
        assert_eq!(c.get::<Value>(&at).await.unwrap().body.unwrap(), profile);
        let ees = format!("{base}/{ext}/ee-subscriptions");
        let ee = json!({
            "callbackReference": "http://nef/cb",
            "monitoringConfigurations": { "1": { "eventType": "LOCATION_REPORTING" } },
        });
        let created = c.post::<_, Value>(&ees, &ee).await.unwrap();
        let location = created.headers[header::LOCATION].to_str().unwrap().to_string();
        let infos = json!([{ "amfInstanceId": uuid::Uuid::new_v4().to_string(), "subscriptionId": "http://amf/s/1" }]);
        let amf_subs = format!("{location}/amf-subscriptions");
        c.put::<_, Value>(&amf_subs, &infos).await.unwrap();
        let list = c.get::<Value>(&ees).await.unwrap().body.unwrap();
        assert_eq!(list[0]["amfSubscriptionInfoList"], infos, "{name}");
        c.delete::<Value>(&location).await.unwrap();
        assert!(not_found(c.get::<Value>(&ees).await), "{name}");

        corus_udr::groups::delete(&store, &ext).await.unwrap();
        provision::delete(&store, &ext).await.unwrap();
        provision::delete(&store, &supi).await.unwrap();
    }
}
