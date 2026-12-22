//! Ud (TS 29.335): the HSS's view of the store through the UDR's LDAP
//! server, with the corus-ud client. Runs on PostgreSQL too when
//! `CORUS_TEST_DATABASE_URL` is set.

use corus_sbi::SbiError;
use corus_subscriber_store::{Key, SubscriberStore, provision};
use corus_ud::client::{Change, equal, present};
use corus_ud::ldap::{Filter, ResultCode, SearchRequestScope};
use corus_ud::schema::{self, Dn};
use corus_ud::{Client, Error};
use corus_udr::config::FrontEnd;
use serde_json::json;

async fn udr(store: SubscriberStore) -> Client {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let front_ends = vec![FrontEnd {
        name: "cn=hss-1".into(),
        password: "secret".into(),
        id: None,
        notify_uri: None,
    }];
    tokio::spawn(corus_udr::ud::serve(listener, store, front_ends));
    Client::connect(addr).await.unwrap()
}

async fn subscriber(store: &SubscriberStore, supi: &str, msisdn: &str) -> Result<(), anyhow::Error> {
    provision::add(
        store,
        &provision::Credentials {
            supi: supi.into(),
            k: "465B5CE8B199B49FAA5F0A2EE238A6BC".into(),
            opc: "cd63cb71954a9f4e48a5994e37a02baf".into(),
            amf: "8000".into(),
            sqn: "000000000000".into(),
            eap_aka_prime: false,
            akma: false,
        },
    )
    .await?;
    let profile = provision::Profile {
        msisdn: Some(msisdn.into()),
        ..Default::default()
    };
    provision::set_profile(store, supi, &profile).await?;
    let ims = provision::Ims {
        mnc: "01".into(),
        ifc_sets: vec![1],
        ..Default::default()
    };
    provision::set_ims(store, supi, &ims).await
}

fn code(e: Error) -> ResultCode {
    match e {
        Error::Result { code, .. } => code,
        e => panic!("{e}"),
    }
}

fn registration(scscf: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "cscfServerName": scscf,
        "imsRegistrationType": "INITIAL_REGISTRATION",
    }))
    .unwrap()
}

async fn ud_over(store: SubscriberStore) {
    // Unique per run, so runs on a shared database do not meet.
    let n = std::process::id() % 100_000;
    let supi = format!("imsi-0010188{n:06}0");
    let other = format!("imsi-0010188{n:06}1");
    let msisdn = format!("1555{n:06}0");
    subscriber(&store, &supi, &msisdn).await.unwrap();
    subscriber(&store, &other, &format!("1555{n:06}1")).await.unwrap();
    let ud = udr(store.clone()).await;

    // Nothing before a bind; a wrong password, or none, binds nothing.
    let search = |filter: Filter| {
        let ud = ud.clone();
        async move {
            ud.search(schema::SUBSCRIBERS, SearchRequestScope::SingleLevel, filter, &[])
                .await
        }
    };
    assert_eq!(
        code(search(equal("impu", "x")).await.unwrap_err()),
        ResultCode::InsufficientAccessRights
    );
    assert_eq!(
        code(ud.bind("cn=hss-1", "wrong").await.unwrap_err()),
        ResultCode::InvalidCredentials
    );
    assert_eq!(
        code(ud.bind("cn=hss-1", "").await.unwrap_err()),
        ResultCode::InappropriateAuthentication
    );
    ud.bind("CN=hss-1", "secret").await.unwrap();

    // Find the subscriber by each of its identities.
    let impi = format!("{}@ims.mnc001.mcc001.3gppnetwork.org", &supi[5..]);
    for (attr, value) in [
        ("supi", supi.clone()),
        ("imsi", supi[5..].to_owned()),
        ("msisdn", msisdn.clone()),
        ("impi", impi.clone()),
        ("IMPU", format!("tel:+{msisdn}")),
        ("impu", format!("sip:{impi}")),
    ] {
        let found = search(equal(attr, &value)).await.unwrap();
        assert_eq!(found.len(), 1, "{attr}={value}");
        assert_eq!(found[0].dn, Dn::end_user(&supi));
        assert_eq!(found[0].strings("impi"), [impi.as_str()]);
        assert_eq!(found[0].strings("msisdn"), [msisdn.as_str()]);
    }
    assert!(search(equal("impu", "sip:nobody@x")).await.unwrap().is_empty());
    // Either of two subscribers; and a filter that rules one out.
    let both = Filter::Or(
        [equal("supi", &supi), equal("supi", &other)]
            .into_iter()
            .collect::<Vec<_>>()
            .into(),
    );
    assert_eq!(search(both).await.unwrap().len(), 2);
    let not = Filter::And(vec![equal("supi", &supi), Filter::Not(Box::new(present("msisdn")))].into());
    assert!(search(not).await.unwrap().is_empty());
    // No listing every subscriber.
    assert_eq!(
        code(search(present("objectClass")).await.unwrap_err()),
        ResultCode::UnwillingToPerform
    );

    // The subscriber's subtree: the entry and its documents.
    let subtree = ud
        .search(
            &Dn::end_user(&supi),
            SearchRequestScope::WholeSubtree,
            present("objectClass"),
            &[],
        )
        .await
        .unwrap();
    let dns: Vec<&str> = subtree.iter().map(|e| e.dn.as_str()).collect();
    assert_eq!(
        dns,
        [
            Dn::end_user(&supi),
            Dn::document(&supi, "ims-profile-data", ""),
            Dn::document(&supi, "ims-private-identities", ""),
            // Keyed resources, empty so far.
            Dn::document(&supi, "ims-repository-data", ""),
            Dn::document(&supi, "ims-sdm-subscriptions", ""),
        ]
    );
    let profile = subtree[1].document().unwrap();
    assert_eq!(
        profile["imsServiceProfiles"][0]["ifcs"]["cscfFilterSetIdList"],
        json!([1])
    );
    assert_eq!(subtree[1].strings("udcDocumentType"), ["ImsProfileData"]);
    // Only the attributes asked for.
    let only = ud.read(&Dn::end_user(&supi), &["supi"]).await.unwrap().unwrap();
    assert_eq!(only.attributes.keys().collect::<Vec<_>>(), ["supi"]);

    // Provisioned data is read-only; run-time documents are written.
    let profile_dn = Dn::document(&supi, "ims-profile-data", "");
    let replace = |data: Vec<u8>| vec![Change::Replace("udcDocumentData".into(), vec![data])];
    assert_eq!(
        code(ud.modify(&profile_dn, replace(b"{}".to_vec()), None).await.unwrap_err()),
        ResultCode::InsufficientAccessRights
    );
    assert_eq!(
        code(ud.delete(&Dn::end_user(&supi), None).await.unwrap_err()),
        ResultCode::InsufficientAccessRights
    );
    let reg_dn = Dn::document(&supi, "ims-scscf-registration", "");
    let doc = |data: Vec<u8>| {
        vec![
            ("objectClass".to_owned(), vec![b"udcDocument".to_vec()]),
            ("udcDocumentData".to_owned(), vec![data]),
        ]
    };
    assert_eq!(
        code(ud.add(&reg_dn, doc(b"{\"x\":1}".to_vec()), None).await.unwrap_err()),
        ResultCode::InvalidAttributeSyntax,
        "checked against ScscfRegistration"
    );
    ud.add(&reg_dn, doc(registration("sip:scscf1.ims")), None)
        .await
        .unwrap();
    assert_eq!(
        code(
            ud.add(&reg_dn, doc(registration("sip:scscf1.ims")), None)
                .await
                .unwrap_err()
        ),
        ResultCode::EntryAlreadyExists
    );
    ud.modify(&reg_dn, replace(registration("sip:scscf2.ims")), None)
        .await
        .unwrap();
    let stored = store
        .get(&Key::new(supi.clone(), "ims-scscf-registration"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored["cscfServerName"], "sip:scscf2.ims");

    // A keyed resource: documents below it, by key.
    let repo = Dn::document(&supi, "ims-repository-data", "");
    let si = Dn::document(&supi, "ims-repository-data", "sip:a@ims|mmtel");
    let data = br#"{"sequenceNumber":0,"serviceData":"PHNpbXNlcnZzLz4="}"#.to_vec();
    assert_eq!(
        code(ud.add(&repo, doc(data.clone()), None).await.unwrap_err()),
        ResultCode::NamingViolation,
        "not the resource itself"
    );
    ud.add(&si, doc(data.clone()), None).await.unwrap();
    let below = ud
        .search(&repo, SearchRequestScope::SingleLevel, present("objectClass"), &[])
        .await
        .unwrap();
    assert_eq!(below.len(), 1);
    assert_eq!(below[0].dn, si);
    assert_eq!(below[0].document().unwrap()["sequenceNumber"], 0);
    ud.modify(&si, replace(br#"{"sequenceNumber":1,"serviceData":""}"#.to_vec()), None)
        .await
        .unwrap();
    let stored = store
        .get(&Key::new(supi.clone(), "ims-repository-data").with_key("sip:a@ims|mmtel"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored["sequenceNumber"], 1);
    ud.delete(&si, None).await.unwrap();
    assert!(
        ud.search(&repo, SearchRequestScope::SingleLevel, present("objectClass"), &[])
            .await
            .unwrap()
            .is_empty()
    );

    // A transaction applies whole or not at all.
    let other_reg = Dn::document(&other, "ims-scscf-registration", "");
    let t = ud.start_txn().await.unwrap();
    ud.delete(&reg_dn, Some(&t)).await.unwrap();
    ud.add(&other_reg, doc(registration("sip:scscf3.ims")), Some(&t))
        .await
        .unwrap();
    ud.modify(&other_reg, replace(registration("sip:scscf4.ims")), Some(&t))
        .await
        .unwrap();
    // Queued, not applied.
    assert!(
        store
            .get(&Key::new(supi.clone(), "ims-scscf-registration"))
            .await
            .unwrap()
            .is_some()
    );
    ud.end_txn(&t, true).await.unwrap();
    assert!(
        store
            .get(&Key::new(supi.clone(), "ims-scscf-registration"))
            .await
            .unwrap()
            .is_none()
    );
    let other_stored = store
        .get(&Key::new(other.clone(), "ims-scscf-registration"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(other_stored["cscfServerName"], "sip:scscf4.ims");

    let t = ud.start_txn().await.unwrap();
    ud.add(&reg_dn, doc(registration("sip:scscf5.ims")), Some(&t))
        .await
        .unwrap();
    ud.add(&other_reg, doc(registration("sip:scscf6.ims")), Some(&t))
        .await
        .unwrap(); // exists: fails at commit
    assert_eq!(
        code(ud.end_txn(&t, true).await.unwrap_err()),
        ResultCode::EntryAlreadyExists
    );
    assert!(
        store
            .get(&Key::new(supi.clone(), "ims-scscf-registration"))
            .await
            .unwrap()
            .is_none(),
        "rolled back"
    );

    let t = ud.start_txn().await.unwrap();
    ud.add(&reg_dn, doc(registration("sip:scscf7.ims")), Some(&t))
        .await
        .unwrap();
    ud.end_txn(&t, false).await.unwrap();
    assert!(
        store
            .get(&Key::new(supi.clone(), "ims-scscf-registration"))
            .await
            .unwrap()
            .is_none(),
        "aborted"
    );
    assert_eq!(
        code(ud.end_txn(&t, true).await.unwrap_err()),
        ResultCode::UnwillingToPerform
    );

    ud.unbind().await.unwrap();
    for s in [&supi, &other] {
        store.delete_all(s).await.map_err(|e: SbiError| e.to_string()).unwrap();
    }
}

#[tokio::test]
async fn ud_in_memory() {
    ud_over(SubscriberStore::memory()).await;
}

#[tokio::test]
async fn ud_on_postgres() {
    match std::env::var("CORUS_TEST_DATABASE_URL") {
        Ok(url) => ud_over(SubscriberStore::postgres(&url, 4).await.unwrap()).await,
        Err(_) => eprintln!("CORUS_TEST_DATABASE_URL is not set; skipping"),
    }
}
