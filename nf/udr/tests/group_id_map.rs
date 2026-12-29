//! `Nudr_GroupIDmap` (TS 29.504): the NF group serving a subscriber, by
//! any of its identities.

use std::collections::BTreeMap;

use corus_sbi::client::{ClientError, SbiClient};
use corus_udr::{Options, SubscriberStore, provision};
use http::StatusCode;
use serde_json::{Value, json};
use tokio::net::TcpListener;

const SUPI: &str = "imsi-001010000000001";
const IMPI: &str = "001010000000001@ims.mnc001.mcc001.3gppnetwork.org";

async fn udr() -> String {
    let store = SubscriberStore::memory();
    provision::add(
        &store,
        &provision::Credentials {
            supi: SUPI.into(),
            k: "465b5ce8b199b49faa5f0a2ee238a6bc".into(),
            opc: "cd63cb71954a9f4e48a5994e37a02baf".into(),
            amf: "8000".into(),
            sqn: "000000000000".into(),
            eap_aka_prime: false,
            akma: false,
        },
    )
    .await
    .unwrap();
    let profile = provision::Profile {
        msisdn: Some("15550000001".into()),
        ..Default::default()
    };
    provision::set_profile(&store, SUPI, &profile).await.unwrap();
    let ims = provision::Ims {
        mnc: "01".into(),
        ..Default::default()
    };
    provision::set_ims(&store, SUPI, &ims).await.unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let root = format!("http://{}/nudr-group-id-map/v1", listener.local_addr().unwrap());
    let options = Options {
        nrf: None,
        group_ids: BTreeMap::from([("HSS".into(), "hss-a".into()), ("UDM".into(), "udm-a".into())]),
        ..Default::default()
    };
    tokio::spawn(corus_udr::serve_with(listener, store, options, std::future::pending()));
    root
}

fn enc(s: &str) -> String {
    corus_sbi::nrf::percent(s)
}

#[tokio::test]
async fn group_ids_by_identity() {
    let root = udr().await;
    let client = SbiClient::new().unwrap();
    let get = |nf_types: &str, id: &str| {
        let url = format!("{root}/nf-group-ids?nf-type={nf_types}&subscriberId={}", enc(id));
        let client = client.clone();
        async move { client.get::<Value>(&url).await.map(|r| r.body.unwrap()) }
    };

    for id in [
        SUPI.to_string(),
        "msisdn-15550000001".into(),
        format!("impi-{IMPI}"),
        format!("impu-sip:{IMPI}"),
        "impu-tel:+15550000001".into(),
        format!("sip:{IMPI}"),
        IMPI.into(),
    ] {
        assert_eq!(get("HSS", &id).await.unwrap(), json!({ "HSS": "hss-a" }), "{id}");
    }
    assert_eq!(
        get("HSS,UDM,PCF", SUPI).await.unwrap(),
        json!({ "HSS": "hss-a", "UDM": "udm-a" }),
        "types without a group are left out"
    );

    let problem = |e: ClientError| match e {
        ClientError::Problem(p) => (p.status, p.cause().map(str::to_string)),
        other => panic!("{other}"),
    };
    assert_eq!(
        problem(get("HSS", "impu-sip:nobody@ims.example.org").await.unwrap_err()),
        (StatusCode::NOT_FOUND, Some("USER_NOT_FOUND".into()))
    );
    assert_eq!(
        problem(get("PCF", SUPI).await.unwrap_err()),
        (StatusCode::NOT_FOUND, Some("DATA_NOT_FOUND".into()))
    );
    let url = format!("{root}/nf-group-ids?nf-type=HSS");
    assert_eq!(
        problem(client.get::<Value>(&url).await.unwrap_err()).0,
        StatusCode::BAD_REQUEST
    );
}
