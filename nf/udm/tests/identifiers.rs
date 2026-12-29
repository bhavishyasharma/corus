//! Identifier translation (TS 29.503 §5.2.2.2.10, §5.2.2.2.25) against a
//! running UDM and UDR.

use corus_sbi::client::{ClientError, SbiClient};
use corus_sbi::nrf::percent;
use corus_udm::Config;
use corus_udr::SubscriberStore;
use corus_udr::provision::{Profile, set_profile};
use corus_udr::store::Key;
use serde_json::{Value, json};
use tokio::net::TcpListener;

const SUPI: &str = "imsi-001010000000001";
const OTHER: &str = "imsi-001010000000002";
const MSISDN: &str = "msisdn-15550000001";
const EXTID: &str = "extid-ue1@operator.example";
const AF_EXTID: &str = "extid-x7@af1.example";

struct Lab {
    root: String,
    client: SbiClient,
    store: SubscriberStore,
}

impl Lab {
    /// A UE with an MSISDN and an external identifier, and one with neither.
    async fn start() -> Lab {
        let store = SubscriberStore::memory();
        for supi in [SUPI, OTHER] {
            set_profile(&store, supi, &Profile::default()).await.unwrap();
        }
        let lab = Lab {
            root: String::new(),
            client: SbiClient::new().unwrap(),
            store: store.clone(),
        };
        lab.gpsis(SUPI, json!([MSISDN, EXTID])).await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut config = Config::default();
        config.udr.api_root = Some(format!("http://{}", listener.local_addr().unwrap()));
        tokio::spawn(corus_udr::serve(listener, store, std::future::pending()));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let root = format!("http://{}/nudm-sdm/v2", listener.local_addr().unwrap());
        tokio::spawn(corus_udm::serve(listener, config, std::future::pending()));
        Lab { root, ..lab }
    }

    async fn gpsis(&self, supi: &str, gpsis: Value) {
        let key = Key::new(supi, "am-data");
        let mut am = self.store.get(&key).await.unwrap().unwrap();
        am["gpsis"] = gpsis;
        self.store.put(&key, am).await.unwrap();
    }

    async fn identity(&self, supi: &str, data: Value) {
        self.store.put(&Key::new(supi, "identity-data"), data).await.unwrap();
    }

    async fn get(&self, path: &str) -> Result<Value, (u16, String)> {
        match self.client.get::<Value>(&format!("{}/{path}", self.root)).await {
            Ok(r) => Ok(r.body.unwrap()),
            Err(ClientError::Problem(p)) => Err((p.status.as_u16(), p.cause().unwrap_or_default().to_string())),
            Err(e) => panic!("{e:?}"),
        }
    }

    async fn translate(&self, ue: &str, query: &str) -> Result<Value, (u16, String)> {
        self.get(&format!("{ue}/id-translation-result?{query}")).await
    }

    async fn several(&self, query: &str) -> Result<Value, (u16, String)> {
        self.get(&format!("multiple-identifiers?{query}")).await
    }
}

fn error(status: u16, cause: &str) -> Result<Value, (u16, String)> {
    Err((status, cause.into()))
}

#[tokio::test]
async fn between_supi_and_gpsi() {
    let lab = Lab::start().await;
    // Of a GPSI: the SUPI, and the GPSI of the other type.
    assert_eq!(
        lab.translate(MSISDN, "").await,
        Ok(json!({ "supi": SUPI, "gpsi": EXTID }))
    );
    assert_eq!(
        lab.translate(EXTID, "").await,
        Ok(json!({ "supi": SUPI, "gpsi": MSISDN }))
    );
    // Of a SUPI: the first GPSI, and the others.
    assert_eq!(
        lab.translate(SUPI, "").await,
        Ok(json!({ "supi": SUPI, "gpsi": MSISDN, "additionalGpsis": [EXTID] }))
    );
    assert_eq!(
        lab.translate(SUPI, "requested-gpsi-type=EXT_ID").await,
        Ok(json!({ "supi": SUPI, "gpsi": EXTID }))
    );
    assert_eq!(
        lab.translate(SUPI, "requested-gpsi-type=EXT_GROUP_ID").await,
        Ok(json!({ "supi": SUPI }))
    );
    assert_eq!(lab.translate(OTHER, "").await, Ok(json!({ "supi": OTHER })));
    // Feature 21.
    let r = lab.translate(OTHER, "supported-features=100000").await.unwrap();
    assert_eq!(r["supportedFeatures"], "100000");
    // None there is.
    for ue in ["imsi-001019999999999", "msisdn-1", "extid-no@one"] {
        assert_eq!(lab.translate(ue, "").await, error(404, "USER_NOT_FOUND"), "{ue}");
    }
    assert_eq!(
        lab.translate(SUPI, "app-port-id=80").await,
        error(400, "INVALID_QUERY_PARAM")
    );
    // Two UEs with one GPSI.
    lab.gpsis(OTHER, json!([MSISDN])).await;
    assert_eq!(
        lab.translate(MSISDN, "").await,
        Ok(json!({ "supi": SUPI, "gpsi": EXTID, "additionalSupis": [OTHER] }))
    );
}

#[tokio::test]
async fn an_answer_that_still_holds() {
    let lab = Lab::start().await;
    let at = format!("{}/{SUPI}/id-translation-result", lab.root);
    let r = lab.client.get::<Value>(&at).await.unwrap();
    assert!(r.headers.contains_key("etag"));
    assert!(r.headers.contains_key("cache-control"));
}

#[tokio::test]
async fn for_an_af() {
    let lab = Lab::start().await;
    let port = percent(r#"{"destinationPort":80}"#);
    // Nothing said of AFs: any may ask, but none gets the number.
    assert_eq!(
        lab.translate(SUPI, "af-id=af1").await,
        Ok(json!({ "supi": SUPI, "gpsi": EXTID }))
    );
    assert_eq!(lab.translate(EXTID, "af-id=af1").await, Ok(json!({ "supi": SUPI })));

    lab.identity(
        SUPI,
        json!({
            "allowedAfIds": ["af1", "af2"],
            "afIdGpsis": { "af1": AF_EXTID },
            "applicationPortIds": { "80:-": "extid-port@af.example" },
            "mtcProviderGpsis": { "meters": "extid-mtc@af.example" },
        }),
    )
    .await;
    for (query, gpsi) in [
        ("af-id=af1".to_string(), AF_EXTID),
        // The AF's own counts before its port's and its provider's.
        (format!("af-id=af1&app-port-id={port}"), AF_EXTID),
        (format!("af-id=af2&app-port-id={port}"), "extid-port@af.example"),
        ("mtc-provider-info=meters".into(), "extid-mtc@af.example"),
        // One without a GPSI of its own, but listed.
        ("af-id=af2".into(), MSISDN),
        ("af-id=af1&requested-gpsi-type=MSISDN".into(), MSISDN),
    ] {
        assert_eq!(
            lab.translate(SUPI, &query).await,
            Ok(json!({ "supi": SUPI, "gpsi": gpsi })),
            "{query}"
        );
    }
    // The AF then uses the GPSI it was given.
    assert_eq!(lab.translate(AF_EXTID, "af-id=af1").await.unwrap()["supi"], SUPI);
    // An AF that is not listed, either way.
    for ue in [SUPI, MSISDN, AF_EXTID] {
        assert_eq!(
            lab.translate(ue, "af-id=af3").await,
            error(403, "AF_NOT_ALLOWED"),
            "{ue}"
        );
    }
}

#[tokio::test]
async fn several_at_once() {
    let lab = Lab::start().await;
    let gone = "imsi-001019999999999";
    // What can be translated is, and the rest left out.
    assert_eq!(
        lab.several(&format!("supi-list={SUPI},{OTHER},{gone}")).await,
        Ok(json!({ "ueIdGpsiList": { SUPI: { "gpsiList": [MSISDN, EXTID] } } }))
    );
    lab.gpsis(OTHER, json!([MSISDN])).await;
    assert_eq!(
        lab.several(&format!("gpsi-list={MSISDN},{EXTID},msisdn-1")).await,
        Ok(json!({ "ueIdList": {
            MSISDN: { "supiList": [SUPI, OTHER] },
            EXTID: { "supiList": [SUPI] },
        } }))
    );
    // One UE does not allow the AF; then none does.
    lab.identity(SUPI, json!({ "allowedAfIds": ["af1"] })).await;
    assert_eq!(
        lab.several(&format!("gpsi-list={MSISDN},{EXTID}&af-id=af2")).await,
        Ok(json!({ "ueIdList": { MSISDN: { "supiList": [OTHER] } } }))
    );
    assert_eq!(
        lab.several(&format!("supi-list={SUPI},{gone}&af-id=af2")).await,
        error(403, "AF_NOT_ALLOWED")
    );
    assert_eq!(
        lab.several(&format!("supi-list={gone}")).await,
        error(404, "USER_NOT_FOUND")
    );
    // A SUPI is not a GPSI.
    assert_eq!(
        lab.several(&format!("gpsi-list={SUPI}")).await,
        error(404, "USER_NOT_FOUND")
    );
    assert_eq!(lab.several("").await, error(400, "MANDATORY_QUERY_PARAM_MISSING"));
    assert_eq!(
        lab.several(&format!("supi-list={SUPI}&gpsi-list={EXTID}")).await,
        error(400, "INVALID_QUERY_PARAM")
    );
}

#[tokio::test]
async fn groups() {
    let lab = Lab::start().await;
    let (ext, int) = ("extgroupid-meters@corus.example", "0000000a-001-01-0a");
    let at = |query: String| format!("group-data/group-identifiers?{query}");
    let by_ext = format!("ext-group-id={}", percent(ext));
    assert_eq!(
        lab.get(&at(by_ext.clone())).await.unwrap_err(),
        (404, "GROUP_IDENTIFIER_NOT_FOUND".into())
    );
    assert_eq!(lab.get("group-data/group-identifiers").await.unwrap_err().0, 400);
    corus_udr::groups::set(&lab.store, ext, int, &["af1".into(), "af2".into()])
        .await
        .unwrap();
    for supi in [SUPI, OTHER] {
        corus_udr::groups::set_member(&lab.store, ext, supi, true)
            .await
            .unwrap();
    }
    let ids = json!({ "extGroupId": ext, "intGroupId": int });
    assert_eq!(lab.get(&at(by_ext.clone())).await.unwrap(), ids);
    assert_eq!(lab.get(&at(format!("int-group-id={int}"))).await.unwrap(), ids);
    let members = format!("{by_ext}&ue-id-ind=true");
    assert_eq!(
        lab.get(&at(members.clone())).await.unwrap()["ueIdList"],
        json!([{ "supi": SUPI, "gpsiList": [MSISDN, EXTID] }, { "supi": OTHER }])
    );

    // For AFs: only those allowed, and the members and GPSIs they may have.
    assert_eq!(
        lab.get(&at(format!("{by_ext}&af-id=af3"))).await.unwrap_err(),
        (403, "AF_NOT_ALLOWED".into())
    );
    let own = json!({ "allowedAfIds": ["af1"], "afIdGpsis": { "af1": AF_EXTID } });
    lab.identity(SUPI, own).await;
    assert_eq!(
        lab.get(&at(format!("{members}&af-id=af1"))).await.unwrap()["ueIdList"],
        json!([{ "supi": SUPI, "gpsiList": [AF_EXTID] }, { "supi": OTHER }])
    );
    assert_eq!(
        lab.get(&at(format!("{members}&af-id=af2"))).await.unwrap()["ueIdList"],
        json!([{ "supi": OTHER }])
    );
}
