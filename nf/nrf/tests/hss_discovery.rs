//! HSS discovery by UE identity (TS 29.510 §6.2.3.2.3.1): by the
//! `hssInfo` ranges, or by group through the UDR's `Nudr_GroupIDmap`.

use std::collections::BTreeMap;
use std::time::Duration;

use corus_nrf::Config;
use corus_sbi::client::SbiClient;
use corus_sbi::nrf::{NrfConfig, percent};
use corus_udr::{Options, SubscriberStore, provision};
use serde_json::{Value, json};
use tokio::net::TcpListener;

const HSS_RANGES: &str = "11111111-1111-4111-8111-111111111111";
const HSS_A: &str = "22222222-2222-4222-8222-222222222222";
const HSS_B: &str = "33333333-3333-4333-8333-333333333333";
const HSS_ANY: &str = "44444444-4444-4444-8444-444444444444";
const SUPI: &str = "imsi-001010000000001";
const IMPU: &str = "sip:001010000000001@ims.mnc001.mcc001.3gppnetwork.org";

struct Core {
    nrf: String,
    client: SbiClient,
}

impl Core {
    async fn start() -> Core {
        let config = Config::from_toml(r#"plmn-list = [{ mcc = "001", mnc = "01" }]"#).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let nrf = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(corus_nrf::serve(listener, config, std::future::pending()));

        // A UDR that maps its subscribers to HSS group hss-a.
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
        let ims = provision::Ims {
            mnc: "01".into(),
            ..Default::default()
        };
        provision::set_ims(&store, SUPI, &ims).await.unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let options = Options {
            nrf: Some(NrfConfig {
                api_root: nrf.clone(),
                nf_instance_id: None,
                advertise: None,
                scp: None,
                fqdn: None,
                ..Default::default()
            }),
            group_ids: BTreeMap::from([("HSS".into(), "hss-a".into())]),
            ..Default::default()
        };
        tokio::spawn(corus_udr::serve_with(listener, store, options, std::future::pending()));

        let core = Core {
            nrf,
            client: SbiClient::new().unwrap(),
        };
        let hss = |id: &str, info: Option<Value>| {
            let mut p = json!({ "nfInstanceId": id, "nfType": "HSS", "nfStatus": "REGISTERED" });
            if let Some(info) = info {
                p["hssInfoList"] = json!({ "1": info });
            }
            p
        };
        core.register(hss(
            HSS_RANGES,
            Some(json!({
                "imsPublicIdentityRanges": [{ "pattern": r"sip:.*@ims\.example\.org" }],
                "imsiRanges": [{ "start": "001010000000000", "end": "001010000000999" }],
            })),
        ))
        .await;
        core.register(hss(HSS_A, Some(json!({ "groupId": "hss-a" })))).await;
        core.register(hss(HSS_B, Some(json!({ "groupId": "hss-b" })))).await;
        core.register(hss(HSS_ANY, None)).await;

        // Until the UDR has registered.
        for _ in 0..100 {
            if !core.ids("target-nf-type=UDR&requester-nf-type=NRF").await.is_empty() {
                return core;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("the UDR did not register");
    }

    async fn register(&self, profile: Value) {
        let id = profile["nfInstanceId"].as_str().unwrap();
        self.client
            .put::<_, Value>(&format!("{}/nnrf-nfm/v1/nf-instances/{id}", self.nrf), &profile)
            .await
            .unwrap();
    }

    async fn ids(&self, query: &str) -> Vec<String> {
        let url = format!("{}/nnrf-disc/v1/nf-instances?{query}", self.nrf);
        let result = self.client.get::<Value>(&url).await.unwrap().body.unwrap();
        assert!(result.get("ignoredQueryParams").is_none(), "{result}");
        let mut ids: Vec<String> = result["nfInstances"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p["nfInstanceId"].as_str().unwrap().to_string())
            .collect();
        ids.sort();
        ids
    }
}

#[tokio::test]
async fn hss_by_identity() {
    let core = Core::start().await;
    let hss =
        |param: &str, value: &str| format!("target-nf-type=HSS&requester-nf-type=CSCF&{param}={}", percent(value));

    // The UDR maps the subscriber to hss-a: HSS B is not it; HSS_RANGES's
    // IMPU ranges do not have it; HSS_ANY serves anyone.
    assert_eq!(core.ids(&hss("ims-public-identity", IMPU)).await, [HSS_A, HSS_ANY]);
    // HSS_RANGES's IMSI range has it.
    assert_eq!(
        core.ids(&hss("imsi", "001010000000001")).await,
        [HSS_RANGES, HSS_A, HSS_ANY]
    );
    // An identity the UDR does not know: groups cannot be told apart.
    assert_eq!(
        core.ids(&hss("ims-public-identity", "sip:bob@ims.example.org")).await,
        [HSS_RANGES, HSS_A, HSS_B, HSS_ANY]
    );
    assert_eq!(
        core.ids("target-nf-type=HSS&requester-nf-type=CSCF&group-id-list=hss-b")
            .await,
        [HSS_B]
    );
}
