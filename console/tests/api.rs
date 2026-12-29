//! The console's API over HTTP, against each subscriber store, and the UDR
//! serving what it wrote.
//!
//! Runs against PostgreSQL too when `CORUS_TEST_DATABASE_URL` is set.

use corus_console::config::{KeyProtection, Operator};
use corus_console::{Config, Console};
use corus_sbi::client::SbiClient;
use corus_subscriber_store::{Key, SubscriberStore};
use http::StatusCode;
use serde_json::{Value, json};
use tokio::net::TcpListener;

async fn stores() -> Vec<(&'static str, SubscriberStore)> {
    let mut stores = vec![("memory", SubscriberStore::memory())];
    if let Ok(url) = std::env::var("CORUS_TEST_DATABASE_URL") {
        stores.push(("postgres", SubscriberStore::postgres(&url, 4).await.unwrap()));
    }
    stores
}

struct Api {
    base: String,
    token: String,
    http: reqwest::Client,
    store: SubscriberStore,
}

impl Api {
    async fn start(store: SubscriberStore) -> Self {
        Self::start_with(store, None).await
    }

    async fn start_with(store: SubscriberStore, key_protection: Option<KeyProtection>) -> Self {
        let (token, hash) = corus_console::auth::new_token().unwrap();
        let config = Config {
            operators: vec![Operator {
                name: "test".into(),
                token_sha256: hash,
            }],
            key_protection,
            ..Config::default()
        };
        let console = Console::with_store(&config, store.clone()).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}/api/v1", listener.local_addr().unwrap());
        tokio::spawn(corus_console::serve(listener, console, std::future::pending()));
        Api {
            base,
            token,
            http: {
                corus_sbi::tls::crypto_provider();
                reqwest::Client::new()
            },
            store,
        }
    }

    fn request(&self, method: reqwest::Method, path: &str) -> reqwest::RequestBuilder {
        self.http
            .request(method, format!("{}{path}", self.base))
            .bearer_auth(&self.token)
    }

    async fn get(&self, path: &str) -> (StatusCode, Value) {
        let r = self.request(reqwest::Method::GET, path).send().await.unwrap();
        let status = StatusCode::from_u16(r.status().as_u16()).unwrap();
        (status, r.json().await.unwrap_or(Value::Null))
    }

    async fn send(&self, method: reqwest::Method, path: &str, body: &Value) -> (StatusCode, Value) {
        let r = self.request(method, path).json(body).send().await.unwrap();
        let status = StatusCode::from_u16(r.status().as_u16()).unwrap();
        (status, r.json().await.unwrap_or(Value::Null))
    }
}

fn supi() -> String {
    let n = uuid::Uuid::new_v4().as_u128() % 10_000_000_000;
    format!("imsi-00101{n:010}")
}

fn new_subscriber(supi: &str) -> Value {
    json!({
        "supi": supi,
        "k": "465b5ce8b199b49faa5f0a2ee238a6bc",
        "opc": "cd63cb71954a9f4e48a5994e37a02baf",
        "slices": ["1", "1:00000a"],
        "dnns": ["internet", "ims"],
        "sessionAmbr": "200 Mbps",
        "subscriberCategories": ["gold"],
    })
}

/// A subscriber with TUAK and an NAI as its SUPI.
#[tokio::test]
async fn tuak_and_nai() {
    let api = Api::start(SubscriberStore::memory()).await;
    let supi = "nai-alice@example.com";
    let mut new = new_subscriber(supi);
    let both = {
        new["topc"] = json!("5c".repeat(32));
        api.send(reqwest::Method::POST, "/subscribers", &new).await
    };
    assert_eq!(both.0, StatusCode::BAD_REQUEST);
    new.as_object_mut().unwrap().remove("opc");
    let (status, body) = api.send(reqwest::Method::POST, "/subscribers", &new).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let key = Key::new(supi, "authentication-subscription");
    let stored = api.store.get(&key).await.unwrap().unwrap();
    assert_eq!(stored["algorithmId"], "tuak");
    assert_eq!(stored["encTopcKey"], "5c".repeat(32));
    let (_, all) = api.get(&format!("/subscribers/{supi}")).await;
    assert!(all["authentication-subscription"].get("encTopcKey").is_none());

    let (status, _) = api
        .send(
            reqwest::Method::POST,
            "/subscribers",
            &new_subscriber("nai-a/b@example.com"),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn needs_a_token() {
    let api = Api::start(SubscriberStore::memory()).await;
    let r = api.http.get(format!("{}/resources", api.base)).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 401);
    assert_eq!(r.headers()["www-authenticate"], "Bearer");
    let r = api
        .http
        .get(format!("{}/resources", api.base))
        .bearer_auth("not-the-token")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 401);
}

#[tokio::test]
async fn resources_and_schemas() {
    let api = Api::start(SubscriberStore::memory()).await;
    let (status, body) = api.get("/resources").await;
    assert_eq!(status, StatusCode::OK);
    let names: Vec<&str> = body["resources"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        [
            "am-data",
            "authentication-subscription",
            "ee-profile-data",
            "identity-data",
            "policy-am-data",
            "policy-sm-data",
            "policy-ue-policy-set",
            "pp-profile-data",
            "sm-data",
            "smf-selection-subscription-data",
            "sms-data",
            "sms-mng-data",
            "trace-data"
        ]
    );
    assert!(body["spec"].as_str().unwrap().starts_with("3GPP TS 29.505"));
    let (status, schema) = api.get("/resources/am-data/schema").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(schema["$schema"], "https://json-schema.org/draft/2020-12/schema");
    assert!(schema["$defs"].as_object().unwrap().len() > 10);
    assert_eq!(api.get("/resources/lcs-bca-data/schema").await.0, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn subscriber_lifecycle() {
    for (name, store) in stores().await {
        let api = Api::start(store).await;
        let ue = supi();
        let (status, _) = api
            .send(reqwest::Method::POST, "/subscribers", &new_subscriber(&ue))
            .await;
        assert_eq!(status, StatusCode::CREATED, "{name}");
        let (status, _) = api
            .send(reqwest::Method::POST, "/subscribers", &new_subscriber(&ue))
            .await;
        assert_eq!(status, StatusCode::CONFLICT, "{name}");

        // Keys are never returned.
        let (status, all) = api.get(&format!("/subscribers/{ue}")).await;
        assert_eq!(status, StatusCode::OK, "{name}");
        let auth = &all["authentication-subscription"];
        assert_eq!(auth["authenticationMethod"], "5G_AKA");
        assert!(
            auth.get("encPermanentKey").is_none() && auth.get("encOpcKey").is_none(),
            "{name}"
        );
        assert_eq!(
            all["sm-data"][0]["dnnConfigurations"]["ims"]["sessionAmbr"]["uplink"],
            "200 Mbps"
        );
        assert_eq!(all["policy-am-data"]["subscCats"], json!(["gold"]), "{name}");
        assert_eq!(
            all["policy-sm-data"]["smPolicySnssaiData"]["01-00000a"]["smPolicyDnnData"]["ims"]["subscCats"],
            json!(["gold"])
        );

        let (_, listed) = api.get("/subscribers?limit=1000").await;
        assert!(listed["subscribers"].as_array().unwrap().contains(&json!(ue)), "{name}");

        // An update without the keys keeps them.
        let mut auth = auth.clone();
        auth["sequenceNumber"]["sqn"] = json!("000000000100");
        let path = format!("/subscribers/{ue}/authentication-subscription");
        assert_eq!(
            api.send(reqwest::Method::PUT, &path, &auth).await.0,
            StatusCode::NO_CONTENT,
            "{name}"
        );
        let stored = api
            .store
            .get(&Key::new(&ue, "authentication-subscription"))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored["encPermanentKey"], "465b5ce8b199b49faa5f0a2ee238a6bc", "{name}");
        assert_eq!(stored["sequenceNumber"]["sqn"], "000000000100");

        // Not the model.
        let (status, problem) = api
            .send(
                reqwest::Method::PUT,
                &format!("/subscribers/{ue}/am-data"),
                &json!({ "subscribedUeAmbr": { "uplink": "fast", "downlink": "1 Gbps" } }),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{name}");
        assert!(
            problem["invalidParams"][0]["param"]
                .as_str()
                .unwrap()
                .starts_with("/subscribedUeAmbr")
        );

        // A slice the subscriber does not have.
        let (status, problem) = api
            .send(
                reqwest::Method::PUT,
                &format!("/subscribers/{ue}/sm-data"),
                &json!([{ "singleNssai": { "sst": 2 }, "dnnConfigurations": {} }]),
            )
            .await;
        assert_eq!(status, StatusCode::CONFLICT, "{name}");
        assert_eq!(problem["invalidParams"][0]["param"], "sm-data/0/singleNssai");

        // A valid change.
        let am = json!({
            "nssai": { "defaultSingleNssais": [{ "sst": 1 }, { "sst": 1, "sd": "00000a" }] },
            "subscribedUeAmbr": { "uplink": "500 Mbps", "downlink": "2 Gbps" },
        });
        let path = format!("/subscribers/{ue}/am-data");
        assert_eq!(
            api.send(reqwest::Method::PUT, &path, &am).await.0,
            StatusCode::NO_CONTENT,
            "{name}"
        );

        // The UDR serves what the console wrote.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let udr = format!("http://{}/nudr-dr/v2", listener.local_addr().unwrap());
        tokio::spawn(corus_udr::serve(listener, api.store.clone(), std::future::pending()));
        let served: Value = SbiClient::new()
            .unwrap()
            .get(&format!("{udr}/subscription-data/{ue}/00101/provisioned-data/am-data"))
            .await
            .unwrap()
            .body
            .unwrap();
        assert_eq!(served["subscribedUeAmbr"]["downlink"], "2 Gbps", "{name}");

        let path = format!("/subscribers/{ue}");
        assert_eq!(
            api.request(reqwest::Method::DELETE, &path)
                .send()
                .await
                .unwrap()
                .status()
                .as_u16(),
            204
        );
        assert_eq!(api.get(&path).await.0, StatusCode::NOT_FOUND, "{name}");
    }
}

#[tokio::test]
async fn bad_input() {
    let api = Api::start(SubscriberStore::memory()).await;
    let (status, _) = api.get("/subscribers/not-a-supi").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let mut bad = new_subscriber(&supi());
    bad["k"] = json!("1234");
    let (status, _) = api.send(reqwest::Method::POST, "/subscribers", &bad).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let mut bad = new_subscriber(&supi());
    bad["subscriberCategories"] = json!([" "]);
    let (status, _) = api.send(reqwest::Method::POST, "/subscribers", &bad).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = api.get(&format!("/subscribers/{}/trace-data", supi())).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn search_and_pages() {
    for (name, store) in stores().await {
        let api = Api::start(store).await;
        let prefix = format!("imsi-00101{:08}", uuid::Uuid::new_v4().as_u128() % 100_000_000);
        for i in 0..3 {
            let supi = format!("{prefix}{i:02}");
            let (status, _) = api
                .send(reqwest::Method::POST, "/subscribers", &new_subscriber(&supi))
                .await;
            assert_eq!(status, StatusCode::CREATED, "{name}");
        }
        let (_, page) = api.get(&format!("/subscribers?prefix={prefix}&limit=2")).await;
        assert_eq!(
            page["subscribers"],
            json!([format!("{prefix}00"), format!("{prefix}01")]),
            "{name}"
        );
        let next = page["next"].as_str().unwrap().to_string();
        let (_, page) = api
            .get(&format!("/subscribers?prefix={prefix}&limit=2&after={next}"))
            .await;
        assert_eq!(page["subscribers"], json!([format!("{prefix}02")]), "{name}");
        assert!(page["next"].is_null(), "{name}");
        let (_, none) = api.get(&format!("/subscribers?prefix={prefix}9")).await;
        assert_eq!(none["subscribers"], json!([]), "{name}");
    }
}

/// With a key for that, the console stores the keys it is given protected.
#[tokio::test]
async fn keys_are_stored_protected() {
    const K: &str = "465b5ce8b199b49faa5f0a2ee238a6bc";
    const OPC: &str = "cd63cb71954a9f4e48a5994e37a02baf";
    let file = std::env::temp_dir().join(format!("corus-console-{}.key", uuid::Uuid::new_v4()));
    std::fs::write(&file, "0b".repeat(32)).unwrap();
    let with = |id: &str| {
        Some(KeyProtection {
            id: id.into(),
            key_file: file.clone(),
        })
    };
    let store = SubscriberStore::memory();
    let clear = Api::start(store.clone()).await;
    let api = Api::start_with(store.clone(), with("k1")).await;
    let other = Api::start_with(store.clone(), with("k2")).await;
    std::fs::remove_file(&file).unwrap();
    let ue = supi();
    let path = format!("/subscribers/{ue}/authentication-subscription");
    let stored = async || {
        let key = Key::new(&ue, "authentication-subscription");
        store.get(&key).await.unwrap().unwrap()
    };
    let put = async |api: &Api, doc: &Value| api.send(reqwest::Method::PUT, &path, doc).await.0;
    let key = corus_crypto::protection::ProtectionKey::new("k1", &[0x0b; 32]).unwrap();
    let opens = |doc: &Value, name: &str, value: &str| {
        let opened = key.open(&ue, name, doc[name].as_str().unwrap()).unwrap();
        assert_eq!(opened, hex::decode(value).unwrap(), "{name}");
    };

    let (status, _) = api
        .send(reqwest::Method::POST, "/subscribers", &new_subscriber(&ue))
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let first = stored().await;
    assert_eq!(first["protectionParameterId"], "k1");
    opens(&first, "encPermanentKey", K);
    opens(&first, "encOpcKey", OPC);

    // Any console keeps what is left out.
    let (_, mut doc) = api.get(&path).await;
    assert!(doc.get("encPermanentKey").is_none());
    doc["authenticationManagementField"] = json!("8001");
    for console in [&api, &clear, &other] {
        assert_eq!(put(console, &doc).await, StatusCode::NO_CONTENT);
        let now = stored().await;
        assert_eq!(now["encPermanentKey"], first["encPermanentKey"]);
        assert_eq!(now["protectionParameterId"], "k1");
        assert_eq!(now["authenticationManagementField"], "8001");
    }

    // One new key: only where it can be protected like the other.
    let new = "00112233445566778899aabbccddeeff";
    doc["encOpcKey"] = json!(new);
    for console in [&clear, &other] {
        assert_eq!(put(console, &doc).await, StatusCode::BAD_REQUEST);
    }
    assert_eq!(put(&api, &doc).await, StatusCode::NO_CONTENT);
    let now = stored().await;
    opens(&now, "encPermanentKey", K);
    opens(&now, "encOpcKey", new);

    // Both: in the clear without a key, unless said to be protected.
    doc["encPermanentKey"] = json!(K);
    assert_eq!(put(&clear, &doc).await, StatusCode::BAD_REQUEST);
    doc.as_object_mut().unwrap().remove("protectionParameterId");
    assert_eq!(put(&clear, &doc).await, StatusCode::NO_CONTENT);
    let now = stored().await;
    assert_eq!((&now["encPermanentKey"], &now["encOpcKey"]), (&json!(K), &json!(new)));
    assert!(now.get("protectionParameterId").is_none());

    // Keys in the clear are protected with the next change.
    let (_, doc) = api.get(&path).await;
    assert_eq!(put(&api, &doc).await, StatusCode::NO_CONTENT);
    let now = stored().await;
    assert_eq!(now["protectionParameterId"], "k1");
    opens(&now, "encOpcKey", new);
}
