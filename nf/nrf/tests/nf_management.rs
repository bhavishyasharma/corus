//! NF management against a running NRF over HTTP/2.

use std::num::NonZeroU64;
use std::time::Duration;

use corus_nrf::Config;
use corus_sbi::client::{ClientError, SbiClient};
use http::StatusCode;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

const AMF: &str = "4947a69a-f61b-4bc1-b9da-47c9c5d14b64";
const SMF: &str = "0b9b1f3c-6f6e-4b3a-9c51-2a7d5c3e8f10";

struct Nrf {
    base: String,
    client: SbiClient,
    _stop: oneshot::Sender<()>,
}

impl Nrf {
    async fn start(config: Config) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}/nnrf-nfm/v1", listener.local_addr().unwrap());
        let (stop, stopped) = oneshot::channel();
        tokio::spawn(corus_nrf::serve(listener, config, async {
            let _ = stopped.await;
        }));
        Nrf {
            base,
            client: SbiClient::new().unwrap(),
            _stop: stop,
        }
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base)
    }

    async fn register(&self, id: &str, nf_type: &str) -> corus_sbi::client::SbiResponse<Value> {
        let profile = json!({
            "nfInstanceId": id,
            "nfType": nf_type,
            "nfStatus": "REGISTERED",
            "ipv4Addresses": ["127.0.0.5"],
        });
        self.client
            .put(&self.url(&format!("/nf-instances/{id}")), &profile)
            .await
            .unwrap()
    }

    async fn status(&self, id: &str) -> String {
        let profile = self
            .client
            .get::<Value>(&self.url(&format!("/nf-instances/{id}")))
            .await
            .unwrap()
            .body
            .unwrap();
        profile["nfStatus"].as_str().unwrap().to_string()
    }
}

fn problem(err: ClientError) -> corus_sbi::SbiError {
    match err {
        ClientError::Problem(problem) => problem,
        other => panic!("expected a problem, got {other}"),
    }
}

#[tokio::test]
async fn register_read_update_deregister() {
    let nrf = Nrf::start(Config::default()).await;

    let created = nrf.register(AMF, "AMF").await;
    assert_eq!(created.status, StatusCode::CREATED);
    assert_eq!(
        created.headers["location"],
        nrf.url(&format!("/nf-instances/{AMF}")).as_str()
    );
    let body = created.body.unwrap();
    assert_eq!(
        body["heartBeatTimer"], 10,
        "the NRF assigns the default heartbeat timer"
    );

    assert_eq!(nrf.register(AMF, "AMF").await.status, StatusCode::OK);

    let read = nrf
        .client
        .get::<Value>(&nrf.url(&format!("/nf-instances/{AMF}")))
        .await
        .unwrap();
    assert_eq!(read.body.unwrap()["ipv4Addresses"], json!(["127.0.0.5"]));

    let updated = nrf
        .client
        .patch::<_, Value>(
            &nrf.url(&format!("/nf-instances/{AMF}")),
            &json!([{ "op": "add", "path": "/nfInstanceName", "value": "amf-1" }]),
        )
        .await
        .unwrap();
    assert_eq!(updated.status, StatusCode::OK);
    assert_eq!(updated.body.unwrap()["nfInstanceName"], "amf-1");

    let heartbeat = nrf
        .client
        .patch::<_, Value>(
            &nrf.url(&format!("/nf-instances/{AMF}")),
            &json!([{ "op": "replace", "path": "/nfStatus", "value": "REGISTERED" }]),
        )
        .await
        .unwrap();
    assert_eq!(heartbeat.status, StatusCode::NO_CONTENT);
    assert!(heartbeat.body.is_none());

    let deleted = nrf
        .client
        .delete::<Value>(&nrf.url(&format!("/nf-instances/{AMF}")))
        .await
        .unwrap();
    assert_eq!(deleted.status, StatusCode::NO_CONTENT);

    let err = nrf
        .client
        .get::<Value>(&nrf.url(&format!("/nf-instances/{AMF}")))
        .await
        .unwrap_err();
    assert_eq!(problem(err).status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn registration_errors() {
    let nrf = Nrf::start(Config::default()).await;

    // Body and URI disagree.
    let err = nrf
        .client
        .put::<_, Value>(
            &nrf.url(&format!("/nf-instances/{SMF}")),
            &json!({ "nfInstanceId": AMF, "nfType": "AMF", "nfStatus": "REGISTERED" }),
        )
        .await
        .unwrap_err();
    let err = problem(err);
    assert_eq!(err.cause(), Some("MANDATORY_IE_INCORRECT"));
    assert_eq!(err.problem.invalid_params[0].param, "/nfInstanceId");

    // Missing nfStatus.
    let err = nrf
        .client
        .put::<_, Value>(
            &nrf.url(&format!("/nf-instances/{AMF}")),
            &json!({ "nfInstanceId": AMF, "nfType": "AMF" }),
        )
        .await
        .unwrap_err();
    assert_eq!(problem(err).cause(), Some("MANDATORY_IE_MISSING"));

    // Not a UUID.
    let err = nrf
        .client
        .get::<Value>(&nrf.url("/nf-instances/amf-1"))
        .await
        .unwrap_err();
    assert_eq!(problem(err).cause(), Some("MANDATORY_IE_INCORRECT"));

    // Unknown NF.
    let err = nrf
        .client
        .patch::<_, Value>(
            &nrf.url(&format!("/nf-instances/{AMF}")),
            &json!([{ "op": "replace", "path": "/nfStatus", "value": "REGISTERED" }]),
        )
        .await
        .unwrap_err();
    assert_eq!(problem(err).status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn list_filters_and_pages() {
    let nrf = Nrf::start(Config::default()).await;
    nrf.register(AMF, "AMF").await;
    nrf.register(SMF, "SMF").await;

    let list = |query: &'static str| {
        let url = nrf.url(&format!("/nf-instances{query}"));
        let client = nrf.client.clone();
        async move { client.get::<Value>(&url).await.unwrap().body.unwrap() }
    };
    let hrefs = |body: &Value| -> Vec<String> {
        body["_links"]["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|link| link["href"].as_str().unwrap().rsplit('/').next().unwrap().to_string())
            .collect()
    };

    let all = list("").await;
    assert_eq!(all["totalItemCount"], 2);
    // Ordered by NF instance ID.
    assert_eq!(hrefs(&all), vec![SMF, AMF]);
    assert!(
        all["_links"]["self"]["href"]
            .as_str()
            .unwrap()
            .ends_with("/nf-instances")
    );

    let smfs = list("?nf-type=SMF").await;
    assert_eq!(hrefs(&smfs), vec![SMF]);
    assert_eq!(smfs["totalItemCount"], 1);

    assert_eq!(hrefs(&list("?limit=1").await), vec![SMF]);
    assert_eq!(hrefs(&list("?page-number=2&page-size=1").await), vec![AMF]);
    assert!(hrefs(&list("?page-number=3&page-size=1").await).is_empty());

    let err = nrf
        .client
        .get::<Value>(&nrf.url("/nf-instances?limit=0"))
        .await
        .unwrap_err();
    assert_eq!(problem(err).cause(), Some("INVALID_QUERY_PARAM"));
}

#[tokio::test]
async fn missed_heartbeats_suspend_the_nf() {
    let mut config = Config::default();
    config.nf_management.default_heartbeat_timer = NonZeroU64::new(1).unwrap();
    config.nf_management.heartbeat_grace = 0;
    let nrf = Nrf::start(config).await;
    nrf.register(AMF, "AMF").await;
    assert_eq!(nrf.status(AMF).await, "REGISTERED");

    // Timer 1 s, checked every second: suspended within about 2 s.
    tokio::time::sleep(Duration::from_millis(2500)).await;
    assert_eq!(nrf.status(AMF).await, "SUSPENDED");

    nrf.client
        .patch::<_, Value>(
            &nrf.url(&format!("/nf-instances/{AMF}")),
            &json!([{ "op": "replace", "path": "/nfStatus", "value": "REGISTERED" }]),
        )
        .await
        .unwrap();
    assert_eq!(nrf.status(AMF).await, "REGISTERED");
}
