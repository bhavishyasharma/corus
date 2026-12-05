//! NF discovery against a running NRF over HTTP/2.

use corus_nrf::Config;
use corus_sbi::client::{ClientError, SbiClient};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

const SMF_INTERNET: &str = "11111111-1111-4111-8111-111111111111";
const SMF_IMS: &str = "22222222-2222-4222-8222-222222222222";
const UDM: &str = "33333333-3333-4333-8333-333333333333";
const SMF_SUSPENDED: &str = "44444444-4444-4444-8444-444444444444";

struct Nrf {
    root: String,
    client: SbiClient,
    _stop: oneshot::Sender<()>,
}

impl Nrf {
    async fn start() -> Self {
        let mut config: Config = Config::from_toml(r#"plmn-list = [{ mcc = "001", mnc = "01" }]"#).unwrap();
        config.discovery.validity_period = 60;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let root = format!("http://{}", listener.local_addr().unwrap());
        let (stop, stopped) = oneshot::channel();
        tokio::spawn(corus_nrf::serve(listener, config, async {
            let _ = stopped.await;
        }));
        let nrf = Nrf {
            root,
            client: SbiClient::new().unwrap(),
            _stop: stop,
        };
        nrf.seed().await;
        nrf
    }

    async fn register(&self, profile: Value) {
        let id = profile["nfInstanceId"].as_str().unwrap();
        self.client
            .put::<_, Value>(&format!("{}/nnrf-nfm/v1/nf-instances/{id}", self.root), &profile)
            .await
            .unwrap();
    }

    async fn seed(&self) {
        let smf = |id: &str, dnn: &str, sd: &str| {
            json!({
                "nfInstanceId": id,
                "nfType": "SMF",
                "nfStatus": "REGISTERED",
                "sNssais": [{ "sst": 1, "sd": sd }],
                "smfInfo": { "sNssaiSmfInfoList": [{
                    "sNssai": { "sst": 1, "sd": sd },
                    "dnnSmfInfoList": [{ "dnn": dnn }],
                }] },
                "nfServices": [{
                    "serviceInstanceId": "pdusession",
                    "serviceName": "nsmf-pdusession",
                    "versions": [{ "apiVersionInUri": "v1", "apiFullVersion": "1.4.0" }],
                    "scheme": "http",
                    "nfServiceStatus": "REGISTERED",
                }, {
                    "serviceInstanceId": "event-exposure",
                    "serviceName": "nsmf-event-exposure",
                    "versions": [{ "apiVersionInUri": "v1", "apiFullVersion": "1.4.0" }],
                    "scheme": "http",
                    "nfServiceStatus": "REGISTERED",
                    "allowedNfTypes": ["NEF"],
                }],
            })
        };
        self.register(smf(SMF_INTERNET, "internet", "000001")).await;
        self.register(smf(SMF_IMS, "IMS", "000002")).await;
        let mut suspended = smf(SMF_SUSPENDED, "internet", "000001");
        suspended["nfStatus"] = json!("SUSPENDED");
        self.register(suspended).await;
        self.register(json!({
            "nfInstanceId": UDM,
            "nfType": "UDM",
            "nfStatus": "REGISTERED",
            "plmnList": [{ "mcc": "999", "mnc": "70" }],
            "allowedNfTypes": ["AMF", "AUSF"],
        }))
        .await;
    }

    async fn discover(&self, query: &str) -> Result<Value, ClientError> {
        let url = format!("{}/nnrf-disc/v1/nf-instances?{query}", self.root);
        Ok(self.client.get::<Value>(&url).await?.body.unwrap())
    }

    async fn ids(&self, query: &str) -> Vec<String> {
        let result = self.discover(query).await.unwrap();
        result["nfInstances"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p["nfInstanceId"].as_str().unwrap().to_string())
            .collect()
    }
}

/// Percent-encode a JSON query parameter value.
fn enc(value: Value) -> String {
    value
        .to_string()
        .bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

#[tokio::test]
async fn by_type_skipping_suspended_nfs() {
    let nrf = Nrf::start().await;
    let result = nrf.discover("target-nf-type=SMF&requester-nf-type=AMF").await.unwrap();
    assert_eq!(result["validityPeriod"], 60);
    assert!(result.get("ignoredQueryParams").is_none());
    assert_eq!(
        nrf.ids("target-nf-type=SMF&requester-nf-type=AMF").await,
        vec![SMF_INTERNET, SMF_IMS]
    );
    assert!(nrf.ids("target-nf-type=PCF&requester-nf-type=AMF").await.is_empty());
}

#[tokio::test]
async fn by_snssai_and_dnn() {
    let nrf = Nrf::start().await;
    let base = "target-nf-type=SMF&requester-nf-type=AMF";
    let slice = |sd: &str| enc(json!([{ "sst": 1, "sd": sd }]));
    assert_eq!(
        nrf.ids(&format!("{base}&snssais={}", slice("000002"))).await,
        vec![SMF_IMS]
    );
    assert!(nrf.ids(&format!("{base}&snssais={}", slice("000003"))).await.is_empty());
    // DNNs compare case-insensitively.
    assert_eq!(nrf.ids(&format!("{base}&dnn=ims")).await, vec![SMF_IMS]);
    assert_eq!(
        nrf.ids(&format!("{base}&dnn=internet&snssais={}", slice("000001")))
            .await,
        vec![SMF_INTERNET]
    );
}

#[tokio::test]
async fn services_are_filtered_for_the_requester() {
    let nrf = Nrf::start().await;
    let result = nrf
        .discover(&format!(
            "target-nf-type=SMF&requester-nf-type=AMF&service-names=nsmf-pdusession,nsmf-event-exposure&target-nf-instance-id={SMF_INTERNET}"
        ))
        .await
        .unwrap();
    let services = result["nfInstances"][0]["nfServices"].as_array().unwrap();
    // nsmf-event-exposure is only for NEFs.
    assert_eq!(services.len(), 1);
    assert_eq!(services[0]["serviceName"], "nsmf-pdusession");

    assert!(
        nrf.ids("target-nf-type=SMF&requester-nf-type=AMF&service-names=nsmf-event-exposure")
            .await
            .is_empty()
    );
    assert_eq!(
        nrf.ids("target-nf-type=SMF&requester-nf-type=NEF&service-names=nsmf-event-exposure")
            .await
            .len(),
        2
    );
}

#[tokio::test]
async fn allowed_nf_types_and_plmns() {
    let nrf = Nrf::start().await;
    assert_eq!(nrf.ids("target-nf-type=UDM&requester-nf-type=AMF").await, vec![UDM]);
    assert!(nrf.ids("target-nf-type=UDM&requester-nf-type=SMF").await.is_empty());

    let plmn = |mcc: &str, mnc: &str| enc(json!([{ "mcc": mcc, "mnc": mnc }]));
    let base = "target-nf-type=UDM&requester-nf-type=AMF";
    assert_eq!(
        nrf.ids(&format!("{base}&target-plmn-list={}", plmn("999", "70"))).await,
        vec![UDM]
    );
    assert!(
        nrf.ids(&format!("{base}&target-plmn-list={}", plmn("001", "01")))
            .await
            .is_empty()
    );
    // SMFs registered no plmnList, so they are in the NRF's PLMN.
    assert_eq!(
        nrf.ids(&format!(
            "target-nf-type=SMF&requester-nf-type=AMF&target-plmn-list={}",
            plmn("001", "01")
        ))
        .await
        .len(),
        2
    );
}

/// Results carry no authorization attributes; complete profiles, asked for
/// (here in cleartext, where the requester may), carry them and are not
/// filtered by them (TS 29.510 §6.2.6.2.2).
#[tokio::test]
async fn complete_profiles() {
    let nrf = Nrf::start().await;
    let result = nrf.discover("target-nf-type=SMF&requester-nf-type=NEF").await.unwrap();
    let services = &result["nfInstances"][0]["nfServices"];
    assert_eq!(services.as_array().unwrap().len(), 2);
    assert!(services[1].get("allowedNfTypes").is_none(), "{services}");
    assert!(result.get("completeNfInstances").is_none());

    let result = nrf
        .discover("target-nf-type=SMF&requester-nf-type=AMF&complete-profile=true")
        .await
        .unwrap();
    let complete = result["completeNfInstances"].as_array().unwrap();
    assert_eq!(complete.len(), 2);
    assert_eq!(complete[0]["nfServices"][1]["allowedNfTypes"], json!(["NEF"]));
    assert_eq!(result["nfInstances"][0]["nfServices"].as_array().unwrap().len(), 1);
    // The UDM is not for SMFs, but is a complete profile matching the query.
    let result = nrf
        .discover("target-nf-type=UDM&requester-nf-type=SMF&complete-profile=true")
        .await
        .unwrap();
    assert!(result["nfInstances"].as_array().unwrap().is_empty());
    assert_eq!(
        result["completeNfInstances"][0]["allowedNfTypes"],
        json!(["AMF", "AUSF"])
    );
    assert!(
        nrf.discover("target-nf-type=UDM&requester-nf-type=SMF&complete-profile=false")
            .await
            .is_err()
    );
}

#[tokio::test]
async fn limit_and_ignored_params() {
    let nrf = Nrf::start().await;
    let result = nrf
        .discover("target-nf-type=SMF&requester-nf-type=AMF&limit=1&tai=x&requester-nf-instance-id=abc")
        .await
        .unwrap();
    assert_eq!(result["nfInstances"].as_array().unwrap().len(), 1);
    assert_eq!(result["ignoredQueryParams"], json!(["tai"]));
}

#[tokio::test]
async fn query_errors() {
    let nrf = Nrf::start().await;
    let cause = |err: ClientError| match err {
        ClientError::Problem(p) => p.cause().unwrap().to_string(),
        other => panic!("expected a problem, got {other}"),
    };
    let err = nrf.discover("target-nf-type=SMF").await.unwrap_err();
    assert_eq!(cause(err), "MANDATORY_QUERY_PARAM_MISSING");
    let err = nrf
        .discover("target-nf-type=SMF&requester-nf-type=AMF&snssais=notjson")
        .await
        .unwrap_err();
    assert_eq!(cause(err), "INVALID_QUERY_PARAM");
    let err = nrf
        .discover(&format!(
            "target-nf-type=SMF&requester-nf-type=AMF&snssais={}",
            enc(json!([{ "sst": 1, "sd": "zz" }]))
        ))
        .await
        .unwrap_err();
    assert_eq!(cause(err), "INVALID_QUERY_PARAM");
}
