//! Subscriber data management against a running UDM and UDR.

use corus_sbi::client::{ClientError, SbiClient};
use corus_udm::Config;
use corus_udr::SubscriberStore;
use corus_udr::provision::{Profile, set_profile};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

const SUPI: &str = "imsi-001010000000001";

async fn start() -> (String, SbiClient, Vec<oneshot::Sender<()>>) {
    let store = SubscriberStore::memory();
    let profile = Profile {
        slices: vec!["1".into(), "1:000001".into()],
        dnns: vec!["internet".into(), "ims".into()],
        session_ambr: "200 Mbps".into(),
        ..Default::default()
    };
    set_profile(&store, SUPI, &profile).await.unwrap();
    let udr_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let udr_root = format!("http://{}", udr_listener.local_addr().unwrap());
    let (udr_stop, udr_stopped) = oneshot::channel();
    tokio::spawn(corus_udr::serve(udr_listener, store, async {
        let _ = udr_stopped.await;
    }));
    let mut config = Config::default();
    config.udr.api_root = Some(udr_root);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sdm = format!("http://{}/nudm-sdm/v2", listener.local_addr().unwrap());
    let (stop, stopped) = oneshot::channel();
    tokio::spawn(corus_udm::serve(listener, config, async {
        let _ = stopped.await;
    }));
    (sdm, SbiClient::new().unwrap(), vec![udr_stop, stop])
}

fn enc(v: Value) -> String {
    v.to_string()
        .bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

#[tokio::test]
async fn subscription_data() {
    let (sdm, client, _stops) = start().await;
    let get = |path: String| {
        let client = client.clone();
        async move { client.get::<Value>(&path).await }
    };

    let am = get(format!("{sdm}/{SUPI}/am-data")).await.unwrap().body.unwrap();
    assert_eq!(
        am["nssai"]["defaultSingleNssais"],
        json!([{ "sst": 1 }, { "sst": 1, "sd": "000001" }])
    );
    assert_eq!(am["subscribedUeAmbr"]["uplink"], "1 Gbps");

    let selection = get(format!("{sdm}/{SUPI}/smf-select-data"))
        .await
        .unwrap()
        .body
        .unwrap();
    assert_eq!(
        selection["subscribedSnssaiInfos"]["01"]["dnnInfos"][0]["dnn"],
        "internet"
    );

    // All session management data, then one slice and one DNN.
    let all = get(format!("{sdm}/{SUPI}/sm-data")).await.unwrap().body.unwrap();
    assert_eq!(all.as_array().unwrap().len(), 2);
    let url = format!(
        "{sdm}/{SUPI}/sm-data?single-nssai={}&dnn=IMS",
        enc(json!({ "sst": 1, "sd": "000001" }))
    );
    let one = get(url).await.unwrap().body.unwrap();
    assert_eq!(one.as_array().unwrap().len(), 1);
    assert_eq!(one[0]["singleNssai"], json!({ "sst": 1, "sd": "000001" }));
    let configs = one[0]["dnnConfigurations"].as_object().unwrap();
    assert_eq!(configs.keys().collect::<Vec<_>>(), vec!["ims"]);
    assert_eq!(configs["ims"]["sessionAmbr"]["downlink"], "200 Mbps");

    // Nothing for an unsubscribed DNN, nor for an unknown UE.
    for url in [
        format!("{sdm}/{SUPI}/sm-data?dnn=enterprise"),
        format!("{sdm}/imsi-001019999999999/am-data"),
    ] {
        match get(url).await.unwrap_err() {
            ClientError::Problem(p) => {
                assert_eq!(p.status, http::StatusCode::NOT_FOUND);
                assert_eq!(p.cause(), Some("DATA_NOT_FOUND"));
            }
            other => panic!("{other}"),
        }
    }
}

fn problem(e: ClientError) -> (u16, Option<String>) {
    match e {
        ClientError::Problem(p) => (p.status.as_u16(), p.cause().map(str::to_string)),
        other => panic!("expected a problem, got {other:?}"),
    }
}

/// The subscribed NSSAI, the UE context in AMF data as the AMF registers
/// and purges, and several data sets at once.
#[tokio::test]
async fn nssai_amf_context_and_data_sets() {
    let (sdm, client, _stops) = start().await;
    let get = |path: String| {
        let (client, url) = (client.clone(), format!("{sdm}/{path}"));
        async move { client.get::<Value>(&url).await.map(|r| r.body.unwrap()) }
    };
    let unknown = "imsi-001019999999999";
    let plmn = enc(json!({ "mcc": "001", "mnc": "01" }));

    let nssai = get(format!("{SUPI}/nssai?plmn-id={plmn}")).await.unwrap();
    assert_eq!(
        nssai["defaultSingleNssais"],
        json!([{ "sst": 1 }, { "sst": 1, "sd": "000001" }])
    );
    let e = get(format!("{unknown}/nssai")).await.unwrap_err();
    assert_eq!(problem(e), (404, Some("DATA_NOT_FOUND".into())));

    // No AMF, then one, then one that has purged the UE's context.
    let context = format!("{SUPI}/ue-context-in-amf-data");
    assert_eq!(get(context.clone()).await.unwrap(), json!({}));
    let e = get(format!("{unknown}/ue-context-in-amf-data")).await.unwrap_err();
    assert_eq!(problem(e), (404, Some("USER_NOT_FOUND".into())));
    let guami = json!({ "plmnId": { "mcc": "001", "mnc": "01" }, "amfId": "cafe00" });
    let amf = "5f8e7c1a-0000-4000-8000-000000000001";
    let registration = format!(
        "{}/{SUPI}/registrations/amf-3gpp-access",
        sdm.replace("nudm-sdm/v2", "nudm-uecm/v1")
    );
    client
        .put::<_, Value>(
            &registration,
            &json!({
                "amfInstanceId": amf,
                "deregCallbackUri": "http://amf.invalid/dereg",
                "guami": guami,
                "ratType": "NR",
                "epsInterworkingInfo": { "epsIwkPgws": {
                    "internet": { "pgwFqdn": "pgw.example", "smfInstanceId": amf },
                } },
            }),
        )
        .await
        .unwrap();
    let registered = get(context.clone()).await.unwrap();
    assert_eq!(
        registered["amfInfo"],
        json!([{ "amfInstanceId": amf, "guami": guami, "accessType": "3GPP_ACCESS" }])
    );
    assert_eq!(
        registered["epsInterworkingInfo"]["epsIwkPgws"]["internet"]["pgwFqdn"],
        "pgw.example"
    );

    // Each data set as its own resource serves it; one the UDM does not
    // keep, or does not know, is left out.
    let sets = get(format!(
        "{SUPI}?dataset-names=AM,SMF_SEL,SM,UEC_AMF,UEC_SMF,UEC_SMSF,V2X,FUTURE&plmn-id={plmn}&single-nssai={}&dnn=ims",
        enc(json!({ "sst": 1 }))
    ))
    .await
    .unwrap();
    let mut names: Vec<_> = sets.as_object().unwrap().keys().map(String::as_str).collect();
    names.sort_unstable();
    assert_eq!(
        names,
        [
            "amData",
            "smData",
            "smfSelData",
            "uecAmfData",
            "uecSmfData",
            "uecSmsfData"
        ]
    );
    assert_eq!(
        sets["amData"],
        get(format!("{SUPI}/am-data?plmn-id={plmn}")).await.unwrap()
    );
    assert_eq!(
        sets["smfSelData"],
        get(format!("{SUPI}/smf-select-data")).await.unwrap()
    );
    assert_eq!(sets["uecAmfData"], registered);
    assert_eq!(sets["smData"].as_array().unwrap().len(), 1);
    assert_eq!(sets["smData"][0]["singleNssai"], json!({ "sst": 1 }));
    let configs = sets["smData"][0]["dnnConfigurations"].as_object().unwrap();
    assert_eq!(configs.keys().collect::<Vec<_>>(), ["ims"]);

    for (path, expected) in [
        (SUPI.to_string(), (400, "MANDATORY_QUERY_PARAM_MISSING")),
        (format!("{SUPI}?dataset-names=AM"), (400, "INVALID_QUERY_PARAM")),
        (format!("{SUPI}?dataset-names=AM,AM"), (400, "INVALID_QUERY_PARAM")),
        (
            format!("{SUPI}?dataset-names=AM,SM&single-nssai=x"),
            (400, "INVALID_QUERY_PARAM"),
        ),
        (format!("{SUPI}?dataset-names=V2X,PROSE"), (404, "DATA_NOT_FOUND")),
        (format!("{unknown}?dataset-names=AM,SM"), (404, "USER_NOT_FOUND")),
    ] {
        let e = get(path.clone()).await.unwrap_err();
        assert_eq!(problem(e), (expected.0, Some(expected.1.into())), "{path}");
    }

    client
        .merge_patch::<_, Value>(&registration, &json!({ "guami": guami, "purgeFlag": true }))
        .await
        .unwrap();
    assert_eq!(get(context).await.unwrap(), json!({}));
}
