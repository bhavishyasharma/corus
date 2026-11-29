//! The PCF binds each PDU session with an address to itself at the BSF,
//! and unbinds it when the SM policy association ends.

use corus_sbi::client::SbiClient;
use http::{StatusCode, header};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

#[tokio::test]
async fn sessions_are_bound_at_the_bsf() {
    let mut stops = Vec::new();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bsf = format!("http://{}", listener.local_addr().unwrap());
    let (stop, stopped) = oneshot::channel::<()>();
    stops.push(stop);
    tokio::spawn(corus_bsf::serve(listener, corus_bsf::Config::default(), async {
        let _ = stopped.await;
    }));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pcf_root = format!("http://{}", listener.local_addr().unwrap());
    let (stop, stopped) = oneshot::channel::<()>();
    stops.push(stop);
    let (started, pcf) = oneshot::channel();
    let config = corus_pcf::Config::from_toml(&format!("[bsf]\napi-root = \"{bsf}\"")).unwrap();
    tokio::spawn(corus_pcf::serve_with(
        listener,
        config,
        async {
            let _ = stopped.await;
        },
        move |p| {
            let _ = started.send(p);
        },
    ));
    let pcf = pcf.await.unwrap();

    let client = SbiClient::new().unwrap();
    let context = json!({
        "supi": "imsi-001010000000001",
        "gpsi": "msisdn-15551230001",
        "pduSessionId": 1,
        "pduSessionType": "IPV4",
        "dnn": "internet",
        "notificationUri": "http://127.0.0.1:7782/nsmf-callback/v1/sm-policy-notify/1",
        "sliceInfo": { "sst": 1 },
        "ipv4Address": "10.45.0.2",
    });
    let created = client
        .post::<_, Value>(&format!("{pcf_root}/npcf-smpolicycontrol/v1/sm-policies"), &context)
        .await
        .unwrap();
    let association = created.headers[header::LOCATION].to_str().unwrap().to_string();

    // An AF finds the session's PCF by the UE's address.
    let found = client
        .get::<Value>(&format!("{bsf}/nbsf-management/v1/pcfBindings?ipv4Addr=10.45.0.2"))
        .await
        .unwrap();
    assert_eq!(found.status, StatusCode::OK);
    let binding = found.body.unwrap();
    assert_eq!(binding["supi"], "imsi-001010000000001");
    assert_eq!(binding["gpsi"], "msisdn-15551230001");
    assert_eq!(binding["dnn"], "internet");
    assert_eq!(binding["snssai"], json!({ "sst": 1 }));
    assert_eq!(binding["pcfId"], pcf.nf_instance_id.to_string());
    let port: u16 = pcf_root.rsplit(':').next().unwrap().parse().unwrap();
    assert_eq!(binding["pcfIpEndPoints"][0]["port"], port);

    // The association ends: the binding goes.
    client
        .post::<_, Value>(&format!("{association}/delete"), &json!({}))
        .await
        .unwrap();
    let gone = client
        .get::<Value>(&format!("{bsf}/nbsf-management/v1/pcfBindings?ipv4Addr=10.45.0.2"))
        .await
        .unwrap();
    assert_eq!(gone.status, StatusCode::NO_CONTENT);
}
