//! Telescopic FQDNs (TS 33.501 §13.1.1.1, TS 29.573 §5.4) between NFs that
//! know nothing of SEPPs and theirs, over TLS: an NF of A uses one of B by
//! a name under A's SEPP's, for which that SEPP has a wildcard certificate.
//!
//! A process has one SBI identity: its certificate stands for every NF and
//! both SEPPs.

mod common;

use axum::Router;
use axum::routing::{get, post};
use common::{Scratch, fqdn, network};
use corus_sbi::client::SbiClient;
use corus_sbi::tls::Tls;
use corus_sbi::tls::test_pki::TestCa;
use corus_sepp::config::Telescopic;
use http::{HeaderName, Method, StatusCode};
use serde_json::{Value, json};
use tokio::net::TcpListener;

const TARGET: &str = "3gpp-sbi-target-apiroot";

fn learn(name: &str) {
    corus_sbi::client::learn(name, "127.0.0.1".parse().unwrap());
}

#[tokio::test]
async fn nfs_use_partners_nfs_by_telescopic_fqdns() {
    let scratch = Scratch::new();
    let (mut a, mut b) = (network("410", &scratch).await, network("420", &scratch).await);
    let names = [
        fqdn("sepp", "410"),
        format!("*.{}", fqdn("sepp", "410")),
        fqdn("sepp", "420"),
        fqdn("ausf", "410"),
        fqdn("udm", "420"),
    ];
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    let files = TestCa::new("operators").write_for(&scratch.0.join("sbi"), &names, None, &["SEPP"]);
    corus_sbi::tls::install(Tls::load(files).unwrap()).unwrap();

    // B's UDM, whose answers name itself.
    let udm = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let udm_name = fqdn("udm", "420");
    let port = udm.local_addr().unwrap().port();
    let udm_root = format!("https://{udm_name}:{port}");
    learn(&udm_name);
    let profile = json!({ "validityPeriod": 60, "nfInstances": [{
        "nfInstanceId": "1", "nfType": "UDM", "nfStatus": "REGISTERED", "fqdn": udm_name,
        "nfServices": [{ "serviceInstanceId": "1", "serviceName": "nudm-sdm", "scheme": "https",
            "nfServiceStatus": "REGISTERED", "ipEndPoints": [{ "ipv4Address": "127.0.0.1", "port": port }] }],
    }] });
    let created = {
        let root = udm_root.clone();
        move |body: String| async move {
            let location = [("location", format!("{root}/nudm-sdm/v2/x/1"))];
            (StatusCode::CREATED, location, axum::Json(json!({ "got": body })))
        }
    };
    let router = Router::new()
        .route("/nnrf-disc/v1/nf-instances", get(async move || axum::Json(profile)))
        .route("/nudm-sdm/v2/x", post(created));
    tokio::spawn(corus_sbi::server::serve_as_is(udm, router, std::future::pending()));

    let (mut ca, cb) = (a.config(&b), b.config(&a));
    // A's AUSF does not use 3gpp-Sbi-Target-apiRoot.
    ca.telescopic = Some(Telescopic {
        nfs: vec![fqdn("ausf", "410")],
    });
    let _a = a.start(ca).await;
    let _b = b.start(cb).await;
    let sbi_port = |n: &common::Network| n.sbi_root.rsplit(':').next().unwrap().to_string();
    let sepp = format!("https://{}:{}", a.fqdn(), sbi_port(&a));
    learn(&a.fqdn());
    let client = SbiClient::new().unwrap();
    let ask = async |method: Method, url: &str, headers: &[(HeaderName, String)], body: Option<&str>| {
        let body = body.map(|b| ("application/json", b.as_bytes().to_vec()));
        let (status, headers, body) = client.send_raw(method, url, body, headers).await.unwrap();
        let body: Value = serde_json::from_slice(&body).unwrap_or_default();
        (status, headers, body)
    };

    // The mapping, both ways.
    let mapping = async |query: &str| {
        let url = format!("{sepp}/nsepp-telescopic/v1/mapping?{query}");
        let (status, _, body) = ask(Method::GET, &url, &[], None).await;
        (status.as_u16(), body)
    };
    let (status, body) = mapping(&format!("foreign-fqdn={udm_name}")).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        body,
        json!({ "telescopicLabel": "udm-5gc-mnc420-mcc999", "seppDomain": a.fqdn() })
    );
    assert_eq!(
        mapping("telescopic-label=udm-5gc-mnc420-mcc999").await,
        (200, json!({ "foreignFqdn": udm_name }))
    );
    for (query, status) in [
        ("foreign-fqdn=udm.5gc.mnc430.mcc999.3gppnetwork.org", 404),
        ("telescopic-label=udm-5gc-mnc430-mcc999", 404),
        ("telescopic-label=x", 404),
        ("telescopic-label=x&foreign-fqdn=x", 400),
        ("", 400),
    ] {
        assert_eq!(mapping(query).await.0, status, "{query}");
    }

    // A discovery's answer names B's UDM by a telescopic FQDN...
    let telescopic = |label: &str| format!("https://{label}.{}:{}", a.fqdn(), sbi_port(&a));
    let label = format!("udm-5gc-mnc420-mcc999-p{port}");
    learn(&format!("{label}.{}", a.fqdn()));
    let root = telescopic(&label);
    let (status, _, body) = ask(Method::GET, &format!("{root}/nnrf-disc/v1/nf-instances"), &[], None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let found = &body["nfInstances"][0];
    let service = corus_sbi::nrf::service_api_root(found, "nudm-sdm");
    assert_eq!(service.as_deref(), Some(root.as_str()), "{body}");
    assert_eq!(found["fqdn"], format!("udm-5gc-mnc420-mcc999.{}", a.fqdn()));

    // ... which it is used by; the UDM sees its own, also when the target's
    // header says otherwise.
    let callback = json!({ "callbackReference": format!("{root}/callback"), "own": a.nf });
    let elsewhere = [(HeaderName::from_static(TARGET), "https://10.0.0.1".to_string())];
    for headers in [&[][..], &elsewhere] {
        let url = format!("{root}/nudm-sdm/v2/x");
        let (status, headers, body) = ask(Method::POST, &url, headers, Some(&callback.to_string())).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        assert_eq!(headers["location"], format!("{root}/nudm-sdm/v2/x/1").as_str());
        let got: Value = serde_json::from_str(body["got"].as_str().unwrap()).unwrap();
        assert_eq!(
            got,
            json!({ "callbackReference": format!("{udm_root}/callback"), "own": a.nf })
        );
    }

    // An NF that uses the header gets the names as they are, unless the
    // header has a telescopic one.
    for (target, expected) in [(&udm_root, &udm_root), (&root, &root)] {
        let headers = [(HeaderName::from_static(TARGET), target.clone())];
        let url = format!("{sepp}/nudm-sdm/v2/x");
        let (status, headers, _) = ask(Method::POST, &url, &headers, Some("{}")).await;
        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(headers["location"], format!("{expected}/nudm-sdm/v2/x/1").as_str());
    }
    // A label of no partner's NF.
    let host = format!("x.{}", a.fqdn());
    learn(&host);
    let (status, _, body) = ask(Method::GET, &format!("{}/x", telescopic("x")), &[], None).await;
    assert_eq!(
        (status.as_u16(), &body["cause"]),
        (504, &json!("TARGET_NF_NOT_REACHABLE"))
    );

    // B's request to A's AUSF has a telescopic callback URI; but B does not
    // reach others through A's telescopic names.
    let b_sepp = format!("https://{}:{}", b.fqdn(), sbi_port(&b));
    learn(&b.fqdn());
    let ausf_root = a.nf.replacen("http:", "https:", 1);
    let from_b = async |target: String| {
        let headers = [(HeaderName::from_static(TARGET), target)];
        let body = json!({ "callback": format!("{udm_root}/cb") }).to_string();
        ask(
            Method::POST,
            &format!("{b_sepp}/nausf-auth/v1/x"),
            &headers,
            Some(&body),
        )
        .await
    };
    let (status, _, body) = from_b(ausf_root).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let got: Value = serde_json::from_str(body["body"].as_str().unwrap()).unwrap();
    assert_eq!(got["callback"], format!("{root}/cb"));
    for dot in ["", "."] {
        let (status, _, body) = from_b(format!("https://{label}.{}{dot}", a.fqdn())).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["cause"], "MANDATORY_IE_INCORRECT");
    }
}
