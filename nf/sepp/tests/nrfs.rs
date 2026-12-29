//! The NRFs of two PLMNs (TS 29.510 §5.3.2.2.3; TS 33.501 §13.4.1.2): an
//! AMF discovers a UDM of the other PLMN, and uses it with an access token
//! of that PLMN's NRF, all through both SEPPs.
//!
//! A process has one SBI identity: its certificate stands for every NF of
//! both PLMNs.

mod common;

use std::time::Duration;

use common::{Network, Scratch, fqdn, network, plmn};
use corus_sbi::authz::{Policy, set_policy};
use corus_sbi::client::SbiClient;
use corus_sbi::nrf::{Endpoint, NrfClient, NrfConfig, Registration, Service, nf_profile};
use corus_sbi::oauth::{Claims, set_authorization_server};
use corus_sbi::tls::Tls;
use corus_sbi::tls::test_pki::TestCa;
use http::{HeaderName, Method, StatusCode};
use serde_json::{Value, json};
use tokio::net::TcpListener;

const SDM: Service = Service {
    name: "nudm-sdm",
    api_version_in_uri: "v2",
    api_full_version: "2.0.0",
};

/// A PLMN's NRF, and where the NFs of its PLMN and the other find it.
async fn nrf(of: &Network) -> (TcpListener, NrfConfig) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    corus_sbi::client::learn(&fqdn("nrf", of.mnc), "127.0.0.1".parse().unwrap());
    let api_root = format!(
        "https://{}:{}",
        fqdn("nrf", of.mnc),
        listener.local_addr().unwrap().port()
    );
    let config = NrfConfig {
        api_root,
        plmns: vec![plmn(of.mnc)],
        ..Default::default()
    };
    (listener, config)
}

fn serve_nrf(listener: TcpListener, of: &Network, other: &Network, other_nrf: &NrfConfig) {
    let config = corus_nrf::Config {
        plmn_list: vec![serde_json::from_value(json!(plmn(of.mnc))).unwrap()],
        partners: vec![corus_nrf::config::PartnerNrf {
            plmn: plmn(other.mnc),
            api_root: other_nrf.api_root.clone(),
        }],
        ..Default::default()
    };
    tokio::spawn(corus_nrf::serve(listener, config, std::future::pending()));
}

#[tokio::test]
async fn an_nf_uses_one_of_another_plmn() {
    let scratch = Scratch::new();
    let (mut a, mut b) = (network("81", &scratch).await, network("820", &scratch).await);
    let id = uuid::Uuid::new_v4();
    let names: Vec<String> = ["nrf", "sepp", "udm"]
        .iter()
        .flat_map(|nf| [fqdn(nf, "81"), fqdn(nf, "820")])
        .chain(["127.0.0.1".to_string()])
        .collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    let files =
        TestCa::new("operators").write_for(&scratch.0.join("sbi"), &names, Some(id), &["AMF", "NRF", "UDM", "SEPP"]);
    corus_sbi::tls::install(Tls::load(files).unwrap()).unwrap();
    // Tokens are needed for the UDM's service, and for the NRFs' discovery.
    let mut policy = Policy::default();
    policy.oauth2.extend(["nudm-sdm".into(), "nnrf-disc".into()]);
    set_policy(policy);

    let ((la, nrf_a), (lb, nrf_b)) = (nrf(&a).await, nrf(&b).await);
    serve_nrf(la, &a, &b, &nrf_b);
    serve_nrf(lb, &b, &a, &nrf_a);
    // One identity, so one NF at each NRF: A's SEPP, which A's NRF sends
    // through, and B's UDM.
    let (mut ca, cb) = (a.config(&b), b.config(&a));
    ca.nrf = Some(NrfConfig {
        nf_instance_id: Some(id),
        ..nrf_a.clone()
    });
    let _a = a.start(ca).await;
    let _b = b.start(cb).await;

    // B's UDM, answering with the token's claims.
    let udm = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = udm.local_addr().unwrap();
    corus_sbi::client::learn(&fqdn("udm", "820"), "127.0.0.1".parse().unwrap());
    let claims = async |axum::Extension(Claims(claims)): axum::Extension<Claims>| axum::Json(claims);
    let router = axum::Router::new().route("/nudm-sdm/v2/x", axum::routing::get(claims));
    tokio::spawn(corus_sbi::server::serve(udm, router, std::future::pending()));
    let at = Endpoint {
        addr,
        fqdn: Some(fqdn("udm", "820")),
    };
    let client_b = SbiClient::for_nf("UDM", Some(&nrf_b)).unwrap();
    let _udm = Registration::start(
        NrfClient::new(client_b, &nrf_b.api_root),
        nf_profile(id, "UDM", at, &[SDM]),
    );

    // A's AMF, whose NRF is A's.
    let client = SbiClient::for_nf("AMF", Some(&nrf_a)).unwrap();
    let nrf = NrfClient::new(client.clone(), &nrf_a.api_root);
    let target = [("target-plmn-list", json!([plmn("820")]).to_string())];
    let mut found = Vec::new();
    for _ in 0..250 {
        // Registrations set the process's: it is A's NRF once they are done.
        set_authorization_server(&nrf_a.api_root);
        if let Ok(r) = nrf.discover_with("UDM", "AMF", &["nudm-sdm"], &target).await {
            found = r.nf_instances;
            if !found.is_empty() {
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let profile = serde_json::to_value(found.first().expect("B's UDM is found")).unwrap();
    assert_eq!(profile["nfInstanceId"], id.to_string());
    assert_eq!(profile["fqdn"], fqdn("udm", "820"));
    assert!(profile["interPlmnFqdn"].is_null());
    assert!(!profile.to_string().contains("127.0.0.1"), "{profile}");
    // Its own PLMN's NRF knows of no UDM.
    let own = nrf.discover_with("UDM", "AMF", &["nudm-sdm"], &[]).await.unwrap();
    assert!(own.nf_instances.is_empty());

    let root = corus_sbi::nrf::service_api_root(&profile, "nudm-sdm").unwrap();
    assert_eq!(root, format!("https://{}:{}", fqdn("udm", "820"), addr.port()));
    let claims = client.get::<Value>(&format!("{root}/nudm-sdm/v2/x")).await.unwrap();
    let claims = claims.body.unwrap();
    assert_eq!(claims["consumerPlmnId"], json!(plmn("81")));
    assert_eq!(claims["producerPlmnId"], json!(plmn("820")));
    assert_eq!(claims["aud"], "UDM");

    // The token is for requests from A.
    let ask = async |api_root: &str, headers: &[(HeaderName, String)], requester: &str, target: &str| {
        let form = format!(
            "grant_type=client_credentials&nfInstanceId={id}&nfType=AMF&targetNfType=UDM&scope=nudm-sdm\
             &requesterPlmn={}&targetPlmn={}",
            corus_sbi::oauth::form_encode(&json!(plmn(requester)).to_string()),
            corus_sbi::oauth::form_encode(&json!(plmn(target)).to_string()),
        );
        let body = Some(("application/x-www-form-urlencoded", form.into_bytes()));
        let direct = client.direct();
        let (status, _, body) = direct
            .send_raw(Method::POST, &format!("{api_root}/oauth2/token"), body, headers)
            .await
            .unwrap();
        (status, serde_json::from_slice::<Value>(&body).unwrap())
    };
    let (status, body) = ask(&nrf_a.api_root, &[], "81", "820").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let bearer = format!("Bearer {}", body["access_token"].as_str().unwrap());
    let from = |mnc: &str| {
        (
            HeaderName::from_static("3gpp-sbi-originating-network-id"),
            format!("999-{mnc}"),
        )
    };
    for (mnc, expected) in [("81", StatusCode::OK), ("83", StatusCode::UNAUTHORIZED)] {
        let headers = [(http::header::AUTHORIZATION, bearer.clone()), from(mnc)];
        let url = format!("https://{addr}/nudm-sdm/v2/x");
        let (status, ..) = client
            .direct()
            .send_raw(Method::GET, &url, None, &headers)
            .await
            .unwrap();
        assert_eq!(status, expected, "{mnc}");
    }

    // B's NRF: a requester that is not of the PLMN the request comes from;
    // nor does it ask a third PLMN's for another's.
    for (origin, requester, target) in [("83", "81", "820"), ("81", "81", "830")] {
        let (status, body) = ask(&nrf_b.api_root, &[from(origin)], requester, target).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"], "invalid_request", "{body}");
    }
    let url = format!("{}/nnrf-nfm/v1/nf-instances/{id}", nrf_b.api_root);
    assert!(client.direct().get::<Value>(&url).await.is_ok());
}
