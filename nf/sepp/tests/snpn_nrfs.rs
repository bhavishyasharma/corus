//! The NRFs of a stand-alone non-public network and of its credentials
//! holder, a PLMN or another SNPN (ADR 0027; TS 29.510 §4): an AMF of the
//! SNPN discovers the holder's UDM, and uses it with an access token of the
//! holder's NRF, all through both SEPPs.
//!
//! A process has one SBI identity: its certificate stands for every NF of
//! the networks.

mod common;

use std::time::Duration;

use common::{Network, Scratch, network, network_of};
use corus_sbi::authz::{Policy, set_policy};
use corus_sbi::client::SbiClient;
use corus_sbi::nrf::{Endpoint, NrfClient, NrfConfig, Registration, Service, in_plmn, nf_profile};
use corus_sbi::oauth::{Claims, form_encode, set_authorization_server};
use corus_sbi::tls::Tls;
use corus_sbi::tls::test_pki::TestCa;
use http::{HeaderName, Method, StatusCode};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use uuid::Uuid;

const SNPN: &str = "000007ed9d5";
const HOLDER: &str = "000007ed9d6";

const SDM: Service = Service {
    name: "nudm-sdm",
    api_version_in_uri: "v2",
    api_full_version: "2.0.0",
};

fn name(nf: &str, of: &Network) -> String {
    format!("{nf}.5gc.{}.3gppnetwork.org", of.id().domain().unwrap())
}

/// A network's NRF, and where its NFs find it.
async fn nrf(of: &Network) -> (TcpListener, NrfConfig) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    corus_sbi::client::learn(&name("nrf", of), "127.0.0.1".parse().unwrap());
    let config = NrfConfig {
        api_root: format!("https://{}:{port}", name("nrf", of)),
        plmns: vec![of.id()],
        ..Default::default()
    };
    (listener, config)
}

fn serve_nrf(listener: TcpListener, of: &Network, other: &Network, other_nrf: &NrfConfig) {
    let config = corus_nrf::Config {
        plmn_list: vec![of.id()],
        partners: vec![corus_nrf::config::PartnerNrf {
            plmn: other.id(),
            api_root: other_nrf.api_root.clone(),
        }],
        ..Default::default()
    };
    tokio::spawn(corus_nrf::serve(listener, config, std::future::pending()));
}

/// Tokens are needed for the UDM's service and for the NRFs' discovery; the
/// NFs admit no SNPN, or this one.
fn allow(snpn: Option<&Network>) {
    let mut policy = Policy {
        snpns: snpn.map(|s| vec![s.id()]),
        ..Default::default()
    };
    policy.oauth2.extend(["nudm-sdm".into(), "nnrf-disc".into()]);
    set_policy(policy);
}

async fn an_amf_uses_the_holders_udm(id: Uuid, mut a: Network, mut b: Network) {
    let ((la, nrf_a), (lb, nrf_b)) = (nrf(&a).await, nrf(&b).await);
    serve_nrf(la, &a, &b, &nrf_b);
    serve_nrf(lb, &b, &a, &nrf_a);
    let (mut ca, cb) = (a.config(&b), b.config(&a));
    ca.nrf = Some(NrfConfig {
        nf_instance_id: Some(id),
        ..nrf_a.clone()
    });
    let sepp_a = a.start(ca).await;
    let sepp_b = b.start(cb).await;

    // B's UDM, answering with the token's claims.
    let udm = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = udm.local_addr().unwrap();
    corus_sbi::client::learn(&name("udm", &b), "127.0.0.1".parse().unwrap());
    let claims = async |axum::Extension(Claims(claims)): axum::Extension<Claims>| axum::Json(claims);
    let router = axum::Router::new().route("/nudm-sdm/v2/x", axum::routing::get(claims));
    tokio::spawn(corus_sbi::server::serve(udm, router, std::future::pending()));
    let client_b = SbiClient::for_nf("UDM", Some(&nrf_b)).unwrap();
    let register = || {
        let at = Endpoint {
            addr,
            fqdn: Some(name("udm", &b)),
        };
        let client = NrfClient::new(client_b.clone(), &nrf_b.api_root);
        Registration::start(client, nf_profile(id, "UDM", at, &[SDM]))
    };
    let registered = async || {
        let url = format!("{}/nnrf-nfm/v1/nf-instances/{id}", nrf_b.api_root);
        for _ in 0..250 {
            if let Ok(r) = client_b.direct().get::<Value>(&url).await {
                return r.body.unwrap();
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("the UDM does not register");
    };

    // A UDM that names no SNPN is for none but its own.
    allow(None);
    let udm = register();
    let profile = registered().await;
    assert_eq!(profile["snpnList"].is_array(), b.nid.is_some());
    let client = SbiClient::for_nf("AMF", Some(&nrf_a)).unwrap();
    let nrf = NrfClient::new(client.clone(), &nrf_a.api_root);
    let target = [in_plmn(&b.id().domain().unwrap())];
    let discover = async || {
        // Until A's SEPP has registered, A's NRF has no way to B's.
        let mut last = None;
        for _ in 0..250 {
            // Registrations set the process's: it is A's NRF.
            set_authorization_server(&nrf_a.api_root);
            if sepp_known(&client, &nrf_a, id).await {
                match nrf.discover_with("UDM", "AMF", &["nudm-sdm"], &target).await {
                    Ok(r) => return r.nf_instances,
                    Err(e) => last = Some(e),
                }
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("the holder's NRF is not reached: {last:?}");
    };
    assert!(discover().await.is_empty());

    // Its token request, as its NRF and its SEPP would pass it on.
    let (requester, of_target) = (
        ("requesterSnpnList", json!([a.id()])),
        (if b.nid.is_some() { "targetSnpn" } else { "targetPlmn" }, json!(b.id())),
    );
    let ask = async |api_root: &str, origin: Option<String>, ids: &[(&str, Value)]| {
        let mut form =
            format!("grant_type=client_credentials&nfInstanceId={id}&nfType=AMF&targetNfType=UDM&scope=nudm-sdm");
        for (name, id) in ids {
            form.push_str(&format!("&{name}={}", form_encode(&id.to_string())));
        }
        let headers: Vec<_> = origin
            .map(|o| (HeaderName::from_static("3gpp-sbi-originating-network-id"), o))
            .into_iter()
            .collect();
        let body = Some(("application/x-www-form-urlencoded", form.into_bytes()));
        let (status, _, body) = client
            .direct()
            .send_raw(Method::POST, &format!("{api_root}/oauth2/token"), body, &headers)
            .await
            .unwrap();
        (status, serde_json::from_slice::<Value>(&body).unwrap())
    };
    let good = [requester.clone(), of_target.clone()];
    let (status, body) = ask(&nrf_a.api_root, None, &good).await;
    assert_eq!(
        (status, &body["error"]),
        (StatusCode::BAD_REQUEST, &json!("invalid_scope"))
    );
    udm.stop().await;

    allow(Some(&a));
    let _udm = register();
    registered().await;
    let found = discover().await;
    let profile = serde_json::to_value(found.first().expect("B's UDM is found")).unwrap();
    assert_eq!(profile["fqdn"], name("udm", &b));
    assert!(profile["allowedSnpns"].is_null());
    assert!(!profile.to_string().contains("127.0.0.1"), "{profile}");
    // The SNPN's own NRF knows of no UDM.
    let own = nrf.discover_with("UDM", "AMF", &["nudm-sdm"], &[]).await.unwrap();
    assert!(own.nf_instances.is_empty());

    let root = corus_sbi::nrf::service_api_root(&profile, "nudm-sdm").unwrap();
    let claims = client.get::<Value>(&format!("{root}/nudm-sdm/v2/x")).await.unwrap();
    let claims = claims.body.unwrap();
    assert_eq!(claims["consumerSnpnId"], json!(a.id()));
    let (is, is_not) = if b.nid.is_some() {
        ("producerSnpnId", "producerPlmnId")
    } else {
        ("producerPlmnId", "producerSnpnId")
    };
    assert_eq!(claims[is], json!(b.id()));
    assert!(claims["consumerPlmnId"].is_null() && claims[is_not].is_null());

    // What B's NRF refuses: a requester that is not of the network the
    // request comes from, such as the PLMN with the SNPN's ID; an ID in
    // the wrong parameter; a network that is not its own.
    let plmn = json!({ "mcc": a.id().mcc, "mnc": a.id().mnc });
    let origin = || Some(a.id().to_string());
    let third = json!({ "mcc": "999", "mnc": "70", "nid": "000007ed9d7" });
    for (origin, ids) in [
        (Some(common::plmn(a.mnc).to_string()), good.to_vec()),
        (origin(), vec![("requesterPlmn", plmn.clone()), of_target.clone()]),
        (origin(), vec![("requesterSnpnList", json!([plmn])), of_target.clone()]),
        (origin(), vec![requester.clone(), ("targetSnpn", third)]),
    ] {
        let (status, body) = ask(&nrf_b.api_root, origin, &ids).await;
        assert_eq!(
            (status, &body["error"]),
            (StatusCode::BAD_REQUEST, &json!("invalid_request")),
            "{ids:?}"
        );
    }
    let (status, body) = ask(&nrf_b.api_root, origin(), &good).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    sepp_a.stop().await;
    sepp_b.stop().await;
}

/// Whether `nrf` has the SEPP.
async fn sepp_known(client: &SbiClient, nrf: &NrfConfig, id: Uuid) -> bool {
    let url = format!("{}/nnrf-nfm/v1/nf-instances/{id}", nrf.api_root);
    client.direct().get::<Value>(&url).await.is_ok()
}

#[tokio::test]
async fn an_snpn_and_its_credentials_holder() {
    let scratch = Scratch::new();
    // The PLMN has the SNPN's PLMN ID; the other SNPN, too.
    let pairs = [
        (
            network_of("341", Some(SNPN), &scratch).await,
            network("341", &scratch).await,
        ),
        (
            network_of("342", Some(SNPN), &scratch).await,
            network_of("342", Some(HOLDER), &scratch).await,
        ),
    ];
    let id = Uuid::new_v4();
    let names: Vec<String> = pairs
        .iter()
        .flat_map(|(a, b)| [a, b])
        .flat_map(|n| ["nrf", "sepp", "udm"].map(|nf| name(nf, n)))
        .chain(["127.0.0.1".to_string()])
        .collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    let files =
        TestCa::new("operators").write_for(&scratch.0.join("sbi"), &names, Some(id), &["AMF", "NRF", "UDM", "SEPP"]);
    corus_sbi::tls::install(Tls::load(files).unwrap()).unwrap();
    for (snpn, holder) in pairs {
        an_amf_uses_the_holders_udm(id, snpn, holder).await;
    }
}
