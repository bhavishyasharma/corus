//! 5G-AKA end to end: NRF, UDR, UDM and AUSF over HTTP/2, the UDM and AUSF
//! finding their peers through the NRF. The test plays the UE (USIM and ME)
//! and the SEAF (TS 33.501 §6.1.3.2).

use std::time::Duration;

use corus_crypto::kdf;
use corus_crypto::milenage::Milenage;
use corus_sbi::client::{ClientError, SbiClient};
use corus_sbi::nrf::{NrfClient, NrfConfig};
use corus_udr::SubscriberStore;
use corus_udr::provision::{self, Credentials};
use corus_udr::store::Key;
use http::StatusCode;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

const SUPI: &str = "imsi-001010000000001";
const SUCI: &str = "suci-0-001-01-0000-0-0-0000000001";
const SN: &str = "5G:mnc001.mcc001.3gppnetwork.org";
const K: &str = "465b5ce8b199b49faa5f0a2ee238a6bc";
const OPC: &str = "cd63cb71954a9f4e48a5994e37a02baf";

struct Core {
    ausf: String,
    client: SbiClient,
    store: SubscriberStore,
    _stops: Vec<oneshot::Sender<()>>,
}

/// Before a core starts. tests/over_tls.rs runs these tests again with every
/// NF on mutually authenticated TLS, and installs the identity here.
#[allow(dead_code)]
fn setup() {}

/// The NFs' FQDN: none here, the addresses.
#[allow(dead_code)]
fn fqdn() -> Option<String> {
    None
}

async fn listener() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let host = crate::fqdn().unwrap_or_else(|| addr.ip().to_string());
    let root = format!("{}://{host}:{}", corus_sbi::tls::scheme(), addr.port());
    (listener, root)
}

fn stopper(stops: &mut Vec<oneshot::Sender<()>>) -> impl Future<Output = ()> + Send + 'static {
    let (stop, stopped) = oneshot::channel::<()>();
    stops.push(stop);
    async {
        let _ = stopped.await;
    }
}

impl Core {
    async fn start() -> Self {
        crate::setup();
        let mut stops = Vec::new();
        let client = SbiClient::new().unwrap();

        let (nrf_listener, nrf_root) = listener().await;
        tokio::spawn(corus_nrf::serve(
            nrf_listener,
            corus_nrf::Config::default(),
            stopper(&mut stops),
        ));
        let nrf = NrfConfig {
            api_root: nrf_root.clone(),
            nf_instance_id: None,
            advertise: None,
            scp: None,
            fqdn: crate::fqdn(),
        };

        let store = SubscriberStore::memory();
        let (udr_listener, _) = listener().await;
        tokio::spawn(corus_udr::serve_registered(
            udr_listener,
            store.clone(),
            Some(nrf.clone()),
            stopper(&mut stops),
        ));

        let udm_config = corus_udm::Config {
            nrf: Some(nrf.clone()),
            ..Default::default()
        };
        let (udm_listener, _) = listener().await;
        tokio::spawn(corus_udm::serve(udm_listener, udm_config, stopper(&mut stops)));

        let ausf_config = corus_ausf::Config {
            nrf: Some(nrf),
            ..Default::default()
        };
        let (ausf_listener, ausf_root) = listener().await;
        tokio::spawn(corus_ausf::serve(ausf_listener, ausf_config, stopper(&mut stops)));

        // Wait until everything has registered.
        let nrf = NrfClient::new(client.clone(), &nrf_root);
        for (target, requester, service) in [
            ("UDR", "UDM", "nudr-dr"),
            ("UDM", "AUSF", "nudm-ueau"),
            ("AUSF", "AMF", "nausf-auth"),
        ] {
            let mut found = false;
            for _ in 0..50 {
                if nrf
                    .discover_api_root(target, requester, service)
                    .await
                    .unwrap()
                    .is_some()
                {
                    found = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            assert!(found, "{target} registered");
        }

        Core {
            ausf: format!("{ausf_root}/nausf-auth/v1"),
            client,
            store,
            _stops: stops,
        }
    }

    async fn provision(&self) {
        let credentials = Credentials {
            supi: SUPI.into(),
            k: K.into(),
            opc: OPC.into(),
            amf: "8000".into(),
            sqn: "000000000000".into(),
            eap_aka_prime: false,
        };
        provision::add(&self.store, &credentials).await.unwrap();
    }

    /// The SEAF starts authentication (TS 29.509 §5.2.2.2.2).
    async fn authenticate(&self, supi_or_suci: &str) -> Result<corus_sbi::client::SbiResponse<Value>, ClientError> {
        let info = json!({ "supiOrSuci": supi_or_suci, "servingNetworkName": SN });
        self.client
            .post(&format!("{}/ue-authentications", self.ausf), &info)
            .await
    }

    async fn confirm(&self, href: &str, res_star: &str) -> Result<Value, ClientError> {
        let data = json!({ "resStar": res_star });
        Ok(self.client.put::<_, Value>(href, &data).await?.body.unwrap())
    }

    async fn auth_status(&self) -> Option<Value> {
        self.store.get(&Key::new(SUPI, "authentication-status")).await.unwrap()
    }
}

fn h<const N: usize>(s: &str) -> [u8; N] {
    hex::decode(s).unwrap().try_into().unwrap()
}

/// The UE's side: check AUTN, then compute RES* and K_SEAF.
fn ue(rand: &str, autn: &str) -> (String, String) {
    let m = Milenage::new(&h(K), &h(OPC));
    let rand: [u8; 16] = h(rand);
    let autn: [u8; 16] = h(autn);
    let out = m.f2345(&rand);
    let sqn_xor_ak: [u8; 6] = autn[0..6].try_into().unwrap();
    let sqn: [u8; 6] = std::array::from_fn(|i| sqn_xor_ak[i] ^ out.ak[i]);
    let (xmac, _) = m.f1(&rand, &sqn, &autn[6..8].try_into().unwrap());
    assert_eq!(xmac, autn[8..16], "the USIM accepts AUTN");
    let res_star = kdf::res_star(&out.ck, &out.ik, SN, &rand, &out.res);
    let kausf = kdf::kausf(&out.ck, &out.ik, SN, &sqn_xor_ak);
    (hex::encode(res_star), hex::encode(kdf::kseaf(&kausf, SN)))
}

fn problem(err: ClientError) -> corus_sbi::SbiError {
    match err {
        ClientError::Problem(p) => p,
        other => panic!("expected a problem, got {other}"),
    }
}

#[tokio::test]
async fn successful_authentication() {
    let core = Core::start().await;
    core.provision().await;

    let started = core.authenticate(SUCI).await.unwrap();
    assert_eq!(started.status, StatusCode::CREATED);
    let location = started.headers["location"].to_str().unwrap().to_string();
    let ctx = started.body.unwrap();
    assert_eq!(ctx["authType"], "5G_AKA");
    assert_eq!(ctx["servingNetworkName"], SN);
    let href = ctx["_links"]["5g-aka"]["href"].as_str().unwrap().to_string();
    assert_eq!(href, format!("{location}/5g-aka-confirmation"));

    let data = &ctx["5gAuthData"];
    let (res_star, kseaf) = ue(data["rand"].as_str().unwrap(), data["autn"].as_str().unwrap());

    // The SEAF's check: HRES* from the UE's RES* matches HXRES*.
    let hres_star = kdf::hres_star(&h(data["rand"].as_str().unwrap()), &h(&res_star));
    assert_eq!(hex::encode(hres_star), data["hxresStar"].as_str().unwrap());

    let confirmed = core.confirm(&href, &res_star).await.unwrap();
    assert_eq!(confirmed["authResult"], "AUTHENTICATION_SUCCESS");
    assert_eq!(confirmed["supi"], SUPI);
    assert_eq!(
        confirmed["kseaf"],
        kseaf.as_str(),
        "the network and the UE share K_SEAF"
    );

    let status = core.auth_status().await.expect("the UDM recorded the result");
    assert_eq!(status["success"], true);
    assert_eq!(status["servingNetworkName"], SN);

    // A context is confirmed once.
    let err = problem(core.confirm(&href, &res_star).await.unwrap_err());
    assert_eq!(err.status, StatusCode::NOT_FOUND);

    // The SEAF withdraws the result; so does the UDM.
    let removed = core.client.delete::<Value>(&href).await.unwrap();
    assert_eq!(removed.status, StatusCode::NO_CONTENT);
    assert!(core.auth_status().await.is_none());
}

#[tokio::test]
async fn wrong_res_star_fails() {
    let core = Core::start().await;
    core.provision().await;
    let ctx = core.authenticate(SUPI).await.unwrap().body.unwrap();
    let href = ctx["_links"]["5g-aka"]["href"].as_str().unwrap();

    let confirmed = core.confirm(href, &"00".repeat(16)).await.unwrap();
    assert_eq!(confirmed["authResult"], "AUTHENTICATION_FAILURE");
    assert!(confirmed.get("kseaf").is_none());
    assert!(confirmed.get("supi").is_none());
    assert_eq!(core.auth_status().await.unwrap()["success"], false);
}

#[tokio::test]
async fn unknown_subscriber_error_comes_from_the_udm() {
    let core = Core::start().await;
    let err = problem(core.authenticate(SUCI).await.unwrap_err());
    assert_eq!(err.status, StatusCode::NOT_FOUND);
    assert_eq!(err.cause(), Some("USER_NOT_FOUND"));
}
