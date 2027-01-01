//! 5G-AKA end to end: NRF, UDR, UDM and AUSF over HTTP/2, the UDM and AUSF
//! finding their peers through the NRF. The test plays the UE (USIM and ME)
//! and the SEAF (TS 33.501 §6.1.3.2).

use std::time::Duration;

use base64::Engine;
use corus_crypto::eap_aka_prime as eap;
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
    aanf: String,
    /// With [`Core::start_pair`]: a second AUSF, sharing the first's state
    /// through a UDSF (with [`Core::start_pair_in_group`], of another group,
    /// so not sharing it).
    other_ausf: Option<String>,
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
        Self::start_with(|_| ()).await
    }

    /// With changes to the AUSF's configuration.
    async fn start_with(configure: impl FnOnce(&mut corus_ausf::Config)) -> Self {
        Self::start_full(configure, None).await
    }

    /// Two AUSFs and a UDSF, which they find through the NRF.
    async fn start_pair() -> Self {
        Self::start_full(|_| (), Some(None)).await
    }

    /// Two AUSFs and a UDSF, the second of AUSF group `group`.
    async fn start_pair_in_group(group: &str) -> Self {
        Self::start_full(|_| (), Some(Some(group))).await
    }

    /// `pair`: a second AUSF, of the group it names.
    async fn start_full(configure: impl FnOnce(&mut corus_ausf::Config), pair: Option<Option<&str>>) -> Self {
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
            ..Default::default()
        };

        let store = SubscriberStore::memory();
        let (udr_listener, _) = listener().await;
        tokio::spawn(corus_udr::serve_registered(
            udr_listener,
            store.clone(),
            Some(nrf.clone()),
            stopper(&mut stops),
        ));

        // The UDM serves the test's subscriber by SUPI and routing
        // indicator, so the AUSF has to select it by them.
        let udm_info = json!({
            "routingIndicators": ["0000"],
            "supiRanges": [{ "start": "001010000000000", "end": "001010000000099" }],
        });
        let udm_config = corus_udm::Config {
            nrf: Some(nrf.clone()),
            udm_info: Some(serde_json::from_value(udm_info).unwrap()),
            ..Default::default()
        };
        let (udm_listener, _) = listener().await;
        tokio::spawn(corus_udm::serve(udm_listener, udm_config, stopper(&mut stops)));

        let (aanf_listener, aanf_root) = listener().await;
        let aanf_config = corus_aanf::Config {
            nrf: Some(nrf.clone()),
            ..Default::default()
        };
        tokio::spawn(corus_aanf::serve(aanf_listener, aanf_config, stopper(&mut stops)));

        let mut ausf_config = corus_ausf::Config {
            nrf: Some(nrf),
            plmn_list: vec![corus_ausf::config::Plmn {
                mcc: "001".into(),
                mnc: "01".into(),
                nid: None,
            }],
            ..Default::default()
        };
        configure(&mut ausf_config);
        let mut other_ausf = None;
        if let Some(group) = pair {
            let udsf = corus_udsf::Config {
                nrf: ausf_config.nrf.clone(),
                ..Default::default()
            };
            let (udsf_listener, _) = listener().await;
            tokio::spawn(corus_udsf::serve(udsf_listener, udsf, stopper(&mut stops)));
            let mut other_config = ausf_config.clone();
            if let Some(group) = group {
                other_config.ausf_info = Some(serde_json::from_value(json!({ "groupId": group })).unwrap());
            }
            let (other_listener, other_root) = listener().await;
            tokio::spawn(corus_ausf::serve(other_listener, other_config, stopper(&mut stops)));
            other_ausf = Some(format!("{other_root}/nausf-auth/v1"));
        }
        let (ausf_listener, ausf_root) = listener().await;
        tokio::spawn(corus_ausf::serve(ausf_listener, ausf_config, stopper(&mut stops)));

        // Wait until everything has registered.
        let nrf = NrfClient::new(client.clone(), &nrf_root);
        let mut expected = vec![
            ("UDR", "UDM", "nudr-dr"),
            ("UDM", "AUSF", "nudm-ueau"),
            ("AUSF", "AMF", "nausf-auth"),
            ("AANF", "AUSF", "naanf-akma"),
        ];
        if pair.is_some() {
            expected.push(("UDSF", "AUSF", "nudsf-dr"));
        }
        for (target, requester, service) in expected {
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
        if pair.is_some() {
            // Both AUSFs: the UDM looks up the one it replaces.
            let url = format!("{nrf_root}/nnrf-disc/v1/nf-instances?target-nf-type=AUSF&requester-nf-type=UDM");
            let mut both = false;
            for _ in 0..50 {
                let found = client.get::<Value>(&url).await.unwrap().body.unwrap();
                if found["nfInstances"].as_array().map_or(0, Vec::len) == 2 {
                    both = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            assert!(both, "both AUSFs registered");
        }

        Core {
            ausf: format!("{ausf_root}/nausf-auth/v1"),
            aanf: format!("{aanf_root}/naanf-akma/v1"),
            other_ausf,
            client,
            store,
            _stops: stops,
        }
    }

    async fn provision(&self) {
        self.provision_with(false).await;
    }

    async fn provision_with(&self, akma: bool) {
        self.provision_credentials(false, akma).await;
    }

    async fn provision_eap(&self) {
        self.provision_credentials(true, false).await;
    }

    async fn provision_credentials(&self, eap_aka_prime: bool, akma: bool) {
        let credentials = Credentials {
            supi: SUPI.into(),
            k: K.into(),
            opc: OPC.into(),
            amf: "8000".into(),
            sqn: "000000000000".into(),
            eap_aka_prime,
            akma,
        };
        provision::add(&self.store, &credentials).await.unwrap();
    }

    /// Start EAP-AKA': the eap-session link and the AKA'-Challenge.
    async fn eap_start(&self) -> (String, eap::Packet) {
        let ctx = self.authenticate(SUCI).await.unwrap().body.unwrap();
        assert_eq!(ctx["authType"], "EAP_AKA_PRIME");
        let href = ctx["_links"]["eap-session"]["href"].as_str().unwrap().to_string();
        (href, packet(&ctx["5gAuthData"]))
    }

    /// Relay an EAP packet (TS 29.509 `EapSession`): the answer.
    async fn eap(&self, href: &str, payload: &[u8]) -> Value {
        let session = json!({ "eapPayload": base64::engine::general_purpose::STANDARD.encode(payload) });
        self.client
            .post::<_, Value>(href, &session)
            .await
            .unwrap()
            .body
            .unwrap()
    }

    /// The SEAF starts authentication (TS 29.509 §5.2.2.2.2).
    async fn authenticate(&self, supi_or_suci: &str) -> Result<corus_sbi::client::SbiResponse<Value>, ClientError> {
        self.authenticate_at(&self.ausf, supi_or_suci).await
    }

    async fn authenticate_at(
        &self,
        ausf: &str,
        supi_or_suci: &str,
    ) -> Result<corus_sbi::client::SbiResponse<Value>, ClientError> {
        let info = json!({ "supiOrSuci": supi_or_suci, "servingNetworkName": SN });
        self.client.post(&format!("{ausf}/ue-authentications"), &info).await
    }

    async fn confirm(&self, href: &str, res_star: &str) -> Result<Value, ClientError> {
        let data = json!({ "resStar": res_star });
        Ok(self.client.put::<_, Value>(href, &data).await?.body.unwrap())
    }

    async fn auth_status(&self) -> Option<Value> {
        self.store.get(&Key::new(SUPI, "authentication-status")).await.unwrap()
    }
}

fn packet(payload: &Value) -> eap::Packet {
    let octets = base64::engine::general_purpose::STANDARD
        .decode(payload.as_str().unwrap())
        .unwrap();
    eap::Packet::decode(&octets).unwrap()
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

/// The UE's K_AUSF.
fn ue_kausf(rand: &str, autn: &str) -> [u8; 32] {
    let m = Milenage::new(&h(K), &h(OPC));
    let rand: [u8; 16] = h(rand);
    let autn: [u8; 16] = h(autn);
    let out = m.f2345(&rand);
    let sqn_xor_ak: [u8; 6] = autn[0..6].try_into().unwrap();
    kdf::kausf(&out.ck, &out.ik, SN, &sqn_xor_ak)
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

/// AKMA (TS 33.535 §6.1, §6.2.1): after 5G-AKA the AUSF registers K_AKMA
/// and the A-KID with the AAnF; an AF given the UE's A-KID gets the K_AF
/// the UE derives itself.
#[tokio::test]
async fn akma_keys() {
    use corus_crypto::akma;
    let core = Core::start().await;
    core.provision_with(true).await;
    let ctx = core.authenticate(SUCI).await.unwrap().body.unwrap();
    let data = &ctx["5gAuthData"];
    let (rand, autn) = (data["rand"].as_str().unwrap(), data["autn"].as_str().unwrap());
    let (res_star, _) = ue(rand, autn);
    let href = ctx["_links"]["5g-aka"]["href"].as_str().unwrap();
    let confirmed = core.confirm(href, &res_star).await.unwrap();
    assert_eq!(confirmed["authResult"], "AUTHENTICATION_SUCCESS");

    // The UE's side.
    let kausf = ue_kausf(rand, autn);
    let digits = SUPI.strip_prefix("imsi-").unwrap();
    let a_kid = akma::a_kid("0", &akma::a_tid(&kausf, digits), "001", "01", None);
    let af_id = akma::af_id("xcap.ims.example.org", &akma::UA_HTTP_DIGEST);
    let kaf = akma::kaf(&akma::kakma(&kausf, digits), &af_id);

    // The AF's side.
    let request = json!({ "afId": String::from_utf8(af_id).unwrap(), "aKId": a_kid });
    let url = format!("{}/retrieve-applicationkey", core.aanf);
    let got = core
        .client
        .post::<_, Value>(&url, &request)
        .await
        .unwrap()
        .body
        .unwrap();
    assert_eq!(got["kaf"], hex::encode(kaf), "the AF and the UE share K_AF");
    assert_eq!(got["supi"], SUPI);
    assert!(got["expiry"].is_string());

    // Anonymously: no SUPI.
    let anonymous = json!({ "afId": request["afId"], "aKId": a_kid, "anonInd": true });
    let got = core
        .client
        .post::<_, Value>(&url, &anonymous)
        .await
        .unwrap()
        .body
        .unwrap();
    assert!(got.get("supi").is_none());

    // An unknown A-KID.
    let unknown = json!({ "afId": request["afId"], "aKId": "0.AAAA@akma.mnc001.mcc001.3gppnetwork.org" });
    let err = problem(core.client.post::<_, Value>(&url, &unknown).await.unwrap_err());
    assert_eq!(err.status, StatusCode::FORBIDDEN);
    assert_eq!(err.problem.cause.as_deref(), Some("K_AKMA_NOT_PRESENT"));

    // The context removed, the A-KID is unknown.
    let remove = format!("{}/remove-context", core.aanf);
    let removed = core
        .client
        .post::<_, Value>(&remove, &json!({ "supi": SUPI }))
        .await
        .unwrap();
    assert_eq!(removed.status, StatusCode::NO_CONTENT);
    let err = problem(core.client.post::<_, Value>(&url, &request).await.unwrap_err());
    assert_eq!(err.status, StatusCode::FORBIDDEN);
    let err = problem(
        core.client
            .post::<_, Value>(&remove, &json!({ "supi": SUPI }))
            .await
            .unwrap_err(),
    );
    assert_eq!(err.problem.cause.as_deref(), Some("AKMA_CONTEXT_NOT_FOUND"));
}

/// A subscriber without AKMA gets no AKMA context.
#[tokio::test]
async fn no_akma_without_the_subscription() {
    use corus_crypto::akma;
    let core = Core::start().await;
    core.provision().await;
    let ctx = core.authenticate(SUCI).await.unwrap().body.unwrap();
    let data = &ctx["5gAuthData"];
    let (rand, autn) = (data["rand"].as_str().unwrap(), data["autn"].as_str().unwrap());
    let (res_star, _) = ue(rand, autn);
    core.confirm(ctx["_links"]["5g-aka"]["href"].as_str().unwrap(), &res_star)
        .await
        .unwrap();
    let kausf = ue_kausf(rand, autn);
    let a_kid = akma::a_kid("0", &akma::a_tid(&kausf, "001010000000001"), "001", "01", None);
    let af_id = String::from_utf8(akma::af_id("xcap.ims.example.org", &akma::UA_HTTP_DIGEST)).unwrap();
    let url = format!("{}/retrieve-applicationkey", core.aanf);
    let err = problem(
        core.client
            .post::<_, Value>(&url, &json!({ "afId": af_id, "aKId": a_kid }))
            .await
            .unwrap_err(),
    );
    assert_eq!(err.status, StatusCode::FORBIDDEN);
}

/// A serving network name of a PLMN the AUSF does not serve is refused
/// before the UDM is asked (TS 33.501 §6.1.2).
#[tokio::test]
async fn unauthorized_serving_network_is_refused() {
    let core = Core::start().await;
    core.provision().await;
    let info = json!({ "supiOrSuci": SUCI, "servingNetworkName": "5G:mnc002.mcc001.3gppnetwork.org" });
    let err = problem(
        core.client
            .post::<_, Value>(&format!("{}/ue-authentications", core.ausf), &info)
            .await
            .unwrap_err(),
    );
    assert_eq!(err.status, StatusCode::FORBIDDEN);
    assert_eq!(err.cause(), Some("SERVING_NETWORK_NOT_AUTHORIZED"));

    // Nor may a SEAF of another PLMN use the home network's name.
    let body = json!({ "supiOrSuci": SUCI, "servingNetworkName": SN }).to_string();
    let (status, _, answer) = core
        .client
        .send_bytes(
            http::Method::POST,
            &format!("{}/ue-authentications", core.ausf),
            Some(("application/json", body.into_bytes())),
            &[(
                http::HeaderName::from_static("3gpp-sbi-originating-network-id"),
                "002-01".into(),
            )],
        )
        .await
        .unwrap();
    assert_eq!(status, StatusCode::FORBIDDEN);
    let answer: Value = serde_json::from_slice(&answer).unwrap();
    assert_eq!(answer["cause"], "SERVING_NETWORK_NOT_AUTHORIZED");

    // The home network's own name still works.
    assert_eq!(core.authenticate(SUCI).await.unwrap().status, StatusCode::CREATED);
}

/// Nausf_UEAuthentication_Deregister (TS 29.509): the AUSF drops the K_AUSF
/// of the UE's authentication; with nothing to drop, 404.
#[tokio::test]
async fn deregister_drops_the_security_context() {
    let core = Core::start().await;
    core.provision().await;
    let deregister = || async {
        core.client
            .post::<_, Value>(
                &format!("{}/ue-authentications/deregister", core.ausf),
                &json!({ "supi": SUPI }),
            )
            .await
    };
    let err = problem(deregister().await.unwrap_err());
    assert_eq!(err.status, StatusCode::NOT_FOUND);
    assert_eq!(err.cause(), Some("CONTEXT_NOT_FOUND"));

    let ctx = core.authenticate(SUCI).await.unwrap().body.unwrap();
    let data = &ctx["5gAuthData"];
    let (res_star, _) = ue(data["rand"].as_str().unwrap(), data["autn"].as_str().unwrap());
    let href = ctx["_links"]["5g-aka"]["href"].as_str().unwrap();
    assert_eq!(
        core.confirm(href, &res_star).await.unwrap()["authResult"],
        "AUTHENTICATION_SUCCESS"
    );

    assert_eq!(deregister().await.unwrap().status, StatusCode::NO_CONTENT);
    assert_eq!(problem(deregister().await.unwrap_err()).status, StatusCode::NOT_FOUND);
    // Its authentication went with it.
    let err = problem(core.client.delete::<Value>(href).await.unwrap_err());
    assert_eq!(err.status, StatusCode::NOT_FOUND);
}

/// No answer from the UDM is 504 UPSTREAM_SERVER_ERROR for the SEAF.
#[tokio::test]
async fn udm_failure_is_an_upstream_error() {
    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let root = format!("{}://{}", corus_sbi::tls::scheme(), closed.local_addr().unwrap());
    drop(closed);
    let core = Core::start_with(|c| c.udm.api_root = Some(root)).await;
    let err = problem(core.authenticate(SUCI).await.unwrap_err());
    assert_eq!(err.status, StatusCode::GATEWAY_TIMEOUT);
    assert_eq!(err.cause(), Some("UPSTREAM_SERVER_ERROR"));
}

/// An answer after the authentication's lifetime is a failure, recorded at
/// the UDM (TS 33.501 §6.1.3.2 step 11), even with the right RES*.
#[tokio::test]
async fn a_late_confirmation_fails() {
    let core = Core::start_with(|c| c.auth_context_lifetime = Some(1)).await;
    core.provision().await;
    let ctx = core.authenticate(SUCI).await.unwrap().body.unwrap();
    let data = &ctx["5gAuthData"];
    let (res_star, _) = ue(data["rand"].as_str().unwrap(), data["autn"].as_str().unwrap());
    let href = ctx["_links"]["5g-aka"]["href"].as_str().unwrap();
    tokio::time::sleep(Duration::from_millis(1100)).await;

    let confirmed = core.confirm(href, &res_star).await.unwrap();
    assert_eq!(confirmed["authResult"], "AUTHENTICATION_FAILURE");
    assert!(confirmed.get("kseaf").is_none());
    assert_eq!(core.auth_status().await.unwrap()["success"], false);

    let err = problem(core.confirm(href, &res_star).await.unwrap_err());
    assert_eq!(err.status, StatusCode::NOT_FOUND);
    assert_eq!(err.cause(), Some("CONTEXT_NOT_FOUND"));
}

/// The AUSF selects the UDM by the SUCI's routing indicator (TS 23.501
/// §6.3.8): no UDM serves routing indicator 0012.
#[tokio::test]
async fn udm_selected_by_routing_indicator() {
    let core = Core::start().await;
    core.provision().await;
    let err = problem(
        core.authenticate("suci-0-001-01-0012-0-0-0000000001")
            .await
            .unwrap_err(),
    );
    assert_eq!(err.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(core.authenticate(SUCI).await.unwrap().status, StatusCode::CREATED);
    assert_eq!(core.authenticate(SUPI).await.unwrap().status, StatusCode::CREATED);
    let err = problem(core.authenticate("imsi-001010000000100").await.unwrap_err());
    assert_eq!(err.status, StatusCode::INTERNAL_SERVER_ERROR, "no UDM serves that SUPI");
}

/// Two AUSFs that keep their state in the UDSF (AUSF A7): the UE's answer
/// may reach the other, which confirms it once; K_AUSF is kept for both.
#[tokio::test]
async fn ausfs_share_state_through_the_udsf() {
    let core = Core::start_pair().await;
    core.provision().await;
    let other = core.other_ausf.clone().unwrap();

    let ctx = core.authenticate(SUCI).await.unwrap().body.unwrap();
    let data = &ctx["5gAuthData"];
    let (res_star, kseaf) = ue(data["rand"].as_str().unwrap(), data["autn"].as_str().unwrap());
    let href = ctx["_links"]["5g-aka"]["href"].as_str().unwrap().to_string();
    let elsewhere = href.replace(&core.ausf, &other);
    assert_ne!(href, elsewhere);

    let confirmed = core.confirm(&elsewhere, &res_star).await.unwrap();
    assert_eq!(confirmed["authResult"], "AUTHENTICATION_SUCCESS");
    assert_eq!(confirmed["kseaf"], kseaf.as_str());
    // Answered once, whichever AUSF is asked.
    let err = problem(core.confirm(&href, &res_star).await.unwrap_err());
    assert_eq!(err.status, StatusCode::NOT_FOUND);

    // The K_AUSF the other kept is the first's to drop.
    let deregister = |ausf: String| {
        let client = core.client.clone();
        async move {
            client
                .post::<_, Value>(
                    &format!("{ausf}/ue-authentications/deregister"),
                    &json!({ "supi": SUPI }),
                )
                .await
        }
    };
    assert_eq!(
        deregister(core.ausf.clone()).await.unwrap().status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        problem(deregister(other).await.unwrap_err()).status,
        StatusCode::NOT_FOUND
    );
}

impl Core {
    /// Authenticate the subscriber: the UE's K_AUSF.
    async fn authenticated(&self) -> [u8; 32] {
        self.authenticated_at(&self.ausf).await
    }

    /// Authenticate the subscriber through the AUSF at `ausf`.
    async fn authenticated_at(&self, ausf: &str) -> [u8; 32] {
        let ctx = self.authenticate_at(ausf, SUCI).await.unwrap().body.unwrap();
        let data = &ctx["5gAuthData"];
        let (rand, autn) = (data["rand"].as_str().unwrap(), data["autn"].as_str().unwrap());
        let (res_star, _) = ue(rand, autn);
        let href = ctx["_links"]["5g-aka"]["href"].as_str().unwrap();
        assert_eq!(
            self.confirm(href, &res_star).await.unwrap()["authResult"],
            "AUTHENTICATION_SUCCESS"
        );
        ue_kausf(rand, autn)
    }

    async fn protect(&self, service: &str, operation: &str, body: Value) -> Result<Value, ClientError> {
        self.protect_at(&self.ausf, service, operation, body).await
    }

    async fn protect_at(&self, ausf: &str, service: &str, operation: &str, body: Value) -> Result<Value, ClientError> {
        let root = ausf.trim_end_matches("/nausf-auth/v1");
        let url = format!("{root}/{service}/v1/{SUPI}/{operation}");
        Ok(self.client.post::<_, Value>(&url, &body).await?.body.unwrap())
    }
}

/// Nausf_SoRProtection and Nausf_UPUProtection (TS 33.501 §6.14, §6.15):
/// MACs the UE verifies with its own K_AUSF, with counters from 1 that a
/// new authentication resets.
#[tokio::test]
async fn sor_and_upu_protection() {
    let core = Core::start().await;
    core.provision().await;
    let sor = json!({ "ackInd": true, "steeringContainer": [
        { "plmnId": { "mcc": "001", "mnc": "01" }, "accessTechList": ["NR"] },
    ]});
    let err = problem(
        core.protect("nausf-sorprotection", "ue-sor", sor.clone())
            .await
            .unwrap_err(),
    );
    assert_eq!(err.status, StatusCode::NOT_FOUND, "no K_AUSF before authentication");

    let kausf = core.authenticated().await;
    let list = [0x00, 0xf1, 0x10, 0x08, 0x00];
    for counter in [1u16, 2] {
        let protected = core
            .protect("nausf-sorprotection", "ue-sor", sor.clone())
            .await
            .unwrap();
        assert_eq!(protected["counterSor"], format!("{counter:04x}"));
        assert_eq!(
            protected["sorMacIausf"],
            hex::encode(kdf::sor_mac_iausf(&kausf, 0x0e, counter, Some(&list)))
        );
        assert_eq!(protected["sorXmacIue"], hex::encode(kdf::sor_mac_iue(&kausf, counter)));
    }

    let upu = json!({ "upuAckInd": false, "upuDataList": [{ "routingId": "12" }] });
    let protected = core
        .protect("nausf-upuprotection", "ue-upu", upu.clone())
        .await
        .unwrap();
    assert_eq!(protected["counterUpu"], "0001");
    let data = [0x04, 0x00, 0x02, 0x21, 0xff];
    assert_eq!(
        protected["upuMacIausf"],
        hex::encode(kdf::upu_mac_iausf(&kausf, &data, 1))
    );
    assert!(protected.get("upuXmacIue").is_none());

    // A new K_AUSF, new counters.
    let kausf = core.authenticated().await;
    let protected = core.protect("nausf-sorprotection", "ue-sor", sor).await.unwrap();
    assert_eq!(protected["counterSor"], "0001");
    assert_eq!(
        protected["sorMacIausf"],
        hex::encode(kdf::sor_mac_iausf(&kausf, 0x0e, 1, Some(&list)))
    );
}

/// After the UE authenticates through an AUSF of another group, the UDM has
/// the old one drop its stale K_AUSF (Nausf_UEAuthentication_Deregister,
/// TS 33.501 §6.1.4.1; UDM D3). AUSFs of one group share one K_AUSF, so
/// there it stays.
#[tokio::test]
async fn udm_clears_the_old_ausfs_kausf() {
    let sor = json!({ "ackInd": true, "steeringContainer": [
        { "plmnId": { "mcc": "001", "mnc": "01" }, "accessTechList": ["NR"] },
    ]});

    let core = Core::start_pair().await;
    core.provision().await;
    let other = core.other_ausf.clone().unwrap();
    core.authenticated().await;
    let kausf = core.authenticated_at(&other).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let protected = core
        .protect("nausf-sorprotection", "ue-sor", sor.clone())
        .await
        .unwrap();
    assert_eq!(
        protected["sorXmacIue"],
        hex::encode(kdf::sor_mac_iue(&kausf, 1)),
        "same group: kept"
    );

    let core = Core::start_pair_in_group("b").await;
    core.provision().await;
    let other = core.other_ausf.clone().unwrap();
    core.authenticated().await;
    core.authenticated_at(&other).await;
    let mut cleared = false;
    for _ in 0..100 {
        match core.protect("nausf-sorprotection", "ue-sor", sor.clone()).await {
            Err(ClientError::Problem(p)) if p.status == StatusCode::NOT_FOUND => {
                cleared = true;
                break;
            }
            _ => tokio::time::sleep(Duration::from_millis(20)).await,
        }
    }
    assert!(cleared, "the first AUSF's K_AUSF is dropped");
    assert!(
        core.protect_at(&other, "nausf-sorprotection", "ue-sor", sor)
            .await
            .is_ok()
    );
}

/// EAP-AKA' (AUSF A11): a response with another identifier, or none the
/// AUSF can read, is discarded and the challenge sent again; the UE's
/// Authentication-Reject and Client-Error, and a KDF the AUSF does not
/// offer, end the authentication with EAP-Failure.
#[tokio::test]
async fn eap_responses_the_ausf_does_not_take() {
    let core = Core::start().await;
    core.provision_eap().await;

    let (href, challenge) = core.eap_start().await;
    let id = challenge.identifier;
    for stray in [
        eap::authentication_reject(id.wrapping_add(1)).encode(),
        vec![0x02, 0x00],
    ] {
        let answer = core.eap(&href, &stray).await;
        assert_eq!(answer["authResult"], "AUTHENTICATION_ONGOING");
        assert_eq!(packet(&answer["eapPayload"]), challenge, "the challenge again");
    }
    let answer = core.eap(&href, &eap::authentication_reject(id).encode()).await;
    assert_eq!(answer["authResult"], "AUTHENTICATION_FAILURE");
    assert_eq!(packet(&answer["eapPayload"]).code, eap::code::FAILURE);

    let (href, challenge) = core.eap_start().await;
    let answer = core
        .eap(&href, &eap::client_error(challenge.identifier, 0).encode())
        .await;
    assert_eq!(answer["authResult"], "AUTHENTICATION_FAILURE");

    let (href, challenge) = core.eap_start().await;
    let kdf_2 = eap::Packet {
        code: eap::code::RESPONSE,
        identifier: challenge.identifier,
        aka: Some((
            eap::subtype::CHALLENGE,
            vec![eap::Attribute {
                kind: eap::attribute::AT_KDF,
                value: vec![0x00, 0x02],
            }],
        )),
    };
    let answer = core.eap(&href, &kdf_2.encode()).await;
    assert_eq!(answer["authResult"], "AUTHENTICATION_FAILURE");
}
