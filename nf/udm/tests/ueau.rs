//! UE authentication against a running UDM and UDR over HTTP/2. The test
//! plays the USIM to check the vectors the UDM generates.

use corus_crypto::aka::{sqn_bytes, sqn_from_bytes};
use corus_crypto::kdf;
use corus_crypto::milenage::Milenage;
use corus_sbi::client::{ClientError, SbiClient};
use corus_udm::Config;
use corus_udr::SubscriberStore;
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
    ueau: String,
    udr_root: String,
    client: SbiClient,
    store: SubscriberStore,
    _stops: Vec<oneshot::Sender<()>>,
}

impl Core {
    async fn start() -> Self {
        let store = SubscriberStore::memory();

        let udr_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let udr_root = format!("http://{}", udr_listener.local_addr().unwrap());
        let (udr_stop, udr_stopped) = oneshot::channel();
        tokio::spawn(corus_udr::serve(udr_listener, store.clone(), async {
            let _ = udr_stopped.await;
        }));

        let mut core = Core {
            ueau: String::new(),
            udr_root,
            client: SbiClient::new().unwrap(),
            store,
            _stops: vec![udr_stop],
        };
        core.ueau = core.start_udm().await;
        core
    }

    /// Start a UDM on the shared UDR; returns its UEAU base URL.
    async fn start_udm(&mut self) -> String {
        self.start_udm_with(Config::default()).await
    }

    /// Start a UDM with `config` (its UDR set to the shared one).
    async fn start_udm_with(&mut self, mut config: Config) -> String {
        config.udr.api_root = Some(self.udr_root.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ueau = format!("http://{}/nudm-ueau/v1", listener.local_addr().unwrap());
        let (stop, stopped) = oneshot::channel();
        tokio::spawn(corus_udm::serve(listener, config, async {
            let _ = stopped.await;
        }));
        self._stops.push(stop);
        ueau
    }

    async fn provision(&self, sqn: Option<&str>) {
        self.provision_with(sqn, json!({})).await;
    }

    /// Provision with `changes` to the subscription's fields.
    async fn provision_with(&self, sqn: Option<&str>, changes: Value) {
        let mut sub = json!({
            "authenticationMethod": "5G_AKA",
            "encPermanentKey": K,
            "encOpcKey": OPC,
            "authenticationManagementField": "8000",
            "algorithmId": "milenage",
        });
        for (k, v) in changes.as_object().unwrap() {
            sub[k] = v.clone();
        }
        if let Some(sqn) = sqn {
            sub["sequenceNumber"] = json!({ "sqnScheme": "NON_TIME_BASED", "sqn": sqn });
        }
        self.store
            .put(&Key::new(SUPI, "authentication-subscription"), sub)
            .await
            .unwrap();
    }

    async fn stored_sqn_opt(&self) -> Option<String> {
        let sub = self
            .store
            .get(&Key::new(SUPI, "authentication-subscription"))
            .await
            .unwrap()?;
        sub["sequenceNumber"]["sqn"].as_str().map(str::to_string)
    }

    async fn stored_sqn(&self) -> u64 {
        let sub = self
            .store
            .get(&Key::new(SUPI, "authentication-subscription"))
            .await
            .unwrap()
            .unwrap();
        u64::from_str_radix(sub["sequenceNumber"]["sqn"].as_str().unwrap(), 16).unwrap()
    }

    async fn generate(&self, supi_or_suci: &str, resync: Option<Value>) -> Result<Value, ClientError> {
        self.generate_at(&self.ueau, supi_or_suci, resync).await
    }

    async fn generate_at(&self, ueau: &str, supi_or_suci: &str, resync: Option<Value>) -> Result<Value, ClientError> {
        let mut request = json!({
            "servingNetworkName": SN,
            "ausfInstanceId": "4947a69a-f61b-4bc1-b9da-47c9c5d14b64",
        });
        if let Some(resync) = resync {
            request["resynchronizationInfo"] = resync;
        }
        let url = format!("{ueau}/{supi_or_suci}/security-information/generate-auth-data");
        Ok(self.client.post::<_, Value>(&url, &request).await?.body.unwrap())
    }
}

fn h<const N: usize>(s: &str) -> [u8; N] {
    hex::decode(s).unwrap().try_into().unwrap()
}

fn usim() -> Milenage {
    Milenage::new(&h(K), &h(OPC))
}

/// What the USIM and ME do with a 5G HE AV's RAND and AUTN: check MAC-A and
/// return SQN, RES* and K_AUSF (TS 33.102 §6.3.3, TS 33.501 §6.1.3.2).
fn ue_side(av: &Value) -> (u64, String, String) {
    let m = usim();
    let rand: [u8; 16] = h(av["rand"].as_str().unwrap());
    let autn: [u8; 16] = h(av["autn"].as_str().unwrap());
    let out = m.f2345(&rand);
    let sqn_xor_ak: [u8; 6] = autn[0..6].try_into().unwrap();
    let sqn: [u8; 6] = std::array::from_fn(|i| sqn_xor_ak[i] ^ out.ak[i]);
    let (xmac, _) = m.f1(&rand, &sqn, &autn[6..8].try_into().unwrap());
    assert_eq!(xmac, autn[8..16], "MAC-A verifies");
    assert_eq!(autn[6..8], [0x80, 0x00], "AMF separation bit 1");
    let res_star = kdf::res_star(&out.ck, &out.ik, SN, &rand, &out.res);
    let kausf = kdf::kausf(&out.ck, &out.ik, SN, &sqn_xor_ak);
    (sqn_from_bytes(&sqn), hex::encode(res_star), hex::encode(kausf))
}

fn problem(err: ClientError) -> corus_sbi::SbiError {
    match err {
        ClientError::Problem(p) => p,
        other => panic!("expected a problem, got {other}"),
    }
}

#[tokio::test]
async fn generates_vectors_the_ue_accepts() {
    let core = Core::start().await;
    core.provision(Some("000000000020")).await;

    let result = core.generate(SUCI, None).await.unwrap();
    assert_eq!(result["authType"], "5G_AKA");
    assert_eq!(result["supi"], SUPI);
    let av = &result["authenticationVector"];
    assert_eq!(av["avType"], "5G_HE_AKA");

    let (sqn, res_star, kausf) = ue_side(av);
    assert_eq!(sqn, 0x40, "SEQ incremented, IND 0");
    assert_eq!(res_star, av["xresStar"].as_str().unwrap());
    assert_eq!(kausf, av["kausf"].as_str().unwrap());
    assert_eq!(core.stored_sqn().await, 0x40, "the UDR holds the SQN used");

    // Each request uses a fresh RAND and the next SQN.
    let again = core.generate(SUPI, None).await.unwrap();
    assert_ne!(again["authenticationVector"]["rand"], av["rand"]);
    assert_eq!(ue_side(&again["authenticationVector"]).0, 0x60);
}

#[tokio::test]
async fn first_use_without_a_stored_sqn() {
    let core = Core::start().await;
    core.provision(None).await;
    let result = core.generate(SUPI, None).await.unwrap();
    assert_eq!(ue_side(&result["authenticationVector"]).0, 0x20);
    assert_eq!(core.stored_sqn().await, 0x20);
}

#[tokio::test]
async fn concurrent_requests_get_distinct_sqns() {
    let core = Core::start().await;
    core.provision(Some("000000000000")).await;
    let requests = (0..10).map(|_| core.generate(SUPI, None));
    let results = futures::future::join_all(requests).await;
    let mut sqns: Vec<u64> = results
        .iter()
        .map(|r| ue_side(&r.as_ref().unwrap()["authenticationVector"]).0)
        .collect();
    sqns.sort();
    sqns.dedup();
    assert_eq!(sqns.len(), 10, "no SQN handed out twice");
    assert_eq!(core.stored_sqn().await, 10 * 32);
}

/// Two UDMs on one UDR: the UDR's conditional update keeps SQNs unique.
#[tokio::test]
async fn concurrent_requests_through_two_udms_get_distinct_sqns() {
    let mut core = Core::start().await;
    let second = core.start_udm().await;
    core.provision(Some("000000000000")).await;
    let urls = [core.ueau.clone(), second];
    let requests = (0..10).map(|i| core.generate_at(&urls[i % 2], SUPI, None));
    let results = futures::future::join_all(requests).await;
    let mut sqns: Vec<u64> = results
        .iter()
        .map(|r| ue_side(&r.as_ref().unwrap()["authenticationVector"]).0)
        .collect();
    sqns.sort();
    sqns.dedup();
    assert_eq!(sqns.len(), 10, "no SQN handed out twice");
    assert_eq!(core.stored_sqn().await, 10 * 32);
}

#[tokio::test]
async fn resynchronisation() {
    let core = Core::start().await;
    core.provision(Some("000000000020")).await;
    let first = core.generate(SUPI, None).await.unwrap();
    let rand: [u8; 16] = h(first["authenticationVector"]["rand"].as_str().unwrap());

    // The USIM is ahead (SQN_MS = 0x1000) and rejects the vector with AUTS.
    let m = usim();
    let sqn_ms = sqn_bytes(0x1000);
    let ak_star = m.f5_star(&rand);
    let (_, mac_s) = m.f1(&rand, &sqn_ms, &[0, 0]);
    let mut auts = [0u8; 14];
    for i in 0..6 {
        auts[i] = sqn_ms[i] ^ ak_star[i];
    }
    auts[6..].copy_from_slice(&mac_s);
    let resync = json!({ "rand": hex::encode(rand), "auts": hex::encode(auts) });

    let result = core.generate(SUPI, Some(resync)).await.unwrap();
    assert_eq!(ue_side(&result["authenticationVector"]).0, 0x1020);
    assert_eq!(core.stored_sqn().await, 0x1020);

    // A forged AUTS is rejected.
    auts[13] ^= 1;
    let forged = json!({ "rand": hex::encode(rand), "auts": hex::encode(auts) });
    let err = problem(core.generate(SUPI, Some(forged)).await.unwrap_err());
    assert_eq!(err.status, StatusCode::FORBIDDEN);
    assert_eq!(err.cause(), Some("AUTHENTICATION_REJECTED"));
    assert_eq!(core.stored_sqn().await, 0x1020, "SQN untouched");
}

#[tokio::test]
async fn errors() {
    let core = Core::start().await;
    let err = problem(core.generate(SUPI, None).await.unwrap_err());
    assert_eq!(err.status, StatusCode::NOT_FOUND);
    assert_eq!(err.cause(), Some("USER_NOT_FOUND"));

    let err = problem(
        core.generate("suci-0-001-01-0000-5-1-abcdef0123", None)
            .await
            .unwrap_err(),
    );
    assert_eq!(err.status, StatusCode::NOT_IMPLEMENTED);
    assert_eq!(err.cause(), Some("UNSUPPORTED_PROTECTION_SCHEME"));

    core.provision_with(None, json!({ "authenticationMethod": "EAP_TLS" }))
        .await;
    let err = problem(core.generate(SUPI, None).await.unwrap_err());
    assert_eq!(err.status, StatusCode::NOT_IMPLEMENTED);
    assert_eq!(err.cause(), Some("UNSUPPORTED_AUTHENTICATION_METHOD"));

    core.provision_with(None, json!({ "algorithmId": "comp128" })).await;
    let err = problem(core.generate(SUPI, None).await.unwrap_err());
    assert_eq!(err.cause(), Some("UNSUPPORTED_AUTHENTICATION_METHOD"));
}

/// A SUCI concealed with ECIES Profile A and B (TS 33.501 Annex C) is
/// de-concealed with the home network key of the configuration, read from
/// its file.
#[tokio::test]
async fn ecies_sucis() {
    use corus_crypto::suci::{PROFILE_A, PROFILE_B, PrivateKey, conceal, msin_to_bcd};
    use corus_udm::config::SuciKey;

    let mut core = Core::start().await;
    core.provision(None).await;
    let dir = std::env::temp_dir().join(format!("corus-udm-ueau-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let keys = [
        (
            PROFILE_A,
            "c53c22208b61860b06c62e5406a7b330c2b577aa5558981510d128247d38bd1d",
        ),
        (
            PROFILE_B,
            "f1ab1074477ebcc7f554ea1c5fc368b1616730155e0041ac447d6301975fecda",
        ),
    ];
    let mut config = Config::default();
    for (scheme, key) in keys {
        let file = dir.join(format!("hn-{scheme}.key"));
        std::fs::write(&file, key).unwrap();
        config.suci.push(SuciKey {
            id: 3,
            scheme,
            private_key_file: file,
        });
    }
    let ueau = core.start_udm_with(config).await;

    // A fresh ephemeral key, as a UE makes for each SUCI.
    let eph = [0x42u8; 32];
    for (scheme, key) in keys {
        let hn = PrivateKey::from_bytes(scheme, &h::<32>(key)).unwrap();
        let output = conceal(scheme, &hn.public_key(), &eph, &msin_to_bcd("0000000001")).unwrap();
        let suci = format!("suci-0-001-01-0000-{scheme}-3-{}", hex::encode(output));
        let result = core.generate_at(&ueau, &suci, None).await.unwrap();
        assert_eq!(result["supi"], SUPI);
        ue_side(&result["authenticationVector"]);

        let wrong_key = suci.replace(&format!("-{scheme}-3-"), &format!("-{scheme}-4-"));
        let err = problem(core.generate_at(&ueau, &wrong_key, None).await.unwrap_err());
        assert_eq!(err.status, StatusCode::FORBIDDEN);
        assert_eq!(err.cause(), Some("INVALID_HN_PUBLIC_KEY_IDENTIFIER"));
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Keys that a provisioning system protected in the store are decrypted
/// with the key of the configuration, read from its file; only for the
/// subscriber they are of. Those in the clear still work.
#[tokio::test]
async fn protected_keys() {
    use corus_crypto::protection::ProtectionKey;
    use corus_udm::config::KeyProtection;
    use corus_udr::provision::{self, Credentials};

    let mut core = Core::start().await;
    let file = std::env::temp_dir().join(format!("corus-udm-protection-{}.key", std::process::id()));
    std::fs::write(&file, format!("{}\n", "0b".repeat(32))).unwrap();
    let ueau = core
        .start_udm_with(Config {
            key_protection: vec![KeyProtection {
                id: "k1".into(),
                key_file: file.clone(),
            }],
            ..Default::default()
        })
        .await;
    core.provision(None).await;
    core.generate_at(&ueau, SUPI, None).await.unwrap();

    let mut credentials = Credentials {
        supi: SUPI.into(),
        k: K.into(),
        opc: OPC.into(),
        amf: "8000".into(),
        sqn: "000000000000".into(),
        eap_aka_prime: false,
        akma: false,
    };
    let key = ProtectionKey::from_file("k1", &file).unwrap();
    std::fs::remove_file(&file).unwrap();
    provision::add_with(&core.store, &credentials, Some(&key))
        .await
        .unwrap();
    let at = Key::new(SUPI, "authentication-subscription");
    let stored = core.store.get(&at).await.unwrap().unwrap();
    assert_eq!(stored["protectionParameterId"], "k1");
    assert!(!stored.to_string().contains(K) && !stored.to_string().contains(OPC));
    // Twice: claiming an SQN leaves the keys as they are.
    for _ in 0..2 {
        let result = core.generate_at(&ueau, SUPI, None).await.unwrap();
        ue_side(&result["authenticationVector"]);
    }

    // A UDM without the key, and another subscriber's keys.
    let e = problem(core.generate(SUPI, None).await.unwrap_err());
    assert_eq!(e.status, StatusCode::INTERNAL_SERVER_ERROR);
    credentials.supi = "imsi-001010000000002".into();
    provision::add_with(&core.store, &credentials, Some(&key))
        .await
        .unwrap();
    let other = Key::new("imsi-001010000000002", "authentication-subscription");
    core.store.put(&other, stored).await.unwrap();
    let e = problem(core.generate_at(&ueau, "imsi-001010000000002", None).await.unwrap_err());
    assert_eq!(e.status, StatusCode::INTERNAL_SERVER_ERROR);
}

/// Subscribers with TUAK (TS 35.231), one of them with a K of 256 bits and
/// its keys protected, and one with parameters of the configuration: 5G-AKA,
/// EAP-AKA' and IMS AKA vectors, and resynchronisation.
#[tokio::test]
async fn tuak() {
    use corus_crypto::aka::AkaFunctions;
    use corus_crypto::protection::ProtectionKey;
    use corus_crypto::tuak::{Parameters, Tuak};
    use corus_udm::config::{KeyProtection, TuakParameters};
    use corus_udr::provision::{self, Credentials, OperatorCode};

    let mut core = Core::start().await;
    let file = std::env::temp_dir().join(format!("corus-udm-tuak-{}.key", std::process::id()));
    std::fs::write(&file, "0c".repeat(32)).unwrap();
    let ueau = core
        .start_udm_with(Config {
            key_protection: vec![KeyProtection {
                id: "k1".into(),
                key_file: file.clone(),
            }],
            tuak: vec![TuakParameters {
                id: "tuak-long-res".into(),
                res_bits: 128,
                keccak_iterations: 2,
            }],
            ..Default::default()
        })
        .await;
    let key = ProtectionKey::from_file("k1", &file).unwrap();

    let long = Parameters {
        res_bits: 128,
        iterations: 2,
    };
    for (k, id, parameters, protection) in [
        (vec![0x2b; 16], None, Parameters::default(), None),
        (vec![0x2b; 32], None, Parameters::default(), Some(&key)),
        (vec![0x2b; 32], Some("tuak-long-res".to_string()), long, None),
    ] {
        let topc = [0x5c; 32];
        let usim = Tuak::new(&k, &topc, parameters).unwrap();
        let mut credentials = Credentials {
            supi: SUPI.into(),
            k: hex::encode(&k),
            opc: OperatorCode::new(None, Some(hex::encode(topc)), id).unwrap(),
            amf: "8000".into(),
            sqn: "000000000000".into(),
            eap_aka_prime: false,
            akma: false,
        };
        provision::add_with(&core.store, &credentials, protection)
            .await
            .unwrap();

        // The USIM's part: the SQN and the outputs, once AUTN verifies.
        let accept = |av: &Value| {
            let (rand, autn) = (
                h::<16>(av["rand"].as_str().unwrap()),
                h::<16>(av["autn"].as_str().unwrap()),
            );
            let out = usim.f2345(&rand);
            let sqn: [u8; 6] = std::array::from_fn(|i| autn[i] ^ out.ak[i]);
            assert_eq!(usim.f1(&rand, &sqn, &[autn[6], autn[7]]), autn[8..], "MAC-A verifies");
            (rand, sqn, out)
        };
        let av = core.generate_at(&ueau, SUPI, None).await.unwrap()["authenticationVector"].clone();
        let (rand, _, out) = accept(&av);
        assert_eq!(out.res.len() * 8, usize::from(parameters.res_bits));
        let res_star = kdf::res_star(&out.ck, &out.ik, SN, &rand, &out.res);
        assert_eq!(av["xresStar"], hex::encode(res_star));

        // Resynchronisation: AUTS = (SQN_MS xor AK*) || MAC-S.
        let (sqn_ms, ak_star) = (sqn_bytes(0x1000), usim.f5_star(&rand));
        let mut auts: Vec<u8> = (0..6).map(|i| sqn_ms[i] ^ ak_star[i]).collect();
        auts.extend(usim.f1_star(&rand, &sqn_ms, &[0, 0]));
        let resync = json!({ "rand": hex::encode(rand), "auts": hex::encode(auts) });
        let result = core.generate_at(&ueau, SUPI, Some(resync)).await.unwrap();
        let (_, sqn, _) = accept(&result["authenticationVector"]);
        assert_eq!(sqn_from_bytes(&sqn), 0x1020);

        let url = format!("{ueau}/{SUPI}/hss-security-information/IMS_AKA/generate-av");
        let request = json!({ "hssAuthType": "IMS_AKA", "numOfRequestedVectors": 1 });
        let ims = core
            .client
            .post::<_, Value>(&url, &request)
            .await
            .unwrap()
            .body
            .unwrap();
        let av = &ims["hssAuthenticationVectors"][0];
        let (_, _, out) = accept(av);
        assert_eq!(av["xres"], hex::encode(&out.res));

        credentials.eap_aka_prime = true;
        provision::add_with(&core.store, &credentials, protection)
            .await
            .unwrap();
        let av = core.generate_at(&ueau, SUPI, None).await.unwrap()["authenticationVector"].clone();
        let (_, _, out) = accept(&av);
        assert_eq!(av["xres"], hex::encode(&out.res));
    }

    std::fs::remove_file(&file).unwrap();

    // A UDM without the parameters, and a subscription without TOPc.
    let err = problem(core.generate(SUPI, None).await.unwrap_err());
    assert_eq!(err.cause(), Some("UNSUPPORTED_AUTHENTICATION_METHOD"));
    core.provision_with(None, json!({ "algorithmId": "TUAK" })).await;
    let err = problem(core.generate(SUPI, None).await.unwrap_err());
    assert_eq!(err.status, StatusCode::INTERNAL_SERVER_ERROR);
}

/// A provisioned AMF without the separation bit still gives 5G vectors
/// with it (TS 33.501 §6.1.3.2 step 1), and IMS vectors without it.
#[tokio::test]
async fn amf_separation_bit() {
    let core = Core::start().await;
    core.provision_with(None, json!({ "authenticationManagementField": "0000" }))
        .await;
    let result = core.generate(SUPI, None).await.unwrap();
    assert_eq!(ue_side(&result["authenticationVector"]).0, 0x20);

    core.provision_with(
        None,
        json!({ "authenticationManagementField": "0000", "authenticationMethod": "EAP_AKA_PRIME" }),
    )
    .await;
    let result = core.generate(SUPI, None).await.unwrap();
    let autn = h::<16>(result["authenticationVector"]["autn"].as_str().unwrap());
    assert_eq!(autn[6..8], [0x80, 0x00]);

    let request = json!({ "hssAuthType": "IMS_AKA", "numOfRequestedVectors": 1 });
    let result = core.generate_hss_av("IMS_AKA", request).await.unwrap();
    isim_side(&result["hssAuthenticationVectors"][0]);
}

#[tokio::test]
async fn auth_events_are_recorded_and_removed() {
    let core = Core::start().await;
    let event = json!({
        "nfInstanceId": "4947a69a-f61b-4bc1-b9da-47c9c5d14b64",
        "success": true,
        "timeStamp": "2026-11-27T10:00:00Z",
        "authType": "5G_AKA",
        "servingNetworkName": SN,
    });
    let created = core
        .client
        .post::<_, Value>(&format!("{}/{SUPI}/auth-events", core.ueau), &event)
        .await
        .unwrap();
    assert_eq!(created.status, StatusCode::CREATED);
    let location = created.headers["location"].to_str().unwrap().to_string();
    assert!(location.contains(&format!("/nudm-ueau/v1/{SUPI}/auth-events/")));
    let status_key = Key::new(SUPI, "authentication-status");
    assert_eq!(core.store.get(&status_key).await.unwrap().unwrap()["success"], true);

    let mut removal = event.clone();
    removal["authRemovalInd"] = json!(true);
    let id = location.rsplit('/').next().unwrap();
    let removed = core
        .client
        .put::<_, Value>(&format!("{}/{SUPI}/auth-events/{id}", core.ueau), &removal)
        .await
        .unwrap();
    assert_eq!(removed.status, StatusCode::NO_CONTENT);
    assert!(core.store.get(&status_key).await.unwrap().is_none());
}

/// The `authEventId` names one result (UDM D3): withdrawing an older one,
/// or one never given, is 404 DATA_NOT_FOUND and leaves the newer result.
#[tokio::test]
async fn auth_event_ids_name_one_result() {
    let core = Core::start().await;
    let event = |time: &str| {
        json!({
            "nfInstanceId": "4947a69a-f61b-4bc1-b9da-47c9c5d14b64",
            "success": true,
            "timeStamp": time,
            "authType": "5G_AKA",
            "servingNetworkName": SN,
        })
    };
    let post = |event: Value| {
        let (client, url) = (core.client.clone(), format!("{}/{SUPI}/auth-events", core.ueau));
        async move {
            let created = client.post::<_, Value>(&url, &event).await.unwrap();
            created.headers["location"]
                .to_str()
                .unwrap()
                .rsplit('/')
                .next()
                .unwrap()
                .to_string()
        }
    };
    let older = post(event("2026-11-27T10:00:00Z")).await;
    let newer = post(event("2026-11-27T10:05:00Z")).await;
    assert_ne!(older, newer);
    // Another UDM instance names it the same.
    let mut core = core;
    let other = core.start_udm().await;

    let mut removal = event("2026-11-27T10:06:00Z");
    removal["authRemovalInd"] = json!(true);
    let put = |id: String| {
        let (client, url, removal) = (
            core.client.clone(),
            format!("{other}/{SUPI}/auth-events/{id}"),
            removal.clone(),
        );
        async move { client.put::<_, Value>(&url, &removal).await }
    };
    for id in [older, "0123".to_string()] {
        let err = problem(put(id).await.unwrap_err());
        assert_eq!(err.status, StatusCode::NOT_FOUND);
        assert_eq!(err.cause(), Some("DATA_NOT_FOUND"));
    }
    let status_key = Key::new(SUPI, "authentication-status");
    assert_eq!(
        core.store.get(&status_key).await.unwrap().unwrap()["timeStamp"],
        "2026-11-27T10:05:00Z"
    );
    assert_eq!(put(newer).await.unwrap().status, StatusCode::NO_CONTENT);
    assert!(core.store.get(&status_key).await.unwrap().is_none());
}

impl Core {
    async fn generate_hss_av(&self, auth_type: &str, request: Value) -> Result<Value, ClientError> {
        let url = format!("{}/{SUPI}/hss-security-information/{auth_type}/generate-av", self.ueau);
        Ok(self.client.post::<_, Value>(&url, &request).await?.body.unwrap())
    }
}

/// What the ISIM does with an IMS AKA vector's RAND and AUTN (TS 33.203
/// §6.1, TS 33.102 §6.3.3): check MAC-A and the AMF, and return the SQN.
fn isim_side(av: &Value) -> u64 {
    let m = usim();
    let rand: [u8; 16] = h(av["rand"].as_str().unwrap());
    let autn: [u8; 16] = h(av["autn"].as_str().unwrap());
    let out = m.f2345(&rand);
    let sqn: [u8; 6] = std::array::from_fn(|i| autn[i] ^ out.ak[i]);
    let (xmac, _) = m.f1(&rand, &sqn, &autn[6..8].try_into().unwrap());
    assert_eq!(xmac, autn[8..16], "MAC-A verifies");
    assert_eq!(autn[6..8], [0x00, 0x00], "AMF separation bit 0 outside E-UTRAN and NR");
    assert_eq!(av["xres"], hex::encode(out.res));
    assert_eq!(av["ck"], hex::encode(out.ck));
    assert_eq!(av["ik"], hex::encode(out.ik));
    sqn_from_bytes(&sqn)
}

#[tokio::test]
async fn ims_aka_vectors_for_the_hss() {
    let core = Core::start().await;
    core.provision(Some("000000000020")).await;

    let request = json!({ "hssAuthType": "IMS_AKA", "numOfRequestedVectors": 3 });
    let result = core.generate_hss_av("IMS_AKA", request.clone()).await.unwrap();
    let vectors = result["hssAuthenticationVectors"].as_array().unwrap();
    assert_eq!(vectors.len(), 3);
    let sqns: Vec<u64> = vectors.iter().map(isim_side).collect();
    assert!(vectors.iter().all(|v| v["avType"] == "IMS_AKA"));
    assert_eq!(sqns, [0x40, 0x60, 0x80], "consecutive SEQs");
    assert_eq!(core.stored_sqn().await, 0x80, "the UDR holds the last SQN used");

    // 5G and IMS share the SQN.
    let five_g = core.generate(SUPI, None).await.unwrap();
    assert_eq!(ue_side(&five_g["authenticationVector"]).0, 0xa0);

    // Resynchronisation from the ISIM's AUTS.
    let rand: [u8; 16] = h(vectors[0]["rand"].as_str().unwrap());
    let m = usim();
    let sqn_ms = sqn_bytes(0x2000);
    let ak_star = m.f5_star(&rand);
    let (_, mac_s) = m.f1(&rand, &sqn_ms, &[0, 0]);
    let mut auts = [0u8; 14];
    for i in 0..6 {
        auts[i] = sqn_ms[i] ^ ak_star[i];
    }
    auts[6..].copy_from_slice(&mac_s);
    let resync = json!({
        "hssAuthType": "IMS_AKA",
        "numOfRequestedVectors": 1,
        "resynchronizationInfo": { "rand": hex::encode(rand), "auts": hex::encode(auts) },
    });
    let result = core.generate_hss_av("IMS_AKA", resync).await.unwrap();
    assert_eq!(isim_side(&result["hssAuthenticationVectors"][0]), 0x2020);
    assert_eq!(core.stored_sqn().await, 0x2020);
}

#[tokio::test]
async fn ims_aka_errors() {
    let core = Core::start().await;
    let request = json!({ "hssAuthType": "IMS_AKA", "numOfRequestedVectors": 1 });
    let err = problem(core.generate_hss_av("IMS_AKA", request.clone()).await.unwrap_err());
    assert_eq!(err.status, StatusCode::NOT_FOUND);
    assert_eq!(err.cause(), Some("USER_NOT_FOUND"));

    core.provision(None).await;
    let err = problem(core.generate_hss_av("GBA_AKA", request).await.unwrap_err());
    assert_eq!(err.status, StatusCode::BAD_REQUEST, "path and body disagree");

    let gba = json!({ "hssAuthType": "GBA_AKA", "numOfRequestedVectors": 1 });
    let err = problem(core.generate_hss_av("GBA_AKA", gba).await.unwrap_err());
    assert_eq!(err.status, StatusCode::NOT_IMPLEMENTED);

    let many = json!({ "hssAuthType": "IMS_AKA", "numOfRequestedVectors": 6 });
    let err = problem(core.generate_hss_av("IMS_AKA", many).await.unwrap_err());
    assert_eq!(err.status, StatusCode::BAD_REQUEST);
    assert_eq!(core.stored_sqn_opt().await, None, "no SQN claimed");
}
