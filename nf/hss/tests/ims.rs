//! The HSS between a UDR (over Ud) and a UDM (GetHssAv), as an I-CSCF and
//! S-CSCF use it to register a UE (TS 23.228 §5.2.2.3).

use corus_crypto::milenage::Milenage;
use corus_hss::config::{UdConfig, UdmConfig};
use corus_sbi::client::{ClientError, SbiClient};
use corus_subscriber_store::{SubscriberStore, provision};
use corus_udr::config::FrontEnd;
use http::StatusCode;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};

const SUPI: &str = "imsi-001010000000001";
const IMPI: &str = "001010000000001@ims.mnc001.mcc001.3gppnetwork.org";
const SIP_IMPU: &str = "sip:001010000000001@ims.mnc001.mcc001.3gppnetwork.org";
const TEL_IMPU: &str = "tel:+15550000001";
const K: &str = "465b5ce8b199b49faa5f0a2ee238a6bc";
const OPC: &str = "cd63cb71954a9f4e48a5994e37a02baf";
const S1: &str = "sip:scscf1.ims.mnc001.mcc001.3gppnetwork.org";
const S2: &str = "sip:scscf2.ims.mnc001.mcc001.3gppnetwork.org";

struct Core {
    hss: String,
    /// The UDM's apiRoot.
    udm: String,
    client: SbiClient,
    _stops: Vec<oneshot::Sender<()>>,
}

async fn listener() -> (TcpListener, String) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let root = format!("http://{}", l.local_addr().unwrap());
    (l, root)
}

impl Core {
    async fn start() -> Core {
        let store = SubscriberStore::memory();
        provision::add(
            &store,
            &provision::Credentials {
                supi: SUPI.into(),
                k: K.into(),
                opc: OPC.into(),
                amf: "8000".into(),
                sqn: "000000000000".into(),
                eap_aka_prime: false,
                akma: false,
            },
        )
        .await
        .unwrap();
        let profile = provision::Profile {
            msisdn: Some("15550000001".into()),
            ..Default::default()
        };
        provision::set_profile(&store, SUPI, &profile).await.unwrap();
        let ims = provision::Ims {
            mnc: "01".into(),
            ifc_sets: vec![7],
            ..Default::default()
        };
        provision::set_ims(&store, SUPI, &ims).await.unwrap();

        let mut stops = Vec::new();
        let mut stop = || {
            let (tx, rx) = oneshot::channel::<()>();
            stops.push(tx);
            async move {
                let _ = rx.await;
            }
        };

        let (udr, udr_root) = listener().await;
        tokio::spawn(corus_udr::serve(udr, store.clone(), stop()));
        let ud = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ud_addr = ud.local_addr().unwrap();
        let front_ends = vec![FrontEnd {
            name: "cn=hss-1".into(),
            password: "secret".into(),
            id: None,
            notify_uri: None,
        }];
        tokio::spawn(corus_udr::ud::serve(ud, store, front_ends));

        let (udm, udm_root) = listener().await;
        let mut udm_config = corus_udm::Config::default();
        udm_config.udr.api_root = Some(udr_root);
        tokio::spawn(corus_udm::serve(udm, udm_config, stop()));
        let udm = udm_root.clone();

        let (hss, hss_root) = listener().await;
        let mut config = corus_hss::Config {
            udm: UdmConfig {
                api_root: Some(udm_root),
            },
            ud: UdConfig {
                addr: ud_addr,
                name: "cn=hss-1".into(),
                password: "secret".into(),
            },
            ..Default::default()
        };
        config.scscf_selection.scscf_names = vec![S1.into(), S2.into()];
        tokio::spawn(corus_hss::serve(hss, config, stop()));

        Core {
            hss: hss_root,
            udm,
            client: SbiClient::new().unwrap(),
            _stops: stops,
        }
    }

    async fn post(&self, path: &str, body: Value) -> Result<Value, ClientError> {
        let url = format!("{}{path}", self.hss);
        Ok(self
            .client
            .post::<_, Value>(&url, &body)
            .await?
            .body
            .unwrap_or_default())
    }

    async fn get(&self, path: &str) -> Result<Value, ClientError> {
        let url = format!("{}{path}", self.hss);
        Ok(self.client.get::<Value>(&url).await?.body.unwrap_or_default())
    }

    async fn authorize(&self, impu: &str, kind: &str, impi: Option<&str>) -> Result<Value, ClientError> {
        let mut request = json!({ "authorizationType": kind });
        if let Some(impi) = impi {
            request["impi"] = json!(impi);
        }
        self.post(&format!("/nhss-ims-uecm/v1/{impu}/authorize"), request).await
    }

    async fn register(&self, ims_ue_id: &str, body: Value) -> Result<(StatusCode, Option<Value>), ClientError> {
        let url = format!("{}/nhss-ims-uecm/v1/{ims_ue_id}/scscf-registration", self.hss);
        let r = self.client.put::<_, Value>(&url, &body).await?;
        Ok((r.status, r.body))
    }

    async fn status(&self, ims_ue_id: &str) -> String {
        let s = self
            .get(&format!("/nhss-ims-sdm/v1/{ims_ue_id}/ims-data/registration-status"))
            .await
            .unwrap();
        s["imsUserStatus"].as_str().unwrap().to_string()
    }
}

fn problem(err: ClientError) -> corus_sbi::SbiError {
    match err {
        ClientError::Problem(p) => p,
        other => panic!("expected a problem, got {other}"),
    }
}

fn h<const N: usize>(s: &str) -> [u8; N] {
    hex::decode(s).unwrap().try_into().unwrap()
}

/// What the ISIM does with a vector: check AUTN's MAC and give RES.
fn isim(av: &Value) -> [u8; 8] {
    let m = Milenage::new(&h(K), &h(OPC));
    let rand: [u8; 16] = h(av["rand"].as_str().unwrap());
    let autn: [u8; 16] = h(av["autn"].as_str().unwrap());
    let out = m.f2345(&rand);
    let sqn: [u8; 6] = std::array::from_fn(|i| autn[i] ^ out.ak[i]);
    let (xmac, _) = m.f1(&rand, &sqn, &autn[6..8].try_into().unwrap());
    assert_eq!(xmac, autn[8..16], "MAC-A verifies");
    assert_eq!(av["ck"], hex::encode(out.ck));
    assert_eq!(av["ik"], hex::encode(out.ik));
    out.res
}

/// A callback server standing in for an S-CSCF's deregistration endpoint.
async fn callback() -> (String, mpsc::Receiver<Value>) {
    let (tx, rx) = mpsc::channel(4);
    let app = axum::Router::new().route(
        "/dereg",
        axum::routing::post(move |axum::Json(body): axum::Json<Value>| {
            let tx = tx.clone();
            async move {
                let _ = tx.send(body).await;
                StatusCode::NO_CONTENT
            }
        }),
    );
    let (l, root) = listener().await;
    tokio::spawn(async move { axum::serve(l, app).await });
    (format!("{root}/dereg"), rx)
}

#[tokio::test]
async fn registration() {
    let core = Core::start().await;

    // I-CSCF: no S-CSCF yet, so the HSS says what to choose from.
    let auth = core.authorize(SIP_IMPU, "REGISTRATION", Some(IMPI)).await.unwrap();
    assert_eq!(auth["authorizationResult"], "FIRST_REGISTRATION");
    assert_eq!(auth["scscfSelectionAssistanceInfo"]["scscfNames"], json!([S1, S2]));
    let err = problem(
        core.authorize(SIP_IMPU, "REGISTRATION", Some("other@ims"))
            .await
            .unwrap_err(),
    );
    assert_eq!(
        (err.status, err.cause()),
        (StatusCode::FORBIDDEN, Some("IDENTITIES_DO_NOT_MATCH"))
    );
    let err = problem(core.authorize(SIP_IMPU, "DEREGISTRATION", None).await.unwrap_err());
    assert_eq!(err.status, StatusCode::NOT_FOUND);

    // S-CSCF: vectors to challenge with, from the UDM.
    let vectors = core
        .post(
            &format!("/nhss-ims-ueau/v1/{IMPI}/security-information/generate-sip-auth-data"),
            json!({ "cscfServerName": S1, "sipAuthenticationScheme": "DIGEST-AKAV1-MD5", "sipNumberAuthItems": 2 }),
        )
        .await
        .unwrap();
    assert_eq!(vectors["impi"], IMPI);
    let avs = vectors["3gAkaAvs"].as_array().unwrap();
    assert_eq!(avs.len(), 2);
    for av in avs {
        assert_eq!(av["xres"], hex::encode(isim(av)), "RES matches XRES");
    }

    // S-CSCF: the UE answered; register it.
    let (old_scscf, mut notified) = callback().await;
    let (status, body) = core
        .register(
            &format!("impu-{SIP_IMPU}"),
            json!({ "imsRegistrationType": "INITIAL_REGISTRATION", "cscfServerName": S1, "impi": IMPI, "deregCallbackUri": old_scscf }),
        )
        .await
        .unwrap();
    assert_eq!(status, StatusCode::CREATED);
    let body = body.unwrap();
    assert_eq!(body["irsImpus"], json!([SIP_IMPU, TEL_IMPU]), "the whole IRS");
    assert_eq!(core.status(SIP_IMPU).await, "REGISTERED");
    assert_eq!(core.status(&format!("impi-{IMPI}")).await, "REGISTERED");
    let name = core
        .get(&format!(
            "/nhss-ims-sdm/v1/{SIP_IMPU}/ims-data/location-data/server-name"
        ))
        .await
        .unwrap();
    assert_eq!(name["scscfName"], S1);

    // The IRS registered together: the tel IMPU's I-CSCF query finds S1.
    let auth = core.authorize(TEL_IMPU, "REGISTRATION", None).await.unwrap();
    assert_eq!(auth["authorizationResult"], "SUBSEQUENT_REGISTRATION");
    assert_eq!(auth["cscfServerName"], S1);
    let irs = core
        .get(&format!(
            "/nhss-ims-sdm/v1/{TEL_IMPU}/identities/ims-associated-identities"
        ))
        .await
        .unwrap();
    assert_eq!(irs["irsState"], "REGISTERED");
    assert_eq!(irs["publicIdentities"]["publicIdentities"].as_array().unwrap().len(), 2);

    // Re-registration by S1; another S-CSCF may not take over unasked.
    let (status, _) = core
        .register(
            SIP_IMPU,
            json!({ "imsRegistrationType": "RE_REGISTRATION", "cscfServerName": S1, "deregCallbackUri": old_scscf }),
        )
        .await
        .unwrap();
    assert_eq!(status, StatusCode::OK);
    let err = core
        .register(
            SIP_IMPU,
            json!({ "imsRegistrationType": "INITIAL_REGISTRATION", "cscfServerName": S2 }),
        )
        .await
        .unwrap_err();
    let err = problem(err);
    assert_eq!(
        (err.status, err.cause()),
        (StatusCode::FORBIDDEN, Some("IDENTITY_ALREADY_REGISTERED"))
    );

    // With S-CSCF reselection it may, and S1 is told.
    let (status, _) = core
        .register(
            SIP_IMPU,
            json!({ "imsRegistrationType": "INITIAL_REGISTRATION", "cscfServerName": S2, "scscfReselectionIndicator": true }),
        )
        .await
        .unwrap();
    assert_eq!(status, StatusCode::OK);
    let note = tokio::time::timeout(std::time::Duration::from_secs(5), notified.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(note["deregReason"]["reasonCode"], "NEW_SERVER_ASSIGNED");
    assert_eq!(note["impi"], IMPI);

    // An authentication failure leaves a registered UE registered.
    let (status, _) = core
        .register(
            SIP_IMPU,
            json!({ "imsRegistrationType": "AUTHENTICATION_FAILURE", "cscfServerName": S2 }),
        )
        .await
        .unwrap();
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(core.status(SIP_IMPU).await, "REGISTERED");

    // Registration is by IMPU, deregistration by either.
    let err = problem(
        core.register(
            &format!("impi-{IMPI}"),
            json!({ "imsRegistrationType": "RE_REGISTRATION", "cscfServerName": S2 }),
        )
        .await
        .unwrap_err(),
    );
    assert_eq!(err.cause(), Some("ERROR_IN_REGISTRATION_TYPE"));
    let (status, _) = core
        .register(
            &format!("impi-{IMPI}"),
            json!({ "imsRegistrationType": "USER_DEREGISTRATION", "cscfServerName": S2 }),
        )
        .await
        .unwrap();
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(core.status(SIP_IMPU).await, "NOT_REGISTERED");
    let err = problem(
        core.get(&format!(
            "/nhss-ims-sdm/v1/{SIP_IMPU}/ims-data/location-data/server-name"
        ))
        .await
        .unwrap_err(),
    );
    assert_eq!(err.cause(), Some("DATA_NOT_FOUND"));

    // A terminating request for an unregistered UE: an S-CSCF serves its
    // unregistered services.
    let (status, _) = core
        .register(
            TEL_IMPU,
            json!({ "imsRegistrationType": "UNREGISTERED_USER", "cscfServerName": S1 }),
        )
        .await
        .unwrap();
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(core.status(SIP_IMPU).await, "REGISTERED_UNREG_SERVICES");
}

#[tokio::test]
async fn subscriber_data() {
    let core = Core::start().await;
    let sdm = |path: &str| format!("/nhss-ims-sdm/v1/{SIP_IMPU}/{path}");

    let profile = core.get(&sdm("ims-data/profile-data")).await.unwrap();
    assert_eq!(
        profile["imsServiceProfiles"][0]["ifcs"]["cscfFilterSetIdList"],
        json!([7])
    );
    let profile = core
        .get(&sdm("ims-data/profile-data?dataset-names=CHARGING_DATA"))
        .await
        .unwrap();
    assert!(
        profile["imsServiceProfiles"][0].get("ifcs").is_none(),
        "IFC_DATA not asked for"
    );
    let ifcs = core.get(&sdm("ims-data/profile-data/ifcs")).await.unwrap();
    assert_eq!(ifcs["cscfFilterSetIdList"], json!([7]));

    let private = core.get(&sdm("identities/private-identities")).await.unwrap();
    assert_eq!(private["privateIdentities"].as_array().unwrap().len(), 2);
    let imsi = core
        .get(&sdm(&format!("identities/private-identities?impi={IMPI}")))
        .await
        .unwrap();
    assert_eq!(
        imsi["privateIdentities"],
        json!([{ "privateIdentity": "001010000000001", "privateIdentityType": "IMSI" }])
    );
    let msisdns = core.get(&sdm("identities/msisdns")).await.unwrap();
    assert_eq!(msisdns, json!({ "basicMsisdn": "15550000001" }));
    let assistance = core
        .get(&sdm("ims-data/location-data/scscf-selection-assistance-info"))
        .await
        .unwrap();
    assert_eq!(assistance["scscfNames"], json!([S1, S2]));
    let err = problem(
        core.get(&sdm("ims-data/location-data/scscf-capabilities"))
            .await
            .unwrap_err(),
    );
    assert_eq!(err.cause(), Some("DATA_NOT_FOUND"));

    // Unknown identities, and schemes the HSS does not have.
    let err = problem(
        core.get("/nhss-ims-sdm/v1/sip:nobody@ims.example.org/ims-data/registration-status")
            .await
            .unwrap_err(),
    );
    assert_eq!(
        (err.status, err.cause()),
        (StatusCode::NOT_FOUND, Some("USER_NOT_FOUND"))
    );
    let request = json!({ "cscfServerName": S1, "sipAuthenticationScheme": "DIGEST-AKAV1-MD5" });
    let err = problem(
        core.post(
            "/nhss-ims-ueau/v1/nobody@ims/security-information/generate-sip-auth-data",
            request,
        )
        .await
        .unwrap_err(),
    );
    assert_eq!(err.cause(), Some("USER_NOT_FOUND"));
    let request = json!({ "cscfServerName": S1, "sipAuthenticationScheme": "DIGEST-HTTP" });
    let err = problem(
        core.post(
            &format!("/nhss-ims-ueau/v1/{IMPI}/security-information/generate-sip-auth-data"),
            request,
        )
        .await
        .unwrap_err(),
    );
    assert_eq!(
        (err.status, err.cause()),
        (
            StatusCode::NOT_IMPLEMENTED,
            Some("UNSUPPORTED_SIP_AUTHENTICATION_SCHEME")
        )
    );
}

/// UDM/HSS based P-CSCF restoration (TS 23.380 §5.8.4.2): the S-CSCF's
/// unregistration with `pcscfRestorationIndicator` has the UDM notify the
/// SMF of the UE's IMS session, and the UE is then registered for
/// unregistered services only. With no NF to take it, the HSS refuses
/// and nothing changes.
#[tokio::test]
async fn p_cscf_restoration() {
    let core = Core::start().await;
    let register = |kind: &str, restoring: bool| {
        let mut body = json!({ "imsRegistrationType": kind, "cscfServerName": S1, "impi": IMPI });
        if restoring {
            body["pcscfRestorationIndicator"] = json!(true);
        }
        body
    };
    let impu = format!("impu-{SIP_IMPU}");
    core.register(&impu, register("INITIAL_REGISTRATION", false))
        .await
        .unwrap();
    assert_eq!(core.status(SIP_IMPU).await, "REGISTERED");

    // No SMF has said it takes P-CSCF restoration.
    let err = problem(
        core.register(&impu, register("UNREGISTERED_USER", true))
            .await
            .unwrap_err(),
    );
    assert_eq!(
        (err.status, err.cause()),
        (StatusCode::NOT_FOUND, Some("CONTEXT_NOT_FOUND"))
    );
    assert_eq!(core.status(SIP_IMPU).await, "REGISTERED", "unchanged");

    // Only on an unregistration or administrative deregistration.
    let err = problem(
        core.register(&impu, register("RE_REGISTRATION", true))
            .await
            .unwrap_err(),
    );
    assert_eq!(err.status, StatusCode::BAD_REQUEST);

    // The SMF of the UE's IMS session registers at the UDM with a callback.
    let (smf, mut notified) = callback().await;
    core.client
        .put::<_, Value>(
            &format!("{}/nudm-uecm/v1/{SUPI}/registrations/smf-registrations/1", core.udm),
            &json!({
                "smfInstanceId": "5f8e7c1a-0000-4000-8000-000000000002",
                "pduSessionId": 1,
                "singleNssai": { "sst": 1 },
                "dnn": "ims",
                "plmnId": { "mcc": "001", "mnc": "01" },
                "pcscfRestorationCallbackUri": smf,
            }),
        )
        .await
        .unwrap();
    let (status, body) = core.register(&impu, register("UNREGISTERED_USER", true)).await.unwrap();
    assert_eq!(status, StatusCode::OK);
    assert!(body.unwrap().get("pcscfRestorationIndicator").is_none(), "not kept");
    assert_eq!(notified.recv().await.unwrap(), json!({ "supi": SUPI }));
    assert_eq!(core.status(SIP_IMPU).await, "REGISTERED_UNREG_SERVICES");

    // Or deregistered, by IMPI.
    let (status, _) = core
        .register(&format!("impi-{IMPI}"), register("ADMINISTRATIVE_DEREGISTRATION", true))
        .await
        .unwrap();
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(notified.recv().await.unwrap(), json!({ "supi": SUPI }));
    assert_eq!(core.status(SIP_IMPU).await, "NOT_REGISTERED");
}

/// A notification receiver: the bodies posted to it come out.
async fn notifications() -> (String, mpsc::Receiver<Value>) {
    let (tx, rx) = mpsc::channel(16);
    let app = axum::Router::new().route(
        "/notify",
        axum::routing::post(move |axum::Json(body): axum::Json<Value>| {
            let tx = tx.clone();
            async move {
                let _ = tx.send(body).await;
                StatusCode::NO_CONTENT
            }
        }),
    );
    let (l, root) = listener().await;
    tokio::spawn(async move { axum::serve(l, app).await });
    (format!("{root}/notify"), rx)
}

async fn notified(rx: &mut mpsc::Receiver<Value>) -> Value {
    let n = tokio::time::timeout(std::time::Duration::from_secs(5), rx.recv())
        .await
        .expect("a notification")
        .unwrap();
    n["notifyItems"][0]["changes"][0].clone()
}

/// Repository data as an IMS AS keeps it (TS 29.562 `Nhss_imsSDM`), with
/// sequence numbers, and subscriptions to it and to the registration
/// status.
#[tokio::test]
async fn repository_data_and_subscriptions() {
    let core = Core::start().await;
    let url = |path: &str| format!("{}/nhss-ims-sdm/v1/{path}", core.hss);
    let data = |seq: u64, text: &str| {
        use base64::Engine;
        json!({ "sequenceNumber": seq, "serviceData": base64::engine::general_purpose::STANDARD.encode(text) })
    };
    let put = |path: String, body: Value| {
        let client = core.client.clone();
        async move { client.put::<_, Value>(&path, &body).await }
    };

    let (callback, mut rx) = notifications().await;
    let created = core
        .client
        .post::<_, Value>(
            &url(&format!("{SIP_IMPU}/subscriptions")),
            &json!({
                "nfInstanceId": "5f8e7c1a-0000-4000-8000-0000000000a5",
                "callbackReference": callback,
                "monitoredResourceUris": [
                    url(&format!("{SIP_IMPU}/repository-data/mmtel")),
                    url(&format!("{SIP_IMPU}/ims-data/registration-status")),
                ],
            }),
        )
        .await
        .unwrap();
    assert_eq!(created.status, StatusCode::CREATED);
    assert!(created.body.unwrap()["expires"].is_string(), "the HSS grants an expiry");
    let subscription = created.headers["location"].to_str().unwrap().to_owned();

    // Created at 0, then each update the next number.
    let mmtel = url(&format!("{SIP_IMPU}/repository-data/mmtel"));
    let r = put(mmtel.clone(), data(0, "<simservs/>")).await.unwrap();
    assert_eq!(r.status, StatusCode::CREATED);
    assert_eq!(notified(&mut rx).await["op"], "ADD");
    let err = problem(put(mmtel.clone(), data(0, "again")).await.unwrap_err());
    assert_eq!((err.status, err.cause()), (StatusCode::CONFLICT, Some("OUT_OF_SYNC")));
    let r = put(mmtel.clone(), data(1, "<simservs>v1</simservs>")).await.unwrap();
    assert_eq!(r.status, StatusCode::OK);
    let change = notified(&mut rx).await;
    assert_eq!(
        (change["op"].as_str(), change["newValue"]["sequenceNumber"].as_u64()),
        (Some("REPLACE"), Some(1))
    );

    // The IRS shares it: the tel IMPU reads the same.
    let read = core
        .get(&format!("/nhss-ims-sdm/v1/{TEL_IMPU}/repository-data/mmtel"))
        .await
        .unwrap();
    assert_eq!(read, data(1, "<simservs>v1</simservs>"));
    let list = core
        .get(&format!(
            "/nhss-ims-sdm/v1/{SIP_IMPU}/repository-data?service-indications=mmtel,none"
        ))
        .await
        .unwrap();
    assert_eq!(list["repositoryDataMap"].as_object().unwrap().len(), 1);

    let big = "x".repeat(corus_hss::repodata::MAX_SERVICE_DATA + 1);
    let err = problem(put(mmtel.clone(), data(2, &big)).await.unwrap_err());
    assert_eq!(err.cause(), Some("TOO_MUCH_DATA"));

    // A registration changes the status.
    let (status, _) = core
        .register(
            &format!("impu-{SIP_IMPU}"),
            json!({ "imsRegistrationType": "INITIAL_REGISTRATION", "cscfServerName": S1, "impi": IMPI }),
        )
        .await
        .unwrap();
    assert_eq!(status, StatusCode::CREATED);
    let change = notified(&mut rx).await;
    assert_eq!(
        (change["origValue"].as_str(), change["newValue"].as_str()),
        (Some("NOT_REGISTERED"), Some("REGISTERED"))
    );

    // Deleted: gone, and notified.
    core.client.delete::<Value>(&mmtel).await.unwrap();
    assert_eq!(notified(&mut rx).await["op"], "REMOVE");
    let err = problem(
        core.get(&format!("/nhss-ims-sdm/v1/{SIP_IMPU}/repository-data/mmtel"))
            .await
            .unwrap_err(),
    );
    assert_eq!(err.cause(), Some("DATA_NOT_FOUND"));

    // Unsubscribed: no more notifications.
    core.client.delete::<Value>(&subscription).await.unwrap();
    put(mmtel.clone(), data(0, "new")).await.unwrap();
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(300), rx.recv())
            .await
            .is_err(),
        "no notification after unsubscribing"
    );
}
