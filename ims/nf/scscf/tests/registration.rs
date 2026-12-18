//! UEs registering at the S-CSCF with IMS AKA, over an HSS, UDM and UDR
//! on loopback.

use std::net::SocketAddr;
use std::time::Duration;

use corus_ims_test::{Core, DOMAIN, Subscriber, Ue};
use corus_sbi::client::SbiClient;
use corus_scscf::Config;
use corus_scscf::config::{HssConfig, RegistrationConfig};
use corus_sip::auth::Auth;
use corus_sip::ims::{P_ASSOCIATED_URI, SERVICE_ROUTE};
use corus_sip::{Endpoint, Method, Transport};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

struct Net {
    core: Core,
    scscf: SocketAddr,
    sbi: String,
    _stop: oneshot::Sender<()>,
}

async fn start(subscribers: &[Subscriber], tune: impl FnOnce(&mut Config)) -> Net {
    let (endpoint, inbound) = Endpoint::bind(corus_sip::Config::new("127.0.0.1:0".parse().unwrap()))
        .await
        .unwrap();
    let sip = endpoint.local_addr(Transport::Udp).unwrap();
    let name = format!("sip:{sip}");
    let core = Core::start(subscribers, &[&name]).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sbi = format!("http://{}", listener.local_addr().unwrap());
    let mut config = Config {
        name,
        hss: HssConfig {
            api_root: Some(core.hss.clone()),
        },
        domains: vec![DOMAIN.into()],
        ..Default::default()
    };
    tune(&mut config);
    let (stop, stopped) = oneshot::channel::<()>();
    tokio::spawn(corus_scscf::serve(endpoint, inbound, listener, config, async {
        let _ = stopped.await;
    }));
    Net {
        core,
        scscf: sip,
        sbi,
        _stop: stop,
    }
}

impl Net {
    async fn status(&self, impu: &str) -> String {
        let url = format!("{}/nhss-ims-sdm/v1/{impu}/ims-data/registration-status", self.core.hss);
        let body = SbiClient::new()
            .unwrap()
            .get::<Value>(&url)
            .await
            .unwrap()
            .body
            .unwrap();
        body["imsUserStatus"].as_str().unwrap().to_owned()
    }
}

/// Credentials marked integrity protected by a P-CSCF, with no answer.
fn protected(ue: &Ue) -> Auth {
    let mut a = Auth::digest();
    a.set_quoted("username", &ue.subscriber.impi());
    a.set_quoted("realm", DOMAIN);
    a.set_quoted("uri", &format!("sip:{DOMAIN}"));
    a.set_quoted("nonce", "");
    a.set_quoted("response", "");
    a.set_token("integrity-protected", "yes");
    a
}

#[tokio::test]
async fn register_reregister_deregister() {
    let s = Subscriber::numbered(1);
    let net = start(std::slice::from_ref(&s), |_| {}).await;
    let mut ue = Ue::new(s.clone(), net.scscf).await;

    let ok = ue.register(600_000).await;
    assert_eq!(ok.status, 200);
    let challenge = ue.last_challenge().unwrap();
    assert!(challenge.is_aka_v1());
    assert_eq!(challenge.realm(), Some(DOMAIN));
    assert!(challenge.ck().is_some() && challenge.ik().is_some());

    let associated = ok.name_addrs(P_ASSOCIATED_URI).unwrap();
    let ids: Vec<String> = associated.iter().map(|a| a.uri.to_string()).collect();
    assert_eq!(ids, [s.impu(), s.tel()], "the IRS, the default first");
    let route = ok.name_addrs(SERVICE_ROUTE).unwrap();
    let route = route[0].uri.as_sip().unwrap();
    assert!(route.params.has("lr") && route.params.has("orig"));
    let contacts = ok.name_addrs("Contact").unwrap();
    assert_eq!(contacts.len(), 1);
    let left: u32 = contacts[0].params.value("expires").unwrap().parse().unwrap();
    assert!(left > 599_990, "{left}");
    assert_eq!(net.status(&s.impu()).await, "REGISTERED");
    assert_eq!(net.status(&s.tel()).await, "REGISTERED");

    // An unprotected re-registration is challenged again.
    let again = ue.register(600_000).await;
    assert_eq!(again.status, 200);
    assert_eq!(
        again.name_addrs("Contact").unwrap().len(),
        1,
        "the binding was replaced"
    );

    let gone = ue.register(0).await;
    assert_eq!(gone.status, 200);
    assert!(!gone.headers.contains("Contact"));
    assert_eq!(net.status(&s.impu()).await, "NOT_REGISTERED");
}

#[tokio::test]
async fn wrong_answer_and_unknown_user() {
    let s = Subscriber::numbered(2);
    let net = start(std::slice::from_ref(&s), |_| {}).await;
    let mut ue = Ue::new(s.clone(), net.scscf).await;

    let first = ue.register_request(600_000, None);
    let challenge = ue.send(first).await;
    assert_eq!(challenge.status, 401);
    let challenge = Auth::parse(challenge.headers.get("WWW-Authenticate").unwrap()).unwrap();
    let wrong = Auth::answer(
        &challenge,
        &s.impi(),
        &format!("sip:{DOMAIN}"),
        &Method::Register,
        b"not-res!",
        "abc",
        1,
    )
    .unwrap();
    let request = ue.register_request(600_000, Some(wrong));
    assert_eq!(ue.send(request).await.status, 403);
    assert_eq!(net.status(&s.impu()).await, "NOT_REGISTERED");

    // A subscriber the HSS does not know.
    let mut stranger = Ue::new(Subscriber::numbered(99), net.scscf).await;
    assert_eq!(stranger.register(600_000).await.status, 403);
}

#[tokio::test]
async fn resynchronisation() {
    let s = Subscriber::numbered(3);
    let net = start(std::slice::from_ref(&s), |_| {}).await;
    let mut ue = Ue::new(s.clone(), net.scscf).await;
    // The ISIM has seen a far higher SQN than the network's.
    ue.isim.sqn = 1 << 30;
    let ok = ue.register(600_000).await;
    assert_eq!(ok.status, 200);
    assert!(ue.isim.sqn > 1 << 30, "the new vector's SQN is past the ISIM's");
}

#[tokio::test]
async fn protected_reregistration_from_the_trust_domain() {
    let s = Subscriber::numbered(4);
    let net = start(std::slice::from_ref(&s), |c| c.sip.trusted = vec!["127.0.0.1".into()]).await;
    let mut ue = Ue::new(s.clone(), net.scscf).await;

    // Not registered: integrity protection alone does not register.
    let r = ue.register_request(600_000, Some(protected(&ue)));
    assert_eq!(ue.send(r).await.status, 401);

    assert_eq!(ue.register(600_000).await.status, 200);
    let r = ue.register_request(600_000, Some(protected(&ue)));
    let ok = ue.send(r).await;
    assert_eq!(ok.status, 200, "no challenge for a protected refresh");

    // The HSS deregisters the user (another S-CSCF took over, say).
    let url = format!("{}{}", net.sbi, corus_scscf::DEREG_CALLBACK);
    let body = json!({ "deregReason": { "reasonCode": "NEW_SERVER_ASSIGNED" }, "impi": s.impi() });
    let status = SbiClient::new()
        .unwrap()
        .post::<_, Value>(&url, &body)
        .await
        .unwrap()
        .status;
    assert_eq!(status, 204);
    let r = ue.register_request(600_000, Some(protected(&ue)));
    assert_eq!(ue.send(r).await.status, 401, "registered no more");
}

#[tokio::test]
async fn expiry_and_too_brief() {
    let s = Subscriber::numbered(5);
    let net = start(std::slice::from_ref(&s), |c| {
        c.registration = RegistrationConfig {
            min_expires: 2,
            ..Default::default()
        };
    })
    .await;
    let mut ue = Ue::new(s.clone(), net.scscf).await;

    assert_eq!(ue.register(1).await.status, 423);
    let ok = ue.register(2).await;
    assert_eq!(ok.status, 200);
    assert_eq!(net.status(&s.impu()).await, "REGISTERED");
    tokio::time::sleep(Duration::from_millis(3500)).await;
    assert_eq!(net.status(&s.impu()).await, "NOT_REGISTERED", "expired");
}
