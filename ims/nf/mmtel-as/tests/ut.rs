//! Ut: a UE manages its simservs settings over XCAP at the AS,
//! authenticated with AKMA (HTTP digest with the A-KID and K_AF), and the
//! settings take effect for calls.

mod common;

use common::{cdiv, next, pcscf, simservs, start};
use corus_crypto::akma;
use corus_ims_test::Subscriber;
use corus_mmtel_as::ut::digest_response;
use corus_sbi::client::SbiClient;
use corus_sip::auth::Auth;
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

const FQDN: &str = "xcap.ims.test";

/// A UE's AKMA keys, as it derives them: here from a K_AKMA the test
/// registers at the AAnF, as the AUSF would.
struct Akma {
    a_kid: String,
    kaf: [u8; 32],
}

struct Ut {
    net: common::Net,
    root: String,
    aanf: String,
    http: reqwest::Client,
    _stop: oneshot::Sender<()>,
}

impl Ut {
    async fn start(subscribers: &[Subscriber]) -> Ut {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let aanf = format!("http://{}", listener.local_addr().unwrap());
        let (stop, stopped) = oneshot::channel::<()>();
        tokio::spawn(corus_aanf::serve(listener, corus_aanf::Config::default(), async {
            let _ = stopped.await;
        }));
        let root = aanf.clone();
        let net = start(subscribers, move |c| {
            c.ut.fqdn = FQDN.into();
            c.ut.aanf.api_root = Some(root);
        })
        .await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ut = format!("http://{}/xcap", listener.local_addr().unwrap());
        tokio::spawn(corus_mmtel_as::ut::serve(
            net.mmtel.clone(),
            listener,
            std::future::pending(),
        ));
        Ut {
            net,
            root: ut,
            aanf,
            http: reqwest::Client::builder().http2_prior_knowledge().build().unwrap(),
            _stop: stop,
        }
    }

    /// The subscriber's AKMA context at the AAnF, with K_AKMA `seed`.
    async fn akma(&self, s: &Subscriber, seed: u8) -> Akma {
        let kakma = [seed; 32];
        let a_kid = format!("0.{seed}@akma.mnc001.mcc001.3gppnetwork.org");
        let info = json!({ "supi": s.supi(), "aKId": a_kid, "kAkma": hex::encode(kakma) });
        SbiClient::new()
            .unwrap()
            .post::<_, Value>(&format!("{}/naanf-akma/v1/register-anchorkey", self.aanf), &info)
            .await
            .unwrap();
        Akma {
            a_kid,
            kaf: akma::kaf(&kakma, &akma::af_id(FQDN, &akma::UA_HTTP_DIGEST)),
        }
    }

    fn document(&self, xui: &str) -> String {
        format!("{}/simservs.ngn.etsi.org/users/{xui}/simservs.xml", self.root)
    }

    fn element(&self, xui: &str, selector: &str) -> String {
        format!("{}/~~/{selector}", self.document(xui))
    }

    /// A request, answering the AS's digest challenge with the keys.
    async fn send(
        &self,
        method: Method,
        url: &str,
        who: Option<&Akma>,
        body: Option<&str>,
        headers: &[(&str, &str)],
    ) -> reqwest::Response {
        let build = |authorization: Option<String>| {
            let mut r = self
                .http
                .request(method.clone(), url)
                .header("User-Agent", "test 3gpp-akma");
            for (name, value) in headers {
                r = r.header(*name, *value);
            }
            if let Some(a) = authorization {
                r = r.header("Authorization", a);
            }
            if let Some(b) = body {
                r = r.body(b.to_owned());
            }
            r
        };
        let first = build(None).send().await.unwrap();
        let Some(who) = who else {
            return first;
        };
        assert_eq!(first.status(), StatusCode::UNAUTHORIZED);
        let challenge = first
            .headers()
            .get_all("www-authenticate")
            .iter()
            .map(|v| Auth::parse(v.to_str().unwrap()).unwrap())
            .find(|c| c.algorithm() == Some("SHA-256"))
            .expect("a SHA-256 challenge");
        let realm = challenge.realm().unwrap().to_owned();
        assert_eq!(
            realm,
            format!("3GPP-bootstrapping-akma@{FQDN}"),
            "the realm names the AF"
        );
        let nonce = challenge.nonce().unwrap().to_owned();
        let uri = reqwest::Url::parse(url).unwrap();
        let target = match uri.query() {
            Some(q) => format!("{}?{q}", uri.path()),
            None => uri.path().to_owned(),
        };
        let password = base64_engine(&who.kaf);
        let response = digest_response(
            "SHA-256",
            &[&who.a_kid, &realm, &password],
            &[method.as_str(), &target],
            &[&nonce, "00000001", "c0ffee", "auth"],
        )
        .unwrap();
        let mut credentials = Auth::digest();
        for (name, value) in [
            ("username", who.a_kid.as_str()),
            ("realm", &realm),
            ("nonce", &nonce),
            ("uri", &target),
            ("response", &response),
            ("cnonce", "c0ffee"),
        ] {
            credentials.set_quoted(name, value);
        }
        credentials.set_token("algorithm", "SHA-256");
        credentials.set_token("qop", "auth");
        credentials.set_token("nc", "00000001");
        build(Some(credentials.to_string())).send().await.unwrap()
    }
}

fn base64_engine(bytes: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn etag(r: &reqwest::Response) -> String {
    r.headers()["etag"].to_str().unwrap().to_owned()
}

#[tokio::test]
async fn a_ue_manages_its_settings() {
    let (a, b) = (Subscriber::numbered(1), Subscriber::numbered(2));
    let ut = Ut::start(&[a.clone(), b.clone()]).await;
    let keys = ut.akma(&a, 7).await;
    let doc = ut.document(&a.impu());

    // No credentials: a challenge for each algorithm.
    let r = ut.send(Method::GET, &doc, None, None, &[]).await;
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(r.headers().get_all("www-authenticate").iter().count(), 2);

    // No document yet.
    let r = ut.send(Method::GET, &doc, Some(&keys), None, &[]).await;
    assert_eq!(r.status(), StatusCode::NOT_FOUND);

    // The whole document.
    let oir = r#"<originating-identity-presentation-restriction active="true"><default-behaviour>presentation-restricted</default-behaviour></originating-identity-presentation-restriction>"#;
    let r = ut.send(Method::PUT, &doc, Some(&keys), Some(&simservs(oir)), &[]).await;
    assert_eq!(r.status(), StatusCode::CREATED);
    assert_eq!(etag(&r), "\"0\"");
    let r = ut.send(Method::GET, &doc, Some(&keys), None, &[]).await;
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(r.headers()["content-type"], "application/vnd.etsi.simservs+xml");
    assert!(r.text().await.unwrap().contains("presentation-restricted"));

    // An element added, then read.
    let cw = r#"<communication-waiting active="true"/>"#;
    let url = ut.element(&a.impu(), "simservs/communication-waiting");
    let r = ut.send(Method::PUT, &url, Some(&keys), Some(cw), &[]).await;
    assert_eq!(r.status(), StatusCode::CREATED);
    assert_eq!(etag(&r), "\"1\"");
    let r = ut.send(Method::GET, &url, Some(&keys), None, &[]).await;
    assert_eq!(r.headers()["content-type"], "application/xcap-el+xml");
    assert_eq!(r.text().await.unwrap(), cw);
    let held = ut.net.mmtel.settings(&a.impu()).await.unwrap();
    assert_eq!(held.sequence, 1, "the HSS holds the new version");

    // A stale entity tag.
    let r = ut
        .send(Method::DELETE, &url, Some(&keys), None, &[("If-Match", "\"0\"")])
        .await;
    assert_eq!(r.status(), StatusCode::PRECONDITION_FAILED);
    // The element deleted, with the current one.
    let r = ut
        .send(Method::DELETE, &url, Some(&keys), None, &[("If-Match", "\"1\"")])
        .await;
    assert_eq!(r.status(), StatusCode::OK);
    let r = ut.send(Method::GET, &url, Some(&keys), None, &[]).await;
    assert_eq!(r.status(), StatusCode::NOT_FOUND);

    // An element that is not what the selector names.
    let r = ut.send(Method::PUT, &url, Some(&keys), Some("<other/>"), &[]).await;
    assert_eq!(r.status(), StatusCode::CONFLICT);

    // Another user's document.
    let r = ut
        .send(Method::GET, &ut.document(&b.impu()), Some(&keys), None, &[])
        .await;
    assert_eq!(r.status(), StatusCode::FORBIDDEN);

    // The whole document deleted.
    let r = ut.send(Method::DELETE, &doc, Some(&keys), None, &[]).await;
    assert_eq!(r.status(), StatusCode::OK);
    assert!(ut.net.mmtel.settings(&a.impu()).await.is_none());
}

#[tokio::test]
async fn wrong_keys_are_refused() {
    let a = Subscriber::numbered(1);
    let ut = Ut::start(std::slice::from_ref(&a)).await;
    let keys = ut.akma(&a, 7).await;
    let doc = ut.document(&a.impu());

    // The wrong K_AF: challenged again.
    let wrong = Akma {
        a_kid: keys.a_kid.clone(),
        kaf: [0; 32],
    };
    let r = ut.send(Method::GET, &doc, Some(&wrong), None, &[]).await;
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);

    // An A-KID the AAnF does not know: refused, without a challenge.
    let unknown = Akma {
        a_kid: "0.unknown@akma.mnc001.mcc001.3gppnetwork.org".into(),
        kaf: keys.kaf,
    };
    let r = ut.send(Method::GET, &doc, Some(&unknown), None, &[]).await;
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    assert!(r.headers().get("www-authenticate").is_none());
}

/// Diversion set over Ut takes effect: B forwards its calls to C.
#[tokio::test]
async fn settings_from_ut_divert_calls() {
    let (a, b, c) = (
        Subscriber::numbered(1),
        Subscriber::numbered(2),
        Subscriber::numbered(3),
    );
    let ut = Ut::start(&[a.clone(), b.clone(), c.clone()]).await;
    let (pa, _) = pcscf(486).await;
    let (pb, mut at_b) = pcscf(200).await;
    let (pc, mut at_c) = pcscf(486).await;
    let _ues = (
        ut.net.registered(&a, pa).await,
        ut.net.registered(&b, pb).await,
        ut.net.registered(&c, pc).await,
    );
    let keys = ut.akma(&b, 9).await;
    let url = ut.element(&b.impu(), "simservs/communication-diversion");
    let r = ut
        .send(
            Method::PUT,
            &url,
            Some(&keys),
            Some(&cdiv(None, &[("cfu", "", &c.impu())])),
            &[],
        )
        .await;
    assert_eq!(r.status(), StatusCode::CREATED);

    assert_eq!(ut.net.call(&a, &b.impu(), "").await.status, 486, "C's answer");
    let at = next(&mut at_c).await;
    assert!(at.headers.list("History-Info").any(|h| h.contains("cause=302")));
    assert!(at_b.try_recv().is_err(), "B never rings");
}
