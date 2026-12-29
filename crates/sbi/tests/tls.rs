//! A real server and client over mutually authenticated TLS (TS 33.501
//! §13.1.0), with certificates in the SBA profile from a test CA.

use std::path::PathBuf;
use std::time::Duration;

use axum::Router;
use axum::routing::get;
use corus_sbi::client::SbiClient;
use corus_sbi::server;
use corus_sbi::tls::test_pki::TestCa;
use corus_sbi::tls::{Identity, Tls, TlsConfig, nf_instance_id_of};
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use uuid::Uuid;

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn scratch(name: &str) -> Scratch {
    let dir = std::env::temp_dir().join(format!("corus-sbi-tls-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    Scratch(dir)
}

/// Serve, over TLS with `tls`, a resource that answers with the HTTP version.
async fn start(tls: Tls) -> (String, oneshot::Sender<()>) {
    let router = Router::new().route(
        "/version",
        get(|req: axum::extract::Request| async move { axum::Json(format!("{:?}", req.version())) }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("https://{}", listener.local_addr().unwrap());
    let (tx, rx) = oneshot::channel();
    tokio::spawn(server::serve_with(listener, router, Some(tls), async {
        let _ = rx.await;
    }));
    (base, tx)
}

fn client(tls: &Tls) -> SbiClient {
    SbiClient::with_tls(Duration::from_secs(2), Some(tls)).unwrap()
}

#[tokio::test]
async fn mutual_tls_over_http2() {
    let dir = scratch("mutual");
    let ca = TestCa::new("operator CA");
    let server_id = Uuid::new_v4();
    let server_tls = Tls::load(ca.write(&dir.0.join("server"), &["127.0.0.1"], Some(server_id))).unwrap();
    assert_eq!(server_tls.nf_instance_id(), Some(server_id));
    let client_tls = Tls::load(ca.write(&dir.0.join("client"), &["127.0.0.2"], Some(Uuid::new_v4()))).unwrap();
    let (base, _stop) = start(server_tls).await;

    let version: String = client(&client_tls)
        .get(&format!("{base}/version"))
        .await
        .unwrap()
        .body
        .unwrap();
    assert_eq!(version, "HTTP/2.0");

    // A client without a certificate is refused.
    corus_sbi::tls::crypto_provider();
    let anonymous = reqwest::Client::builder()
        .http2_prior_knowledge()
        .tls_certs_only([reqwest::Certificate::from_pem(ca.certificate().as_bytes()).unwrap()])
        .build()
        .unwrap();
    assert!(anonymous.get(format!("{base}/version")).send().await.is_err());

    // So is one whose certificate another CA issued, and a server it does
    // not trust.
    let other = TestCa::new("another CA");
    let stranger = Tls::load(other.write(&dir.0.join("stranger"), &["127.0.0.3"], None)).unwrap();
    assert!(
        client(&stranger)
            .get::<String>(&format!("{base}/version"))
            .await
            .is_err()
    );

    // A certificate for another address does not pass for the server's.
    let elsewhere = Tls::load(ca.write(&dir.0.join("elsewhere"), &["10.9.9.9"], None)).unwrap();
    let (other_base, _stop2) = start(elsewhere).await;
    assert!(
        client(&client_tls)
            .get::<String>(&format!("{other_base}/version"))
            .await
            .is_err()
    );
}

/// A renewed certificate, even from a new CA, takes effect without a
/// restart, for the server's new connections and the client's.
#[tokio::test]
async fn renewed_certificates_take_effect() {
    let dir = scratch("renew");
    let old = TestCa::new("old CA");
    let new = TestCa::new("new CA");
    let server_config = old.write(&dir.0.join("server"), &["127.0.0.1"], Some(Uuid::new_v4()));
    let server_tls = Tls::load(server_config.clone()).unwrap();
    let client_tls = Tls::load(old.write(&dir.0.join("client"), &["127.0.0.2"], None)).unwrap();
    let (base, _stop) = start(server_tls.clone()).await;
    let url = format!("{base}/version");
    let sbi = client(&client_tls);
    sbi.get::<String>(&url).await.unwrap();
    assert!(!server_tls.reload().unwrap(), "nothing changed");

    // Both renewed by the new CA, trusting both while it rolls out.
    let both = format!("{}{}", old.certificate(), new.certificate());
    let renewed_id = Uuid::new_v4();
    let renew = |config: &TlsConfig, names: &[&str], id| {
        let issued = new.issue(names, id);
        std::fs::write(&config.certificate, issued.certificate).unwrap();
        std::fs::write(&config.private_key, issued.private_key).unwrap();
        std::fs::write(&config.trust_anchors, &both).unwrap();
    };
    renew(&server_config, &["127.0.0.1"], Some(renewed_id));
    assert!(server_tls.reload().unwrap());
    assert_eq!(server_tls.nf_instance_id(), Some(renewed_id));
    renew(client_tls.config(), &["127.0.0.2"], None);
    assert!(client_tls.reload().unwrap());

    // A client trusting only the new CA reaches the server: it presents the
    // renewed certificate.
    let only_new = dir.0.join("only-new");
    let config = new.write(&only_new, &["127.0.0.4"], None);
    let fresh = Tls::load(config).unwrap();
    client(&fresh).get::<String>(&url).await.unwrap();
    // The existing client, renewed, still does, on a new connection.
    client(&client_tls).get::<String>(&url).await.unwrap();
}

#[test]
fn the_nf_instance_id_is_the_urn() {
    let ca = TestCa::new("CA");
    let id = Uuid::new_v4();
    let pem = ca.issue(&["amf.example"], Some(id)).certificate;
    let der = CertificateDer::from_pem_slice(pem.as_bytes()).unwrap();
    assert_eq!(nf_instance_id_of(&der), Some(id));
    let pem = ca.issue(&["amf.example"], None).certificate;
    let der = CertificateDer::from_pem_slice(pem.as_bytes()).unwrap();
    assert_eq!(nf_instance_id_of(&der), None);
}

/// The NF types are the certificate's `nfTypes` extension (RFC 9310).
#[test]
fn the_nf_types_are_the_extension() {
    let ca = TestCa::new("CA");
    let id = Uuid::new_v4();
    let pem = ca.issue_for(&["amf.example"], Some(id), &["AMF", "SCP"]).certificate;
    let der = CertificateDer::from_pem_slice(pem.as_bytes()).unwrap();
    let identity = Identity::of(&der);
    assert_eq!(identity.nf_instance_id, Some(id));
    assert_eq!(identity.nf_types, ["AMF", "SCP"]);
    assert!(identity.is_scp() && identity.has_type("AMF") && !identity.has_type("SMF"));
    let pem = ca.issue(&["amf.example"], None).certificate;
    let der = CertificateDer::from_pem_slice(pem.as_bytes()).unwrap();
    let expected = Identity {
        dns_names: vec!["amf.example".into()],
        ..Identity::default()
    };
    assert_eq!(Identity::of(&der), expected);
}

/// The server knows the client by its certificate.
#[tokio::test]
async fn the_server_knows_the_client() {
    use corus_sbi::server::ClientIdentity;
    let dir = scratch("client");
    let ca = TestCa::new("CA");
    let server_tls = Tls::load(ca.write(&dir.0.join("server"), &["127.0.0.1"], None)).unwrap();
    let router = Router::new().route(
        "/who",
        get(|client: ClientIdentity| async move {
            let identity = client.certificate().expect("a client certificate").clone();
            axum::Json(format!("{:?} {:?}", identity.nf_instance_id, identity.nf_types))
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("https://{}/who", listener.local_addr().unwrap());
    tokio::spawn(server::serve_with(
        listener,
        router,
        Some(server_tls),
        std::future::pending(),
    ));
    let id = Uuid::new_v4();
    let client_tls = Tls::load(ca.write_for(&dir.0.join("client"), &["127.0.0.2"], Some(id), &["SMF"])).unwrap();
    let who: String = client(&client_tls).get(&url).await.unwrap().body.unwrap();
    assert_eq!(who, format!("Some({id}) [\"SMF\"]"));
}

#[test]
fn a_bad_file_is_reported() {
    let dir = scratch("bad");
    let ca = TestCa::new("CA");
    let config = ca.write(&dir.0, &["127.0.0.1"], None);
    std::fs::write(&config.private_key, "not a key").unwrap();
    let err = Tls::load(config).unwrap_err().to_string();
    assert!(err.contains("tls.key"), "{err}");
}

/// With client trust anchors (the NEF's AFs' CA), the server also accepts
/// their clients, and the identity reaches their servers presenting its
/// certificate and checking theirs against those anchors. With an optional
/// client certificate, a client may come without one.
#[tokio::test]
async fn client_trust_anchors_and_optional_client_certificates() {
    use corus_sbi::server::ClientIdentity;
    let dir = scratch("clients");
    let sba = TestCa::new("SBA CA");
    let afs = TestCa::new("AF CA");
    std::fs::create_dir_all(&dir.0).unwrap();
    let af_anchors = dir.0.join("af-ca.crt");
    std::fs::write(&af_anchors, afs.certificate()).unwrap();
    let mut nef = sba.write_for(&dir.0.join("nef"), &["127.0.0.1"], None, &["NEF"]);
    nef.client_trust_anchors = Some(af_anchors.clone());
    let nef = Tls::load(nef).unwrap();

    // The AF's server: an AF CA certificate, requiring the SBA CA's of clients.
    let mut af = afs.write(&dir.0.join("af"), &["127.0.0.1"], None);
    std::fs::write(&af.trust_anchors, sba.certificate()).unwrap();
    af.optional_client_certificate = false;
    let (af_base, _stop) = start(Tls::load(af).unwrap()).await;
    corus_sbi::tls::crypto_provider();
    let toward_afs = reqwest::Client::builder()
        .tls_backend_preconfigured(nef.client_config_toward_clients().expect("client trust anchors"))
        .build()
        .unwrap();
    let r = toward_afs.get(format!("{af_base}/version")).send().await.unwrap();
    assert!(r.status().is_success());
    // The SBI's own configuration does not trust the AF's server.
    assert!(client(&nef).get::<String>(&format!("{af_base}/version")).await.is_err());

    // A server that lets clients come without a certificate.
    let mut open = sba.write(&dir.0.join("open"), &["127.0.0.1"], None);
    open.optional_client_certificate = true;
    let router = Router::new().route(
        "/who",
        get(|client: ClientIdentity| async move {
            axum::Json(match client {
                ClientIdentity::Anonymous => "anonymous".to_string(),
                ClientIdentity::Certificate(i) => format!("{:?}", i.nf_types),
                ClientIdentity::Cleartext => "cleartext".to_string(),
            })
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("https://{}/who", listener.local_addr().unwrap());
    tokio::spawn(server::serve_with(
        listener,
        router,
        Some(Tls::load(open).unwrap()),
        std::future::pending(),
    ));
    let anonymous = reqwest::Client::builder()
        .tls_certs_only([reqwest::Certificate::from_pem(sba.certificate().as_bytes()).unwrap()])
        .build()
        .unwrap();
    let who: String = anonymous.get(&url).send().await.unwrap().json().await.unwrap();
    assert_eq!(who, "anonymous");
    let who: String = client(&nef).get(&url).await.unwrap().body.unwrap();
    assert_eq!(who, "[\"NEF\"]");
}
