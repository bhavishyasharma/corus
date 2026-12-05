//! Mutually authenticated TLS on the SBI (TS 33.501 §13.1.0: "All network
//! functions shall support mutually authenticated TLS … TLS client and
//! server certificates shall be compliant with the SBA certificate profile
//! specified in clause 6.1.3c of TS 33.310"), with the TLS profile of
//! TS 33.210 §6.2: TLS 1.2 or 1.3.
//!
//! - An NF's identity is a certificate (chain) and its private key; its
//!   peers' certificates must chain to its trust anchors. In a VNF they are
//!   files mounted from a Secret by delegation-mode certificate management
//!   (ADR 0006 §3).
//! - The files are read again every [`RELOAD_EVERY`]: a renewed certificate
//!   takes effect for new connections without a restart.
//! - The NF Instance ID is the URN in the certificate's `subjectAltName`
//!   (TS 33.310 §6.1.3c.3), from [`Tls::nf_instance_id`].
//! - A process runs one NF, so it has one SBI identity: [`install`] it, and
//!   [`crate::client::SbiClient::new`], [`crate::server::serve`] and
//!   [`crate::nrf::nf_profile`] use it.

use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock, RwLock};
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{ResolvesClientCert, WebPkiServerVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::WebPkiClientVerifier;
use rustls::sign::CertifiedKey;
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, ServerConfig, SignatureScheme};
use serde::Deserialize;
use uuid::Uuid;

/// How often the certificate files are read again.
pub const RELOAD_EVERY: Duration = Duration::from_secs(10);

/// Where an NF's TLS identity is: PEM files.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct TlsConfig {
    /// The NF's certificate, then the chain up to (not including) a trust
    /// anchor.
    pub certificate: PathBuf,
    /// The certificate's private key (PKCS #8, PKCS #1 or SEC1).
    pub private_key: PathBuf,
    /// The CA certificates the peers' certificates must chain to.
    pub trust_anchors: PathBuf,
}

#[derive(Debug, thiserror::Error)]
pub enum TlsError {
    #[error("reading {path}: {source}")]
    Read { path: PathBuf, source: std::io::Error },
    #[error("{path}: {why}")]
    Pem { path: PathBuf, why: String },
    #[error("the certificate and key: {0}")]
    Rustls(#[from] rustls::Error),
    #[error("the trust anchors: {0}")]
    Verifier(String),
}

/// An NF's TLS identity, reloaded from its files. Cheap to clone.
#[derive(Clone)]
pub struct Tls(Arc<Inner>);

struct Inner {
    config: TlsConfig,
    provider: Arc<CryptoProvider>,
    current: RwLock<Arc<Loaded>>,
}

/// One reading of the files.
struct Loaded {
    files: [Vec<u8>; 3],
    key: Arc<CertifiedKey>,
    server: Arc<ServerConfig>,
    peers: Arc<WebPkiServerVerifier>,
    nf_instance_id: Option<Uuid>,
}

impl std::fmt::Debug for Tls {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tls")
            .field("config", &self.0.config)
            .field("nf_instance_id", &self.nf_instance_id())
            .finish_non_exhaustive()
    }
}

fn read(path: &Path) -> Result<Vec<u8>, TlsError> {
    std::fs::read(path).map_err(|source| TlsError::Read {
        path: path.to_path_buf(),
        source,
    })
}

fn pem_error(path: &Path, why: impl std::fmt::Display) -> TlsError {
    TlsError::Pem {
        path: path.to_path_buf(),
        why: why.to_string(),
    }
}

fn certificates(path: &Path, pem: &[u8]) -> Result<Vec<CertificateDer<'static>>, TlsError> {
    let certs = CertificateDer::pem_slice_iter(pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| pem_error(path, e))?;
    if certs.is_empty() {
        return Err(pem_error(path, "no certificate"));
    }
    Ok(certs)
}

/// The NF Instance ID in a certificate: its `subjectAltName` URI-ID
/// `urn:uuid:<NF Instance ID>` (TS 33.310 §6.1.3c.3; TS 29.571 `NfInstanceId`).
pub fn nf_instance_id_of(certificate: &[u8]) -> Option<Uuid> {
    use x509_cert::der::Decode;
    use x509_cert::ext::pkix::SubjectAltName;
    use x509_cert::ext::pkix::name::GeneralName;
    let cert = x509_cert::Certificate::from_der(certificate).ok()?;
    let (_, names) = cert.tbs_certificate.get::<SubjectAltName>().ok()??;
    names.0.iter().find_map(|name| match name {
        GeneralName::UniformResourceIdentifier(uri) => {
            let uri = uri.as_str();
            let id = uri
                .get(..9)
                .filter(|p| p.eq_ignore_ascii_case("urn:uuid:"))
                .map(|_| &uri[9..])?;
            id.parse().ok()
        }
        _ => None,
    })
}

fn load(c: &TlsConfig, provider: &Arc<CryptoProvider>) -> Result<Loaded, TlsError> {
    let files = [read(&c.certificate)?, read(&c.private_key)?, read(&c.trust_anchors)?];
    let chain = certificates(&c.certificate, &files[0])?;
    let key = PrivateKeyDer::from_pem_slice(&files[1]).map_err(|e| pem_error(&c.private_key, e))?;
    let mut roots = RootCertStore::empty();
    for anchor in certificates(&c.trust_anchors, &files[2])? {
        roots.add(anchor).map_err(|e| pem_error(&c.trust_anchors, e))?;
    }
    let roots = Arc::new(roots);
    let nf_instance_id = nf_instance_id_of(&chain[0]);

    let clients = WebPkiClientVerifier::builder_with_provider(roots.clone(), provider.clone())
        .build()
        .map_err(|e| TlsError::Verifier(e.to_string()))?;
    let mut server = ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()?
        .with_client_cert_verifier(clients)
        .with_single_cert(chain.clone(), key.clone_key())?;
    // HTTP/2 (TS 29.500 §5.2.2), or HTTP/1.1 for tools.
    server.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

    let peers = WebPkiServerVerifier::builder_with_provider(roots, provider.clone())
        .build()
        .map_err(|e| TlsError::Verifier(e.to_string()))?;
    Ok(Loaded {
        files,
        key: Arc::new(CertifiedKey::from_der(chain, key, provider)?),
        server: Arc::new(server),
        peers,
        nf_instance_id,
    })
}

impl Inner {
    fn current(&self) -> Arc<Loaded> {
        self.current.read().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

impl Tls {
    /// Read the identity from its files.
    pub fn load(config: TlsConfig) -> Result<Self, TlsError> {
        let provider = crypto_provider();
        let loaded = load(&config, &provider)?;
        Ok(Tls(Arc::new(Inner {
            config,
            provider,
            current: RwLock::new(Arc::new(loaded)),
        })))
    }

    pub fn config(&self) -> &TlsConfig {
        &self.0.config
    }

    /// The NF Instance ID the certificate names, if it names one.
    pub fn nf_instance_id(&self) -> Option<Uuid> {
        self.0.current().nf_instance_id
    }

    /// Read the files again. Returns whether they changed; on an error the
    /// identity in use is kept.
    pub fn reload(&self) -> Result<bool, TlsError> {
        let c = &self.0.config;
        let files = [read(&c.certificate)?, read(&c.private_key)?, read(&c.trust_anchors)?];
        if files == self.0.current().files {
            return Ok(false);
        }
        let loaded = load(c, &self.0.provider)?;
        *self.0.current.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(loaded);
        Ok(true)
    }

    /// Read the files again every [`RELOAD_EVERY`], while the task runs.
    pub fn watch(&self) -> tokio::task::JoinHandle<()> {
        let tls = self.clone();
        tokio::spawn(async move {
            let mut every = tokio::time::interval(RELOAD_EVERY);
            every.tick().await;
            loop {
                every.tick().await;
                match tls.reload() {
                    Ok(true) => tracing::info!(
                        certificate = %tls.0.config.certificate.display(),
                        nf_instance_id = ?tls.nf_instance_id(),
                        "TLS certificate reloaded"
                    ),
                    Ok(false) => {}
                    Err(e) => {
                        tracing::warn!(error = %e, "reloading the TLS certificate failed; keeping the one in use")
                    }
                }
            }
        })
    }

    /// The server's configuration for a new connection: the identity as it
    /// is now, requiring a client certificate from the trust anchors.
    pub fn server_config(&self) -> Arc<ServerConfig> {
        self.0.current().server.clone()
    }

    /// A client configuration that presents the current identity and checks
    /// servers against the current trust anchors, connection by connection.
    pub fn client_config(&self) -> ClientConfig {
        let mut config = ClientConfig::builder_with_provider(self.0.provider.clone())
            .with_safe_default_protocol_versions()
            .expect("the ring provider supports TLS 1.2 and 1.3")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(Current(self.clone())))
            .with_client_cert_resolver(Arc::new(Current(self.clone())));
        config.alpn_protocols = vec![b"h2".to_vec()];
        config
    }

    /// [`Tls::client_config`] for a server that may speak HTTP/2 or
    /// HTTP/1.1, such as an EM's notification receiver.
    pub fn client_config_any_http(&self) -> ClientConfig {
        let mut config = self.client_config();
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        config
    }
}

/// Delegates to the identity as it is now.
#[derive(Debug)]
struct Current(Tls);

impl ServerCertVerifier for Current {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        self.0
            .0
            .current()
            .peers
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.0.0.current().peers.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.0.0.current().peers.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.0.current().peers.supported_verify_schemes()
    }
}

impl ResolvesClientCert for Current {
    fn resolve(&self, _hints: &[&[u8]], _schemes: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        Some(self.0.0.current().key.clone())
    }

    fn has_certs(&self) -> bool {
        true
    }
}

/// The crypto provider (ring), installed as the process's default on first
/// use. reqwest takes the default for every client it builds, even one that
/// only speaks cleartext, so code that builds a `reqwest::Client` itself
/// calls this first.
pub fn crypto_provider() -> Arc<CryptoProvider> {
    static PROVIDER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
    PROVIDER
        .get_or_init(|| {
            let ring = rustls::crypto::ring::default_provider();
            // Another default may have been installed first; then that one
            // serves reqwest's own clients, and corus's use ring.
            let _ = ring.clone().install_default();
            Arc::new(ring)
        })
        .clone()
}

static INSTALLED: OnceLock<Tls> = OnceLock::new();

/// Make `tls` this process's SBI identity, and reload it as its files
/// change. Once per process: an NF's identity is not replaced, only renewed.
pub fn install(tls: Tls) -> Result<(), Tls> {
    INSTALLED.set(tls.clone())?;
    if tokio::runtime::Handle::try_current().is_ok() {
        tls.watch();
    }
    Ok(())
}

/// This process's SBI identity, if one is installed.
pub fn installed() -> Option<&'static Tls> {
    INSTALLED.get()
}

/// The URI scheme of this process's SBI: "https" with an identity
/// installed, else "http" (h2c, inside a trusted network).
pub fn scheme() -> &'static str {
    if installed().is_some() { "https" } else { "http" }
}

/// A CA issuing certificates in the SBA profile, for tests.
#[cfg(feature = "test-pki")]
pub mod test_pki {
    use std::net::IpAddr;
    use std::path::Path;

    use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair, KeyUsagePurpose, SanType};
    use uuid::Uuid;

    use super::TlsConfig;

    /// A self-signed CA.
    #[derive(Debug)]
    pub struct TestCa(CertifiedIssuer<'static, KeyPair>);

    /// An issued certificate and its key, in PEM.
    #[derive(Debug, Clone)]
    pub struct Issued {
        pub certificate: String,
        pub private_key: String,
    }

    impl TestCa {
        pub fn new(name: &str) -> Self {
            let mut params = CertificateParams::new(Vec::<String>::new()).expect("CA parameters");
            params.distinguished_name.push(rcgen::DnType::CommonName, name);
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
            let key = KeyPair::generate().expect("a key");
            TestCa(CertifiedIssuer::self_signed(params, key).expect("a CA certificate"))
        }

        /// The CA's certificate, as a trust anchor.
        pub fn certificate(&self) -> String {
            self.0.pem()
        }

        /// A certificate for `names` (IP addresses or DNS names) and, if
        /// given, the NF Instance ID as a URN (TS 33.310 §6.1.3c.3), for
        /// both server and client authentication.
        pub fn issue(&self, names: &[&str], nf_instance_id: Option<Uuid>) -> Issued {
            let mut params = CertificateParams::new(Vec::<String>::new()).expect("parameters");
            for name in names {
                params.subject_alt_names.push(match name.parse::<IpAddr>() {
                    Ok(ip) => SanType::IpAddress(ip),
                    Err(_) => SanType::DnsName((*name).try_into().expect("a DNS name")),
                });
            }
            if let Some(id) = nf_instance_id {
                params
                    .subject_alt_names
                    .push(SanType::URI(format!("urn:uuid:{id}").try_into().expect("a URI")));
            }
            params.extended_key_usages = vec![
                rcgen::ExtendedKeyUsagePurpose::ServerAuth,
                rcgen::ExtendedKeyUsagePurpose::ClientAuth,
            ];
            let key = KeyPair::generate().expect("a key");
            let certificate = params.signed_by(&key, &self.0).expect("a certificate");
            Issued {
                certificate: certificate.pem(),
                private_key: key.serialize_pem(),
            }
        }

        /// [`TestCa::issue`], written to `dir` as `tls.crt`, `tls.key` and
        /// `ca.crt` (this CA's certificate).
        pub fn write(&self, dir: &Path, names: &[&str], nf_instance_id: Option<Uuid>) -> TlsConfig {
            let issued = self.issue(names, nf_instance_id);
            let config = TlsConfig {
                certificate: dir.join("tls.crt"),
                private_key: dir.join("tls.key"),
                trust_anchors: dir.join("ca.crt"),
            };
            std::fs::create_dir_all(dir).expect("a directory");
            std::fs::write(&config.certificate, issued.certificate).expect("writing");
            std::fs::write(&config.private_key, issued.private_key).expect("writing");
            std::fs::write(&config.trust_anchors, self.certificate()).expect("writing");
            config
        }
    }
}
