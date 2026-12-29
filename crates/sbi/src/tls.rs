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
//!   (TS 33.310 §6.1.3c.3), from [`Tls::nf_instance_id`]; the NF types are
//!   its `nfTypes` extension (RFC 9310). A peer's are its certificate's
//!   [`Identity`], which [`crate::server::ClientIdentity`] gives a handler.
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
use rustls::server::danger::ClientCertVerifier;
use rustls::sign::CertifiedKey;
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, ServerConfig, SignatureScheme};
use serde::Deserialize;
use uuid::Uuid;

use crate::interconnect::{PlmnAnchors, PlmnDomain};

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
    /// More CA certificates a client's may chain to instead, as a server,
    /// and that the parties those clients stand for must chain to, as a
    /// client: the NEF's AFs (TS 33.501 §12.2), whose PKI is the operator's
    /// choice.
    #[serde(default)]
    pub client_trust_anchors: Option<PathBuf>,
    /// Whether a client may connect without a certificate, to be authorized
    /// otherwise: an AF with a CAPIF access token (CAPIF-2e TLS with OAuth
    /// token, TS 33.122 §6.5.2.3; TS 33.501 §12.5).
    #[serde(default)]
    pub optional_client_certificate: bool,
}

impl TlsConfig {
    /// The three files of an identity, with nothing else.
    pub fn new(certificate: PathBuf, private_key: PathBuf, trust_anchors: PathBuf) -> Self {
        TlsConfig {
            certificate,
            private_key,
            trust_anchors,
            client_trust_anchors: None,
            optional_client_certificate: false,
        }
    }

    fn read(&self) -> Result<[Vec<u8>; 4], TlsError> {
        Ok([
            read(&self.certificate)?,
            read(&self.private_key)?,
            read(&self.trust_anchors)?,
            match &self.client_trust_anchors {
                Some(path) => read(path)?,
                None => Vec::new(),
            },
        ])
    }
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
    /// Trust anchors by the peers' PLMNs, in place of the configuration's.
    by_plmn: Option<Arc<PlmnAnchors>>,
    current: RwLock<Arc<Loaded>>,
}

/// One reading of the files.
struct Loaded {
    files: [Vec<u8>; 4],
    key: Arc<CertifiedKey>,
    server: Arc<ServerConfig>,
    peers: Arc<dyn ServerCertVerifier>,
    /// Servers chaining to the client trust anchors, if there are any.
    clients_side: Option<Arc<WebPkiServerVerifier>>,
    /// The trust anchors.
    roots: Arc<RootCertStore>,
    identity: Identity,
}

/// What a certificate in the SBA profile says of its NF (TS 33.310
/// §6.1.3c.3).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Identity {
    /// The URN in `subjectAltName`.
    pub nf_instance_id: Option<Uuid>,
    /// The `nfTypes` extension (RFC 9310), as TS 29.510's `NFType`s.
    pub nf_types: Vec<String>,
    /// The DNS names in `subjectAltName`.
    pub dns_names: Vec<String>,
}

impl Identity {
    /// A certificate's, from its DER; nothing of one that does not parse.
    pub fn of(certificate: &[u8]) -> Identity {
        Identity {
            nf_instance_id: nf_instance_id_of(certificate),
            nf_types: nf_types_of(certificate),
            dns_names: dns_names_of(certificate),
        }
    }

    /// Whether it is an SCP's (TS 33.310 §6.1.3c.4): a request on its
    /// connection may be another NF's, which the SCP forwards (indirect
    /// communication, TS 33.501 §13.3.2.2).
    pub fn is_scp(&self) -> bool {
        self.nf_types.iter().any(|t| t == "SCP")
    }

    /// Whether it relays other NFs' requests: an SCP's, or a SEPP's, whose
    /// requests are another PLMN's NFs' (TS 33.501 §13.3.3).
    pub fn is_relay(&self) -> bool {
        self.is_scp() || self.has_type("SEPP")
    }

    /// The PLMNs its DNS names are under, each once.
    pub fn plmns(&self) -> Vec<PlmnDomain> {
        let mut plmns: Vec<_> = self.dns_names.iter().filter_map(|n| PlmnDomain::of_fqdn(n)).collect();
        plmns.sort();
        plmns.dedup();
        plmns
    }

    /// Whether it is for the DNS name `name`, by itself or by a wildcard
    /// for its first label (RFC 9525 §6.3).
    pub fn has_dns_name(&self, name: &str) -> bool {
        self.dns_names.iter().any(|n| {
            n.eq_ignore_ascii_case(name)
                || n.strip_prefix("*.").is_some_and(|domain| {
                    name.split_once('.')
                        .is_some_and(|(_, d)| d.eq_ignore_ascii_case(domain))
                })
        })
    }

    /// Whether it names `nf_type` among its NF types.
    pub fn has_type(&self, nf_type: &str) -> bool {
        self.nf_types.iter().any(|t| t == nf_type)
    }
}

impl std::fmt::Debug for Tls {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tls")
            .field("config", &self.0.config)
            .field("identity", &self.identity())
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

/// The DNS names in a certificate's `subjectAltName`.
fn dns_names_of(certificate: &[u8]) -> Vec<String> {
    use x509_cert::der::Decode;
    use x509_cert::ext::pkix::SubjectAltName;
    use x509_cert::ext::pkix::name::GeneralName;
    let Ok(cert) = x509_cert::Certificate::from_der(certificate) else {
        return Vec::new();
    };
    let Ok(Some((_, names))) = cert.tbs_certificate.get::<SubjectAltName>() else {
        return Vec::new();
    };
    names
        .0
        .iter()
        .filter_map(|name| match name {
            GeneralName::DnsName(name) => Some(name.to_string()),
            _ => None,
        })
        .collect()
}

/// The `id-pe-nftypes` extension's OID (RFC 9310 §3).
pub const NF_TYPES_OID: &str = "1.3.6.1.5.5.7.1.34";

/// The NF types in a certificate's `nfTypes` extension (RFC 9310: a
/// SEQUENCE OF IA5String), which TS 33.310 §6.1.3c.3 requires of an NF's.
pub fn nf_types_of(certificate: &[u8]) -> Vec<String> {
    use x509_cert::der::Decode;
    use x509_cert::der::asn1::{Ia5String, ObjectIdentifier};
    let oid = ObjectIdentifier::new_unwrap(NF_TYPES_OID);
    let Ok(cert) = x509_cert::Certificate::from_der(certificate) else {
        return Vec::new();
    };
    cert.tbs_certificate
        .extensions
        .iter()
        .flatten()
        .filter(|e| e.extn_id == oid)
        .find_map(|e| Vec::<Ia5String>::from_der(e.extn_value.as_bytes()).ok())
        .map(|types| types.into_iter().map(|t| t.to_string()).collect())
        .unwrap_or_default()
}

fn load(c: &TlsConfig, provider: &Arc<CryptoProvider>, by_plmn: Option<&Arc<PlmnAnchors>>) -> Result<Loaded, TlsError> {
    let files = c.read()?;
    let chain = certificates(&c.certificate, &files[0])?;
    let key = PrivateKeyDer::from_pem_slice(&files[1]).map_err(|e| pem_error(&c.private_key, e))?;
    let mut roots = RootCertStore::empty();
    for anchor in certificates(&c.trust_anchors, &files[2])? {
        roots.add(anchor).map_err(|e| pem_error(&c.trust_anchors, e))?;
    }
    let roots = Arc::new(roots);
    let identity = Identity::of(&chain[0]);
    let others = match &c.client_trust_anchors {
        Some(path) => {
            let mut others = RootCertStore::empty();
            for anchor in certificates(path, &files[3])? {
                others.add(anchor).map_err(|e| pem_error(path, e))?;
            }
            Some(Arc::new(others))
        }
        None => None,
    };

    let clients: Arc<dyn ClientCertVerifier> = match by_plmn {
        Some(anchors) => anchors.clone(),
        None => {
            let mut client_roots = (*roots).clone();
            if let Some(others) = &others {
                client_roots.roots.extend(others.roots.iter().cloned());
            }
            let clients = WebPkiClientVerifier::builder_with_provider(Arc::new(client_roots), provider.clone());
            if c.optional_client_certificate {
                clients.allow_unauthenticated()
            } else {
                clients
            }
            .build()
            .map_err(|e| TlsError::Verifier(e.to_string()))?
        }
    };
    let mut server = ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()?
        .with_client_cert_verifier(clients)
        .with_single_cert(chain.clone(), key.clone_key())?;
    // HTTP/2 (TS 29.500 §5.2.2), or HTTP/1.1 for tools.
    server.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

    let peers: Arc<dyn ServerCertVerifier> = match by_plmn {
        Some(anchors) => anchors.clone(),
        None => WebPkiServerVerifier::builder_with_provider(roots.clone(), provider.clone())
            .build()
            .map_err(|e| TlsError::Verifier(e.to_string()))?,
    };
    let clients_side = match others {
        Some(others) => Some(
            WebPkiServerVerifier::builder_with_provider(others, provider.clone())
                .build()
                .map_err(|e| TlsError::Verifier(e.to_string()))?,
        ),
        None => None,
    };
    Ok(Loaded {
        files,
        key: Arc::new(CertifiedKey::from_der(chain, key, provider)?),
        server: Arc::new(server),
        peers,
        clients_side,
        roots,
        identity,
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
        Self::load_with(config, None)
    }

    /// [`Tls::load`], for N32: peers' certificates chain to the trust
    /// anchor of the PLMNs they name, not to `config`'s.
    pub fn load_by_plmn(config: TlsConfig, anchors: Arc<PlmnAnchors>) -> Result<Self, TlsError> {
        Self::load_with(config, Some(anchors))
    }

    fn load_with(config: TlsConfig, by_plmn: Option<Arc<PlmnAnchors>>) -> Result<Self, TlsError> {
        let provider = crypto_provider();
        let loaded = load(&config, &provider, by_plmn.as_ref())?;
        Ok(Tls(Arc::new(Inner {
            config,
            provider,
            by_plmn,
            current: RwLock::new(Arc::new(loaded)),
        })))
    }

    pub fn config(&self) -> &TlsConfig {
        &self.0.config
    }

    /// The NF Instance ID the certificate names, if it names one.
    pub fn nf_instance_id(&self) -> Option<Uuid> {
        self.0.current().identity.nf_instance_id
    }

    /// What the certificate says of this NF.
    pub fn identity(&self) -> Identity {
        self.0.current().identity.clone()
    }

    /// The certificate, then the chain up to a trust anchor, as now.
    pub fn certificate_chain(&self) -> Vec<CertificateDer<'static>> {
        self.0.current().key.cert.clone()
    }

    /// An ES256 signature of `message` (RFC 7518 §3.4: r and s, 64 octets)
    /// with the current key; none unless it is a P-256 key.
    pub fn sign_es256(&self, message: &[u8]) -> Option<Vec<u8>> {
        let signer = self
            .0
            .current()
            .key
            .key
            .choose_scheme(&[SignatureScheme::ECDSA_NISTP256_SHA256])?;
        let der = signer.sign(message).ok()?;
        let signature = p256::ecdsa::Signature::from_der(&der).ok()?;
        Some(signature.to_bytes().to_vec())
    }

    /// Check that `certificate` (DER), with `intermediates`, chains to the
    /// trust anchors and may authenticate a server, as it would on a TLS
    /// connection, and say what it says of its NF.
    pub fn verify_certificate(&self, certificate: &[u8], intermediates: &[Vec<u8>]) -> Result<Identity, String> {
        let roots = self.0.current().roots.clone();
        let end_entity = CertificateDer::from(certificate.to_vec());
        let cert = webpki::EndEntityCert::try_from(&end_entity).map_err(|e| e.to_string())?;
        let intermediates: Vec<CertificateDer<'_>> =
            intermediates.iter().map(|c| CertificateDer::from(c.clone())).collect();
        cert.verify_for_usage(
            self.0.provider.signature_verification_algorithms.all,
            &roots.roots,
            &intermediates,
            UnixTime::now(),
            webpki::KeyUsage::server_auth(),
            None,
            None,
        )
        .map_err(|e| e.to_string())?;
        Ok(Identity::of(certificate))
    }

    /// Read the files again. Returns whether they changed; on an error the
    /// identity in use is kept.
    pub fn reload(&self) -> Result<bool, TlsError> {
        let c = &self.0.config;
        let files = c.read()?;
        if files == self.0.current().files {
            return Ok(false);
        }
        let loaded = load(c, &self.0.provider, self.0.by_plmn.as_ref())?;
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
            .with_custom_certificate_verifier(Arc::new(Current(self.clone(), Side::Peers)))
            .with_client_cert_resolver(Arc::new(Current(self.clone(), Side::Peers)));
        config.alpn_protocols = vec![b"h2".to_vec()];
        config
    }

    /// A client configuration for reaching the parties whose clients chain
    /// to the client trust anchors (the NEF's AFs' notification
    /// receivers): it presents the current identity, checks servers
    /// against the client trust anchors, and speaks HTTP/2 or HTTP/1.1.
    /// None without client trust anchors.
    pub fn client_config_toward_clients(&self) -> Option<ClientConfig> {
        self.0.config.client_trust_anchors.as_ref()?;
        let mut config = ClientConfig::builder_with_provider(self.0.provider.clone())
            .with_safe_default_protocol_versions()
            .expect("the ring provider supports TLS 1.2 and 1.3")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(Current(self.clone(), Side::Clients)))
            .with_client_cert_resolver(Arc::new(Current(self.clone(), Side::Clients)));
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        Some(config)
    }

    /// [`Tls::client_config`] for a server that may speak HTTP/2 or
    /// HTTP/1.1, such as an EM's notification receiver.
    pub fn client_config_any_http(&self) -> ClientConfig {
        let mut config = self.client_config();
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        config
    }
}

/// Delegates to the identity as it is now, checking servers against the
/// trust anchors or the client trust anchors.
#[derive(Debug)]
struct Current(Tls, Side);

#[derive(Debug, Clone, Copy)]
enum Side {
    Peers,
    Clients,
}

impl Current {
    fn verifier(&self) -> Arc<dyn ServerCertVerifier> {
        let loaded = self.0.0.current();
        match self.1 {
            Side::Peers => loaded.peers.clone(),
            // A configuration with client trust anchors always has them
            // loaded (`client_config_toward_clients`).
            Side::Clients => match &loaded.clients_side {
                Some(verifier) => verifier.clone(),
                None => loaded.peers.clone(),
            },
        }
    }
}

impl ServerCertVerifier for Current {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        self.verifier()
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.verifier().verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.verifier().verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.verifier().supported_verify_schemes()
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
            self.issue_for(names, nf_instance_id, &[])
        }

        /// [`TestCa::issue`], with these NF types in an `nfTypes` extension
        /// (RFC 9310), if any.
        pub fn issue_for(&self, names: &[&str], nf_instance_id: Option<Uuid>, nf_types: &[&str]) -> Issued {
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
            if !nf_types.is_empty() {
                // SEQUENCE OF IA5String, each short.
                let mut types = Vec::new();
                for t in nf_types {
                    types.extend([0x16, t.len() as u8]);
                    types.extend(t.as_bytes());
                }
                let mut der = vec![0x30, types.len() as u8];
                der.extend(types);
                params.custom_extensions.push(rcgen::CustomExtension::from_oid_content(
                    &[1, 3, 6, 1, 5, 5, 7, 1, 34],
                    der,
                ));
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
            self.write_for(dir, names, nf_instance_id, &[])
        }

        /// [`TestCa::write`], with these NF types.
        pub fn write_for(
            &self,
            dir: &Path,
            names: &[&str],
            nf_instance_id: Option<Uuid>,
            nf_types: &[&str],
        ) -> TlsConfig {
            let issued = self.issue_for(names, nf_instance_id, nf_types);
            let config = TlsConfig::new(dir.join("tls.crt"), dir.join("tls.key"), dir.join("ca.crt"));
            std::fs::create_dir_all(dir).expect("a directory");
            std::fs::write(&config.certificate, issued.certificate).expect("writing");
            std::fs::write(&config.private_key, issued.private_key).expect("writing");
            std::fs::write(&config.trust_anchors, self.certificate()).expect("writing");
            config
        }
    }
}
