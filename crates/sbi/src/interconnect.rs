//! Trust between PLMNs, for N32 (TS 33.501 §13.1.2): "each trust anchor
//! consists of a list of trusted root certificates and a list of
//! corresponding PLMN-IDs", and the PLMN IDs a peer's certificate names
//! choose the roots it must chain to. So one partner's CA cannot issue
//! another partner's certificates.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::WebPkiClientVerifier;
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{DigitallySignedStruct, DistinguishedName, RootCertStore, SignatureScheme};

use crate::tls::{Identity, TlsError};

/// A PLMN as its domain names it (TS 23.003 §28.2): `mnc<MNC>.mcc<MCC>`,
/// the MNC padded to three digits. So 001-01 and 001-001 are the same.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PlmnDomain(String);

impl PlmnDomain {
    /// Of a PLMN ID's MCC (3 digits) and MNC (2 or 3).
    pub fn new(mcc: &str, mnc: &str) -> Option<Self> {
        let digits = |s: &str, len: &[usize]| len.contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit());
        (digits(mcc, &[3]) && digits(mnc, &[2, 3])).then(|| PlmnDomain(format!("mnc{mnc:0>3}.mcc{mcc}")))
    }

    /// Of an FQDN under `mnc<MNC>.mcc<MCC>.3gppnetwork.org`. One of an SNPN
    /// (`nid<NID>.mnc…`, TS 23.003 §28.18) is not the PLMN's.
    pub fn of_fqdn(fqdn: &str) -> Option<Self> {
        let fqdn = fqdn.trim_end_matches('.').to_ascii_lowercase();
        let mut labels = fqdn.strip_suffix(".3gppnetwork.org")?.rsplit('.');
        let mcc = labels.next()?.strip_prefix("mcc")?;
        let mnc = labels.next()?.strip_prefix("mnc")?;
        if mnc.len() != 3 || labels.next().is_some_and(|l| l.starts_with("nid")) {
            return None;
        }
        PlmnDomain::new(mcc, mnc)
    }
}

impl std::fmt::Display for PlmnDomain {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// The trust anchors of the PLMNs connected to, checking the certificates
/// of both servers and clients.
pub struct PlmnAnchors {
    anchors: Vec<Anchor>,
    hints: Vec<DistinguishedName>,
    provider: Arc<CryptoProvider>,
    /// The PLMNs each server's last verified certificate named.
    servers: Mutex<HashMap<String, Vec<PlmnDomain>>>,
}

struct Anchor {
    plmns: Vec<PlmnDomain>,
    servers: Arc<WebPkiServerVerifier>,
    clients: Arc<dyn ClientCertVerifier>,
}

impl std::fmt::Debug for PlmnAnchors {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list().entries(self.anchors.iter().map(|a| &a.plmns)).finish()
    }
}

fn refused(why: impl Into<String>) -> rustls::Error {
    rustls::Error::General(why.into())
}

impl PlmnAnchors {
    /// From each trust anchor's PLMNs and root certificates (PEM). A PLMN
    /// is in at most one.
    pub fn new(anchors: &[(Vec<PlmnDomain>, &str)]) -> Result<Self, TlsError> {
        let provider = crate::tls::crypto_provider();
        let error = |e: &dyn std::fmt::Display| TlsError::Verifier(e.to_string());
        let mut hints = Vec::new();
        let mut loaded: Vec<Anchor> = Vec::new();
        for (plmns, pem) in anchors {
            if plmns.is_empty() {
                return Err(error(&"a trust anchor without a PLMN"));
            }
            if let Some(p) = plmns.iter().find(|p| loaded.iter().any(|a| a.plmns.contains(p))) {
                return Err(error(&format!("{p} is in more than one trust anchor")));
            }
            let mut roots = RootCertStore::empty();
            for certificate in CertificateDer::pem_slice_iter(pem.as_bytes()) {
                let certificate = certificate.map_err(|e| error(&e))?;
                roots.add(certificate).map_err(|e| error(&e))?;
            }
            if roots.is_empty() {
                return Err(error(&format!("the trust anchor of {} has no certificate", plmns[0])));
            }
            hints.extend(roots.subjects());
            let roots = Arc::new(roots);
            loaded.push(Anchor {
                plmns: plmns.clone(),
                servers: WebPkiServerVerifier::builder_with_provider(roots.clone(), provider.clone())
                    .build()
                    .map_err(|e| error(&e))?,
                clients: WebPkiClientVerifier::builder_with_provider(roots, provider.clone())
                    .build()
                    .map_err(|e| error(&e))?,
            });
        }
        Ok(PlmnAnchors {
            anchors: loaded,
            hints,
            provider,
            servers: Mutex::default(),
        })
    }

    /// The trust anchor of the PLMNs a certificate names: all in one, or
    /// the certificate is refused.
    fn choose(&self, certificate: &CertificateDer<'_>) -> Result<(&Anchor, Vec<PlmnDomain>), rustls::Error> {
        let plmns = Identity::of(certificate).plmns();
        let first = plmns
            .first()
            .ok_or_else(|| refused("the peer's certificate names no PLMN"))?;
        let anchor = self
            .anchors
            .iter()
            .find(|a| a.plmns.contains(first))
            .ok_or_else(|| refused(format!("no trust anchor for {first}")))?;
        if let Some(other) = plmns.iter().find(|p| !anchor.plmns.contains(p)) {
            return Err(refused(format!(
                "the peer's certificate names {first} and {other}, which have different trust anchors"
            )));
        }
        Ok((anchor, plmns))
    }

    /// The PLMNs that the certificate of the server `name` named when it was
    /// last verified.
    pub fn server_plmns(&self, name: &str) -> Vec<PlmnDomain> {
        self.servers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&name.to_ascii_lowercase())
            .cloned()
            .unwrap_or_default()
    }
}

impl ServerCertVerifier for PlmnAnchors {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let (anchor, plmns) = self.choose(end_entity)?;
        let verified = anchor
            .servers
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)?;
        self.servers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(server_name.to_str().to_ascii_lowercase(), plmns);
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

impl ClientCertVerifier for PlmnAnchors {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &self.hints
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        self.choose(end_entity)?
            .0
            .clients
            .verify_client_cert(end_entity, intermediates, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::test_pki::TestCa;

    #[test]
    fn plmn_domains() {
        let plmn = PlmnDomain::new("001", "01").unwrap();
        assert_eq!(plmn.to_string(), "mnc001.mcc001");
        assert_eq!(PlmnDomain::new("001", "001"), Some(plmn.clone()));
        assert_eq!(
            PlmnDomain::of_fqdn("nrf.5gc.MNC001.mcc001.3gppnetwork.org."),
            Some(plmn)
        );
        for none in [
            "nrf.example.org",
            "nrf.5gc.mnc01.mcc001.3gppnetwork.org",
            "mnc001.mcc001.3gppnetwork.org.example.org",
            "sepp.5gc.nid000007ed9d5.mnc001.mcc001.3gppnetwork.org",
            "evilmnc001.mcc001.3gppnetwork.org",
            "10.0.0.1",
        ] {
            assert_eq!(PlmnDomain::of_fqdn(none), None, "{none}");
        }
        assert_eq!(PlmnDomain::new("1", "01"), None);
        assert_eq!(PlmnDomain::new("001", "x1"), None);
    }

    /// The certificate's PLMNs choose the roots: a partner's CA vouches for
    /// its own PLMNs only.
    #[test]
    fn a_partners_ca_is_trusted_for_its_plmns_only() {
        let fqdn = |mnc: &str| format!("sepp.5gc.mnc{mnc}.mcc999.3gppnetwork.org");
        let (a, b) = (TestCa::new("A"), TestCa::new("B"));
        let (ca_a, ca_b) = (a.certificate(), b.certificate());
        let plmn = |mnc: &str| PlmnDomain::new("999", mnc).unwrap();
        let anchors = PlmnAnchors::new(&[
            (vec![plmn("010"), plmn("011")], ca_a.as_str()),
            (vec![plmn("020")], ca_b.as_str()),
        ])
        .unwrap();
        let check = |ca: &TestCa, names: &[&str]| {
            let pem = ca.issue(names, None).certificate;
            let der = CertificateDer::from_pem_slice(pem.as_bytes()).unwrap();
            let client = anchors.verify_client_cert(&der, &[], UnixTime::now()).map(drop);
            let name = ServerName::try_from(names[0].to_string()).unwrap();
            let server = anchors
                .verify_server_cert(&der, &[], &name, &[], UnixTime::now())
                .map(drop);
            assert_eq!(client.is_ok(), server.is_ok(), "{names:?}");
            server
        };
        assert!(check(&a, &[&fqdn("010")]).is_ok());
        assert!(check(&a, &[&fqdn("010"), &fqdn("011")]).is_ok());
        assert_eq!(anchors.server_plmns(&fqdn("010")), [plmn("010"), plmn("011")]);
        assert!(check(&b, &[&fqdn("020")]).is_ok());
        assert!(check(&b, &[&fqdn("010")]).is_err(), "B's CA for A's PLMN");
        assert!(check(&a, &[&fqdn("010"), &fqdn("020")]).is_err(), "two anchors");
        assert!(check(&a, &[&fqdn("030")]).is_err(), "no anchor");
        assert!(check(&a, &["sepp.example.org"]).is_err(), "no PLMN");

        assert!(PlmnAnchors::new(&[(vec![plmn("010")], &ca_a), (vec![plmn("010")], &ca_b)]).is_err());
        assert!(PlmnAnchors::new(&[(vec![plmn("010")], "")]).is_err());
        assert!(PlmnAnchors::new(&[(vec![], &ca_a)]).is_err());
    }
}
