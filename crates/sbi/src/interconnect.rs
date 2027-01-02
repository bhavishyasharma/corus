//! Trust between PLMNs, for N32 (TS 33.501 §13.1.2): "each trust anchor
//! consists of a list of trusted root certificates and a list of
//! corresponding PLMN-IDs", and the PLMN IDs a peer's certificate names
//! choose the roots it must chain to. So one partner's CA cannot issue
//! another partner's certificates. Roaming intermediaries (RIs), which have
//! no PLMN, have trust anchors of their own, by their operators' domains.
//!
//! A stand-alone non-public network (SNPN) is a PLMN ID and a NID, and
//! another network than the PLMN with that ID (ADR 0027). Here "PLMN" is
//! either.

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

/// Whether `nid` is a NID: 11 hexadecimal digits (TS 23.003 §12.7).
pub fn is_nid(nid: &str) -> bool {
    nid.len() == 11 && nid.bytes().all(|b| b.is_ascii_hexdigit())
}

/// A PLMN as its domain names it (TS 23.003 §28.2): `mnc<MNC>.mcc<MCC>`,
/// the MNC padded to three digits. So 001-01 and 001-001 are the same. An
/// SNPN has `nid<NID>.` before it, in lower case.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PlmnDomain(String);

impl PlmnDomain {
    /// Of a PLMN ID's MCC (3 digits) and MNC (2 or 3).
    pub fn new(mcc: &str, mnc: &str) -> Option<Self> {
        let digits = |s: &str, len: &[usize]| len.contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit());
        (digits(mcc, &[3]) && digits(mnc, &[2, 3])).then(|| PlmnDomain(format!("mnc{mnc:0>3}.mcc{mcc}")))
    }

    /// Of an SNPN's ID: a PLMN ID, and a NID of 11 hexadecimal digits (TS
    /// 23.003 §12.7).
    pub fn snpn(mcc: &str, mnc: &str, nid: &str) -> Option<Self> {
        let plmn = PlmnDomain::new(mcc, mnc).filter(|_| is_nid(nid))?;
        Some(PlmnDomain(format!("nid{}.{}", nid.to_ascii_lowercase(), plmn.0)))
    }

    /// Of a `PlmnId` or `PlmnIdNid` (TS 29.571).
    pub fn of_json(id: &serde_json::Value) -> Option<Self> {
        let (mcc, mnc) = (id["mcc"].as_str()?, id["mnc"].as_str()?);
        match &id["nid"] {
            serde_json::Value::Null => PlmnDomain::new(mcc, mnc),
            nid => PlmnDomain::snpn(mcc, mnc, nid.as_str()?),
        }
    }

    /// Of an FQDN under `mnc<MNC>.mcc<MCC>.3gppnetwork.org`, or an SNPN's
    /// `nid<NID>.mnc…` (TS 23.003 §28.18).
    pub fn of_fqdn(fqdn: &str) -> Option<Self> {
        let fqdn = fqdn.trim_end_matches('.').to_ascii_lowercase();
        let mut labels = fqdn.strip_suffix(".3gppnetwork.org")?.rsplit('.');
        let mcc = labels.next()?.strip_prefix("mcc")?;
        let mnc = labels.next()?.strip_prefix("mnc")?;
        if mnc.len() != 3 {
            return None;
        }
        match labels.next().and_then(|l| l.strip_prefix("nid")) {
            Some(nid) => PlmnDomain::snpn(mcc, mnc, nid),
            None => PlmnDomain::new(mcc, mnc),
        }
    }
}

impl PlmnDomain {
    /// The MCC, and the MNC in three digits.
    pub fn parts(&self) -> (&str, &str) {
        let plmn = self.0.split_once(".mnc").map_or(self.0.as_str(), |_| &self.0[15..]);
        let (mnc, mcc) = plmn.split_once('.').expect("as made in new");
        (&mcc[3..], &mnc[3..])
    }

    /// The NID, if it is an SNPN.
    pub fn nid(&self) -> Option<&str> {
        self.0.strip_prefix("nid").map(|rest| &rest[..11])
    }

    /// The same as a `PlmnId`, or an SNPN's `PlmnIdNid`.
    pub fn to_json(&self) -> serde_json::Value {
        let (mcc, mnc) = self.parts();
        let mut id = serde_json::json!({ "mcc": mcc, "mnc": mnc });
        if let Some(nid) = self.nid() {
            id["nid"] = nid.into();
        }
        id
    }

    /// The same as a configuration has it.
    pub fn id(&self) -> Plmn {
        let (mcc, mnc) = self.parts();
        Plmn {
            mcc: mcc.to_string(),
            mnc: mnc.to_string(),
            nid: self.nid().map(str::to_string),
        }
    }

    /// Whether its PLMN ID is `other`'s, whatever their NIDs.
    fn has_plmn_id_of(&self, other: &PlmnDomain) -> bool {
        self.parts() == other.parts()
    }
}

impl std::fmt::Display for PlmnDomain {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// A PLMN ID, or with a NID an SNPN's ID, as configurations give it, and
/// as `PlmnId` and `PlmnIdNid` have it (TS 29.571).
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct Plmn {
    pub mcc: String,
    pub mnc: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nid: Option<String>,
}

impl Plmn {
    pub fn domain(&self) -> Option<PlmnDomain> {
        match &self.nid {
            Some(nid) => PlmnDomain::snpn(&self.mcc, &self.mnc, nid),
            None => PlmnDomain::new(&self.mcc, &self.mnc),
        }
    }
}

/// As `3gpp-Sbi-Originating-Network-Id` has it: `<MCC>-<MNC>[-<NID>]`.
impl std::fmt::Display for Plmn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}-{}", self.mcc, self.mnc)?;
        self.nid.iter().try_for_each(|nid| write!(f, "-{nid}"))
    }
}

/// Whether `fqdn` is `domain` or under it.
pub fn is_under(fqdn: &str, domain: &str) -> bool {
    let (fqdn, domain) = (fqdn.to_ascii_lowercase(), domain.to_ascii_lowercase());
    fqdn.strip_suffix(&domain)
        .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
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
    /// Or the domain of an RI's operator.
    intermediary: Option<String>,
    servers: Arc<WebPkiServerVerifier>,
    clients: Arc<dyn ClientCertVerifier>,
}

impl std::fmt::Debug for PlmnAnchors {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let names = self.anchors.iter().map(|a| (&a.plmns, &a.intermediary));
        f.debug_list().entries(names).finish()
    }
}

fn unfit(why: impl Into<String>) -> TlsError {
    TlsError::Verifier(why.into())
}

fn refused(why: impl Into<String>) -> rustls::Error {
    rustls::Error::General(why.into())
}

impl PlmnAnchors {
    /// From each trust anchor's PLMNs and root certificates (PEM). A PLMN
    /// is in at most one.
    pub fn new(anchors: &[(Vec<PlmnDomain>, &str)]) -> Result<Self, TlsError> {
        let mut all = PlmnAnchors {
            anchors: Vec::new(),
            hints: Vec::new(),
            provider: crate::tls::crypto_provider(),
            servers: Mutex::default(),
        };
        for (plmns, pem) in anchors {
            let first = plmns.first().ok_or_else(|| unfit("a trust anchor without a PLMN"))?;
            if let Some(p) = plmns.iter().find(|p| all.anchors.iter().any(|a| a.plmns.contains(p))) {
                return Err(unfit(format!("{p} is in more than one trust anchor")));
            }
            all.add(&first.to_string(), plmns.clone(), None, pem)?;
        }
        Ok(all)
    }

    /// With those of roaming intermediaries (TS 33.501 §13.1.2): the domain
    /// of each one's operator, and root certificates (PEM).
    pub fn with_intermediaries(mut self, anchors: &[(&str, &str)]) -> Result<Self, TlsError> {
        for (domain, pem) in anchors {
            let mut others = self.anchors.iter().filter_map(|a| a.intermediary.as_deref());
            if let Some(other) = others.find(|o| is_under(domain, o) || is_under(o, domain)) {
                return Err(unfit(format!("{domain} and {other} are not apart")));
            }
            self.add(domain, Vec::new(), Some(domain.to_string()), pem)?;
        }
        Ok(self)
    }

    fn add(&mut self, of: &str, plmns: Vec<PlmnDomain>, ri: Option<String>, pem: &str) -> Result<(), TlsError> {
        let mut roots = RootCertStore::empty();
        for certificate in CertificateDer::pem_slice_iter(pem.as_bytes()) {
            let certificate = certificate.map_err(|e| unfit(e.to_string()))?;
            roots.add(certificate).map_err(|e| unfit(e.to_string()))?;
        }
        if roots.is_empty() {
            return Err(unfit(format!("the trust anchor of {of} has no certificate")));
        }
        self.hints.extend(roots.subjects());
        let roots = Arc::new(roots);
        self.anchors.push(Anchor {
            plmns,
            intermediary: ri,
            servers: WebPkiServerVerifier::builder_with_provider(roots.clone(), self.provider.clone())
                .build()
                .map_err(|e| unfit(e.to_string()))?,
            clients: WebPkiClientVerifier::builder_with_provider(roots, self.provider.clone())
                .build()
                .map_err(|e| unfit(e.to_string()))?,
        });
        Ok(())
    }

    /// The trust anchor of the PLMNs a certificate names: all in one, or
    /// the certificate is refused.
    fn choose(&self, certificate: &CertificateDer<'_>) -> Result<(&Anchor, Vec<PlmnDomain>), rustls::Error> {
        let identity = Identity::of(certificate);
        let plmns = identity.plmns();
        let mut intermediaries = self.anchors.iter().filter(|a| {
            let domain = a.intermediary.as_deref();
            domain.is_some_and(|d| identity.dns_names.iter().any(|n| is_under(n, d)))
        });
        if let Some(anchor) = intermediaries.next() {
            // It speaks for no PLMN, and for one operator.
            if !plmns.is_empty() || intermediaries.next().is_some() {
                return Err(refused(
                    "a roaming intermediary's certificate names a PLMN or another intermediary",
                ));
            }
            return Ok((anchor, plmns));
        }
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

/// The PLMN a request comes from (TS 29.500 §5.2.3.2.15).
pub const ORIGINATING_NETWORK_ID: &str = "3gpp-sbi-originating-network-id";

/// What a request to another PLMN is for (TS 29.500 §5.2.3.3.11).
pub const INTERPLMN_PURPOSE: &str = "3gpp-sbi-interplmn-purpose";

/// The N32 purpose between an SNPN and another network (TS 29.573
/// §6.1.5.3.9). It must be named: a request that names none is for roaming
/// or mobility between PLMNs (TS 29.500 §6.14.3).
pub const SNPN_INTERCONNECT: &str = "SNPN_INTERCONNECT";

/// The `3gpp-Sbi-Interplmn-Purpose` of a request of an NF of type `nf_type`
/// in `own` to `other`, where it must say: if either is an SNPN.
pub fn purpose_between(own: &Plmn, other: &PlmnDomain, nf_type: &str) -> Option<String> {
    (own.nid.is_some() || other.nid().is_some()).then(|| format!("{SNPN_INTERCONNECT}: {nf_type}"))
}

/// The PLMN or SNPN in a `3gpp-Sbi-Originating-Network-Id`; `None` for
/// anything else.
pub fn originating_plmn(value: &str) -> Option<PlmnDomain> {
    let id = value.split(';').next()?.trim();
    let mut parts = id.split('-');
    let (mcc, mnc) = (parts.next()?, parts.next()?);
    let plmn = match parts.next() {
        Some(nid) => PlmnDomain::snpn(mcc, mnc, nid)?,
        None => PlmnDomain::new(mcc, mnc)?,
    };
    parts.next().is_none().then_some(plmn)
}

/// Whether a request that says it is about `network`'s own NF or network
/// may: one from another PLMN or SNPN, by the
/// `3gpp-Sbi-Originating-Network-Id` that the SEPPs verify, speaks for that
/// one only. `None` is a network whose ID is none.
pub fn speaks_for(headers: &http::HeaderMap, network: Option<&PlmnDomain>) -> bool {
    let Some(origin) = headers.get(ORIGINATING_NETWORK_ID) else {
        return true;
    };
    let origin = origin.to_str().ok().and_then(originating_plmn);
    origin.is_some() && origin.as_ref() == network
}

/// [`speaks_for`] a network of which only the PLMN ID is given, as in an
/// SMF's registration at the UDM (TS 29.503 `SmfRegistration`): an SNPN
/// speaks for its own PLMN ID.
pub fn speaks_for_plmn_id(headers: &http::HeaderMap, plmn: Option<&PlmnDomain>) -> bool {
    let Some(origin) = headers.get(ORIGINATING_NETWORK_ID) else {
        return true;
    };
    let origin = origin.to_str().ok().and_then(originating_plmn);
    origin
        .zip(plmn)
        .is_some_and(|(origin, plmn)| origin.has_plmn_id_of(plmn))
}

/// The PLMNs this process's NF serves, as configured ([`serves`]).
static OWN: std::sync::RwLock<Vec<PlmnDomain>> = std::sync::RwLock::new(Vec::new());

/// This process's NF serves `plmns`: tokens for producers of them are for
/// it ([`crate::oauth::verify`]).
pub fn serves(plmns: impl IntoIterator<Item = PlmnDomain>) {
    let mut own = OWN.write().unwrap_or_else(|e| e.into_inner());
    for plmn in plmns {
        if !own.contains(&plmn) {
            own.push(plmn);
        }
    }
}

/// Whether `plmn` is this process's NF's: configured, or in its
/// certificate's names. An NF that knows no PLMN takes any.
pub(crate) fn is_own(plmn: &PlmnDomain, certificate: &Identity) -> bool {
    let own = OWN.read().unwrap_or_else(|e| e.into_inner());
    let named = certificate.plmns();
    (own.is_empty() && named.is_empty()) || own.contains(plmn) || named.contains(plmn)
}

/// An NF's way to other PLMNs: the SEPPs of its own that reach them (TS
/// 29.500 §6.1.4.3.3), found at its NRF.
#[derive(Debug)]
pub(crate) struct Outside {
    own: Vec<PlmnDomain>,
    /// This NF's PLMN, in `3gpp-Sbi-Originating-Network-Id` and in its
    /// access token requests.
    pub(crate) plmn: Plmn,
    nf_type: String,
    nrf: crate::nrf::NrfClient,
}

impl Outside {
    /// For an NF of `nf_type` whose PLMNs are `nrf.plmns` and those its
    /// FQDN and its NRF's name; `None` if that is no PLMN.
    pub(crate) fn new(nf_type: &str, nrf: &crate::nrf::NrfConfig) -> Result<Option<Self>, crate::client::ClientError> {
        let nrf_host = reqwest::Url::parse(&nrf.api_root)
            .ok()
            .and_then(|u| u.host_str().map(str::to_string));
        let mut own: Vec<PlmnDomain> = nrf.plmns.iter().filter_map(Plmn::domain).collect();
        for name in [&nrf.fqdn, &nrf_host].into_iter().flatten() {
            own.extend(PlmnDomain::of_fqdn(name).filter(|p| !own.contains(p)));
        }
        let plmn = match (nrf.plmns.iter().find(|p| p.domain().is_some()), own.first()) {
            (Some(p), _) => p.clone(),
            (None, Some(p)) => p.id(),
            (None, None) => return Ok(None),
        };
        serves(own.iter().cloned());
        Ok(Some(Outside {
            own,
            plmn,
            nf_type: nf_type.to_string(),
            nrf: crate::nrf::NrfClient::new(crate::client::SbiClient::new()?, &nrf.api_root),
        }))
    }

    /// This NF's PLMN as `3gpp-Sbi-Originating-Network-Id` has it.
    pub(crate) fn origin(&self) -> String {
        self.plmn.to_string()
    }

    /// What a request to `other` is for, where it must say (TS 29.500
    /// §6.14.2): `<purpose>: <more>`.
    pub(crate) fn purpose(&self, other: &PlmnDomain) -> Option<String> {
        purpose_between(&self.plmn, other, &self.nf_type)
    }

    /// The PLMN `host` names, if it is another.
    pub(crate) fn other(&self, host: &str) -> Option<PlmnDomain> {
        PlmnDomain::of_fqdn(host).filter(|p| !self.own.contains(p))
    }

    /// The home PLMN of a subscriber (SUPI or SUCI), if it is another that
    /// a SEPP reaches. In an SNPN, it may be another SNPN that a SEPP
    /// reaches, if no PLMN with that PLMN ID is.
    pub(crate) async fn home(&self, supi_or_suci: &str) -> Option<PlmnDomain> {
        let plmns = homes(&self.own, supi_or_suci);
        for plmn in &plmns {
            if self.sepp(plmn).await.is_some() {
                return Some(plmn.clone());
            }
        }
        let by_plmn_id: Vec<PlmnDomain> = plmns.into_iter().filter(|p| p.nid().is_none()).collect();
        if by_plmn_id.is_empty() || !self.own.iter().any(|o| o.nid().is_some()) {
            return None;
        }
        let found = match self.nrf.discover_with("SEPP", &self.nf_type, &[], &[]).await {
            Ok(found) => found,
            Err(e) => {
                tracing::warn!(error = %e, "looking for SEPPs at the NRF failed");
                return None;
            }
        };
        let sepps: Vec<_> = found
            .nf_instances
            .iter()
            .filter_map(|p| serde_json::to_value(p).ok())
            .collect();
        match &snpns_of(&sepps, &by_plmn_id)[..] {
            [] => None,
            [snpn] => Some(snpn.clone()),
            several => {
                tracing::warn!(
                    ?several,
                    "several SNPNs have a subscriber's PLMN ID: its home is not known"
                );
                None
            }
        }
    }

    /// The apiRoot of a SEPP that reaches `plmn`, if the NRF has one.
    /// Boxed: the query is a request within one of the same client type.
    pub(crate) fn sepp<'a>(
        &'a self,
        plmn: &'a PlmnDomain,
    ) -> std::pin::Pin<Box<dyn Future<Output = Option<String>> + Send + 'a>> {
        Box::pin(self.find_sepp(plmn))
    }

    async fn find_sepp(&self, plmn: &PlmnDomain) -> Option<String> {
        let (mcc, mnc) = plmn.parts();
        // A two-digit MNC is padded in the domain, which does not say so.
        let mncs = [mnc.strip_prefix('0'), Some(mnc)];
        for mnc in mncs.into_iter().flatten() {
            let mut remote = serde_json::json!({ "mcc": mcc, "mnc": mnc });
            let mut parameter = "remote-plmn-id";
            if let Some(nid) = plmn.nid() {
                remote["nid"] = nid.into();
                parameter = "remote-snpn-id";
            }
            let found = self
                .nrf
                .discover_with("SEPP", &self.nf_type, &[], &[(parameter, remote.to_string())])
                .await;
            match found {
                Ok(found) => {
                    let mut sepps: Vec<_> = found
                        .nf_instances
                        .iter()
                        .filter_map(|p| serde_json::to_value(p).ok())
                        .collect();
                    sepps.sort_by_key(|p| p["priority"].as_i64().unwrap_or(i64::MAX));
                    if let Some(root) = sepps.iter().find_map(crate::nrf::sepp_api_root) {
                        return Some(root);
                    }
                }
                Err(e) => {
                    tracing::warn!(%plmn, error = %e, "looking for a SEPP at the NRF failed");
                    return None;
                }
            }
        }
        None
    }
}

/// The SNPNs that `sepps` (`NFProfile`s) reach and that have the PLMN ID of
/// one of `plmns`, each once: an IMSI says of an SNPN no more than that.
fn snpns_of(sepps: &[serde_json::Value], plmns: &[PlmnDomain]) -> Vec<PlmnDomain> {
    let mut found: Vec<PlmnDomain> = sepps
        .iter()
        .filter_map(|p| p["seppInfo"]["remoteSnpnList"].as_array())
        .flatten()
        .filter_map(PlmnDomain::of_json)
        .filter(|snpn| plmns.iter().any(|p| snpn.has_plmn_id_of(p)))
        .collect();
    found.sort();
    found.dedup();
    found
}

/// What the home PLMN of a subscriber may be, if it is none of `own`: a
/// SUCI names it, and an NAI's realm may (TS 23.003 §28.7.2). An IMSI does
/// not say whether its MNC has two digits or three, so it gives both; no
/// two PLMNs' IDs begin alike. One with the PLMN ID of an SNPN of `own` is
/// taken as that SNPN's own (TS 23.501 §6.3.4, NOTE 3).
fn homes(own: &[PlmnDomain], supi_or_suci: &str) -> Vec<PlmnDomain> {
    let not_own = |plmn: Option<PlmnDomain>| plmn.filter(|p| !own.contains(p)).into_iter().collect();
    if let Some(suci) = crate::suci::Suci::parse(supi_or_suci) {
        return not_own(match suci.home_network.split_once('-') {
            Some((mcc, mnc)) if suci.supi_type == 0 => {
                PlmnDomain::new(mcc, mnc).filter(|p| !own.iter().any(|o| o.has_plmn_id_of(p)))
            }
            _ => PlmnDomain::of_fqdn(suci.home_network),
        });
    }
    if let Some(nai) = supi_or_suci.strip_prefix("nai-") {
        return not_own(nai.rsplit_once('@').and_then(|(_, realm)| PlmnDomain::of_fqdn(realm)));
    }
    let Some(imsi) = supi_or_suci.strip_prefix("imsi-") else {
        return Vec::new();
    };
    let begins = |plmn: &PlmnDomain| {
        let (mcc, mnc) = plmn.parts();
        let two_digits = mnc.strip_prefix('0');
        imsi.strip_prefix(mcc)
            .is_some_and(|rest| rest.starts_with(mnc) || two_digits.is_some_and(|m| rest.starts_with(m)))
    };
    if own.iter().any(begins) {
        return Vec::new();
    }
    [3..5, 3..6]
        .into_iter()
        .filter_map(|mnc| PlmnDomain::new(imsi.get(..3)?, imsi.get(mnc)?))
        .collect()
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
            "sepp.5gc.nid000007ed9d.mnc001.mcc001.3gppnetwork.org",
            "sepp.5gc.nid000007ed9dx.mnc001.mcc001.3gppnetwork.org",
            "sepp.5gc.nid.mnc001.mcc001.3gppnetwork.org",
            "evilmnc001.mcc001.3gppnetwork.org",
            "10.0.0.1",
        ] {
            assert_eq!(PlmnDomain::of_fqdn(none), None, "{none}");
        }
        assert_eq!(PlmnDomain::new("1", "01"), None);
        assert_eq!(PlmnDomain::new("001", "x1"), None);
    }

    /// An SNPN is neither the PLMN with its PLMN ID nor another SNPN with
    /// it.
    #[test]
    fn snpns() {
        let snpn = PlmnDomain::snpn("999", "70", "000007ED9D5").unwrap();
        assert_eq!(snpn.to_string(), "nid000007ed9d5.mnc070.mcc999");
        assert_eq!((snpn.parts(), snpn.nid()), (("999", "070"), Some("000007ed9d5")));
        assert_eq!(
            PlmnDomain::of_fqdn("sepp.5gc.NID000007ed9D5.mnc070.mcc999.3gppnetwork.org"),
            Some(snpn.clone())
        );
        assert_eq!(originating_plmn("999-70-000007ed9d5"), Some(snpn.clone()));
        assert_eq!(PlmnDomain::of_json(&snpn.to_json()), Some(snpn.clone()));
        let configured = Plmn {
            mcc: "999".into(),
            mnc: "70".into(),
            nid: Some("000007ed9d5".into()),
        };
        assert_eq!(
            (configured.domain(), configured.to_string()),
            (Some(snpn.clone()), "999-70-000007ed9d5".into())
        );
        let plmn = PlmnDomain::new("999", "70").unwrap();
        assert_eq!((plmn.parts(), plmn.nid()), (("999", "070"), None));
        for other in [
            Some(plmn),
            PlmnDomain::snpn("999", "70", "000007ed9d6"),
            PlmnDomain::snpn("999", "71", "000007ed9d5"),
        ] {
            assert!(other.is_some_and(|o| o != snpn));
        }
        for bad in ["999-70-000007ed9d", "999-70-000007ed9d5-1", "999-70-"] {
            assert_eq!(originating_plmn(bad), None, "{bad}");
        }
        assert_eq!(
            PlmnDomain::of_json(&serde_json::json!({ "mcc": "999", "mnc": "70", "nid": 7 })),
            None
        );
    }

    /// Whose a subscriber is, for an SNPN; and for the PLMN with its ID.
    #[test]
    fn homes_of_an_snpns_ues() {
        let snpn = |nid: &str| PlmnDomain::snpn("999", "70", nid).unwrap();
        let own = [snpn("000007ed9d5")];
        for at_home in [
            "suci-0-999-70-0-0-0-0000000001",
            "imsi-999700000000001",
            "nai-robot@5gc.nid000007ed9d5.mnc070.mcc999.3gppnetwork.org",
        ] {
            assert_eq!(homes(&own, at_home), [], "{at_home}");
        }
        let plmn = PlmnDomain::new("999", "70").unwrap();
        assert_eq!(
            homes(&own, "nai-x@5gc.mnc070.mcc999.3gppnetwork.org"),
            std::slice::from_ref(&plmn)
        );
        assert_eq!(
            homes(&own, "nai-x@5gc.nid000007ed9d6.mnc070.mcc999.3gppnetwork.org"),
            [snpn("000007ed9d6")]
        );
        assert_eq!(
            homes(
                &[plmn],
                "suci-1-5gc.nid000007ed9d5.mnc070.mcc999.3gppnetwork.org-0-0-0-robot"
            ),
            own
        );
    }

    #[test]
    fn whom_a_request_speaks_for() {
        let from = |origin: Option<&'static str>| {
            let mut headers = http::HeaderMap::new();
            if let Some(origin) = origin {
                headers.insert(ORIGINATING_NETWORK_ID, http::HeaderValue::from_static(origin));
            }
            headers
        };
        let of = |mnc: &str| PlmnDomain::new("001", mnc);
        let speaks = |origin, network: Option<PlmnDomain>| speaks_for(&from(origin), network.as_ref());
        assert!(speaks(None, of("02")));
        assert!(speaks(Some("001-01"), of("01")));
        assert!(speaks(Some("001-001; src: SEPP"), of("01")));
        assert!(!speaks(Some("001-01"), of("02")));
        assert!(!speaks(Some("nonsense"), of("01")));
        assert!(!speaks(Some("nonsense"), None));
        let snpn = || PlmnDomain::snpn("001", "01", "000007ED9D5");
        assert!(speaks(Some("001-01-000007ed9d5"), snpn()));
        assert!(!speaks(Some("001-01"), snpn()), "the PLMN with its PLMN ID");
        assert!(!speaks(Some("001-01-000007ed9d5"), of("01")));
        let by_id = |origin, network: Option<PlmnDomain>| speaks_for_plmn_id(&from(origin), network.as_ref());
        assert!(by_id(None, None));
        assert!(by_id(Some("001-01-000007ed9d5"), of("01")));
        assert!(!by_id(Some("001-01-000007ed9d5"), of("02")));
        assert!(by_id(Some("001-01"), of("01")));
        assert!(!by_id(Some("001-01"), None));
        assert!(!by_id(Some("nonsense"), of("01")));
    }

    /// An IMSI names an SNPN by its PLMN ID alone.
    #[test]
    fn snpns_by_plmn_id() {
        let snpn = |mnc: &str, nid: &str| serde_json::json!({ "mcc": "999", "mnc": mnc, "nid": nid });
        let sepp = |snpns: &[serde_json::Value]| serde_json::json!({ "seppInfo": { "remoteSnpnList": snpns } });
        let (a, b) = (snpn("70", "000007ed9d5"), snpn("70", "000007ed9d6"));
        let other = snpn("71", "000007ed9d5");
        let wanted = [
            PlmnDomain::new("999", "70").unwrap(),
            PlmnDomain::new("999", "701").unwrap(),
        ];
        let found = |sepps: &[serde_json::Value]| snpns_of(sepps, &wanted);
        let domain = |id: &serde_json::Value| PlmnDomain::of_json(id).unwrap();
        // Of two SEPPs that reach the same.
        let same = [sepp(&[a.clone(), other.clone()]), sepp(std::slice::from_ref(&a))];
        assert_eq!(found(&same), [domain(&a)]);
        assert_eq!(found(&[sepp(&[a.clone(), b.clone()])]), [domain(&a), domain(&b)]);
        assert_eq!(found(&[sepp(&[other]), serde_json::json!({})]), []);
    }

    /// The certificate's PLMNs choose the roots: a partner's CA vouches for
    /// its own PLMNs only.
    #[test]
    fn a_partners_ca_is_trusted_for_its_plmns_only() {
        let fqdn = |mnc: &str| format!("sepp.5gc.mnc{mnc}.mcc999.3gppnetwork.org");
        let (a, b) = (TestCa::new("A"), TestCa::new("B"));
        let (ca_a, ca_b) = (a.certificate(), b.certificate());
        let plmn = |mnc: &str| PlmnDomain::new("999", mnc).unwrap();
        // An SNPN's is not the PLMN's with its ID, nor the other way.
        let snpn = PlmnDomain::snpn("999", "010", "000007ed9d5").unwrap();
        let of_snpn = format!("sepp.5gc.{snpn}.3gppnetwork.org");
        let anchors = PlmnAnchors::new(&[(vec![plmn("010")], &ca_a), (vec![snpn], &ca_b)]).unwrap();
        for (ca, name, ok) in [
            (&a, &fqdn("010"), true),
            (&b, &of_snpn, true),
            (&a, &of_snpn, false),
            (&b, &fqdn("010"), false),
        ] {
            let pem = ca.issue(&[name], None).certificate;
            let der = CertificateDer::from_pem_slice(pem.as_bytes()).unwrap();
            let verified = anchors.verify_client_cert(&der, &[], UnixTime::now());
            assert_eq!(verified.is_ok(), ok, "{name}");
        }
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

        // An intermediary's vouches for its operator's names only.
        let r = TestCa::new("R");
        let ca_r = r.certificate();
        let with = |domain: &str| {
            let plmns = PlmnAnchors::new(&[(vec![plmn("010")], ca_a.as_str())]).unwrap();
            plmns.with_intermediaries(&[("ipx.example", ca_r.as_str()), (domain, ca_b.as_str())])
        };
        let anchors = with("other.example").unwrap();
        let check = |ca: &TestCa, names: &[&str]| {
            let pem = ca.issue(names, None).certificate;
            let der = CertificateDer::from_pem_slice(pem.as_bytes()).unwrap();
            anchors.verify_client_cert(&der, &[], UnixTime::now()).is_ok()
        };
        assert!(check(&r, &["ri1.IPX.example"]) && check(&a, &[&fqdn("010")]));
        assert!(!check(&r, &[&fqdn("010")]) && !check(&a, &["ri1.ipx.example"]));
        assert!(!check(&b, &["ri1.ipx.example"]) && !check(&r, &["ri1.notipx.example"]));
        assert!(!check(&r, &["ri1.ipx.example", &fqdn("010")]));
        assert!(!check(&r, &["ri1.ipx.example", "ri1.other.example"]));
        assert!(with("ipx.example").is_err() && with("a.ipx.example").is_err() && with("example").is_err());

        assert!(PlmnAnchors::new(&[(vec![plmn("010")], &ca_a), (vec![plmn("010")], &ca_b)]).is_err());
        assert!(PlmnAnchors::new(&[(vec![plmn("010")], "")]).is_err());
        assert!(PlmnAnchors::new(&[(vec![], &ca_a)]).is_err());
    }

    #[test]
    fn an_nfs_own_plmns() {
        let config = |fqdn: Option<&str>, api_root: &str, plmns: &[(&str, &str)]| crate::nrf::NrfConfig {
            api_root: api_root.into(),
            fqdn: fqdn.map(str::to_string),
            plmns: plmns
                .iter()
                .map(|(mcc, mnc)| Plmn {
                    mcc: mcc.to_string(),
                    mnc: mnc.to_string(),
                    nid: None,
                })
                .collect(),
            ..Default::default()
        };
        let outside = |c: &crate::nrf::NrfConfig| Outside::new("AMF", c).unwrap();
        // An NF that knows none sends as if there were one PLMN.
        assert!(outside(&config(Some("amf.example.org"), "http://127.0.0.1:1", &[])).is_none());
        let o = outside(&config(
            None,
            "https://nrf.5gc.mnc001.mcc001.3gppnetwork.org",
            &[("999", "70")],
        ))
        .unwrap();
        assert_eq!(o.origin(), "999-70");
        for own in [
            "ausf.5gc.mnc001.mcc001.3gppnetwork.org",
            "ausf.5gc.mnc070.mcc999.3gppnetwork.org",
            "10.0.0.1",
            "x.org",
        ] {
            assert_eq!(o.other(own), None, "{own}");
        }
        assert_eq!(
            o.other("ausf.5gc.mnc071.mcc999.3gppnetwork.org"),
            PlmnDomain::new("999", "71")
        );
        let o = outside(&config(
            Some("amf.5gc.mnc001.mcc001.3gppnetwork.org"),
            "http://127.0.0.1:1",
            &[],
        ))
        .unwrap();
        assert_eq!(o.origin(), "001-001");
        let plmn = PlmnDomain::new("001", "02").unwrap();
        assert_eq!(o.purpose(&plmn), None);
        // An SNPN, by its name, and the PLMN with its ID.
        let snpn = "amf.5gc.nid000007ed9d5.mnc001.mcc001.3gppnetwork.org";
        let s = outside(&config(Some(snpn), "http://127.0.0.1:1", &[])).unwrap();
        assert_eq!(s.origin(), "001-001-000007ed9d5");
        assert_eq!(s.purpose(&plmn).unwrap(), "SNPN_INTERCONNECT: AMF");
        assert_eq!(
            (s.other(snpn), o.purpose(&o.other(snpn).unwrap())),
            (None, s.purpose(&plmn))
        );
        assert_eq!(
            s.other("ausf.5gc.mnc001.mcc001.3gppnetwork.org"),
            PlmnDomain::new("001", "01")
        );
    }

    #[test]
    fn home_plmns() {
        let plmn = |mcc: &str, mnc: &str| PlmnDomain::new(mcc, mnc).unwrap();
        let own = [plmn("999", "70"), plmn("310", "260")];
        for at_home in [
            "suci-0-999-70-0-0-0-0000000001",
            "imsi-999700000000001",
            "imsi-310260000000001",
            "nai-robot@5gc.mnc070.mcc999.3gppnetwork.org",
            // Of no PLMN that they name.
            "nai-robot@my-plant.example",
            "suci-1-my-plant.example-0-0-0-robot",
            "imei-350000000000006",
            "imsi-99",
        ] {
            assert_eq!(homes(&own, at_home), [], "{at_home}");
        }
        assert_eq!(homes(&own, "suci-0-999-71-0-0-0-0000000001"), [plmn("999", "71")]);
        assert_eq!(
            homes(&own, "suci-1-5gc.mnc071.mcc999.3gppnetwork.org-0-0-0-robot"),
            [plmn("999", "71")]
        );
        assert_eq!(
            homes(&own, "nai-robot@5gc.mnc071.mcc999.3gppnetwork.org"),
            [plmn("999", "71")]
        );
        assert_eq!(
            homes(&own, "imsi-310410000000001"),
            [plmn("310", "41"), plmn("310", "410")]
        );
    }

    #[test]
    fn a_producers_plmns_are_in_its_certificate() {
        let certificate = |name: &str| Identity {
            nf_instance_id: None,
            nf_types: vec![],
            dns_names: vec![name.into()],
        };
        let own = certificate("udm.5gc.mnc089.mcc999.3gppnetwork.org");
        assert!(is_own(&PlmnDomain::new("999", "89").unwrap(), &own));
        assert!(!is_own(&PlmnDomain::new("999", "88").unwrap(), &own));
        assert_eq!(originating_plmn("999-89; src: SEPP-x"), PlmnDomain::new("999", "89"));
    }
}
