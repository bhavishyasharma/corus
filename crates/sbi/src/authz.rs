//! Static authorization (TS 33.501 §13.3.0): without access tokens, "the
//! NF Service Producer shall check authorization of the NF Service Consumer
//! based on its local policy". The policy is the operator's ([`Policy`],
//! from the NF's `managedNFProfile`, TS 28.541): a service's consumers are
//!
//! 1. the `allowedNfTypes` of its entry in the policy's services, if any;
//! 2. else the NF's `allowedNfTypes`, if set;
//! 3. else the NF types TS 23.502 §5.2 names as the service's known or
//!    example consumers.
//!
//! - A producer refuses a request to one of its services whose client
//!   certificate names none of them (403). An SCP's requests pass: they may
//!   be other NFs' it forwards, authenticated hop by hop (§13.3.2.2). So
//!   do a SEPP's, which are another PLMN's NFs' (§13.3.3): the SEPP limits
//!   the services partners reach (ADR 0025).
//! - Its NF profile lists them as each service's `allowedNfTypes` (TS
//!   29.510 §6.1.6.2.3), so the NRF lets only them discover it (§13.3.1.3).
//! - In cleartext nothing is checked: NDS/IP or physical security
//!   authenticates (§13.1).
//! - A service with none of these has no restriction: the UDSF's, which
//!   "Any NF" uses, and those corus does not serve.
//! - A process runs one NF, so it has one policy ([`set_policy`]), which
//!   takes effect at once; [`crate::nrf::Registration`] then registers the
//!   NF's profile again.

use std::collections::BTreeMap;
use std::sync::RwLock;
use std::sync::atomic::{AtomicU64, Ordering};

use axum::extract::Request;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use http::StatusCode;

use crate::SbiError;
use crate::server::ClientIdentity;

/// The NF types TS 23.502 names as each service's consumers, by service
/// name (TS 29.510 `ServiceName`): the default policy.
const CONSUMERS: &[(&str, &[&str])] = &[
    // TS 23.502 table 5.2.2.1-1 (the AMF's).
    (
        "namf-comm",
        &["AMF", "SMF", "SMSF", "PCF", "NEF", "UDM", "LMF", "CBCF", "TSCTSF"],
    ),
    ("namf-evts", &["NEF", "SMF", "UDM", "NWDAF", "LMF", "GMLC", "TSCTSF"]),
    // Table 5.2.3.1-1 (the UDM's).
    (
        "nudm-sdm",
        &["AMF", "SMF", "SMSF", "NEF", "5G_DDNMF", "TSCTSF", "NWDAF", "GMLC"],
    ),
    // And the HSS (TS 23.632 §5.3: Nudm_UEAU_GetHssAv, and the UDM/HSS
    // based P-CSCF restoration trigger of Nudm_UECM).
    (
        "nudm-uecm",
        &[
            "AMF", "SMF", "SMSF", "NEF", "GMLC", "NWDAF", "TSCTSF", "SMS_GMSC", "HSS",
        ],
    ),
    ("nudm-ueau", &["AUSF", "HSS"]),
    ("nudm-ee", &["NEF", "NWDAF", "SMS_GMSC"]),
    // And the AMF, for the UE's privacy settings (TS 29.503 §5.6.2.2.2).
    ("nudm-pp", &["NEF", "AF", "AMF"]),
    ("nudm-mt", &["HSS"]),
    // Table 5.2.5.1-1 (the PCF's).
    ("npcf-am-policy-control", &["AMF"]),
    ("npcf-smpolicycontrol", &["SMF"]),
    // The P-CSCF is the IMS's AF (TS 23.228 §6.3), with an NF type of its
    // own.
    (
        "npcf-policyauthorization",
        &["AF", "NEF", "TSCTSF", "NWDAF", "PCF", "PCSCF"],
    ),
    ("npcf-ue-policy-control", &["AMF", "PCF"]),
    // Table 5.2.8.1-1 (the SMF's): V-SMF, I-SMF and H-SMF are SMFs.
    ("nsmf-pdusession", &["AMF", "SMF"]),
    // Table 5.2.9.1-1 (the SMSF's).
    ("nsmsf-sms", &["AMF", "SMS_GMSC", "IP_SM_GW", "SMS_ROUTER"]),
    // Table 5.2.10.1-1 (the AUSF's).
    ("nausf-auth", &["AMF"]),
    // TS 33.535 Table 7.1.1-1 (the AAnF's): the AUSF, the NEF and AFs in
    // the operator's network; the MMTel AS is such an AF, with an NF type
    // of its own.
    ("naanf-akma", &["AUSF", "NEF", "AF", "IMS_AS"]),
    ("nausf-sorprotection", &["UDM"]),
    ("nausf-upuprotection", &["UDM"]),
    // Table 5.2.12.1-1 (the UDR's Data Management).
    ("nudr-dr", &["UDM", "PCF", "NEF"]),
    // Table 5.2.13.1-1 (the BSF's).
    (
        "nbsf-management",
        &["PCF", "NEF", "AF", "NWDAF", "TSCTSF", "5G_DDNMF", "PCSCF"],
    ),
    // Table 5.2.16.1-1 (the NSSF's).
    ("nnssf-nsselection", &["AMF", "NSSF", "SMF", "NWDAF"]),
    ("nnssf-nssaiavailability", &["AMF", "NSSF"]),
    // §5.2.4.2.1: the 5G-EIR's service "can be consumed by AMF".
    ("n5g-eir-eic", &["AMF"]),
    // Table 5.2.17.1-1 (the CHF's).
    ("nchf-spendinglimitcontrol", &["PCF"]),
    // TS 32.290: the NFs with converged charging, TS 32.255 (SMF), 32.256
    // (AMF), 32.274 (SMSF) and 32.254 (NEF).
    ("nchf-convergedcharging", &["SMF", "AMF", "SMSF", "NEF"]),
    // TS 29.570 §5.2.1.1: the SCP's event exposure, "to other NFs (e.g.
    // NWDAF and DCCF)" (TS 23.288 §6.2.18).
    ("nscp-ee", &["NWDAF", "DCCF"]),
];

/// The NF types TS 23.502 names as `service`'s consumers, if any.
pub fn default_consumers(service: &str) -> Option<&'static [&'static str]> {
    CONSUMERS.iter().find(|(s, _)| *s == service).map(|(_, c)| *c)
}

/// The operator's policy: which NF types may consume this NF's services.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Policy {
    /// The NF's `allowedNfTypes`: for its services without their own.
    pub nf: Option<Vec<String>>,
    /// Each service's `allowedNfTypes`, by service name.
    pub services: BTreeMap<String, Vec<String>>,
    /// The SNPNs whose NFs may use this NF's services (`allowedSnpns`, TS
    /// 29.510 §6.1.6.2.2): none but its own, if not set.
    pub snpns: Option<Vec<crate::interconnect::Plmn>>,
    /// Each service's own, in place of the NF's.
    pub service_snpns: BTreeMap<String, Vec<crate::interconnect::Plmn>>,
    /// The services that require OAuth 2.0 access tokens (`oauth2Required`,
    /// TS 33.501 §13.4.1).
    pub oauth2: std::collections::BTreeSet<String>,
    /// The services whose operations are restricted, by service name
    /// (`allowedOperationsPerNfType` and `allowedOperationsPerNfInstance`,
    /// TS 29.510): with a token, an operation with additional scopes
    /// ([`crate::scopes`]) is served only if the token has them.
    pub operations: BTreeMap<String, crate::scopes::OperationRules>,
}

impl Policy {
    /// Where `service`'s consumers come from, and which they are.
    fn consumers(&self, service: &str) -> Option<(Source, Vec<String>)> {
        if let Some(types) = self.services.get(service) {
            return Some((Source::Service, types.clone()));
        }
        if let Some(types) = &self.nf {
            return Some((Source::Nf, types.clone()));
        }
        default_consumers(service).map(|c| (Source::Default, c.iter().map(|t| t.to_string()).collect()))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Source {
    Service,
    Nf,
    Default,
}

static POLICY: RwLock<Option<Policy>> = RwLock::new(None);
static GENERATION: AtomicU64 = AtomicU64::new(0);

/// Make `policy` this process's; returns whether it changed.
pub fn set_policy(policy: Policy) -> bool {
    let mut current = POLICY.write().unwrap_or_else(|e| e.into_inner());
    if current.as_ref().unwrap_or(&Policy::default()) == &policy {
        return false;
    }
    *current = Some(policy);
    GENERATION.fetch_add(1, Ordering::Relaxed);
    true
}

/// This process's policy.
pub fn policy() -> Policy {
    POLICY
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
        .unwrap_or_default()
}

/// How many times the policy has changed: a registration compares it.
pub(crate) fn generation() -> u64 {
    GENERATION.load(Ordering::Relaxed)
}

/// The NF types that may consume `service` under this process's policy, if
/// it is restricted.
pub fn consumers(service: &str) -> Option<Vec<String>> {
    policy().consumers(service).map(|(_, c)| c)
}

/// A service's `allowedNfTypes` for its NF profile: its own or the
/// default, not the NF's, which the profile carries itself.
pub(crate) fn service_allowed_nf_types(service: &str) -> Option<Vec<String>> {
    match policy().consumers(service)? {
        (Source::Nf, _) => None,
        (_, types) => Some(types),
    }
}

/// Middleware, over TLS (in cleartext, NDS/IP or physical security
/// authenticates, TS 33.501 §13.1):
///
/// - Token-based authorization (TS 29.500 §6.7.3): a request with an
///   access token is served only if the token is valid for the service
///   ([`crate::oauth::verify`]); one without is refused (401) where the
///   policy requires tokens (`oauth2Required`).
/// - Otherwise static authorization: refused (403) unless the client's
///   certificate names one of the service's consumers' NF types.
///
/// [`crate::server::serve`] applies it to every route; a proxy serving with
/// [`crate::server::serve_as_is`] applies it to its own services.
pub async fn authorize(client: ClientIdentity, mut request: Request, next: Next) -> Response {
    let service = request
        .uri()
        .path()
        .trim_start_matches('/')
        .split('/')
        .next()
        .unwrap_or("")
        .to_string();
    if matches!(client, ClientIdentity::Cleartext) || crate::oauth::producer_nf_type(&service).is_none() {
        return next.run(request).await;
    }
    let token = request
        .headers()
        .get(http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(|t| t.trim().to_string());
    let realm = format!(
        "{}://{}/{service}",
        crate::tls::scheme(),
        request
            .headers()
            .get(http::header::HOST)
            .and_then(|h| h.to_str().ok())
            .or_else(|| request.uri().authority().map(|a| a.as_str()))
            .unwrap_or_default()
    );
    match token {
        Some(token) => {
            let claims = match crate::oauth::verify(&token, &service, &client).await {
                Ok(claims) => claims,
                Err(refusal) => return refuse_token(&refusal, &realm, &service),
            };
            // The PLMN the request says it comes from is the token's
            // consumer's (TS 33.501 §13.4.1.2.2 step 2).
            let origin = request
                .headers()
                .get(crate::interconnect::ORIGINATING_NETWORK_ID)
                .and_then(|v| v.to_str().ok());
            let consumer = crate::oauth::network_claim(&claims, "consumer");
            let mismatch = match (origin, &consumer) {
                (_, Err(_)) => Some("the token names no network of its consumer's".to_string()),
                (Some(origin), Ok(Some(consumer))) => (crate::interconnect::originating_plmn(origin).as_ref()
                    != Some(consumer))
                .then(|| format!("the token's consumer is of {consumer}")),
                _ => None,
            };
            if let Some(why) = mismatch {
                return refuse_token(&crate::oauth::Refusal::Invalid(why), &realm, &service);
            }
            if let Some(needed) =
                missing_operation_scopes(&service, request.method().as_str(), request.uri().path(), &claims)
            {
                let refusal = crate::oauth::Refusal::Scope(format!("the operation needs the scope {needed}"));
                return refuse_token(&refusal, &realm, &format!("{service} {needed}"));
            }
            request.extensions_mut().insert(crate::oauth::Claims(claims));
            return next.run(request).await;
        }
        None if policy().oauth2.contains(&service) => {
            return refuse_token(&crate::oauth::Refusal::Missing, &realm, &service);
        }
        None => {}
    }
    let Some(allowed) = consumers(&service) else {
        return next.run(request).await;
    };
    let refused = match &client {
        ClientIdentity::Cleartext => None,
        ClientIdentity::Anonymous => Some("the client has no certificate".to_string()),
        ClientIdentity::Certificate(identity) if identity.is_relay() => None,
        ClientIdentity::Certificate(identity) if allowed.iter().any(|t| identity.has_type(t)) => None,
        ClientIdentity::Certificate(identity) => Some(format!(
            "{service} is for {allowed:?}; the client's certificate names {:?}",
            identity.nf_types
        )),
    };
    match refused {
        None => next.run(request).await,
        Some(detail) => {
            tracing::debug!(%service, %detail, "request refused");
            SbiError::without_cause(StatusCode::FORBIDDEN, detail).into_response()
        }
    }
}

/// Where the policy restricts `service`'s operations: the additional
/// scopes the operation needs that the token's `claims` lack (the first
/// alternative's), if any.
fn missing_operation_scopes(service: &str, method: &str, path: &str, claims: &serde_json::Value) -> Option<String> {
    if !policy().operations.contains_key(service) {
        return None;
    }
    let alternatives = crate::scopes::required(method, path)?;
    let held: Vec<&str> = claims["scope"].as_str().unwrap_or_default().split(' ').collect();
    if alternatives.iter().any(|a| a.iter().all(|s| held.contains(s))) {
        return None;
    }
    alternatives.first().map(|a| a.join(" "))
}

/// 401 or 403 with a `Bearer` challenge (TS 29.500 §6.7.3); `scope` is
/// what a 403 says the request needs.
fn refuse_token(refusal: &crate::oauth::Refusal, realm: &str, scope: &str) -> Response {
    use crate::oauth::Refusal;
    let (status, detail) = match refusal {
        Refusal::Missing => (StatusCode::UNAUTHORIZED, format!("{scope} requires an access token")),
        Refusal::Invalid(why) => (StatusCode::UNAUTHORIZED, why.clone()),
        Refusal::Scope(why) => (StatusCode::FORBIDDEN, why.clone()),
    };
    tracing::debug!(%scope, %detail, "request refused");
    let mut response = SbiError::without_cause(status, detail).into_response();
    if let Ok(value) = http::HeaderValue::from_str(&crate::oauth::challenge(refusal, realm, scope)) {
        response.headers_mut().insert(http::header::WWW_AUTHENTICATE, value);
    }
    response
}
