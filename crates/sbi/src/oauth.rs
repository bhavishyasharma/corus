//! Token-based authorization (TS 33.501 §13.4.1; TS 29.500 §6.7.3): OAuth
//! 2.0 with the client credentials grant, the NRF the authorization server.
//!
//! - **Issuing** (the NRF, [`issue`]): an access token is a JWS signed
//!   with ES256 by the NRF's SBI certificate key, whose header names that
//!   certificate by its SHA-256 thumbprint, `x5t#S256` (TS 33.210
//!   §6.3.3.4). Its claims are TS 29.510's `AccessTokenClaims`: `iss` (the
//!   NRF's NF Instance ID), `sub` (the consumer's), `aud` (the producers'
//!   NF type, or their NF Instance IDs), `scope` (service names), `exp`
//!   and `iat`.
//! - **Checking** (producers, [`verify`]): the certificate the thumbprint
//!   names, from the NRF (`Nnrf_AccessToken_RetrieveKey`, TS 33.501
//!   §14.3.3) and kept, must chain to the trust anchors and be an NRF's
//!   whose NF Instance ID is `iss`; then the signature, `exp`, `aud`
//!   (this NF's type or ID), `scope` (the service), and `sub` (the client
//!   certificate's NF Instance ID, unless an SCP or a SEPP relays the request).
//! - **Using** (consumers, [`token`]): a token for a service is asked of
//!   the NRF with the process's identity (its certificate's NF Instance ID
//!   and type) and the producers' NF type, which the service's name gives,
//!   and kept until shortly before it expires. [`crate::client::SbiClient`]
//!   sends it with requests to a service whose profile has
//!   `oauth2Required`, and asks for a new one when a producer challenges
//!   it (401 with `WWW-Authenticate: Bearer`).
//!
//! Without the SBI's TLS identity there are no tokens.

use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, RwLock};
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::interconnect::{Plmn, PlmnDomain};
use crate::server::ClientIdentity;
use crate::tls::{Identity, Tls};

/// The access token endpoint, under the NRF's apiRoot (TS 29.510 §6.3).
pub const TOKEN_PATH: &str = "/oauth2/token";
/// The key retrieval endpoint (`Nnrf_AccessToken_RetrieveKey`).
pub const RETRIEVE_KEY_PATH: &str = "/oauth2/retrieve-key";
/// The JWS header parameter naming the signing certificate.
pub const THUMBPRINT: &str = "x5t#S256";

/// The NF type whose services a service name belongs to (TS 29.510
/// `ServiceName`: the API's prefix).
pub fn producer_nf_type(service: &str) -> Option<&'static str> {
    const PREFIXES: &[(&str, &str)] = &[
        ("namf-", "AMF"),
        ("nsmf-", "SMF"),
        ("nudm-", "UDM"),
        ("nausf-", "AUSF"),
        ("naanf-", "AANF"),
        ("nhss-", "HSS"),
        ("npcf-", "PCF"),
        ("nudr-", "UDR"),
        ("nnssf-", "NSSF"),
        ("nsmsf-", "SMSF"),
        ("nbsf-", "BSF"),
        ("nchf-", "CHF"),
        ("n5g-eir-", "5G_EIR"),
        ("nudsf-", "UDSF"),
        ("nnef-", "NEF"),
        ("nnrf-", "NRF"),
        ("nnwdaf-", "NWDAF"),
        ("nlmf-", "LMF"),
        ("ngmlc-", "GMLC"),
        ("nscp-", "SCP"),
        ("nsepp-", "SEPP"),
    ];
    PREFIXES.iter().find(|(p, _)| service.starts_with(p)).map(|(_, t)| *t)
}

/// The SHA-256 thumbprint of a certificate, base64url (RFC 7515 §4.1.8).
pub fn thumbprint(certificate: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(certificate))
}

/// Who the token is for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Audience {
    /// Any producer of this NF type.
    NfType(String),
    /// These producer instances.
    Instances(Vec<Uuid>),
}

/// What the NRF grants.
#[derive(Debug, Clone)]
pub struct Grant {
    pub subject: Uuid,
    pub audience: Audience,
    pub scope: Vec<String>,
    pub lifetime: Duration,
    /// The consumer's and the producer's PLMNs or SNPNs, if they differ
    /// (TS 33.501 §13.4.1.2.2).
    pub plmns: Option<(Plmn, Plmn)>,
}

/// An access token for `grant`, signed with `tls` (the NRF's identity) at
/// `now` (seconds since the epoch). None without an NF Instance ID or a
/// P-256 key to sign with.
pub fn issue(tls: &Tls, grant: &Grant, now: i64) -> Option<String> {
    let issuer = tls.nf_instance_id()?;
    let chain = tls.certificate_chain();
    let header = json!({ "alg": "ES256", "typ": "JWT", THUMBPRINT: thumbprint(chain.first()?) });
    let aud = match &grant.audience {
        Audience::NfType(t) => json!(t),
        Audience::Instances(ids) => json!(ids),
    };
    let mut claims = json!({
        "iss": issuer,
        "sub": grant.subject,
        "aud": aud,
        "scope": grant.scope.join(" "),
        "iat": now,
        "exp": now + i64::try_from(grant.lifetime.as_secs()).unwrap_or(i64::MAX),
    });
    if let Some((consumer, producer)) = &grant.plmns {
        for (of, network) in [("consumer", consumer), ("producer", producer)] {
            let kind = if network.nid.is_some() { "Snpn" } else { "Plmn" };
            claims[format!("{of}{kind}Id")] = json!(network);
        }
    }
    let input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header.to_string()),
        URL_SAFE_NO_PAD.encode(claims.to_string())
    );
    let signature = tls.sign_es256(input.as_bytes())?;
    Some(format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature)))
}

/// The claims of the valid access token a request came with: a request
/// extension, for handlers whose answer depends on its scopes.
#[derive(Debug, Clone)]
pub struct Claims(pub Value);

impl Claims {
    /// Whether the token grants `scope`.
    pub fn has_scope(&self, scope: &str) -> bool {
        self.0["scope"]
            .as_str()
            .is_some_and(|s| s.split(' ').any(|x| x == scope))
    }
}

/// Why a producer refuses a request (TS 29.500 §6.7.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// 401, without an `error`: no token, where one is required.
    Missing,
    /// 401 `invalid_token`: malformed, unverifiable, expired, not for this
    /// producer or consumer.
    Invalid(String),
    /// 403 `insufficient_scope`: not for this service.
    Scope(String),
}

/// An NRF's signing certificate (DER), as checked, and what it says.
type Key = (Vec<u8>, Identity);

/// The NRFs' signing certificates, by thumbprint.
static KEYS: std::sync::LazyLock<Mutex<HashMap<String, Key>>> = std::sync::LazyLock::new(Default::default);

/// The NRF this process uses: where it asks for tokens and keys.
static AUTHORIZATION_SERVER: RwLock<Option<String>> = RwLock::new(None);

/// Use the NRF at `api_root` as the authorization server.
pub fn set_authorization_server(api_root: &str) {
    *AUTHORIZATION_SERVER.write().unwrap_or_else(|e| e.into_inner()) = Some(api_root.trim_end_matches('/').to_string());
}

/// Use the NRF at `api_root` as the authorization server, unless one is
/// already: an NF that only discovers asks the NRF it discovers with.
pub fn default_authorization_server(api_root: &str) {
    let mut current = AUTHORIZATION_SERVER.write().unwrap_or_else(|e| e.into_inner());
    if current.is_none() {
        *current = Some(api_root.trim_end_matches('/').to_string());
    }
}

fn authorization_server() -> Option<String> {
    AUTHORIZATION_SERVER.read().unwrap_or_else(|e| e.into_inner()).clone()
}

/// Check `token` for a request to `service` from `client`, as this
/// process's producer (TS 33.501 §13.4.1.1.2 step 2). Returns the claims.
pub async fn verify(token: &str, service: &str, client: &ClientIdentity) -> Result<Value, Refusal> {
    let invalid = |why: &str| Refusal::Invalid(why.to_string());
    let tls = crate::tls::installed().ok_or_else(|| invalid("this NF has no TLS identity to check tokens with"))?;
    let mut parts = token.split('.');
    let (Some(h), Some(c), Some(s), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else {
        return Err(invalid("the token is malformed"));
    };
    let decode = |part: &str| -> Result<Value, Refusal> {
        let bytes = URL_SAFE_NO_PAD
            .decode(part)
            .map_err(|_| invalid("the token is malformed"))?;
        serde_json::from_slice(&bytes).map_err(|_| invalid("the token is malformed"))
    };
    let header = decode(h)?;
    let claims = decode(c)?;
    if header["alg"] != "ES256" {
        return Err(invalid("the token is not ES256"));
    }
    let thumb = header[THUMBPRINT]
        .as_str()
        .ok_or_else(|| invalid("the token names no certificate (x5t#S256)"))?;
    let issuer: Uuid = claims["iss"]
        .as_str()
        .and_then(|i| i.parse().ok())
        .ok_or_else(|| invalid("the token has no issuer"))?;
    let (certificate, identity) = signing_certificate(tls, issuer, thumb).await?;
    // Signed by an NRF, the one it says.
    if !identity.has_type("NRF") || identity.nf_instance_id != Some(issuer) {
        return Err(invalid("the token's certificate is not its issuer NRF's"));
    }
    let signature = URL_SAFE_NO_PAD
        .decode(s)
        .map_err(|_| invalid("the token is malformed"))?;
    crate::token::verify_with_certificate(&certificate, format!("{h}.{c}").as_bytes(), &signature)
        .map_err(|e| invalid(&e))?;

    let now = chrono_now();
    if claims["exp"].as_i64().is_none_or(|exp| exp <= now) {
        return Err(invalid("the token has expired"));
    }
    let me = tls.identity();
    let aud_ok = match &claims["aud"] {
        Value::String(t) => me.has_type(t),
        Value::Array(ids) => ids
            .iter()
            .any(|i| i.as_str().and_then(|i| i.parse().ok()) == me.nf_instance_id),
        _ => false,
    };
    if !aud_ok {
        return Err(invalid("the token is not for this NF"));
    }
    // For a producer of another PLMN than this NF's (TS 33.501
    // §13.4.1.2.2 step 2).
    match network_claim(&claims, "producer") {
        Ok(None) => {}
        Ok(Some(network)) if crate::interconnect::is_own(&network, &me) => {}
        _ => return Err(invalid("the token is for a producer of another PLMN")),
    }
    // In direct communication, the consumer's own (TS 33.501 §13.4.1.1.2).
    if let ClientIdentity::Certificate(client) = client
        && !client.is_relay()
        && claims["sub"].as_str().and_then(|s| s.parse().ok()) != client.nf_instance_id
    {
        return Err(invalid("the token is another NF's"));
    }
    let scoped = claims["scope"]
        .as_str()
        .is_some_and(|s| s.split(' ').any(|x| x == service));
    if !scoped {
        return Err(Refusal::Scope(format!("the token is not for {service}")));
    }
    Ok(claims)
}

/// A claim that names no network, or two.
#[derive(Debug)]
pub struct MalformedClaim;

/// The PLMN or SNPN that a token has for the "consumer" or the "producer"
/// (TS 29.510 `AccessTokenClaims`), if it says.
pub fn network_claim(claims: &Value, of: &str) -> Result<Option<PlmnDomain>, MalformedClaim> {
    let (plmn, snpn) = (&claims[format!("{of}PlmnId")], &claims[format!("{of}SnpnId")]);
    let network = match (plmn, snpn) {
        (Value::Null, Value::Null) => return Ok(None),
        (plmn, Value::Null) => PlmnDomain::of_json(plmn).filter(|p| p.nid().is_none()),
        (Value::Null, snpn) => PlmnDomain::of_json(snpn).filter(|p| p.nid().is_some()),
        _ => None,
    };
    network.map(Some).ok_or(MalformedClaim)
}

fn chrono_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// The NRF's certificate a thumbprint names: kept, else asked of the NRF
/// and checked against the trust anchors.
async fn signing_certificate(tls: &Tls, issuer: Uuid, thumb: &str) -> Result<(Vec<u8>, Identity), Refusal> {
    let invalid = |why: String| Refusal::Invalid(why);
    if let Some(found) = KEYS.lock().unwrap_or_else(|e| e.into_inner()).get(thumb) {
        return Ok(found.clone());
    }
    // The NRF's own tokens, for its own services: its own certificate.
    if tls.nf_instance_id() == Some(issuer)
        && let Some(own) = tls.certificate_chain().first()
        && thumbprint(own) == thumb
    {
        return Ok((own.to_vec(), tls.identity()));
    }
    let nrf = authorization_server().ok_or_else(|| invalid("no NRF to retrieve the token's key from".into()))?;
    let client = crate::client::SbiClient::new()
        .map_err(|e| invalid(e.to_string()))?
        .direct();
    let request = json!({ "issuer": issuer, "headerParameters": { THUMBPRINT: thumb } });
    let response = client
        .send_multipart::<_, Value>(http::Method::POST, &format!("{nrf}{RETRIEVE_KEY_PATH}"), &request, &[])
        .await
        .map_err(|e| invalid(format!("retrieving the token's key: {e}")))?;
    let body = response.body.ok_or_else(|| invalid("the NRF returned no key".into()))?;
    let id = body.json["x509Cert"]["contentId"].as_str().unwrap_or_default();
    let certificate = body
        .part(id)
        .map(|p| p.body.clone())
        .ok_or_else(|| invalid("the NRF returned no certificate".into()))?;
    if thumbprint(&certificate) != thumb {
        return Err(invalid("the NRF returned another certificate".into()));
    }
    let chain_id = body.json["certChain"]["contentId"].as_str().unwrap_or_default();
    let intermediates: Vec<Vec<u8>> = body
        .part(chain_id)
        .map(|p| {
            use rustls::pki_types::pem::PemObject;
            rustls::pki_types::CertificateDer::pem_slice_iter(&p.body)
                .filter_map(Result::ok)
                .map(|c| c.to_vec())
                .collect()
        })
        .unwrap_or_default();
    let identity = tls
        .verify_certificate(&certificate, &intermediates)
        .map_err(|e| invalid(format!("the token's certificate: {e}")))?;
    KEYS.lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(thumb.to_string(), (certificate.clone(), identity.clone()));
    Ok((certificate, identity))
}

/// A `WWW-Authenticate` challenge for a refusal at `realm` (the service's
/// URI, TS 29.500 §6.7.3); `scope` is what a 403 says the request needs.
pub fn challenge(refusal: &Refusal, realm: &str, scope: &str) -> String {
    match refusal {
        Refusal::Missing => format!("Bearer realm=\"{realm}\""),
        Refusal::Invalid(why) => format!(
            "Bearer realm=\"{realm}\", error=\"invalid_token\", error_description=\"{}\"",
            why.replace('"', "'")
        ),
        Refusal::Scope(why) => format!(
            "Bearer realm=\"{realm}\", error=\"insufficient_scope\", scope=\"{scope}\", error_description=\"{}\"",
            why.replace('"', "'")
        ),
    }
}

// The consumer's side.

/// Tokens by service name, until shortly before they expire.
static TOKENS: std::sync::LazyLock<Mutex<HashMap<String, (String, Instant)>>> =
    std::sync::LazyLock::new(Default::default);
/// Services whose producers' profiles have `oauth2Required`.
static REQUIRED: std::sync::LazyLock<RwLock<HashSet<String>>> = std::sync::LazyLock::new(Default::default);

/// Remember that a producer of `service` requires tokens (its profile's
/// `oauth2Required`).
pub fn learn_required(service: &str) {
    REQUIRED
        .write()
        .unwrap_or_else(|e| e.into_inner())
        .insert(service.to_string());
}

/// [`learn_required`], of a producer in another PLMN if `inter_plmn`.
pub(crate) fn learn_required_in(service: &str, inter_plmn: Option<&InterPlmn>) {
    learn_required(&key(service, inter_plmn));
}

/// Whether requests to `service` carry a token from the start.
pub(crate) fn required(service: &str, inter_plmn: Option<&InterPlmn>) -> bool {
    let required = REQUIRED.read().unwrap_or_else(|e| e.into_inner());
    required.contains(service) || required.contains(&key(service, inter_plmn))
}

/// A consumer's PLMN and the other it uses a service of.
#[derive(Debug, Clone)]
pub(crate) struct InterPlmn {
    pub requester: Plmn,
    pub target: PlmnDomain,
}

/// What is kept of `service`: by itself, or for each other PLMN.
fn key(service: &str, inter_plmn: Option<&InterPlmn>) -> String {
    match inter_plmn {
        Some(i) => format!("{service}@{}", i.target),
        None => service.to_string(),
    }
}

/// Why a consumer could not get a token.
#[derive(Debug, Clone, thiserror::Error)]
#[error("no access token for {service}: {why}")]
pub struct TokenUnavailable {
    pub service: String,
    pub why: String,
}

/// A token for `service`: kept, or (if `fresh`, or none is kept) asked of
/// the NRF (`Nnrf_AccessToken_Get`, TS 29.510 §5.4.2.2).
pub async fn token(service: &str, fresh: bool) -> Result<String, TokenUnavailable> {
    token_for(service, None, fresh).await
}

/// [`token`], for producers of another PLMN if `inter_plmn`: the NRF asks
/// that PLMN's.
pub(crate) async fn token_for(
    service: &str,
    inter_plmn: Option<&InterPlmn>,
    fresh: bool,
) -> Result<String, TokenUnavailable> {
    let kept = key(service, inter_plmn);
    let fail = |why: String| TokenUnavailable {
        service: service.to_string(),
        why,
    };
    if !fresh
        && let Some((token, until)) = TOKENS.lock().unwrap_or_else(|e| e.into_inner()).get(&kept)
        && Instant::now() < *until
    {
        return Ok(token.clone());
    }
    let tls = crate::tls::installed().ok_or_else(|| fail("no TLS identity".into()))?;
    let me = tls.identity();
    let id = me
        .nf_instance_id
        .ok_or_else(|| fail("the certificate names no NF instance".into()))?;
    let nf_type = me
        .nf_types
        .first()
        .ok_or_else(|| fail("the certificate names no NF type".into()))?;
    let target = producer_nf_type(service).ok_or_else(|| fail("an unknown producer type".into()))?;
    let nrf = authorization_server().ok_or_else(|| fail("no NRF".into()))?;
    // An SCP asks for what widens the service too: the complete profiles
    // (TS 29.510 §5.3.2.2.2, §5.2.2.5.2).
    let mut scope = vec![service.to_string()];
    if me.is_scp() {
        scope.extend(
            crate::scopes::of_service(service)
                .into_iter()
                .filter(|s| crate::scopes::widens(s))
                .map(str::to_string),
        );
    }
    let scope = scope.join(" ");
    let id = id.to_string();
    let mut form = vec![
        ("grant_type", "client_credentials"),
        ("nfInstanceId", &id),
        ("nfType", nf_type),
        ("targetNfType", target),
        ("scope", &scope),
    ];
    let networks = inter_plmn.map(|i| {
        let requester = match i.requester.nid {
            Some(_) => ("requesterSnpnList", json!([i.requester])),
            None => ("requesterPlmn", json!(i.requester)),
        };
        let target = if i.target.nid().is_some() {
            "targetSnpn"
        } else {
            "targetPlmn"
        };
        [requester, (target, i.target.to_json())].map(|(name, id)| (name, id.to_string()))
    });
    for (name, id) in networks.iter().flatten() {
        form.push((name, id));
    }
    let form = form
        .iter()
        .map(|(k, v)| format!("{k}={}", form_encode(v)))
        .collect::<Vec<_>>()
        .join("&");
    let client = crate::client::SbiClient::new()
        .map_err(|e| fail(e.to_string()))?
        .direct();
    let (status, _, body) = client
        .send_raw(
            http::Method::POST,
            &format!("{nrf}{TOKEN_PATH}"),
            Some(("application/x-www-form-urlencoded", form.into_bytes())),
            &[],
        )
        .await
        .map_err(|e| fail(e.to_string()))?;
    let body: Value = serde_json::from_slice(&body).unwrap_or_default();
    if !status.is_success() {
        return Err(fail(format!(
            "the NRF refused: {status} {}",
            body["error"].as_str().unwrap_or_default()
        )));
    }
    let token = body["access_token"]
        .as_str()
        .ok_or_else(|| fail("the NRF returned no token".into()))?
        .to_string();
    let lifetime = Duration::from_secs(body["expires_in"].as_u64().unwrap_or(60));
    // Renewed a little before it expires.
    let until = Instant::now() + lifetime.saturating_sub(Duration::from_secs(5).min(lifetime / 2));
    TOKENS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(kept, (token.clone(), until));
    tracing::debug!(%service, "access token obtained from the NRF");
    Ok(token)
}

/// `application/x-www-form-urlencoded` (RFC 3986 unreserved kept).
pub fn form_encode(value: &str) -> String {
    value
        .bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => (b as char).to_string(),
            b' ' => "+".to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// A certificate for a `RetrieveKeyRsp` part: DER, and its intermediates as
/// PEM.
pub fn key_parts(tls: &Tls, thumb: &str) -> Option<(Vec<u8>, Option<String>)> {
    let chain = tls.certificate_chain();
    let first = chain.first()?;
    if thumbprint(first) != thumb {
        return None;
    }
    let rest: String = chain[1..]
        .iter()
        .map(|c| {
            let b64 = STANDARD.encode(c);
            let lines: Vec<&str> = b64
                .as_bytes()
                .chunks(64)
                .map(|l| std::str::from_utf8(l).unwrap_or_default())
                .collect();
            format!(
                "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
                lines.join("\n")
            )
        })
        .collect();
    Some((first.to_vec(), (!rest.is_empty()).then_some(rest)))
}
