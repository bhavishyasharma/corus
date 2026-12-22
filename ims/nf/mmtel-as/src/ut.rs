//! Ut (TS 24.623): the users manage their simservs settings over XCAP
//! (RFC 4825), here at the AS, which keeps them in the HSS as repository
//! data.
//!
//! - **Documents.** `{root}/simservs.ngn.etsi.org/users/{XUI}/simservs.xml`
//!   is the user's document, and `…/simservs.xml/~~/{selector}` an element
//!   in it ([`crate::xcap`]). GET, PUT and DELETE; the entity tag is the
//!   repository data's sequence number, for `If-Match` and
//!   `If-None-Match`.
//! - **Authentication.** HTTP digest with AKMA (TS 33.535 Annex B.1.2):
//!   the realm is `3GPP-bootstrapping-akma@{fqdn}`, the username the
//!   UE's A-KID and the password K_AF, in base64. The AS is an AKMA AF:
//!   it exchanges the A-KID for K_AF and the SUPI at the AAnF
//!   (`Naanf_AKMA_ApplicationKey_Get`), with AF_ID its FQDN and the Ua*
//!   identifier of HTTP digest, and keeps them until K_AF expires.
//! - **Authorization.** A user manages only the documents of its own
//!   public identities: the HSS lists the SUPI's IMSI among the XUI's
//!   private identities.
//! - **TLS.** With a certificate, Ut is HTTPS, which TS 33.535 Annex
//!   B.1.2 requires; the UEs present none. Without one, cleartext, for
//!   labs and tests.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::Context;
use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use base64::Engine;
use chrono::{DateTime, Utc};
use corus_crypto::akma;
use corus_sbi::client::{ClientError, SbiClient};
use corus_sbi::nrf::NrfClient;
use corus_sip::auth::Auth;
use http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header};
use md5::Md5;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;

use crate::MmtelAs;
use crate::config::UtConfig;
use crate::services::ServiceData;
use crate::xcap::{self, XcapError};

/// The XCAP application usage (ETSI TS 183 023 §6.2, TS 24.623).
pub const AUID: &str = "simservs.ngn.etsi.org";
/// The document's name.
pub const DOCUMENT: &str = "simservs.xml";
/// The document's media type (ETSI TS 183 023 §6.2).
pub const DOCUMENT_TYPE: &str = "application/simservs+xml";
/// An element's media type (RFC 4825 §15.2.1).
pub const ELEMENT_TYPE: &str = "application/xcap-el+xml";
/// The realm of AKMA digest (TS 33.535 Annex B.1.2), before `@` and
/// the AF's FQDN.
pub const REALM_PREFIX: &str = "3GPP-bootstrapping-akma";

/// How long a nonce is good for.
const NONCE_LIFETIME: Duration = Duration::from_secs(300);

/// A UE's AKMA keys from the AAnF.
#[derive(Debug, Clone)]
struct Key {
    kaf: [u8; 32],
    supi: Option<String>,
    expires: Option<DateTime<Utc>>,
    /// The XUIs found to be the user's.
    owns: HashSet<String>,
}

/// Ut's state.
#[derive(Debug)]
pub struct Ut {
    client: SbiClient,
    nrf: Option<NrfClient>,
    config: UtConfig,
    nonces: Mutex<HashMap<String, Instant>>,
    keys: Mutex<HashMap<String, Key>>,
}

impl Ut {
    pub fn new(client: SbiClient, nrf: Option<NrfClient>, config: UtConfig) -> Ut {
        Ut {
            client,
            nrf,
            config,
            nonces: Mutex::default(),
            keys: Mutex::default(),
        }
    }

    pub fn realm(&self) -> String {
        format!("{REALM_PREFIX}@{}", self.config.fqdn)
    }

    /// AF_ID (TS 33.535 Annex A.4).
    pub fn af_id(&self) -> Vec<u8> {
        akma::af_id(&self.config.fqdn, &akma::UA_HTTP_DIGEST)
    }

    fn nonce(&self) -> String {
        let mut bytes = [0u8; 16];
        getrandom::fill(&mut bytes).expect("the OS has randomness");
        let nonce = base64::engine::general_purpose::STANDARD.encode(bytes);
        let mut nonces = self.nonces.lock().unwrap();
        nonces.retain(|_, at| at.elapsed() < NONCE_LIFETIME);
        nonces.insert(nonce.clone(), Instant::now());
        nonce
    }

    /// 401 with a challenge for each algorithm.
    fn challenge(&self, stale: bool) -> Response {
        let realm = self.realm();
        let nonce = self.nonce();
        let mut headers = HeaderMap::new();
        for algorithm in ["SHA-256", "MD5"] {
            let mut c = Auth::digest();
            c.set_quoted("realm", &realm);
            c.set_quoted("nonce", &nonce);
            c.set_quoted("qop", "auth");
            c.set_token("algorithm", algorithm);
            if stale {
                c.set_token("stale", "true");
            }
            headers.append(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_str(&c.to_string()).expect("a header value"),
            );
        }
        (StatusCode::UNAUTHORIZED, headers).into_response()
    }

    /// The UE's K_AF and SUPI for its A-KID: kept, or from the AAnF.
    async fn key(&self, a_kid: &str) -> Result<Option<Key>, String> {
        if let Some(k) = self.keys.lock().unwrap().get(a_kid)
            && k.expires.is_none_or(|e| e > Utc::now())
        {
            return Ok(Some(k.clone()));
        }
        let root = self.aanf_api_root().await?;
        let af_id = String::from_utf8(self.af_id()).map_err(|e| e.to_string())?;
        let request = json!({ "afId": af_id, "aKId": a_kid });
        let data = match self
            .client
            .post::<_, Value>(&format!("{root}/naanf-akma/v1/retrieve-applicationkey"), &request)
            .await
        {
            Ok(r) => r.body,
            Err(ClientError::Problem(p)) if p.status == StatusCode::FORBIDDEN => return Ok(None),
            Err(e) => return Err(e.to_string()),
        };
        let Some(data) = data else {
            return Ok(None);
        };
        let Some(kaf) = data["kaf"]
            .as_str()
            .and_then(|k| hex::decode(k).ok())
            .and_then(|k| <[u8; 32]>::try_from(k).ok())
        else {
            return Err("the AAnF gave no K_AF".into());
        };
        let key = Key {
            kaf,
            supi: data["supi"].as_str().map(str::to_owned),
            expires: data["expiry"]
                .as_str()
                .and_then(|e| DateTime::parse_from_rfc3339(e).ok())
                .map(|e| e.with_timezone(&Utc)),
            owns: HashSet::new(),
        };
        let mut keys = self.keys.lock().unwrap();
        keys.retain(|_, k| k.expires.is_none_or(|e| e > Utc::now()));
        keys.insert(a_kid.to_owned(), key.clone());
        Ok(Some(key))
    }

    /// The AAnF: configured, or else discovered through the NRF
    /// (TS 33.535 §6.7).
    async fn aanf_api_root(&self) -> Result<String, String> {
        if let Some(root) = &self.config.aanf.api_root {
            return Ok(root.trim_end_matches('/').to_owned());
        }
        let nrf = self.nrf.as_ref().ok_or("no AAnF configured and no NRF")?;
        match nrf.discover_api_root("AANF", "IMS_AS", "naanf-akma").await {
            Ok(Some(root)) => Ok(root),
            Ok(None) => Err("no AAnF found through the NRF".into()),
            Err(e) => Err(format!("AAnF discovery failed: {e}")),
        }
    }

    /// Checks the request's digest credentials: the A-KID and the user's
    /// SUPI, or the response to send.
    async fn authenticate(
        &self,
        method: &Method,
        uri: &Uri,
        headers: &HeaderMap,
    ) -> Result<(String, String), Box<Response>> {
        let Some(credentials) = headers
            .get_all(header::AUTHORIZATION)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .filter_map(|v| Auth::parse(v).ok())
            .find(|a| a.is_digest() && a.realm() == Some(self.realm().as_str()))
        else {
            return Err(Box::new(self.challenge(false)));
        };
        let field = |name: &str| credentials.get(name).unwrap_or_default();
        let (a_kid, nonce, response) = (field("username"), field("nonce"), field("response"));
        if !self
            .nonces
            .lock()
            .unwrap()
            .get(nonce)
            .is_some_and(|at| at.elapsed() < NONCE_LIFETIME)
        {
            return Err(Box::new(self.challenge(true)));
        }
        let target = uri.path_and_query().map_or(uri.path(), |p| p.as_str());
        if field("uri") != target {
            return Err(Box::new(plain(
                StatusCode::BAD_REQUEST,
                "the digest uri is not the request's",
            )));
        }
        let key = match self.key(a_kid).await {
            Ok(Some(key)) => key,
            Ok(None) => {
                tracing::info!(a_kid, "Ut: an A-KID the AAnF does not know");
                // Without the realm, so that the UE does not retry with
                // the same key (TS 33.535 Annex B.1.2 step 6).
                return Err(Box::new(plain(StatusCode::FORBIDDEN, "no AKMA key for the A-KID")));
            }
            Err(e) => {
                tracing::warn!(a_kid, error = %e, "Ut: the AAnF could not be asked");
                return Err(Box::new(plain(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "the AAnF is unavailable",
                )));
            }
        };
        let password = base64::engine::general_purpose::STANDARD.encode(key.kaf);
        let expected = digest_response(
            credentials.algorithm().unwrap_or("MD5"),
            &[a_kid, &self.realm(), &password],
            &[method.as_str(), field("uri")],
            &[nonce, field("nc"), field("cnonce"), field("qop")],
        );
        let Some(expected) = expected else {
            return Err(Box::new(self.challenge(false)));
        };
        if field("qop") != "auth" || !bool::from(expected.as_bytes().ct_eq(response.as_bytes())) {
            tracing::info!(a_kid, "Ut: digest response does not verify");
            return Err(Box::new(self.challenge(false)));
        }
        let Some(supi) = key.supi else {
            return Err(Box::new(plain(StatusCode::FORBIDDEN, "no identity for the A-KID")));
        };
        Ok((a_kid.to_owned(), supi))
    }

    fn owns(&self, a_kid: &str, xui: &str) -> bool {
        self.keys
            .lock()
            .unwrap()
            .get(a_kid)
            .is_some_and(|k| k.owns.contains(xui))
    }

    fn found_owner(&self, a_kid: &str, xui: &str) {
        if let Some(k) = self.keys.lock().unwrap().get_mut(a_kid) {
            k.owns.insert(xui.to_owned());
        }
    }
}

/// The digest response (RFC 7616 §3.4.1, qop `auth`): KD(H(A1),
/// nonce:nc:cnonce:qop:H(A2)). None for an algorithm not supported.
pub fn digest_response(algorithm: &str, a1: &[&str], a2: &[&str], middle: &[&str]) -> Option<String> {
    let h: fn(&str) -> String = match algorithm.to_ascii_uppercase().as_str() {
        "MD5" => |s| hex::encode(Md5::digest(s.as_bytes())),
        "SHA-256" => |s| hex::encode(Sha256::digest(s.as_bytes())),
        _ => return None,
    };
    let ha1 = h(&a1.join(":"));
    let ha2 = h(&a2.join(":"));
    Some(h(&format!("{ha1}:{}:{ha2}", middle.join(":"))))
}

fn plain(status: StatusCode, text: &'static str) -> Response {
    (status, text).into_response()
}

fn xcap_error(e: XcapError) -> Response {
    match e {
        XcapError::NotFound | XcapError::BadSelector => plain(StatusCode::NOT_FOUND, "no such node"),
        XcapError::Conflict(phrase) => {
            let element = if phrase == "no parent" {
                "<no-parent/>".to_string()
            } else if phrase == "not well-formed XML" {
                "<not-well-formed/>".to_string()
            } else {
                format!("<constraint-failure phrase=\"{phrase}\"/>")
            };
            (
                StatusCode::CONFLICT,
                [(header::CONTENT_TYPE, "application/xcap-error+xml")],
                format!(
                    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<xcap-error xmlns=\"urn:ietf:params:xml:ns:xcap-error\">{element}</xcap-error>\n"
                ),
            )
                .into_response()
        }
    }
}

/// The XUI and the node selector of a request path, percent-decoded.
pub fn parse_path(path: &str) -> Option<(String, Option<String>)> {
    let users = format!("/{AUID}/users/");
    let (_, rest) = path.split_once(&users)?;
    let document = format!("/{DOCUMENT}");
    let at = rest.find(&document)?;
    let xui = decode(&rest[..at])?;
    let after = &rest[at + document.len()..];
    if after.is_empty() {
        return Some((xui, None));
    }
    let selector = after.strip_prefix("/~~/")?;
    Some((xui, Some(decode(selector)?)))
}

fn decode(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = text.get(i + 1..i + 3)?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn etag(sequence: u64) -> String {
    format!("\"{sequence}\"")
}

/// The sequence number after `n` (65535 is followed by 1).
fn next(n: u64) -> u64 {
    if n >= 65535 { 1 } else { n + 1 }
}

/// Serves Ut on `listener` until `shutdown` completes.
pub async fn serve<F>(mmtel: Arc<MmtelAs>, listener: TcpListener, shutdown: F) -> anyhow::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let tls = match mmtel.config.ut.tls.clone() {
        Some(mut config) => {
            config.optional_client_certificate = true;
            Some(corus_sbi::tls::Tls::load(config).context("loading Ut's TLS certificate")?)
        }
        None => {
            tracing::warn!("Ut in cleartext: configure a certificate");
            None
        }
    };
    tracing::info!(addr = ?listener.local_addr().ok(), fqdn = mmtel.config.ut.fqdn, "Ut serving");
    // A renewed certificate takes effect without a restart.
    let reload = tls.as_ref().map(corus_sbi::tls::Tls::watch);
    let router = Router::new().fallback(handle).with_state(mmtel);
    let served = corus_sbi::server::serve_with(listener, router, tls, shutdown)
        .await
        .context("serving Ut");
    if let Some(reload) = reload {
        reload.abort();
    }
    served
}

async fn handle(
    State(mmtel): State<Arc<MmtelAs>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some((xui, selector)) = parse_path(uri.path()) else {
        return plain(StatusCode::NOT_FOUND, "not a simservs document");
    };
    let ut = &mmtel.ut;
    let (a_kid, supi) = match ut.authenticate(&method, &uri, &headers).await {
        Ok(who) => who,
        Err(response) => return *response,
    };
    if !ut.owns(&a_kid, &xui) {
        match mmtel.hss.belongs_to(&xui, &supi).await {
            Ok(true) => ut.found_owner(&a_kid, &xui),
            Ok(false) => {
                tracing::info!(%supi, %xui, "Ut: a document of another user");
                return plain(StatusCode::FORBIDDEN, "not your document");
            }
            Err(e) => {
                tracing::warn!(%xui, error = %e, "Ut: the HSS could not be asked");
                return plain(StatusCode::SERVICE_UNAVAILABLE, "the HSS is unavailable");
            }
        }
    }
    let current = match mmtel.hss.settings(&xui).await {
        Ok(current) => current,
        Err(e) => {
            tracing::warn!(%xui, error = %e, "Ut: the settings could not be read");
            return plain(StatusCode::SERVICE_UNAVAILABLE, "the HSS is unavailable");
        }
    };
    if let Some(response) = preconditions(&headers, current.as_ref(), &method, selector.as_deref()) {
        return response;
    }
    match method {
        Method::GET => get(current, selector),
        Method::PUT => {
            let Ok(text) = std::str::from_utf8(&body) else {
                return xcap_error(XcapError::Conflict("not well-formed XML"));
            };
            let (document, created) = match &selector {
                None => match xcap::check_document(text) {
                    Ok(()) => (text.to_owned(), current.is_none()),
                    Err(e) => return xcap_error(e),
                },
                Some(selector) => {
                    let base = current
                        .as_ref()
                        .map_or_else(xcap::empty_document, |c| c.document.clone());
                    match xcap::put(&base, selector, text) {
                        Ok(put) => put,
                        Err(e) => return xcap_error(e),
                    }
                }
            };
            write(&mmtel, &xui, current.as_ref(), document, created).await
        }
        Method::DELETE => match selector {
            None => match mmtel.hss.delete_settings(&xui).await {
                Ok(true) => {
                    mmtel.users.set_data(&xui, None);
                    StatusCode::OK.into_response()
                }
                Ok(false) => plain(StatusCode::NOT_FOUND, "no document"),
                Err(_) => plain(StatusCode::SERVICE_UNAVAILABLE, "the HSS is unavailable"),
            },
            Some(selector) => {
                let Some(c) = &current else {
                    return plain(StatusCode::NOT_FOUND, "no document");
                };
                match xcap::delete(&c.document, &selector) {
                    Ok(document) => write(&mmtel, &xui, current.as_ref(), document, false).await,
                    Err(e) => xcap_error(e),
                }
            }
        },
        _ => (StatusCode::METHOD_NOT_ALLOWED, [(header::ALLOW, "GET, PUT, DELETE")]).into_response(),
    }
}

/// `If-Match` and `If-None-Match` (RFC 4825 §7.11, RFC 9110 §13.1).
fn preconditions(
    headers: &HeaderMap,
    current: Option<&ServiceData>,
    method: &Method,
    selector: Option<&str>,
) -> Option<Response> {
    let tag = current.map(|c| etag(c.sequence));
    let matches = |value: &str| {
        value
            .split(',')
            .map(str::trim)
            .any(|t| t == "*" && tag.is_some() || tag.as_deref() == Some(t))
    };
    if let Some(v) = headers.get(header::IF_MATCH).and_then(|v| v.to_str().ok())
        && !matches(v)
    {
        return Some(StatusCode::PRECONDITION_FAILED.into_response());
    }
    if let Some(v) = headers.get(header::IF_NONE_MATCH).and_then(|v| v.to_str().ok()) {
        // `*` on an element: whether the element exists.
        let exists = match (v.trim(), selector, current) {
            ("*", Some(s), Some(c)) => xcap::get(&c.document, s).is_ok(),
            ("*", Some(_), None) => false,
            _ => matches(v),
        };
        if exists {
            let status = if *method == Method::GET {
                StatusCode::NOT_MODIFIED
            } else {
                StatusCode::PRECONDITION_FAILED
            };
            return Some(status.into_response());
        }
    }
    None
}

fn get(current: Option<ServiceData>, selector: Option<String>) -> Response {
    let Some(current) = current else {
        return plain(StatusCode::NOT_FOUND, "no document");
    };
    let tag = etag(current.sequence);
    match selector {
        None => (
            [(header::CONTENT_TYPE, DOCUMENT_TYPE), (header::ETAG, tag.as_str())],
            current.document,
        )
            .into_response(),
        Some(selector) => match xcap::get(&current.document, &selector) {
            Ok(element) => (
                [(header::CONTENT_TYPE, ELEMENT_TYPE), (header::ETAG, tag.as_str())],
                element,
            )
                .into_response(),
            Err(e) => xcap_error(e),
        },
    }
}

/// Stores the new document as the next version.
async fn write(mmtel: &MmtelAs, xui: &str, current: Option<&ServiceData>, document: String, created: bool) -> Response {
    let sequence = current.map_or(0, |c| next(c.sequence));
    match mmtel.hss.put_settings(xui, sequence, &document).await {
        Ok(true) => {
            tracing::info!(%xui, sequence, "Ut: settings stored");
            mmtel.users.set_data(xui, Some(ServiceData { sequence, document }));
            let status = if created { StatusCode::CREATED } else { StatusCode::OK };
            (status, [(header::ETAG, etag(sequence))]).into_response()
        }
        Ok(false) => plain(StatusCode::CONFLICT, "the settings changed meanwhile"),
        Err(e) => {
            tracing::warn!(%xui, error = %e, "Ut: the settings could not be stored");
            plain(StatusCode::SERVICE_UNAVAILABLE, "the HSS is unavailable")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths() {
        assert_eq!(
            parse_path("/xcap/simservs.ngn.etsi.org/users/sip:a%40ims.example.org/simservs.xml"),
            Some(("sip:a@ims.example.org".into(), None))
        );
        assert_eq!(
            parse_path(
                "/simservs.ngn.etsi.org/users/tel:+15550000001/simservs.xml/~~/simservs/communication-diversion/ruleset/rule%5B@id=%22cfu%22%5D"
            ),
            Some((
                "tel:+15550000001".into(),
                Some(r#"simservs/communication-diversion/ruleset/rule[@id="cfu"]"#.into())
            ))
        );
        assert_eq!(parse_path("/simservs.ngn.etsi.org/users/x/other.xml"), None);
        assert_eq!(parse_path("/simservs.ngn.etsi.org/users/x/simservs.xml/y"), None);
    }

    /// RFC 2617 §3.5's example: MD5 with qop `auth`.
    #[test]
    fn digest_example() {
        let response = digest_response(
            "MD5",
            &["Mufasa", "testrealm@host.com", "Circle Of Life"],
            &["GET", "/dir/index.html"],
            &["dcd98b7102dd2f0e8b11d0f600bfb0c093", "00000001", "0a4f113b", "auth"],
        );
        assert_eq!(response.as_deref(), Some("6629fae49393a05397450978507c4ef1"));
        assert!(digest_response("SHA-512-256", &[], &[], &[]).is_none());
    }
}
