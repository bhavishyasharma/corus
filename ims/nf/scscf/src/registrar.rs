//! The registrar (TS 24.229 §5.4.1, TS 23.228 §5.2.2.3).
//!
//! A REGISTER without a valid answer is challenged with IMS AKA:
//! - a vector from the HSS (`Nhss_imsUEAU`);
//! - 401 with `WWW-Authenticate: Digest`, AKAv1-MD5, the nonce of RAND
//!   and AUTN, and `ck` and `ik` for the P-CSCF (TS 24.229 §5.4.1.2.1).
//!
//! An answer that verifies against XRES registers the contacts:
//! - the HSS records this S-CSCF (`Nhss_imsUECM`), and gives the profile
//!   (`Nhss_imsSDM`);
//! - 200 with the bindings, Path, Service-Route and P-Associated-URI
//!   (§5.4.1.2.2).
//!
//! `auts` instead of an answer resynchronises and challenges again. A
//! REGISTER the P-CSCF marks as integrity protected, from inside the
//! trust domain, by a UE registered already, needs no new challenge
//! (§5.4.1.2.1). Bindings expire, and the HSS hears when the last one
//! goes.
//!
//! Registrations live in memory. A restarted S-CSCF has lost them; the UE
//! registers again at its next refresh. Restoration through the UDSF
//! comes later.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use corus_cscf::reply;
use corus_sip::auth::{AKA_V1_MD5, Auth, IntegrityProtected, aka_nonce, hex};
use corus_sip::ims::{P_ASSOCIATED_URI, PATH, SERVICE_ROUTE, expires};
use corus_sip::{Contacts, NameAddr, Request, Response, ServerHandle, Uri};
use serde_json::{Value, json};

use crate::Scscf;
use crate::hss::{HssError, implicit_registration_set, same_identity};
use crate::ifc::RegisterType;

/// One contact of a registration (RFC 3261 §10.3).
#[derive(Debug, Clone)]
pub struct Binding {
    pub contact: NameAddr,
    pub expires: Instant,
    /// The Path the REGISTER carried (RFC 3327): the route to the UE.
    pub path: Vec<NameAddr>,
    pub call_id: String,
    pub cseq: u32,
    /// `+sip.instance` (RFC 5626).
    pub instance: Option<String>,
}

/// A registered user: one IMPI and the implicit registration set.
#[derive(Debug, Clone)]
pub struct Registration {
    pub impi: String,
    /// The implicit registration set, the default IMPU first.
    pub impus: Vec<String>,
    pub bindings: Vec<Binding>,
    /// The IMS profile from the HSS (TS 29.562 `ImsProfileData`).
    pub profile: Value,
    /// The IMSI, for PCF based P-CSCF restoration (TS 24.229 §5.4.1.2:
    /// it comes with the profile when the registration is accepted).
    pub imsi: Option<String>,
}

/// A challenge awaiting its answer.
#[derive(Debug, Clone)]
struct Pending {
    nonce: String,
    rand: [u8; 16],
    xres: Vec<u8>,
    expires: Instant,
}

#[derive(Debug, Default)]
pub struct Registrar {
    /// By IMPI.
    registrations: Mutex<HashMap<String, Registration>>,
    /// By IMPI.
    pending: Mutex<HashMap<String, Pending>>,
}

impl Registrar {
    /// The registration whose implicit registration set holds `impu`.
    pub fn by_impu(&self, impu: &str) -> Option<Registration> {
        self.registrations
            .lock()
            .expect("registrations")
            .values()
            .find(|r| r.impus.iter().any(|i| same_identity(i, impu)))
            .cloned()
    }

    /// How many IMPIs have `impu` registered.
    pub fn impis_of(&self, impu: &str) -> usize {
        self.registrations
            .lock()
            .expect("registrations")
            .values()
            .filter(|r| r.impus.iter().any(|i| same_identity(i, impu)))
            .count()
    }

    pub fn by_impi(&self, impi: &str) -> Option<Registration> {
        self.registrations.lock().expect("registrations").get(impi).cloned()
    }

    /// Removes a registration; returns it.
    pub fn remove(&self, impi: &str) -> Option<Registration> {
        self.registrations.lock().expect("registrations").remove(impi)
    }

    fn store(&self, registration: Registration) {
        self.registrations
            .lock()
            .expect("registrations")
            .insert(registration.impi.clone(), registration);
    }

    /// Drops expired bindings and challenges. Returns the registrations
    /// left with no binding, which are removed.
    pub fn expire(&self, now: Instant) -> Vec<Registration> {
        self.pending.lock().expect("pending").retain(|_, p| p.expires > now);
        let mut registrations = self.registrations.lock().expect("registrations");
        let mut gone = Vec::new();
        for r in registrations.values_mut() {
            r.bindings.retain(|b| b.expires > now);
        }
        registrations.retain(|_, r| {
            if r.bindings.is_empty() {
                gone.push(r.clone());
                false
            } else {
                true
            }
        });
        gone
    }
}

/// The public identity a REGISTER registers: the To URI.
fn impu_of(request: &Request) -> Option<String> {
    Some(corus_cscf::public_identity(&request.to().ok()?.uri))
}

/// The IMPI a SIP IMPU derives from when the REGISTER names none (the
/// reverse of TS 23.003 §13.4B, as the test and lab subscribers have it).
fn impi_from_impu(impu: &str) -> Option<String> {
    impu.strip_prefix("sip:").filter(|s| s.contains('@')).map(str::to_owned)
}

/// Handles a REGISTER for a served domain.
pub async fn register(scscf: &Scscf, server: ServerHandle, request: Request) {
    let response = handle(scscf, &server, &request).await;
    server.respond(response);
}

async fn handle(scscf: &Scscf, server: &ServerHandle, request: &Request) -> Response {
    let Some(impu) = impu_of(request) else {
        return reply(request, 400, "Bad Request");
    };
    let credentials = request
        .headers
        .get("Authorization")
        .and_then(|a| Auth::parse(a).ok())
        .filter(Auth::is_digest);
    let Some(impi) = credentials
        .as_ref()
        .and_then(|c| c.username().map(str::to_owned))
        .or_else(|| impi_from_impu(&impu))
    else {
        return reply(request, 403, "Forbidden");
    };
    let realm = match &request.uri {
        Uri::Sip(u) => u.host.to_string(),
        _ => return reply(request, 400, "Bad Request"),
    };
    // Only a P-CSCF inside the trust domain may say the request came
    // integrity protected.
    let trusted = scscf.trust.trusts(server.peer().addr.ip());
    let protected = trusted
        && credentials
            .as_ref()
            .and_then(Auth::integrity_protected)
            .is_some_and(|i| {
                matches!(
                    i,
                    IntegrityProtected::Yes
                        | IntegrityProtected::TlsYes
                        | IntegrityProtected::IpAssocYes
                        | IntegrityProtected::AuthDone
                )
            });

    let _guard = scscf.ue_lock(&impi).lock().await;
    let registrar = &scscf.registrar;
    let config = &scscf.config.registration;

    // Is this the answer to a challenge?
    let pending = registrar.pending.lock().expect("pending").get(&impi).cloned();
    let answer = credentials.as_ref().filter(|c| {
        pending
            .as_ref()
            .is_some_and(|p| c.nonce() == Some(p.nonce.as_str()) && p.expires > Instant::now())
    });
    let authenticated = match (answer, &pending) {
        (Some(c), Some(p)) => {
            registrar.pending.lock().expect("pending").remove(&impi);
            if let Some(auts) = c.auts() {
                tracing::info!(%impi, "AKA synchronisation failure: resynchronising");
                return challenge(scscf, request, &impi, &realm, Some((&p.rand, &auts))).await;
            }
            if !c.verify(&request.method, &p.xres, &request.body) {
                tracing::info!(%impi, "IMS AKA response does not verify");
                let body = json!({
                    "imsRegistrationType": "AUTHENTICATION_FAILURE",
                    "cscfServerName": scscf.config.name,
                    "impi": impi,
                });
                if let Err(e) = scscf.hss.registration(&format!("impu-{impu}"), body).await {
                    tracing::debug!(%impi, error = %e, "authentication failure not recorded");
                }
                return reply(request, 403, "Forbidden");
            }
            true
        }
        _ => {
            protected
                && registrar
                    .by_impi(&impi)
                    .is_some_and(|r| r.impus.iter().any(|i| same_identity(i, &impu)))
        }
    };
    if !authenticated {
        return challenge(scscf, request, &impi, &realm, None).await;
    }

    // Authenticated: update the bindings (RFC 3261 §10.3 steps 6 to 8).
    let default_expires = expires(&request.headers).ok().flatten();
    let contacts = match request.contacts() {
        Ok(c) => c,
        Err(_) => return reply(request, 400, "Bad Request"),
    };
    let call_id = request.call_id().unwrap_or_default().to_owned();
    let cseq = request.cseq().map(|c| c.seq).unwrap_or(0);
    let path = request.name_addrs(PATH).unwrap_or_default();
    let existing = registrar.by_impi(&impi);
    let mut bindings = existing.as_ref().map(|r| r.bindings.clone()).unwrap_or_default();
    let now = Instant::now();
    match contacts {
        None => {}
        Some(Contacts::Wildcard) => {
            if default_expires != Some(0) {
                return reply(request, 400, "Bad Request");
            }
            bindings.clear();
        }
        Some(Contacts::List(list)) => {
            for contact in list {
                let seconds = contact
                    .params
                    .value("expires")
                    .and_then(|e| e.trim().parse::<u64>().ok())
                    .map(|e| u32::try_from(e).unwrap_or(u32::MAX))
                    .or(default_expires)
                    .unwrap_or(config.default_expires);
                if seconds != 0 && seconds < config.min_expires {
                    let mut r = reply(request, 423, "Interval Too Brief");
                    r.headers.push("Min-Expires", config.min_expires.to_string());
                    return r;
                }
                let instance = contact.params.value("+sip.instance").map(str::to_owned);
                let same = |b: &Binding| match (&instance, &b.instance) {
                    (Some(a), Some(b)) => a == b,
                    _ => b.contact.uri == contact.uri,
                };
                if let Some(old) = bindings.iter().find(|b| same(b))
                    && old.call_id == call_id
                    && cseq <= old.cseq
                {
                    // An old REGISTER arriving late (§10.3 step 7).
                    continue;
                }
                bindings.retain(|b| !same(b));
                if seconds == 0 {
                    continue;
                }
                let seconds = seconds.min(config.max_expires);
                let mut contact = contact;
                contact.params.remove("expires");
                bindings.push(Binding {
                    contact,
                    expires: now + Duration::from_secs(seconds.into()),
                    path: path.clone(),
                    call_id: call_id.clone(),
                    cseq,
                    instance,
                });
            }
        }
    }

    if bindings.is_empty() {
        if existing.is_some() {
            if let Some(gone) = registrar.remove(&impi) {
                scscf.notifier.ended(scscf, &gone, crate::regevent::Ended::Unregistered);
                crate::isc::register(scscf, &gone, RegisterType::De, Some(request), None);
            }
            let body = json!({
                "imsRegistrationType": "USER_DEREGISTRATION",
                "cscfServerName": scscf.config.name,
            });
            if let Err(e) = scscf.hss.registration(&format!("impi-{impi}"), body).await {
                tracing::warn!(%impi, error = %e, "deregistration not recorded at the HSS");
            }
            tracing::info!(%impi, %impu, "deregistered");
        }
        let mut r = reply(request, 200, "OK");
        add_path(&mut r, request, &path);
        return r;
    }

    let kind = if existing.is_some() {
        RegisterType::Re
    } else {
        RegisterType::Initial
    };
    let registration = match existing {
        Some(mut r) => {
            r.bindings = bindings;
            r
        }
        None => match first_registration(scscf, &impi, &impu, bindings).await {
            Ok(r) => r,
            Err(HssError::Refused(cause)) => {
                tracing::info!(%impi, %impu, %cause, "registration refused by the HSS");
                return reply(request, 403, "Forbidden");
            }
            Err(e) => {
                tracing::warn!(%impi, %impu, error = %e, "registration failed");
                return reply(request, 500, "Server Internal Error");
            }
        },
    };
    let response = ok(scscf, request, &registration, &path);
    registrar.store(registration.clone());
    scscf.notifier.changed(scscf, &registration);
    crate::isc::register(scscf, &registration, kind, Some(request), Some(&response));
    tracing::info!(%impi, %impu, "registered");
    response
}

/// Records the registration at the HSS and fetches the profile.
async fn first_registration(
    scscf: &Scscf,
    impi: &str,
    impu: &str,
    bindings: Vec<Binding>,
) -> Result<Registration, HssError> {
    let body = json!({
        "imsRegistrationType": "INITIAL_REGISTRATION",
        "cscfServerName": scscf.config.name,
        "scscfInstanceId": scscf.nf_instance_id,
        "impi": impi,
        "deregCallbackUri": scscf.callback_uri,
    });
    let answer = scscf.hss.registration(&format!("impu-{impu}"), body).await?;
    let profile = scscf.hss.profile(impu).await?;
    let mut impus = implicit_registration_set(&profile, impu);
    if impus.len() <= 1
        && let Some(irs) = answer["irsImpus"].as_array()
    {
        impus = irs.iter().filter_map(|i| i.as_str().map(str::to_owned)).collect();
    }
    if !impus.iter().any(|i| same_identity(i, impu)) {
        impus.push(impu.to_owned());
    }
    let imsi = match scscf.alternative {
        Some(_) => scscf.hss.imsi(impu, impi).await.unwrap_or_else(|e| {
            tracing::debug!(%impi, error = %e, "no IMSI: no PCF based P-CSCF restoration");
            None
        }),
        None => None,
    };
    Ok(Registration {
        impi: impi.to_owned(),
        impus,
        bindings,
        profile,
        imsi,
    })
}

/// 401 with an IMS AKA challenge (TS 24.229 §5.4.1.2.1).
async fn challenge(
    scscf: &Scscf,
    request: &Request,
    impi: &str,
    realm: &str,
    resync: Option<(&[u8; 16], &[u8; 14])>,
) -> Response {
    let vector = match scscf.hss.vectors(impi, &scscf.config.name, 1, resync).await {
        Ok(mut v) => v.remove(0),
        Err(HssError::Refused(cause)) => {
            tracing::info!(%impi, %cause, "no vectors");
            return reply(request, 403, "Forbidden");
        }
        Err(e) => {
            tracing::warn!(%impi, error = %e, "no vectors");
            return reply(request, 500, "Server Internal Error");
        }
    };
    let nonce = aka_nonce(&vector.rand, &vector.autn);
    let mut auth = Auth::digest();
    auth.set_quoted("realm", realm);
    auth.set_quoted("nonce", &nonce);
    auth.set_token("algorithm", AKA_V1_MD5);
    auth.set_quoted("qop", "auth");
    auth.set_quoted("ck", &hex(&vector.ck));
    auth.set_quoted("ik", &hex(&vector.ik));
    let timeout = Duration::from_secs(scscf.config.registration.auth_timeout.into());
    scscf.registrar.pending.lock().expect("pending").insert(
        impi.to_owned(),
        Pending {
            nonce,
            rand: vector.rand,
            xres: vector.xres,
            expires: Instant::now() + timeout,
        },
    );
    let mut r = reply(request, 401, "Unauthorized");
    r.headers.push("WWW-Authenticate", auth.to_string());
    r
}

/// The 200 to a REGISTER (TS 24.229 §5.4.1.2.2).
fn ok(scscf: &Scscf, request: &Request, registration: &Registration, path: &[NameAddr]) -> Response {
    let mut r = reply(request, 200, "OK");
    let now = Instant::now();
    for b in &registration.bindings {
        let mut contact = b.contact.clone();
        let left = b.expires.saturating_duration_since(now).as_secs();
        contact.params.set("expires", Some(&left.to_string()));
        r.headers.push("Contact", contact.to_string());
    }
    add_path(&mut r, request, path);
    let mut route = scscf.proxy.record_route();
    if let Uri::Sip(u) = &mut route.uri {
        u.params.set("orig", None);
    }
    r.headers.push(SERVICE_ROUTE, route.to_string());
    let associated: Vec<String> = registration.impus.iter().map(|i| format!("<{i}>")).collect();
    r.headers.push(P_ASSOCIATED_URI, associated.join(", "));
    r
}

/// The Path of the REGISTER, back in the 200 (RFC 3327 §5.3).
fn add_path(response: &mut Response, request: &Request, path: &[NameAddr]) {
    if !path.is_empty() && corus_sip::ims::has_option_tag(&request.headers, "Supported", "path") {
        let list: Vec<String> = path.iter().map(NameAddr::to_string).collect();
        response.headers.push(PATH, list.join(", "));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identities() {
        assert_eq!(
            impi_from_impu("sip:001010000000001@ims.example").as_deref(),
            Some("001010000000001@ims.example")
        );
        assert_eq!(impi_from_impu("tel:+1555"), None);
    }
}
