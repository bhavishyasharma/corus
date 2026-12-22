//! Session control (TS 24.229 §5.4.3): requests from and to the users
//! registered with this S-CSCF.
//!
//! - Originating: a request the P-CSCF sent along the Service-Route
//!   (whose Route names this S-CSCF with `orig`). The served user is the
//!   P-Asserted-Identity, which must be registered here. Requests to
//!   users of the home domains or to international tel URIs go to the
//!   I-CSCF, which asks the HSS; local tel URIs, and international ones
//!   without an I-CSCF, to the BGCF (§5.4.3.2 step 10); others by
//!   RFC 3263.
//! - Terminating: a request the I-CSCF routed here for a user registered
//!   here: forked to each of its contacts, along each contact's Path,
//!   with P-Called-Party-ID. A P-CSCF that fails it starts P-CSCF
//!   restoration ([`crate::restoration`]).
//!
//! Before either, an initial request goes to the application servers
//! the served user's iFCs name ([`crate::isc`]). A request to a user not
//! registered here is served if an iFC for unregistered users matches:
//! the HSS assigns this S-CSCF for the unregistered services
//! (`UNREGISTERED_USER`), and the request goes to the AS; otherwise it
//! is answered 480.

use std::sync::Arc;
use std::time::Duration;

use corus_cscf::proxy::BranchFinal;
use corus_cscf::{ForwardOptions, Target, public_identity, reply};
use corus_sip::ims::{P_ASSERTED_IDENTITY, P_CALLED_PARTY_ID, RESTORATION_INFO};
use corus_sip::{Method, NameAddr, Request, ServerHandle, SipUri, Uri};

use crate::ifc::{self, Case, SessionCase};
use crate::isc::{self, Checking};
use crate::{Scscf, restoration};

/// Whether this S-CSCF's own Route marks the originating side (the
/// `orig` parameter of its Service-Route).
pub fn is_originating(route: &NameAddr) -> bool {
    route.uri.as_sip().is_some_and(|u| u.params.has("orig"))
}

/// Methods whose request outside a dialog creates one.
fn creates_dialog(method: &Method) -> bool {
    matches!(method, Method::Invite | Method::Subscribe | Method::Refer)
}

fn in_dialog(request: &Request) -> bool {
    request.to().ok().is_some_and(|t| t.tag().is_some())
}

pub fn options(scscf: &Scscf, request: &Request) -> ForwardOptions {
    ForwardOptions {
        record_route: (creates_dialog(&request.method) && !in_dialog(request)).then(|| scscf.proxy.record_route()),
        ..Default::default()
    }
}

/// A request from a served user (TS 24.229 §5.4.3.2).
pub async fn originating(scscf: &Scscf, server: ServerHandle, request: Request) {
    let served = request
        .name_addrs(P_ASSERTED_IDENTITY)
        .ok()
        .and_then(|ids| ids.into_iter().next())
        .map(|id| public_identity(&id.uri));
    let Some(served) = served else {
        server.respond(reply(&request, 403, "Forbidden"));
        return;
    };
    let Some(registration) = scscf.registrar.by_impu(&served) else {
        tracing::info!(%served, method = %request.method, "originating request from a user not registered here");
        server.respond(reply(&request, 403, "Forbidden"));
        return;
    };
    let (server, request) = if in_dialog(&request) {
        (server, request)
    } else {
        let filters = ifc::filters(&registration.profile, &served, &scscf.ifc_sets);
        let checking = Checking::new(SessionCase::OriginatingRegistered, served.clone(), filters, &request);
        match isc::services(scscf, server, request, checking).await {
            Some(next) => next,
            None => return,
        }
    };
    tracing::debug!(%served, to = %request.uri, method = %request.method, "originating");
    route_out(scscf, server, request).await;
}

/// An originating request after the ASs: to the I-CSCF for users of the
/// home domains and international tel URIs, to the BGCF for local tel
/// URIs and for international ones without an I-CSCF, else by RFC 3263.
pub async fn route_out(scscf: &Scscf, server: ServerHandle, request: Request) {
    // A local number is no user's identity (the HSS holds international
    // ones): the BGCF, which routes it if a route says so.
    if let Uri::Tel(t) = &request.uri
        && !t.number.starts_with('+')
    {
        to_bgcf(scscf, server, request).await;
        return;
    }
    let home_user = match &request.uri {
        Uri::Tel(_) => true,
        Uri::Sip(u) => {
            scscf.config.domains.is_empty()
                || scscf
                    .config
                    .domains
                    .iter()
                    .any(|d| d.eq_ignore_ascii_case(&u.host.to_string()))
        }
        Uri::Other(_) => false,
    };
    let target = match (&scscf.icscf, home_user) {
        (Some(icscf), true) => Target::as_is().via_routes(vec![icscf.clone()]),
        (None, true) if matches!(request.uri, Uri::Tel(_)) => {
            // No I-CSCF to ask and no ENUM yet.
            to_bgcf(scscf, server, request).await;
            return;
        }
        _ => Target::as_is(),
    };
    let options = options(scscf, &request);
    scscf.proxy.forward(server, request, vec![target], &options).await;
}

/// To the BGCF with the Request-URI unchanged, or 404 without one
/// (§5.4.3.2 step 10).
async fn to_bgcf(scscf: &Scscf, server: ServerHandle, request: Request) {
    let Some(bgcf) = &scscf.bgcf else {
        server.respond(reply(&request, 404, "Not Found"));
        return;
    };
    tracing::info!(to = %request.uri, method = %request.method, "to the BGCF");
    let options = options(scscf, &request);
    let target = Target::as_is().via_routes(vec![bgcf.clone()]);
    scscf.proxy.forward(server, request, vec![target], &options).await;
}

/// A request to a served user (TS 24.229 §5.4.3.3): the ASs, then its
/// contacts.
pub async fn terminating(scscf: &Scscf, server: ServerHandle, request: Request) {
    let impu = public_identity(&request.uri);
    let Some(registration) = scscf.registrar.by_impu(&impu) else {
        unregistered(scscf, server, request, impu).await;
        return;
    };
    let (server, request) = if in_dialog(&request) {
        (server, request)
    } else {
        let served = registration
            .impus
            .iter()
            .find(|i| crate::hss::same_identity(i, &impu))
            .cloned()
            .unwrap_or(impu);
        let filters = ifc::filters(&registration.profile, &served, &scscf.ifc_sets);
        let checking = Checking::new(SessionCase::TerminatingRegistered, served, filters, &request);
        match isc::services(scscf, server, request, checking).await {
            Some(next) => next,
            None => return,
        }
    };
    deliver(scscf, server, request, registration).await;
}

/// A request to a user not registered here: to the ASs of the iFCs for
/// unregistered users, if any matches. The HSS assigns this S-CSCF first.
async fn unregistered(scscf: &Scscf, server: ServerHandle, request: Request, impu: String) {
    let unavailable = |server: ServerHandle, request: &Request| {
        server.respond(reply(request, 480, "Temporarily Unavailable"));
    };
    let profile = match scscf.hss.profile(&impu).await {
        Ok(p) => p,
        Err(crate::hss::HssError::Refused(cause)) => {
            tracing::info!(%impu, %cause, "terminating request to an unknown user");
            server.respond(reply(&request, 404, "Not Found"));
            return;
        }
        Err(e) => {
            tracing::warn!(%impu, error = %e, "no profile for an unregistered user");
            unavailable(server, &request);
            return;
        }
    };
    let filters = ifc::filters(&profile, &impu, &scscf.ifc_sets);
    let case = SessionCase::TerminatingUnregistered;
    if !filters.iter().any(|f| ifc::matches(f, &request, Case::Session(case))) {
        unavailable(server, &request);
        return;
    }
    let body = serde_json::json!({
        "imsRegistrationType": "UNREGISTERED_USER",
        "cscfServerName": scscf.config.name,
        "scscfInstanceId": scscf.nf_instance_id,
    });
    if let Err(e) = scscf.hss.registration(&format!("impu-{impu}"), body).await {
        tracing::warn!(%impu, error = %e, "not assigned for the unregistered services");
        unavailable(server, &request);
        return;
    }
    let checking = Checking::new(case, impu, filters, &request);
    if let Some((server, request)) = isc::services(scscf, server, request, checking).await {
        unavailable(server, &request);
    }
}

/// A request to a registered user's contacts, after the ASs. With P-CSCF
/// restoration ([`restoration`]), a branch whose P-CSCF failed is
/// answered 480. Contacts behind a P-CSCF considered unreachable are not
/// tried (step 13E), or, by the PCF route, reached through the
/// alternative P-CSCF (step 13G).
pub async fn deliver(
    scscf: &Scscf,
    server: ServerHandle,
    mut request: Request,
    registration: crate::registrar::Registration,
) {
    let called = request.uri.clone();
    let impu = public_identity(&called);
    request
        .headers
        .set(P_CALLED_PARTY_ID, NameAddr::new(called).to_string());
    let invite = request.method == Method::Invite;
    let hss = scscf.config.restoration.hss_based;
    // The PCF route: for INVITEs, with an alternative P-CSCF and the IMSI.
    let alternative = scscf
        .alternative
        .clone()
        .filter(|_| invite)
        .zip(registration.imsi.as_ref());
    if let Some((_, imsi)) = &alternative {
        request.headers.set(RESTORATION_INFO, format!("IMSI=\"{imsi}\""));
    }
    let mut targets: Vec<Target> = Vec::new();
    let mut branches: Vec<Branch> = Vec::new();
    for b in &registration.bindings {
        let pcscf = restoration::pcscf_of(b).cloned();
        let failed = pcscf.as_ref().is_some_and(|p| scscf.unreachable.contains(p));
        let mut target = Target::uri(b.contact.uri.clone()).via_routes(b.path.clone());
        let mut via_alternative = false;
        if failed && let Some((route, _)) = &alternative {
            tracing::info!(%impu, contact = %b.contact.uri, "P-CSCF not working: to the alternative P-CSCF");
            target = Target::uri(b.contact.uri.clone()).via_routes(vec![route.clone()]);
            via_alternative = true;
        } else if failed && hss {
            tracing::info!(%impu, contact = %b.contact.uri, "P-CSCF unreachable: not tried");
            restoration::start(
                scscf.self_handle(),
                registration.impi.clone(),
                impu.clone(),
                b.contact.uri.clone(),
                pcscf,
                false,
                restoration::Route::Hss,
            );
            continue;
        }
        targets.push(target);
        branches.push(Branch {
            contact: b.contact.uri.clone(),
            pcscf,
            ics_server: restoration::ics_server(b),
            via_alternative,
        });
    }
    if targets.is_empty() && !registration.bindings.is_empty() {
        server.respond(reply(&request, 480, "Temporarily Unavailable"));
        return;
    }
    tracing::debug!(%impu, contacts = targets.len(), method = %request.method, "terminating");
    let mut options = options(scscf, &request);
    if hss || alternative.is_some() {
        let (me, impi) = (scscf.self_handle(), registration.impi.clone());
        // What goes to the alternative P-CSCF when a P-CSCF fails.
        let template = alternative.is_some().then(|| Box::new(request.clone()));
        options.answer_timeout = Some(Duration::from_millis(scscf.config.restoration.no_answer_ms));
        options.on_branch_final = Some(Arc::new(move |f: &mut BranchFinal<'_>| {
            let Some(branch) = branches.get(f.index) else {
                return;
            };
            let (route, mark) = if branch.via_alternative {
                // The alternative P-CSCF, without a binding for the UE, has
                // had the PCF restore it.
                if restoration::failure(f, invite, branch.ics_server).is_none() {
                    return;
                }
                (restoration::Route::Pcf { invite: None }, false)
            } else {
                let Some(failure) = restoration::failure(f, invite, branch.ics_server) else {
                    return;
                };
                tracing::info!(impu = %impu, contact = %branch.contact, status = f.response.status, ?failure, "P-CSCF failed");
                match &template {
                    Some(invite) => (
                        restoration::Route::Pcf {
                            invite: Some(invite.clone()),
                        },
                        true,
                    ),
                    None => (restoration::Route::Hss, failure == restoration::Failure::Silent),
                }
            };
            let r = &mut *f.response;
            r.status = 480;
            r.reason = "Temporarily Unavailable".to_owned();
            r.headers.remove_all(RESTORATION_INFO);
            r.headers.remove_all("Content-Type");
            r.body.clear();
            restoration::start(
                me.clone(),
                impi.clone(),
                impu.clone(),
                branch.contact.clone(),
                branch.pcscf.clone(),
                mark,
                route,
            );
        }));
    }
    scscf.proxy.forward(server, request, targets, &options).await;
}

/// What a terminating branch's final response is judged by.
struct Branch {
    contact: Uri,
    pcscf: Option<SipUri>,
    ics_server: bool,
    /// Sent to the alternative P-CSCF, its own being not working.
    via_alternative: bool,
}
