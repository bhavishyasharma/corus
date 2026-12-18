//! Session control (TS 24.229 §5.4.3): requests from and to the users
//! registered with this S-CSCF.
//!
//! - Originating: a request the P-CSCF sent along the Service-Route
//!   (whose Route names this S-CSCF with `orig`). The served user is the
//!   P-Asserted-Identity, which must be registered here. Requests to
//!   users of the home domains or to tel URIs go to the I-CSCF; others
//!   by RFC 3263.
//! - Terminating: a request the I-CSCF routed here for a user registered
//!   here: forked to each of its contacts, along each contact's Path,
//!   with P-Called-Party-ID. A P-CSCF that fails it starts P-CSCF
//!   restoration ([`crate::restoration`]).
//!
//! Initial filter criteria are not evaluated yet: there is no
//! application server to involve.

use std::sync::Arc;
use std::time::Duration;

use corus_cscf::proxy::BranchFinal;
use corus_cscf::{ForwardOptions, Target, public_identity, reply};
use corus_sip::ims::{P_ASSERTED_IDENTITY, P_CALLED_PARTY_ID, RESTORATION_INFO};
use corus_sip::{Method, NameAddr, Request, ServerHandle, SipUri, Uri};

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

fn options(scscf: &Scscf, request: &Request) -> ForwardOptions {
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
    if scscf.registrar.by_impu(&served).is_none() {
        tracing::info!(%served, method = %request.method, "originating request from a user not registered here");
        server.respond(reply(&request, 403, "Forbidden"));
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
            server.respond(reply(&request, 404, "Not Found"));
            return;
        }
        _ => Target::as_is(),
    };
    tracing::debug!(%served, to = %request.uri, method = %request.method, "originating");
    let options = options(scscf, &request);
    scscf.proxy.forward(server, request, vec![target], &options).await;
}

/// A request to a served user (TS 24.229 §5.4.3.3). With P-CSCF
/// restoration, contacts behind a P-CSCF considered unreachable are not
/// tried (step 13E), and a branch whose P-CSCF failed is answered 480
/// ([`restoration`]).
pub async fn terminating(scscf: &Scscf, server: ServerHandle, mut request: Request) {
    let called = request.uri.clone();
    let impu = public_identity(&called);
    let Some(registration) = scscf.registrar.by_impu(&impu) else {
        // Not registered here: services for unregistered users need an
        // application server.
        server.respond(reply(&request, 480, "Temporarily Unavailable"));
        return;
    };
    request
        .headers
        .set(P_CALLED_PARTY_ID, NameAddr::new(called).to_string());
    let restoring = scscf.config.restoration.hss_based;
    let mut targets: Vec<Target> = Vec::new();
    let mut branches: Vec<Branch> = Vec::new();
    for b in &registration.bindings {
        let pcscf = restoration::pcscf_of(b).cloned();
        if restoring && pcscf.as_ref().is_some_and(|p| scscf.unreachable.contains(p)) {
            tracing::info!(%impu, contact = %b.contact.uri, "P-CSCF unreachable: not tried");
            restoration::start(
                scscf.self_handle(),
                registration.impi.clone(),
                impu.clone(),
                b.contact.uri.clone(),
                pcscf,
                false,
            );
            continue;
        }
        targets.push(Target::uri(b.contact.uri.clone()).via_routes(b.path.clone()));
        branches.push(Branch {
            contact: b.contact.uri.clone(),
            pcscf,
            ics_server: restoration::ics_server(b),
        });
    }
    if targets.is_empty() && !registration.bindings.is_empty() {
        server.respond(reply(&request, 480, "Temporarily Unavailable"));
        return;
    }
    tracing::debug!(%impu, contacts = targets.len(), method = %request.method, "terminating");
    let mut options = options(scscf, &request);
    if restoring {
        let invite = request.method == Method::Invite;
        let (me, impi) = (scscf.self_handle(), registration.impi.clone());
        options.answer_timeout = Some(Duration::from_millis(scscf.config.restoration.no_answer_ms));
        options.on_branch_final = Some(Arc::new(move |f: &mut BranchFinal<'_>| {
            let Some(branch) = branches.get(f.index) else {
                return;
            };
            let Some(failure) = restoration::failure(f, invite, branch.ics_server) else {
                return;
            };
            tracing::info!(impu = %impu, contact = %branch.contact, status = f.response.status, ?failure, "P-CSCF failed");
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
                failure == restoration::Failure::Silent,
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
}
