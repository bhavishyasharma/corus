//! P-CSCF restoration (TS 23.380 §5.4.2, §5.8.4, §5.8.5; TS 24.229
//! §5.4.3.3): UDM/HSS based, and PCF based for INVITEs.
//!
//! A terminating request shows that the UE's P-CSCF can no longer serve
//! it when the P-CSCF:
//! - answers 404: it has no binding for the UE, as after a restart;
//! - answers nothing, not even 100, to an INVITE within the configured
//!   time (shorter than timer B);
//! - is reported silent by the hop before it: 408 or 504 with
//!   `Restoration-Info: noresponse`, unless the UE registered as an ICS
//!   server (`+g.3gpp.ics="server"`), which may answer so itself.
//!
//! The S-CSCF then answers the branch 480 and starts restoration: it
//! unregisters the user at the HSS with `pcscfRestorationIndicator`,
//! which has the SMF give the UE another P-CSCF, and forgets the
//! registration; the UE registers again through the new P-CSCF.
//! A user whose IMPU only its IMPI has registered is set
//! `UNREGISTERED_USER`; otherwise that IMPI alone is deregistered
//! (`ADMINISTRATIVE_DEREGISTRATION`). If the HSS refuses (no NF could
//! restore), the registration stays.
//!
//! A P-CSCF that did not answer is considered unreachable: terminating
//! requests for its UEs are not sent to it but answered 480, and
//! restoration starts, until a request, REGISTER included, comes from it
//! (TS 23.380 §5.4.2.2.1).
//!
//! Silence is judged on INVITE only: a P-CSCF answers 100 to an INVITE at
//! once, but answers a non-INVITE only when the UE does.
//!
//! PCF based restoration (TS 23.380 §5.5.2 option a, §5.8.5.2), for
//! INVITEs when an alternative P-CSCF is configured and the HSS gave the
//! user's IMSI:
//! - every terminating INVITE carries `Restoration-Info` with the IMSI
//!   (TS 24.229 §5.4.3.3 step 13F), which P-CSCFs remove;
//! - a P-CSCF that answers 404, or nothing, is considered not working.
//!   The caller hears 480; the INVITE goes once more, to the alternative
//!   P-CSCF, which has no binding for the UE: it asks the UE's PCF to
//!   restore it (the PCF tells the SMF) and answers 404;
//! - later INVITEs for UEs of a P-CSCF not working go to the alternative
//!   P-CSCF instead (step 13G), with the same effect;
//! - the user is deregistered at the HSS (`ADMINISTRATIVE_DEREGISTRATION`
//!   of the IMPI, without the indicator: the HSS route is not taken too)
//!   and here.
//!
//! Not yet: holding the INVITE until the UE registers again (option b),
//! and the restoration ongoing timer.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Mutex, Weak};

use corus_cscf::proxy::BranchFinal;
use corus_sip::ims::RESTORATION_INFO;
use corus_sip::{NameAddr, Request, SipUri, Uri};
use serde_json::json;

use crate::Scscf;
use crate::regevent::Ended;
use crate::registrar::Binding;

/// The P-CSCF a binding's UE is reached through: the bottommost entry of
/// the Path it registered with (TS 24.229 §5.4.3.3 step 13E).
pub fn pcscf_of(binding: &Binding) -> Option<&SipUri> {
    binding.path.last().and_then(|p| p.uri.as_sip())
}

/// Whether the UE registered as an ICS server, whose own 408 or 504 may
/// carry `Restoration-Info` without its P-CSCF having failed.
pub fn ics_server(binding: &Binding) -> bool {
    binding
        .contact
        .params
        .value("+g.3gpp.ics")
        .is_some_and(|v| v.trim_matches('"').eq_ignore_ascii_case("server"))
}

/// `host:port` in lower case, the default port if absent.
fn key(uri: &SipUri) -> String {
    format!(
        "{}:{}",
        uri.host.to_string().to_ascii_lowercase(),
        uri.port.unwrap_or(corus_sip::PORT)
    )
}

/// What a branch's final response says about its P-CSCF.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    /// It answered 404: up, but without the UE.
    Lost,
    /// It did not answer: unreachable.
    Silent,
}

/// Whether the final response of a branch to a UE starts restoration.
pub fn failure(branch: &BranchFinal<'_>, invite: bool, ics_server: bool) -> Option<Failure> {
    let r = &branch.response;
    if !branch.answered {
        return invite.then_some(Failure::Silent);
    }
    if r.status == 404 {
        return Some(Failure::Lost);
    }
    let noresponse = r
        .headers
        .get_all(RESTORATION_INFO)
        .any(|v| v.trim().eq_ignore_ascii_case("noresponse"));
    (matches!(r.status, 408 | 504) && noresponse && !ics_server).then_some(Failure::Silent)
}

/// The P-CSCFs considered unreachable, by `host:port`, with the addresses
/// they resolved to.
#[derive(Debug, Default)]
pub struct Unreachable(Mutex<HashMap<String, Vec<SocketAddr>>>);

impl Unreachable {
    pub fn contains(&self, pcscf: &SipUri) -> bool {
        self.0.lock().expect("unreachable").contains_key(&key(pcscf))
    }

    fn mark(&self, pcscf: &SipUri, addrs: Vec<SocketAddr>) {
        tracing::warn!(pcscf = %key(pcscf), "P-CSCF considered unreachable");
        self.0.lock().expect("unreachable").insert(key(pcscf), addrs);
    }

    /// A request came from `peer`: if that is a P-CSCF considered
    /// unreachable (by its address, its Via, or the Path of a REGISTER),
    /// it is reachable again.
    pub fn heard_from(&self, peer: SocketAddr, request: &Request) {
        let mut map = self.0.lock().expect("unreachable");
        if map.is_empty() {
            return;
        }
        let mut names: Vec<String> = Vec::new();
        if let Some(via) = request.vias().ok().and_then(|v| v.into_iter().next()) {
            names.push(format!(
                "{}:{}",
                via.host.to_string().to_ascii_lowercase(),
                via.port.unwrap_or(corus_sip::PORT)
            ));
        }
        if let Some(Uri::Sip(path)) = request
            .name_addrs(corus_sip::ims::PATH)
            .ok()
            .and_then(|p| p.into_iter().last())
            .map(|p: NameAddr| p.uri)
        {
            names.push(key(&path));
        }
        map.retain(|name, addrs| {
            let back = addrs.contains(&peer) || names.contains(name);
            if back {
                tracing::info!(pcscf = %name, "P-CSCF reachable again");
            }
            !back
        });
    }
}

/// How a user is restored.
#[derive(Debug, Clone)]
pub enum Route {
    /// The HSS has the UDM tell the SMF: the user is unregistered with
    /// `pcscfRestorationIndicator`.
    Hss,
    /// The alternative P-CSCF has the PCF tell the SMF: this INVITE, if
    /// any, goes to it; the user is deregistered.
    Pcf { invite: Option<Box<Request>> },
}

/// Starts restoration for the user `impu` whose registration `impi`
/// reached it at `contact` through `pcscf`; with `mark`, the P-CSCF is
/// considered unreachable (not working) first.
pub fn start(
    scscf: Weak<Scscf>,
    impi: String,
    impu: String,
    contact: Uri,
    pcscf: Option<SipUri>,
    mark: bool,
    route: Route,
) {
    tokio::spawn(async move {
        let Some(scscf) = scscf.upgrade() else {
            return;
        };
        if mark && let Some(pcscf) = &pcscf {
            let addrs = scscf
                .proxy
                .locator()
                .locate(pcscf)
                .await
                .map(|peers| peers.into_iter().map(|p| p.addr).collect())
                .unwrap_or_default();
            scscf.unreachable.mark(pcscf, addrs);
        }
        if let Route::Pcf { invite: Some(invite) } = &route {
            to_alternative(&scscf, (**invite).clone(), &contact).await;
        }
        restore(&scscf, &impi, &impu, &contact, &route).await;
    });
}

/// Sends the INVITE for the UE at `contact` to the alternative P-CSCF
/// (TS 23.380 §5.5.2 step 2a), and waits for its final response.
async fn to_alternative(scscf: &Scscf, mut invite: Request, contact: &Uri) {
    let Some(alternative) = &scscf.alternative else {
        return;
    };
    let Some(uri) = alternative.uri.as_sip() else {
        return;
    };
    let peer = match scscf.proxy.locator().locate(uri).await {
        Ok(peers) if !peers.is_empty() => peers[0].clone(),
        other => {
            tracing::warn!(alternative = %uri, result = ?other.map(|_| ()), "alternative P-CSCF not found");
            return;
        }
    };
    invite.uri = contact.clone();
    for name in ["Via", "Route", "Record-Route"] {
        invite.headers.remove_all(name);
    }
    invite.headers.push("Route", alternative.to_string());
    let mut handle = scscf.proxy.endpoint().send_request(invite, peer);
    loop {
        match handle.next().await {
            Some(corus_sip::ClientEvent::Response(r)) if r.status >= 200 => {
                tracing::info!(alternative = %uri, status = r.status, "alternative P-CSCF answered");
                return;
            }
            Some(corus_sip::ClientEvent::Response(_)) => {}
            other => {
                tracing::warn!(alternative = %uri, event = ?other, "alternative P-CSCF did not answer");
                return;
            }
        }
    }
}

async fn restore(scscf: &Scscf, impi: &str, impu: &str, contact: &Uri, route: &Route) {
    let _guard = scscf.ue_lock(impi).lock().await;
    // Gone already, or registered again by another contact.
    let Some(registration) = scscf.registrar.by_impi(impi) else {
        return;
    };
    if !registration.bindings.iter().any(|b| &b.contact.uri == contact) {
        return;
    }
    let (ims_ue_id, kind) = match route {
        Route::Pcf { .. } => (format!("impi-{impi}"), "ADMINISTRATIVE_DEREGISTRATION"),
        Route::Hss if scscf.registrar.impis_of(impu) <= 1 => (format!("impu-{impu}"), "UNREGISTERED_USER"),
        Route::Hss => (format!("impi-{impi}"), "ADMINISTRATIVE_DEREGISTRATION"),
    };
    let mut body = json!({
        "imsRegistrationType": kind,
        "cscfServerName": scscf.config.name,
    });
    if matches!(route, Route::Hss) {
        body["pcscfRestorationIndicator"] = json!(true);
    }
    match scscf.hss.registration(&ims_ue_id, body).await {
        Ok(_) => {
            tracing::info!(%impi, %impu, kind, "P-CSCF restoration started");
            if let Some(gone) = scscf.registrar.remove(impi) {
                scscf.notifier.ended(scscf, &gone, Ended::Deactivated);
            }
        }
        Err(e) => tracing::warn!(%impi, %impu, error = %e, "P-CSCF restoration refused; the registration stays"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use corus_sip::{Message, Response};

    fn response(status: u16, extra: &str) -> Response {
        let text = format!(
            "SIP/2.0 {status} x\r\nVia: SIP/2.0/UDP 192.0.2.1;branch=z9hG4bKa\r\n\
             From: <sip:a@ims>;tag=1\r\nTo: <sip:b@ims>\r\nCall-ID: c\r\nCSeq: 1 INVITE\r\n\
             {extra}Content-Length: 0\r\n\r\n"
        );
        match Message::parse_datagram(text.as_bytes()).unwrap() {
            Message::Response(r) => r,
            _ => unreachable!(),
        }
    }

    fn judge(status: u16, extra: &str, answered: bool, invite: bool, ics: bool) -> Option<Failure> {
        let mut r = response(status, extra);
        let branch = BranchFinal {
            index: 0,
            response: &mut r,
            answered,
        };
        failure(&branch, invite, ics)
    }

    #[test]
    fn what_starts_restoration() {
        assert_eq!(judge(404, "", true, true, false), Some(Failure::Lost));
        assert_eq!(judge(404, "", true, false, false), Some(Failure::Lost));
        assert_eq!(judge(408, "", false, true, false), Some(Failure::Silent));
        assert_eq!(judge(408, "", false, false, false), None, "silence on a non-INVITE");
        let noresponse = "Restoration-Info: noresponse\r\n";
        assert_eq!(judge(408, noresponse, true, true, false), Some(Failure::Silent));
        assert_eq!(judge(504, noresponse, true, false, false), Some(Failure::Silent));
        assert_eq!(judge(408, noresponse, true, true, true), None, "an ICS server");
        assert_eq!(judge(408, "", true, true, false), None);
        assert_eq!(judge(486, "", true, true, false), None);
    }

    #[test]
    fn unreachable_until_heard_from() {
        let u = Unreachable::default();
        let pcscf = Uri::parse("sip:pcscf.ims:5070;lr").unwrap();
        let pcscf = pcscf.as_sip().unwrap();
        let addr: SocketAddr = "192.0.2.7:5070".parse().unwrap();
        u.mark(pcscf, vec![addr]);
        assert!(u.contains(pcscf));
        let request = |via: &str, path: &str| {
            let text = format!(
                "REGISTER sip:ims SIP/2.0\r\nVia: SIP/2.0/UDP {via};branch=z9hG4bKa\r\n\
                 From: <sip:a@ims>;tag=1\r\nTo: <sip:a@ims>\r\nCall-ID: c\r\nCSeq: 1 REGISTER\r\n\
                 {path}Content-Length: 0\r\n\r\n"
            );
            match Message::parse_datagram(text.as_bytes()).unwrap() {
                Message::Request(r) => r,
                _ => unreachable!(),
            }
        };
        let other: SocketAddr = "192.0.2.8:5060".parse().unwrap();
        u.heard_from(other, &request("192.0.2.8", ""));
        assert!(u.contains(pcscf));
        // By its address.
        u.heard_from(addr, &request("192.0.2.8", ""));
        assert!(!u.contains(pcscf));
        // By the Path of a REGISTER it forwards.
        u.mark(pcscf, vec![addr]);
        u.heard_from(other, &request("192.0.2.8", "Path: <sip:PCSCF.ims:5070;lr>\r\n"));
        assert!(!u.contains(pcscf));
        // By its Via.
        u.mark(pcscf, vec![]);
        u.heard_from(other, &request("pcscf.ims:5070", ""));
        assert!(!u.contains(pcscf));
    }
}
