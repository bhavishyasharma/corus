//! The reg event package (RFC 3680, TS 24.229 §5.4.2.1.2): the UE and
//! its P-CSCF subscribe to the registration state of the user, and hear
//! when it changes, above all when the network ends it.
//!
//! A subscription is a dialog in which this S-CSCF is the UAS. Each
//! change of the registration sends every subscriber a NOTIFY with the
//! full state (`application/reginfo+xml`); the end of the registration
//! ends the subscriptions.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use corus_cscf::{Locator, public_identity, reply};
use corus_sip::ims::{P_ASSERTED_IDENTITY, expires};
use corus_sip::{ClientEvent, Dialog, Endpoint, Method, NameAddr, Request, ServerHandle, Uri};

use crate::Scscf;
use crate::registrar::Registration;

pub const CONTENT_TYPE: &str = "application/reginfo+xml";
/// The longest subscription granted, in seconds.
const MAX_EXPIRES: u32 = 600_000;
/// A subscription without Expires (RFC 3680 §4.1).
const DEFAULT_EXPIRES: u32 = 3761;

/// Why a registration's contacts end (RFC 3680 §5.1 `event`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ended {
    /// The UE deregistered.
    Unregistered,
    /// The bindings expired.
    Expired,
    /// The network ended it (the HSS).
    Deactivated,
}

impl Ended {
    fn event(self) -> &'static str {
        match self {
            Ended::Unregistered => "unregistered",
            Ended::Expired => "expired",
            Ended::Deactivated => "deactivated",
        }
    }
}

#[derive(Debug)]
struct Subscription {
    dialog: Dialog,
    /// The registration it watches.
    impi: String,
    expires: Instant,
    /// The reginfo version (RFC 3680 §5.1), one more for each NOTIFY.
    version: u32,
}

/// The subscriptions, by Call-ID and this S-CSCF's tag.
#[derive(Debug, Default)]
pub struct Notifier {
    subscriptions: Mutex<HashMap<String, Subscription>>,
}

fn key(call_id: &str, local_tag: &str) -> String {
    format!("{call_id};{local_tag}")
}

/// Whether a request is a SUBSCRIBE to the reg event package.
pub fn is_reg_subscribe(request: &Request) -> bool {
    request.method == Method::Subscribe
        && request.headers.get("Event").is_some_and(|e| {
            e.split(';')
                .next()
                .is_some_and(|p| p.trim().eq_ignore_ascii_case("reg"))
        })
}

/// Whether the subscriber may watch the registration (TS 24.229
/// §5.4.2.1.1): the user itself (one of its identities asserted), or a
/// P-CSCF on the path to one of its contacts.
fn authorized(request: &Request, registration: &Registration) -> bool {
    let Some(asserted) = request
        .name_addrs(P_ASSERTED_IDENTITY)
        .ok()
        .and_then(|ids| ids.into_iter().next())
    else {
        return false;
    };
    let identity = public_identity(&asserted.uri);
    if registration.impus.iter().any(|i| i.eq_ignore_ascii_case(&identity)) {
        return true;
    }
    let host_port = |uri: &Uri| uri.as_sip().map(|u| (u.host.to_string().to_ascii_lowercase(), u.port));
    let Some(subscriber) = host_port(&asserted.uri) else {
        return false;
    };
    registration
        .bindings
        .iter()
        .flat_map(|b| b.path.iter())
        .any(|p| host_port(&p.uri) == Some(subscriber.clone()))
}

/// A SUBSCRIBE to the reg event package of a user registered here, new
/// or refreshing.
pub async fn subscribe(scscf: &Scscf, server: ServerHandle, request: Request) {
    let call_id = request.call_id().unwrap_or_default().to_owned();
    let existing_tag = request.to().ok().and_then(|t| t.tag().map(str::to_owned));
    // A refresh names the subscription; a new one the user.
    let registration = match &existing_tag {
        Some(tag) => {
            let impi = scscf
                .notifier
                .subscriptions
                .lock()
                .expect("subscriptions")
                .get(&key(&call_id, tag))
                .map(|s| s.impi.clone());
            match impi {
                Some(impi) => scscf.registrar.by_impi(&impi),
                None => {
                    server.respond(reply(&request, 481, "Subscription Does Not Exist"));
                    return;
                }
            }
        }
        None => scscf.registrar.by_impu(&public_identity(&request.uri)),
    };
    let Some(registration) = registration else {
        server.respond(reply(&request, 404, "Not Found"));
        return;
    };
    if !authorized(&request, &registration) {
        tracing::info!(user = %request.uri, "reg event subscription refused");
        server.respond(reply(&request, 403, "Forbidden"));
        return;
    }
    let seconds = expires(&request.headers)
        .ok()
        .flatten()
        .unwrap_or(DEFAULT_EXPIRES)
        .min(MAX_EXPIRES);
    let mut response = match &existing_tag {
        Some(_) => request.response(200, "OK"),
        None => reply(&request, 200, "OK"),
    };
    response.headers.push("Expires", seconds.to_string());
    response.headers.push(
        "Contact",
        NameAddr::new(Uri::Sip(scscf.proxy.config().uri.clone())).to_string(),
    );
    let Ok(dialog) = Dialog::as_uas(&request, &response) else {
        server.respond(reply(&request, 400, "Bad Request"));
        return;
    };
    let tag = dialog.local.tag().unwrap_or_default().to_owned();
    server.respond(response);

    let k = key(&call_id, &tag);
    {
        let mut subs = scscf.notifier.subscriptions.lock().expect("subscriptions");
        match subs.get_mut(&k) {
            Some(s) => s.expires = Instant::now() + Duration::from_secs(seconds.into()),
            None => {
                subs.insert(
                    k.clone(),
                    Subscription {
                        dialog,
                        impi: registration.impi.clone(),
                        expires: Instant::now() + Duration::from_secs(seconds.into()),
                        version: 0,
                    },
                );
            }
        }
    }
    tracing::info!(impi = registration.impi, seconds, "reg event subscription");
    if seconds == 0 {
        scscf.notifier.end_one(scscf, &k, &registration, "timeout");
    } else {
        scscf.notifier.notify_one(scscf, &k, &registration, None);
    }
}

impl Notifier {
    /// The registration changed: every subscriber hears its full state.
    pub fn changed(&self, scscf: &Scscf, registration: &Registration) {
        for k in self.keys_of(&registration.impi) {
            self.notify_one(scscf, &k, registration, None);
        }
    }

    /// The registration ended: every subscriber hears it, and the
    /// subscriptions end.
    pub fn ended(&self, scscf: &Scscf, registration: &Registration, why: Ended) {
        for k in self.keys_of(&registration.impi) {
            self.notify_one(scscf, &k, registration, Some(why));
            self.subscriptions.lock().expect("subscriptions").remove(&k);
        }
    }

    /// Drops expired subscriptions.
    pub fn expire(&self, now: Instant) {
        self.subscriptions
            .lock()
            .expect("subscriptions")
            .retain(|_, s| s.expires > now);
    }

    fn keys_of(&self, impi: &str) -> Vec<String> {
        self.subscriptions
            .lock()
            .expect("subscriptions")
            .iter()
            .filter(|(_, s)| s.impi == impi)
            .map(|(k, _)| k.clone())
            .collect()
    }

    fn end_one(&self, scscf: &Scscf, k: &str, registration: &Registration, reason: &str) {
        let notify = {
            let mut subs = self.subscriptions.lock().expect("subscriptions");
            let Some(mut s) = subs.remove(k) else {
                return;
            };
            build(&mut s, registration, None, &format!("terminated;reason={reason}"))
        };
        send(scscf, notify, None);
    }

    /// Sends one subscriber the state; with `ended`, the registration
    /// terminated and the subscription with it.
    fn notify_one(&self, scscf: &Scscf, k: &str, registration: &Registration, ended: Option<Ended>) {
        let notify = {
            let mut subs = self.subscriptions.lock().expect("subscriptions");
            let Some(s) = subs.get_mut(k) else {
                return;
            };
            let state = match ended {
                Some(_) => "terminated;reason=noresource".to_owned(),
                None => format!(
                    "active;expires={}",
                    s.expires.saturating_duration_since(Instant::now()).as_secs()
                ),
            };
            build(s, registration, ended, &state)
        };
        send(scscf, notify, Some(k.to_owned()));
    }
}

/// The NOTIFY of a subscription.
fn build(s: &mut Subscription, registration: &Registration, ended: Option<Ended>, state: &str) -> Request {
    let mut notify = s.dialog.request(Method::Notify);
    notify.headers.push("Event", "reg");
    notify.headers.push("Subscription-State", state);
    let body = reginfo(s.version, registration, ended);
    s.version += 1;
    notify.set_body(Some(CONTENT_TYPE), body.into_bytes());
    notify
}

/// Sends a NOTIFY; a subscriber that answers 481 or not at all loses its
/// subscription (RFC 6665 §4.2.2).
fn send(scscf: &Scscf, notify: Request, key: Option<String>) {
    let endpoint: Endpoint = scscf.proxy.endpoint().clone();
    let locator: Arc<Locator> = scscf.proxy.locator().clone();
    let next_hop = notify
        .name_addrs("Route")
        .ok()
        .and_then(|r| r.into_iter().next())
        .map_or_else(|| notify.uri.clone(), |r| r.uri);
    let notifier = scscf.self_handle();
    tokio::spawn(async move {
        let Some(sip) = next_hop.as_sip() else {
            return;
        };
        let peer = match locator.locate(sip).await {
            Ok(p) if !p.is_empty() => p[0].clone(),
            _ => {
                tracing::debug!(%next_hop, "NOTIFY: next hop not found");
                return;
            }
        };
        let mut handle = endpoint.send_request(notify, peer);
        let failed = loop {
            match handle.next().await {
                Some(ClientEvent::Response(r)) if r.status < 200 => continue,
                Some(ClientEvent::Response(r)) => break r.status == 481 || r.status >= 500,
                Some(ClientEvent::Timeout | ClientEvent::TransportError) => break true,
                None => break false,
            }
        };
        if failed && let (Some(k), Some(scscf)) = (key, notifier.upgrade()) {
            scscf.notifier.subscriptions.lock().expect("subscriptions").remove(&k);
        }
    });
}

/// The `application/reginfo+xml` document (RFC 3680 §5.3): one
/// registration per public identity of the set, each with the contacts.
pub fn reginfo(version: u32, registration: &Registration, ended: Option<Ended>) -> String {
    let now = Instant::now();
    let reg_state = if ended.is_some() { "terminated" } else { "active" };
    let mut xml = format!(
        "<?xml version=\"1.0\"?>\n<reginfo xmlns=\"urn:ietf:params:xml:ns:reginfo\" version=\"{version}\" state=\"full\">\n"
    );
    for (i, impu) in registration.impus.iter().enumerate() {
        xml.push_str(&format!(
            "  <registration aor=\"{}\" id=\"reg{i}\" state=\"{reg_state}\">\n",
            escape(impu)
        ));
        for (j, b) in registration.bindings.iter().enumerate() {
            let (state, event, left) = match ended {
                Some(why) => ("terminated", why.event(), 0),
                None => (
                    "active",
                    "registered",
                    b.expires.saturating_duration_since(now).as_secs(),
                ),
            };
            xml.push_str(&format!(
                "    <contact id=\"c{i}-{j}\" state=\"{state}\" event=\"{event}\" expires=\"{left}\">\n      <uri>{}</uri>\n    </contact>\n",
                escape(&b.contact.uri.to_string())
            ));
        }
        xml.push_str("  </registration>\n");
    }
    xml.push_str("</reginfo>\n");
    xml
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registrar::Binding;

    #[test]
    fn documents() {
        let r = Registration {
            impi: "a@ims".into(),
            impus: vec!["sip:a@ims".into(), "tel:+1555".into()],
            bindings: vec![Binding {
                contact: NameAddr::parse("<sip:a@192.0.2.1:5060>").unwrap(),
                expires: Instant::now() + Duration::from_secs(60),
                path: Vec::new(),
                call_id: "c".into(),
                cseq: 1,
                instance: None,
            }],
            profile: serde_json::Value::Null,
            imsi: None,
        };
        let active = reginfo(0, &r, None);
        assert!(active.contains("aor=\"sip:a@ims\" id=\"reg0\" state=\"active\""));
        assert!(active.contains("aor=\"tel:+1555\""));
        assert!(active.contains("event=\"registered\""));
        assert!(active.contains("<uri>sip:a@192.0.2.1:5060</uri>"));
        let ended = reginfo(1, &r, Some(Ended::Deactivated));
        assert!(ended.contains("version=\"1\""));
        assert!(ended.contains("state=\"terminated\" event=\"deactivated\" expires=\"0\""));
    }
}
