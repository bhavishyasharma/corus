//! The P-CSCF's subscription to the reg event package (TS 24.229
//! §5.2.3): on a UE's first registration it subscribes, along the UE's
//! Service-Route, to the registration state of the UE's default
//! identity; a NOTIFY that ends the registration drops the UE.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use corus_cscf::{new_tag, reply};
use corus_sip::ims::P_ASSERTED_IDENTITY;
use corus_sip::{ClientEvent, Message, Method, NameAddr, Request, ServerHandle};

use crate::Pcscf;
use crate::registry::UeRegistration;

pub const CONTENT_TYPE: &str = "application/reginfo+xml";
/// The subscription asked for, in seconds (TS 24.229 §5.2.3: 600 000).
const EXPIRES: u32 = 600_000;

/// The reg event subscriptions, by Call-ID: the flow of the UE each
/// watches.
#[derive(Debug, Default)]
pub struct Subscriptions {
    by_call_id: Mutex<HashMap<String, SocketAddr>>,
}

impl Subscriptions {
    pub fn len(&self) -> usize {
        self.by_call_id.lock().expect("subscriptions").len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Whether a request is a NOTIFY of the reg event package.
pub fn is_reg_notify(request: &Request) -> bool {
    request.method == Method::Notify
        && request.headers.get("Event").is_some_and(|e| {
            e.split(';')
                .next()
                .is_some_and(|p| p.trim().eq_ignore_ascii_case("reg"))
        })
}

/// The SUBSCRIBE for a UE's registration.
fn subscribe_request(pcscf: &Pcscf, ue: &UeRegistration, call_id: &str) -> Option<Request> {
    let me = NameAddr::new(pcscf.proxy.record_route().uri).to_string();
    let user = ue.default_identity();
    let mut text = format!(
        "SUBSCRIBE {user} SIP/2.0\r\n\
         Max-Forwards: 70\r\n\
         From: {me};tag={tag}\r\n\
         To: <{user}>\r\n\
         Call-ID: {call_id}\r\n\
         CSeq: 1 SUBSCRIBE\r\n\
         Contact: {me}\r\n\
         {P_ASSERTED_IDENTITY}: {me}\r\n\
         Event: reg\r\n\
         Expires: {EXPIRES}\r\n\
         Accept: {CONTENT_TYPE}\r\n",
        tag = new_tag(),
    );
    for route in &ue.service_route {
        text.push_str(&format!("Route: {route}\r\n"));
    }
    text.push_str("Content-Length: 0\r\n\r\n");
    match Message::parse_datagram(text.as_bytes()).ok()? {
        Message::Request(r) => Some(r),
        Message::Response(_) => None,
    }
}

/// Subscribes to a newly registered UE's registration state, in the
/// background; returns the subscription's Call-ID, for the UE's
/// registration to remember.
pub fn subscribe(pcscf: &Arc<Pcscf>, ue: &UeRegistration) -> Option<String> {
    let call_id = format!("{}@{}", new_tag(), pcscf.host);
    let Some(request) = subscribe_request(pcscf, ue, &call_id) else {
        tracing::warn!(impu = ue.impu, "reg event SUBSCRIBE not built");
        return None;
    };
    let next_hop = request
        .name_addrs("Route")
        .ok()
        .and_then(|r| r.into_iter().next())
        .map_or_else(|| request.uri.clone(), |r| r.uri);
    pcscf
        .subscriptions
        .by_call_id
        .lock()
        .expect("subscriptions")
        .insert(call_id.clone(), ue.flow);
    let pcscf = pcscf.clone();
    let impu = ue.impu.clone();
    let id = call_id.clone();
    tokio::spawn(async move {
        let peer = match next_hop.as_sip() {
            Some(sip) => pcscf
                .proxy
                .locator()
                .locate(sip)
                .await
                .ok()
                .and_then(|p| p.into_iter().next()),
            None => None,
        };
        let Some(peer) = peer else {
            tracing::info!(%next_hop, "reg event SUBSCRIBE: next hop not found");
            pcscf.unsubscribed(&call_id);
            return;
        };
        let mut handle = pcscf.proxy.endpoint().send_request(request, peer);
        let status = loop {
            match handle.next().await {
                Some(ClientEvent::Response(r)) if r.status < 200 => continue,
                Some(ClientEvent::Response(r)) => break Some(r.status),
                Some(ClientEvent::Timeout | ClientEvent::TransportError) | None => break None,
            }
        };
        match status {
            Some(200..=299) => tracing::info!(impu, "subscribed to the reg event"),
            other => {
                tracing::info!(impu, status = ?other, "reg event subscription failed");
                pcscf.unsubscribed(&call_id);
            }
        }
    });
    Some(id)
}

impl Pcscf {
    fn unsubscribed(&self, call_id: &str) {
        self.subscriptions
            .by_call_id
            .lock()
            .expect("subscriptions")
            .remove(call_id);
    }

    /// A NOTIFY of one of this P-CSCF's subscriptions (TS 24.229
    /// §5.2.3.2): a registration that no longer has an active identity
    /// is dropped, and so is a terminated subscription.
    pub(crate) fn notified(&self, server: ServerHandle, request: Request) {
        let call_id = request.call_id().unwrap_or_default().to_owned();
        let flow = self
            .subscriptions
            .by_call_id
            .lock()
            .expect("subscriptions")
            .get(&call_id)
            .copied();
        let Some(flow) = flow else {
            server.respond(reply(&request, 481, "Subscription Does Not Exist"));
            return;
        };
        server.respond(request.response(200, "OK"));

        let body = String::from_utf8_lossy(&request.body);
        let terminated = request
            .headers
            .get("Subscription-State")
            .is_some_and(|s| s.trim_start().to_ascii_lowercase().starts_with("terminated"));
        if !any_active(&body) {
            let mut registry = self.registry.by_flow(flow);
            // A later registration over the flow has its own subscription.
            if registry
                .as_ref()
                .is_some_and(|r| r.subscription.as_deref() == Some(&call_id))
                && let Some(ue) = registry.take()
            {
                self.forget(flow);
                tracing::info!(%flow, impu = ue.impu, "UE registration ended by the network");
            }
        }
        if terminated {
            self.unsubscribed(&call_id);
        }
    }
}

/// Whether a reginfo document has an active registration (RFC 3680
/// §5.3): its `registration` elements carry `state="active"`.
fn any_active(reginfo: &str) -> bool {
    reginfo.split("<registration").skip(1).any(|element| {
        let start = element.split('>').next().unwrap_or_default();
        start.contains("state=\"active\"") || start.contains("state='active'")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn active_registrations() {
        let active = "<reginfo xmlns=\"urn:ietf:params:xml:ns:reginfo\" version=\"0\" state=\"full\">\
            <registration aor=\"sip:a@ims\" id=\"r\" state=\"active\"><contact state=\"active\"/></registration></reginfo>";
        assert!(any_active(active));
        let ended = active.replace("id=\"r\" state=\"active\"", "id=\"r\" state=\"terminated\"");
        assert!(!any_active(&ended));
        assert!(!any_active("<reginfo state=\"full\"></reginfo>"));
    }
}
