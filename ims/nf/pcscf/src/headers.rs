//! How the P-CSCF changes what passes through it (TS 24.229 §5.2).

use std::time::{Duration, Instant};

use corus_cscf::charging::ensure_charging_vector;
use corus_cscf::trust::{strip_from_untrusted, strip_to_untrusted};
use corus_sip::auth::Auth;
use corus_sip::ims::{
    P_ASSERTED_IDENTITY, P_ASSOCIATED_URI, P_PREFERRED_IDENTITY, P_VISITED_NETWORK_ID, PATH, SECURITY_CLIENT,
    SECURITY_SERVER, SECURITY_VERIFY, SERVICE_ROUTE,
};
use corus_sip::{Contacts, Headers, NameAddr, Request, Response, Uri};

use crate::registry::UeRegistration;

/// Removes an option tag from a header listing them; removes the header
/// if none is left.
pub fn remove_option_tag(headers: &mut Headers, name: &str, tag: &str) {
    let kept: Vec<String> = headers
        .list(name)
        .filter(|t| !t.is_empty() && !t.eq_ignore_ascii_case(tag))
        .map(str::to_owned)
        .collect();
    headers.remove_all(name);
    if !kept.is_empty() {
        headers.push(name, kept.join(", "));
    }
}

/// A REGISTER from the UE on its way to the home network (TS 24.229
/// §5.2.2.1):
/// - what the UE may not assert removed;
/// - the security agreement removed: it ends here (TS 33.203 §7);
/// - Path with this P-CSCF, and `Require: path`;
/// - `integrity-protected` in Authorization: "yes" if a security
///   association protected it, else "no" (TS 24.229 §5.2.2.1);
/// - P-Visited-Network-ID, and a P-Charging-Vector.
pub fn register_out(request: &mut Request, path: &NameAddr, host: &str, visited: Option<&str>, protected: bool) {
    let h = &mut request.headers;
    strip_from_untrusted(h);
    for name in [SECURITY_CLIENT, SECURITY_SERVER, SECURITY_VERIFY, P_VISITED_NETWORK_ID] {
        h.remove_all(name);
    }
    remove_option_tag(h, "Require", "sec-agree");
    remove_option_tag(h, "Proxy-Require", "sec-agree");
    h.push_front(PATH, path.to_string());
    if !corus_sip::ims::has_option_tag(h, "Require", "path") {
        h.push("Require", "path");
    }
    if let Some(mut auth) = h.get("Authorization").and_then(|a| Auth::parse(a).ok()) {
        auth.set_quoted("integrity-protected", if protected { "yes" } else { "no" });
        h.set("Authorization", auth.to_string());
    }
    if let Some(v) = visited {
        h.push(P_VISITED_NETWORK_ID, v);
    }
    ensure_charging_vector(h, host);
}

/// Removes `ck` and `ik` from the challenges of a 401 to a REGISTER
/// (TS 24.229 §5.2.2.1): the UE derives them itself. Returns them.
pub fn take_keys(response: &mut Response) -> Option<([u8; 16], [u8; 16])> {
    let mut keys = None;
    let values: Vec<String> = response
        .headers
        .get_all("WWW-Authenticate")
        .map(str::to_owned)
        .collect();
    if values.is_empty() {
        return None;
    }
    response.headers.remove_all("WWW-Authenticate");
    for v in values {
        match Auth::parse(&v) {
            Ok(mut auth) => {
                if let (Some(ck), Some(ik)) = (auth.ck(), auth.ik()) {
                    keys = Some((ck, ik));
                }
                auth.remove("ck");
                auth.remove("ik");
                response.headers.push("WWW-Authenticate", auth.to_string());
            }
            Err(_) => response.headers.push("WWW-Authenticate", v),
        }
    }
    keys
}

/// What a 200 to a REGISTER means for the UE's registration: the
/// registration, or None if the contact is no longer bound.
pub fn registration_from(
    response: &Response,
    flow: std::net::SocketAddr,
    impi: Option<String>,
    impu: String,
    contact: &Uri,
) -> Option<UeRegistration> {
    let bound = match response.contacts().ok().flatten() {
        Some(Contacts::List(list)) => list.into_iter().find(|c| &c.uri == contact)?,
        _ => return None,
    };
    let seconds: u64 = bound.params.value("expires")?.parse().ok()?;
    if seconds == 0 {
        return None;
    }
    Some(UeRegistration {
        flow,
        impi,
        impu,
        associated: response.name_addrs(P_ASSOCIATED_URI).unwrap_or_default(),
        service_route: response.name_addrs(SERVICE_ROUTE).unwrap_or_default(),
        contact: contact.clone(),
        expires: Instant::now() + Duration::from_secs(seconds),
        security: None,
        subscription: None,
    })
}

/// Which of this proxy's Record-Route entries: when one P-CSCF serves
/// both ends of a dialog it is in the route twice, the originating entry
/// last (it was added first) and the terminating entry first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Entry {
    First,
    Last,
}

/// Sets the port of this proxy's own Record-Route entry (`is_me`): the
/// UE's side of a dialog reaches the P-CSCF at its protected server port,
/// the network's at its SIP port (TS 24.229 §5.2.6.3.3, §5.2.6.4.4).
pub fn rewrite_own_record_route(headers: &mut Headers, is_me: impl Fn(&Uri) -> bool, entry: Entry, port: u16) {
    let Ok(mut routes) = NameAddr::parse_list(&headers.get_all("Record-Route").collect::<Vec<_>>().join(", ")) else {
        return;
    };
    let mine = match entry {
        Entry::First => routes.iter().position(|r| is_me(&r.uri)),
        Entry::Last => routes.iter().rposition(|r| is_me(&r.uri)),
    };
    let Some(i) = mine else {
        return;
    };
    if let Uri::Sip(u) = &mut routes[i].uri {
        u.port = Some(port);
    }
    headers.remove_all("Record-Route");
    for r in routes {
        headers.push("Record-Route", r.to_string());
    }
}

/// A request from a registered UE on its way out (TS 24.229 §5.2.6.3):
/// - what the UE may not assert removed;
/// - P-Asserted-Identity: the P-Preferred-Identity if the UE may use it,
///   else its default identity;
/// - a P-Charging-Vector;
/// - a request outside a dialog follows the Service-Route, whatever Route
///   the UE put.
pub fn originating(request: &mut Request, ue: &UeRegistration, host: &str, in_dialog: bool) {
    let preferred = request
        .name_addrs(P_PREFERRED_IDENTITY)
        .unwrap_or_default()
        .into_iter()
        .find(|p| ue.may_use(&p.uri));
    let h = &mut request.headers;
    strip_from_untrusted(h);
    h.remove_all(P_PREFERRED_IDENTITY);
    let identity = preferred.map_or_else(|| ue.default_identity(), |p| p.uri);
    h.push(P_ASSERTED_IDENTITY, NameAddr::new(identity).to_string());
    ensure_charging_vector(h, host);
    if !in_dialog {
        h.remove_all("Route");
        for r in &ue.service_route {
            h.push("Route", r.to_string());
        }
    }
}

/// A request from the network on its way to the UE (TS 24.229 §5.2.6.4):
/// what may not leave the trust domain removed.
pub fn terminating(request: &mut Request) {
    strip_to_untrusted(&mut request.headers);
}

/// The IMSI an S-CSCF put in `Restoration-Info` (TS 24.229 §7.2.11:
/// `IMSI="…"`), for PCF based P-CSCF restoration.
pub fn restoration_imsi(headers: &corus_sip::Headers) -> Option<String> {
    headers
        .get_all(corus_sip::ims::RESTORATION_INFO)
        .flat_map(|v| v.split(';'))
        .find_map(|param| {
            let (name, value) = param.split_once('=')?;
            let imsi = value.trim().trim_matches('"');
            (name.trim().eq_ignore_ascii_case("IMSI") && !imsi.is_empty() && imsi.bytes().all(|b| b.is_ascii_digit()))
                .then(|| imsi.to_owned())
        })
}

/// Whether a request is inside a dialog: its To has a tag.
pub fn in_dialog(request: &Request) -> bool {
    request.to().ok().is_some_and(|t| t.tag().is_some())
}

#[cfg(test)]
mod tests {
    use super::*;
    use corus_sip::Message;

    #[test]
    fn the_imsi_of_restoration_info() {
        let imsi = |h: &str| restoration_imsi(&request(&format!("Restoration-Info: {h}\r\n")).headers);
        assert_eq!(imsi(r#"IMSI="001010000000001""#).as_deref(), Some("001010000000001"));
        assert_eq!(imsi(r#"imsi = "001010000000001""#).as_deref(), Some("001010000000001"));
        assert_eq!(imsi("noresponse"), None);
        assert_eq!(imsi(r#"IMSI="x1""#), None);
        assert_eq!(restoration_imsi(&request("").headers), None);
    }

    fn request(extra: &str) -> Request {
        let text = format!(
            "MESSAGE sip:bob@ims.example SIP/2.0\r\nVia: SIP/2.0/UDP 192.0.2.1;branch=z9hG4bKx\r\n\
             From: <sip:alice@ims.example>;tag=1\r\nTo: <sip:bob@ims.example>\r\nCall-ID: c\r\n\
             CSeq: 1 MESSAGE\r\n{extra}Content-Length: 0\r\n\r\n"
        );
        match Message::parse_datagram(text.as_bytes()).unwrap() {
            Message::Request(r) => r,
            _ => unreachable!(),
        }
    }

    fn ue() -> UeRegistration {
        UeRegistration {
            flow: "192.0.2.1:5060".parse().unwrap(),
            impi: None,
            impu: "sip:alice@ims.example".into(),
            associated: NameAddr::parse_list("<sip:alice@ims.example>, <tel:+15550001>").unwrap(),
            service_route: NameAddr::parse_list("<sip:scscf.ims.example;lr;orig>").unwrap(),
            contact: Uri::parse("sip:alice@192.0.2.1").unwrap(),
            expires: Instant::now(),
            security: None,
            subscription: None,
        }
    }

    #[test]
    fn own_record_route() {
        let mut h = Headers::default();
        h.push("Record-Route", "<sip:pcscf.example:5100;lr>, <sip:scscf.example;lr>");
        h.push("Record-Route", "<sip:pcscf.example:5060;lr>");
        let me = |u: &Uri| u.as_sip().is_some_and(|s| s.host.to_string() == "pcscf.example");
        rewrite_own_record_route(&mut h, me, Entry::First, 5060);
        let rr = NameAddr::parse_list(&h.get_all("Record-Route").collect::<Vec<_>>().join(", ")).unwrap();
        let ports: Vec<_> = rr.iter().map(|r| r.uri.as_sip().unwrap().port).collect();
        assert_eq!(ports, [Some(5060), None, Some(5060)]);
        rewrite_own_record_route(&mut h, me, Entry::Last, 5100);
        let rr = NameAddr::parse_list(&h.get_all("Record-Route").collect::<Vec<_>>().join(", ")).unwrap();
        let ports: Vec<_> = rr.iter().map(|r| r.uri.as_sip().unwrap().port).collect();
        assert_eq!(ports, [Some(5060), None, Some(5100)]);
    }

    #[test]
    fn originating_requests() {
        let mut r = request(
            "Route: <sip:elsewhere.example;lr>\r\nP-Asserted-Identity: <sip:president@ims.example>\r\n\
             P-Preferred-Identity: <tel:+15550001>\r\nP-Charging-Vector: icid-value=forged\r\n",
        );
        originating(&mut r, &ue(), "pcscf.ims.example", false);
        assert_eq!(r.headers.get(P_ASSERTED_IDENTITY), Some("<tel:+15550001>"));
        assert!(!r.headers.contains(P_PREFERRED_IDENTITY));
        assert_eq!(r.headers.get("Route"), Some("<sip:scscf.ims.example;lr;orig>"));
        assert!(!r.headers.get("P-Charging-Vector").unwrap().contains("forged"));

        // An identity the UE may not use: the default instead.
        let mut r = request("P-Preferred-Identity: <sip:president@ims.example>\r\nRoute: <sip:rr.example;lr>\r\n");
        originating(&mut r, &ue(), "pcscf.ims.example", true);
        assert_eq!(r.headers.get(P_ASSERTED_IDENTITY), Some("<sip:alice@ims.example>"));
        assert_eq!(
            r.headers.get("Route"),
            Some("<sip:rr.example;lr>"),
            "in a dialog, as routed"
        );
    }

    #[test]
    fn register_and_challenge() {
        let mut r = request(
            "Authorization: Digest username=\"alice@ims.example\", realm=\"ims.example\", nonce=\"\", \
             uri=\"sip:ims.example\", response=\"\", integrity-protected=\"yes\"\r\n\
             Security-Client: ipsec-3gpp;alg=hmac-sha-1-96;spi-c=1;spi-s=2;port-c=3;port-s=4\r\n\
             Require: sec-agree\r\nProxy-Require: sec-agree\r\n",
        );
        let path = NameAddr::parse("<sip:term@pcscf.ims.example;lr>").unwrap();
        register_out(&mut r, &path, "pcscf.ims.example", Some("visited.example"), false);
        let auth = Auth::parse(r.headers.get("Authorization").unwrap()).unwrap();
        assert_eq!(auth.get("integrity-protected"), Some("no"));
        assert!(!r.headers.contains(SECURITY_CLIENT) && !r.headers.contains("Proxy-Require"));
        assert_eq!(r.headers.get("Require"), Some("path"));
        assert_eq!(r.headers.get(PATH), Some("<sip:term@pcscf.ims.example;lr>"));
        assert_eq!(r.headers.get(P_VISITED_NETWORK_ID), Some("visited.example"));

        let mut challenge = r.response(401, "Unauthorized");
        challenge.headers.push(
            "WWW-Authenticate",
            format!(
                "Digest realm=\"ims.example\", nonce=\"n\", algorithm=AKAv1-MD5, ck=\"{}\", ik=\"{}\"",
                "11".repeat(16),
                "22".repeat(16)
            ),
        );
        assert_eq!(take_keys(&mut challenge), Some(([0x11; 16], [0x22; 16])));
        let www = challenge.headers.get("WWW-Authenticate").unwrap();
        assert!(!www.contains("ck=") && !www.contains("ik="), "{www}");
    }
}
