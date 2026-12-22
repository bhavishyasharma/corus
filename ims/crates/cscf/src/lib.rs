//! What every CSCF shares (ADR 0021): the P-, I- and S-CSCF are stateful
//! SIP proxies (RFC 3261 §16) with IMS routing on top.
//!
//! - [`proxy`]: request validation, route processing, forwarding to one
//!   or more targets in client transactions, response selection, CANCEL,
//!   and stateless forwarding of ACKs for 2xx and stray responses.
//! - [`locate`]: the next hop of a URI, through RFC 3263 with static
//!   host entries for labs without DNS.
//! - [`trust`]: the trust domain of TS 24.229 §4.4 and the headers that
//!   depend on it.
//! - [`hss`]: the HSS serving a user, and its errors.
//! - [`charging`]: P-Charging-Vector and the charging hook.
//! - [`nrf`]: a CSCF's NF profile and its registration.

pub mod charging;
pub mod hss;
pub mod locate;
pub mod nrf;
pub mod proxy;
pub mod routing;
pub mod trust;

pub use locate::Locator;
pub use proxy::{ForwardOptions, Proxy, ProxyConfig, Target};
pub use trust::TrustDomain;

use corus_sip::{Request, Response};

/// A response this element generates as a UAS (RFC 3261 §8.2.6): a To tag
/// is added to final responses whose request had none.
pub fn reply(request: &Request, status: u16, reason: &str) -> Response {
    let mut response = request.response(status, reason);
    if status > 100
        && let Ok(to) = request.to()
        && to.tag().is_none()
    {
        let mut to = to;
        to.params.set("tag", Some(&new_tag()));
        response.headers.set("To", to.to_string());
    }
    response
}

/// A random tag (RFC 3261 §19.3): 64 bits in hex.
pub fn new_tag() -> String {
    let mut bytes = [0u8; 8];
    getrandom::fill(&mut bytes).expect("random tag");
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A URI as a public user identity, the form the HSS knows it by: a SIP
/// URI without port, parameters or headers; a tel URI as written.
pub fn public_identity(uri: &corus_sip::Uri) -> String {
    match uri {
        corus_sip::Uri::Sip(u) => {
            let mut u = u.clone();
            u.params = Default::default();
            u.headers.clear();
            u.port = None;
            corus_sip::Uri::Sip(u).to_string()
        }
        other => other.to_string(),
    }
}
