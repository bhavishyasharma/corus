//! Choosing where a request goes (TS 24.229 §5.6.2), by the shared
//! matching of [`corus_cscf::routing`]:
//!
//! - A tel URI, or a SIP URI with `user=phone`, by its number: the route
//!   with the longest matching prefix. International numbers (`+…`)
//!   match prefixes with `+`; local numbers only prefixes without it, so
//!   a local number goes nowhere the operator has not routed it.
//! - Other SIP URIs by their host: the route naming the domain, or the
//!   nearest parent domain.

use corus_sip::Uri;

use crate::config::Route;

/// The route for `uri`, if any.
pub fn choose<'a>(routes: &'a [Route], uri: &Uri) -> Option<&'a Route> {
    corus_cscf::routing::choose(routes, uri, |r| &r.numbers, |r| &r.domains)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::NextHop;

    fn route(numbers: &[&str], domains: &[&str], next_hop: &str) -> Route {
        Route {
            numbers: numbers.iter().map(|s| s.to_string()).collect(),
            domains: domains.iter().map(|s| s.to_string()).collect(),
            next_hop: next_hop.into(),
            kind: NextHop::Ibcf,
        }
    }

    #[test]
    fn routes_by_number_and_domain() {
        let routes = [
            route(&["+"], &[], "sip:default"),
            route(&["+4420"], &[], "sip:london"),
            route(&[], &["example.com"], "sip:peer"),
        ];
        let to = |s| choose(&routes, &Uri::parse(s).unwrap()).map(|r| r.next_hop.as_str());
        assert_eq!(to("tel:+442079460000"), Some("sip:london"));
        assert_eq!(to("tel:+33140000000"), Some("sip:default"));
        assert_eq!(to("tel:0123456;phone-context=+44"), None);
        assert_eq!(to("sip:bob@eu.example.com"), Some("sip:peer"));
    }
}
