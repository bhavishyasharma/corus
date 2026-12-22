//! Choosing where a request goes (TS 24.229 §5.6.2).
//!
//! - A tel URI, or a SIP URI with `user=phone`, by its number: the route
//!   with the longest matching prefix. International numbers (`+…`)
//!   match prefixes with `+`; local numbers only prefixes without it, so
//!   a local number goes nowhere the operator has not routed it.
//! - Other SIP URIs by their host: the route naming the domain, or the
//!   nearest parent domain.

use corus_sip::Uri;

use crate::config::Route;

/// The number a Request-URI calls, without visual separators and
/// parameters: `+4420…` or a local number. `None` if it calls none.
pub fn number(uri: &Uri) -> Option<String> {
    let digits = match uri {
        Uri::Tel(t) => t.number.clone(),
        Uri::Sip(s) if s.params.value("user").is_some_and(|u| u.eq_ignore_ascii_case("phone")) => {
            let user = s.user_unescaped()?;
            // telephone-subscriber: the number, then its parameters.
            user.split(';').next().unwrap_or_default().to_string()
        }
        _ => return None,
    };
    let number: String = digits.chars().filter(|c| !"-.()".contains(*c)).collect();
    (!number.is_empty() && number != "+").then_some(number)
}

/// The route for `uri`, if any.
pub fn choose<'a>(routes: &'a [Route], uri: &Uri) -> Option<&'a Route> {
    if let Some(number) = number(uri) {
        let international = number.starts_with('+');
        return routes
            .iter()
            .flat_map(|r| r.numbers.iter().map(move |p| (r, p)))
            .filter(|(_, p)| p.starts_with('+') == international && number.starts_with(p.as_str()))
            .max_by_key(|(_, p)| p.len())
            .map(|(r, _)| r);
    }
    let Uri::Sip(sip) = uri else {
        return None;
    };
    let host = sip.host.to_string().to_ascii_lowercase();
    routes
        .iter()
        .flat_map(|r| r.domains.iter().map(move |d| (r, d.to_ascii_lowercase())))
        .filter(|(_, d)| host == *d || host.ends_with(&format!(".{d}")))
        .max_by_key(|(_, d)| d.len())
        .map(|(r, _)| r)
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

    fn uri(s: &str) -> Uri {
        Uri::parse(s).unwrap()
    }

    #[test]
    fn numbers() {
        assert_eq!(number(&uri("tel:+44-20-7946-0000")).as_deref(), Some("+442079460000"));
        assert_eq!(number(&uri("tel:116123;phone-context=+44")).as_deref(), Some("116123"));
        assert_eq!(
            number(&uri("sip:+15551230002;npdi@ims.example;user=phone")).as_deref(),
            Some("+15551230002")
        );
        assert_eq!(number(&uri("sip:+15551230002@ims.example")), None);
        assert_eq!(number(&uri("sip:alice@example.com")), None);
    }

    #[test]
    fn the_longest_prefix_wins() {
        let routes = [
            route(&["+"], &[], "sip:default"),
            route(&["+44"], &[], "sip:uk"),
            route(&["+4420"], &[], "sip:london"),
            route(&["116"], &[], "sip:services"),
        ];
        let to = |s| choose(&routes, &uri(s)).map(|r| r.next_hop.as_str());
        assert_eq!(to("tel:+442079460000"), Some("sip:london"));
        assert_eq!(to("tel:+441619460000"), Some("sip:uk"));
        assert_eq!(to("tel:+33140000000"), Some("sip:default"));
        assert_eq!(to("sip:+441619460000@ims.example;user=phone"), Some("sip:uk"));
        // A local number takes only a route for local numbers.
        assert_eq!(to("tel:116123;phone-context=+44"), Some("sip:services"));
        assert_eq!(to("tel:0123456;phone-context=+44"), None);
    }

    #[test]
    fn domains_and_their_subdomains() {
        let routes = [
            route(&[], &["example.com"], "sip:peer"),
            route(&[], &["voice.example.com"], "sip:voice"),
        ];
        let to = |s| choose(&routes, &uri(s)).map(|r| r.next_hop.as_str());
        assert_eq!(to("sip:bob@example.com"), Some("sip:peer"));
        assert_eq!(to("sip:bob@EU.Example.com"), Some("sip:peer"));
        assert_eq!(to("sip:bob@voice.example.com"), Some("sip:voice"));
        assert_eq!(to("sip:bob@notexample.com"), None);
        assert_eq!(to("tel:+15551230002"), None);
    }
}
