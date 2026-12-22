//! Choosing by a Request-URI's number or domain, as the BGCF chooses a
//! route and the IBCF a peer network (TS 24.229 §5.6.2, §5.10).
//!
//! - A tel URI, or a SIP URI with `user=phone`, by its number: the
//!   longest matching prefix. International numbers (`+…`) match
//!   prefixes with `+`; local numbers only prefixes without it.
//! - Other SIP URIs by their host: the domain, or the nearest parent
//!   domain.

use corus_sip::Uri;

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

/// The item for `uri`: by number among `numbers`, else by domain among
/// `domains`.
pub fn choose<'a, T>(
    items: &'a [T],
    uri: &Uri,
    numbers: impl Fn(&T) -> &[String],
    domains: impl Fn(&T) -> &[String],
) -> Option<&'a T> {
    if let Some(number) = number(uri) {
        let international = number.starts_with('+');
        return items
            .iter()
            .flat_map(|i| numbers(i).iter().map(move |p| (i, p)))
            .filter(|(_, p)| p.starts_with('+') == international && number.starts_with(p.as_str()))
            .max_by_key(|(_, p)| p.len())
            .map(|(i, _)| i);
    }
    let Uri::Sip(sip) = uri else {
        return None;
    };
    let host = sip.host.to_string().to_ascii_lowercase();
    items
        .iter()
        .flat_map(|i| domains(i).iter().map(move |d| (i, d.to_ascii_lowercase())))
        .filter(|(_, d)| host == *d || host.ends_with(&format!(".{d}")))
        .max_by_key(|(_, d)| d.len())
        .map(|(i, _)| i)
}

#[cfg(test)]
mod tests {
    use super::*;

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

    type Item = (Vec<String>, Vec<String>, &'static str);

    fn item(numbers: &[&str], domains: &[&str], name: &'static str) -> Item {
        (
            numbers.iter().map(|s| s.to_string()).collect(),
            domains.iter().map(|s| s.to_string()).collect(),
            name,
        )
    }

    fn pick<'a>(items: &'a [Item], s: &str) -> Option<&'a str> {
        choose(items, &uri(s), |i| &i.0, |i| &i.1).map(|i| i.2)
    }

    #[test]
    fn the_longest_prefix_wins() {
        let items = [
            item(&["+"], &[], "default"),
            item(&["+44"], &[], "uk"),
            item(&["+4420"], &[], "london"),
            item(&["116"], &[], "services"),
        ];
        assert_eq!(pick(&items, "tel:+442079460000"), Some("london"));
        assert_eq!(pick(&items, "tel:+441619460000"), Some("uk"));
        assert_eq!(pick(&items, "tel:+33140000000"), Some("default"));
        assert_eq!(pick(&items, "sip:+441619460000@ims.example;user=phone"), Some("uk"));
        // A local number matches only prefixes without +.
        assert_eq!(pick(&items, "tel:116123;phone-context=+44"), Some("services"));
        assert_eq!(pick(&items, "tel:0123456;phone-context=+44"), None);
    }

    #[test]
    fn domains_and_their_subdomains() {
        let items = [
            item(&[], &["example.com"], "peer"),
            item(&[], &["voice.example.com"], "voice"),
        ];
        assert_eq!(pick(&items, "sip:bob@example.com"), Some("peer"));
        assert_eq!(pick(&items, "sip:bob@EU.Example.com"), Some("peer"));
        assert_eq!(pick(&items, "sip:bob@voice.example.com"), Some("voice"));
        assert_eq!(pick(&items, "sip:bob@notexample.com"), None);
        assert_eq!(pick(&items, "tel:+15551230002"), None);
    }
}
