//! Header fields, kept in order and as received, so that a proxy forwards
//! what it does not understand unchanged (RFC 3261 §16.6).

use crate::scan::{split_top, trim};

/// One header field. The value is unfolded (line folding replaced by a
/// space) and trimmed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub name: String,
    pub value: String,
}

/// The header fields of a message, in order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Headers(pub Vec<Header>);

/// The full name of a header written in compact form (RFC 3261 §7.3.3 and
/// the IANA SIP parameters registry), in lower case.
fn expand(name: &str) -> Option<&'static str> {
    if name.len() != 1 {
        return None;
    }
    Some(match name.as_bytes()[0].to_ascii_lowercase() {
        b'a' => "accept-contact",
        b'b' => "referred-by",
        b'c' => "content-type",
        b'd' => "request-disposition",
        b'e' => "content-encoding",
        b'f' => "from",
        b'i' => "call-id",
        b'j' => "reject-contact",
        b'k' => "supported",
        b'l' => "content-length",
        b'm' => "contact",
        b'n' => "identity-info",
        b'o' => "event",
        b'r' => "refer-to",
        b's' => "subject",
        b't' => "to",
        b'u' => "allow-events",
        b'v' => "via",
        b'x' => "session-expires",
        b'y' => "identity",
        _ => return None,
    })
}

/// Whether two header names name the same header.
pub fn same_name(a: &str, b: &str) -> bool {
    match (expand(a), expand(b)) {
        (Some(x), Some(y)) => x == y,
        (Some(x), None) => b.eq_ignore_ascii_case(x),
        (None, Some(y)) => a.eq_ignore_ascii_case(y),
        (None, None) => a.eq_ignore_ascii_case(b),
    }
}

impl Headers {
    pub fn iter(&self) -> impl Iterator<Item = &Header> {
        self.0.iter()
    }

    /// The value of the first header with this name.
    pub fn get(&self, name: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|h| same_name(&h.name, name))
            .map(|h| h.value.as_str())
    }

    /// The values of every header with this name, one per header line.
    pub fn get_all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
        self.0
            .iter()
            .filter(move |h| same_name(&h.name, name))
            .map(|h| h.value.as_str())
    }

    /// The elements of a list header (`Via`, `Contact`, `Route`, `Supported`
    /// and the like) across all its header lines: each line is split at
    /// commas outside quoted strings and `<>`. Not for headers whose values
    /// contain commas of their own, such as `WWW-Authenticate`.
    pub fn list<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
        self.get_all(name).flat_map(|v| split_top(v, ',').into_iter().map(trim))
    }

    pub fn count(&self, name: &str) -> usize {
        self.0.iter().filter(|h| same_name(&h.name, name)).count()
    }

    pub fn contains(&self, name: &str) -> bool {
        self.get(name).is_some()
    }

    /// Adds a header after the others.
    pub fn push(&mut self, name: &str, value: impl Into<String>) {
        self.0.push(Header {
            name: name.to_owned(),
            value: value.into(),
        });
    }

    /// Adds a header before the first one with the same name, or at the end
    /// (for `Via` and `Record-Route`, which are added at the top).
    pub fn push_front(&mut self, name: &str, value: impl Into<String>) {
        let header = Header {
            name: name.to_owned(),
            value: value.into(),
        };
        match self.0.iter().position(|h| same_name(&h.name, name)) {
            Some(i) => self.0.insert(i, header),
            None => self.0.push(header),
        }
    }

    /// Replaces every header with this name by one header with this value.
    pub fn set(&mut self, name: &str, value: impl Into<String>) {
        let value = value.into();
        match self.0.iter().position(|h| same_name(&h.name, name)) {
            Some(i) => {
                self.0[i].value = value;
                let mut seen = 0;
                self.0.retain(|h| {
                    if same_name(&h.name, name) {
                        seen += 1;
                        seen == 1
                    } else {
                        true
                    }
                });
            }
            None => self.push(name, value),
        }
    }

    /// Removes and returns the first header with this name.
    pub fn remove_first(&mut self, name: &str) -> Option<Header> {
        let i = self.0.iter().position(|h| same_name(&h.name, name))?;
        Some(self.0.remove(i))
    }

    /// Removes every header with this name.
    pub fn remove_all(&mut self, name: &str) {
        self.0.retain(|h| !same_name(&h.name, name));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compact_and_case_insensitive_names() {
        let mut h = Headers::default();
        h.push("v", "SIP/2.0/UDP a;branch=z9hG4bK1, SIP/2.0/UDP b;branch=z9hG4bK2");
        h.push("VIA", "SIP/2.0/UDP c;branch=z9hG4bK3");
        h.push("Call-ID", "x@y");
        assert_eq!(h.count("Via"), 2);
        assert_eq!(h.list("via").count(), 3);
        assert_eq!(h.get("i"), Some("x@y"));

        h.push_front("Via", "SIP/2.0/UDP top;branch=z9hG4bK0");
        assert_eq!(h.0[0].value, "SIP/2.0/UDP top;branch=z9hG4bK0");
        h.set("Via", "only");
        assert_eq!(h.get_all("v").collect::<Vec<_>>(), vec!["only"]);
        assert_eq!(h.remove_first("call-id").map(|h| h.value), Some("x@y".into()));
    }
}
