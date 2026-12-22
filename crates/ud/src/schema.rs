//! The directory the UDR presents over Ud.
//!
//! TS 29.335 leaves the schema to each application type, and 3GPP does not
//! standardise it (TS 23.335). corus's follows the TS 32.182 information
//! model: an end user with its identifiers, and its service data.
//!
//! ```text
//! o=udc
//! └─ ou=subscribers
//!    └─ supi=imsi-001010000000001              udcEndUser
//!       │    supi, imsi, msisdn, impi, impu   (identifiers, read-only)
//!       ├─ cn=ims-profile-data                 udcDocument
//!       ├─ cn=ims-private-identities           udcDocument
//!       └─ cn=<resource>                       udcDocument (keyed: a
//!          └─ key=<key>                        udcDocument   child per key)
//! ```
//!
//! A `udcDocument` holds one TS 29.562 data type as JSON in
//! `udcDocumentData`, named by `udcDocumentType`: the same documents the
//! subscriber store keeps, so Ud adds no second representation of them.
//! Subscribers are found by identity with an equality filter on the end
//! user's identifiers, such as `(impu=sip:alice@ims.example.com)`.

use std::fmt::Write;

pub const BASE: &str = "o=udc";
pub const SUBSCRIBERS: &str = "ou=subscribers,o=udc";

pub const OBJECT_CLASS: &str = "objectClass";
/// The TS 32.182 EndUser.
pub const END_USER: &str = "udcEndUser";
pub const DOCUMENT: &str = "udcDocument";

pub const SUPI: &str = "supi";
pub const IMSI: &str = "imsi";
pub const MSISDN: &str = "msisdn";
pub const IMPI: &str = "impi";
pub const IMPU: &str = "impu";
pub const CN: &str = "cn";
pub const KEY: &str = "key";
/// The document, as UTF-8 JSON.
pub const DOCUMENT_DATA: &str = "udcDocumentData";
/// The TS 29.562 data type of the document.
pub const DOCUMENT_TYPE: &str = "udcDocumentType";

/// A kind of document under an end user.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DocumentKind {
    /// The store's resource name, which is the entry's `cn`.
    pub resource: &'static str,
    /// The TS 29.562 data type.
    pub data_type: &'static str,
    /// Whether the HSS may write it. Provisioned data is read-only over Ud.
    pub writable: bool,
    /// Whether the subscriber has many, one per `key`, under `cn=<resource>`.
    pub keyed: bool,
}

/// The documents Ud serves.
pub const DOCUMENTS: &[DocumentKind] = &[
    DocumentKind {
        resource: "ims-profile-data",
        data_type: "ImsProfileData",
        writable: false,
        keyed: false,
    },
    DocumentKind {
        resource: "ims-private-identities",
        data_type: "PrivateIdentities",
        writable: false,
        keyed: false,
    },
    DocumentKind {
        resource: "ims-scscf-registration",
        data_type: "ScscfRegistration",
        writable: true,
        keyed: false,
    },
    DocumentKind {
        resource: "ims-repository-data",
        data_type: "RepositoryData",
        writable: true,
        keyed: true,
    },
    DocumentKind {
        resource: "ims-sdm-subscriptions",
        data_type: "ImsSdmSubscription",
        writable: true,
        keyed: true,
    },
];

pub fn document_kind(resource: &str) -> Option<&'static DocumentKind> {
    DOCUMENTS.iter().find(|d| d.resource == resource)
}

/// An entry the directory has, by its place.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Dn {
    Base,
    Subscribers,
    EndUser {
        supi: String,
    },
    Document {
        supi: String,
        resource: String,
        key: String,
    },
}

impl Dn {
    pub fn end_user(supi: &str) -> String {
        format!("{SUPI}={},{SUBSCRIBERS}", escape(supi))
    }

    /// A document's DN; `key` is empty for a resource with one document.
    pub fn document(supi: &str, resource: &str, key: &str) -> String {
        let mut dn = String::new();
        if !key.is_empty() {
            let _ = write!(dn, "{KEY}={},", escape(key));
        }
        let _ = write!(dn, "{CN}={},{}", escape(resource), Dn::end_user(supi));
        dn
    }

    /// Reads a DN of this directory. Attribute names compare without case
    /// (RFC 4512 §2.5); values as written.
    pub fn parse(dn: &str) -> Option<Dn> {
        let rdns = split_rdns(dn)?;
        let mut rdns: Vec<(String, String)> = rdns.into_iter().rev().collect();
        let mut next = |name: &str| -> Option<Option<String>> {
            if rdns.is_empty() {
                return Some(None);
            }
            let (n, v) = rdns.remove(0);
            n.eq_ignore_ascii_case(name).then_some(Some(v))
        };
        if next("o")?.as_deref() != Some("udc") {
            return None;
        }
        match next("ou")? {
            None => return Some(Dn::Base),
            Some(v) if v == "subscribers" => {}
            Some(_) => return None,
        }
        let Some(supi) = next(SUPI)? else {
            return Some(Dn::Subscribers);
        };
        let Some(resource) = next(CN)? else {
            return Some(Dn::EndUser { supi });
        };
        let key = next(KEY)?.unwrap_or_default();
        next("")?.is_none().then_some(Dn::Document { supi, resource, key })
    }
}

/// Escapes an attribute value for a DN (RFC 4514 §2.4).
pub fn escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let last = value.chars().count().saturating_sub(1);
    for (i, c) in value.chars().enumerate() {
        let edge = (i == 0 && (c == ' ' || c == '#')) || (i == last && c == ' ');
        if edge || matches!(c, ',' | '+' | '"' | '\\' | '<' | '>' | ';' | '=') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// Splits a DN into (attribute, value) pairs, most specific first, with
/// values unescaped. Multi-valued RDNs are not used here and are refused.
fn split_rdns(dn: &str) -> Option<Vec<(String, String)>> {
    if dn.trim().is_empty() {
        return Some(Vec::new());
    }
    let mut out = Vec::new();
    let mut name = String::new();
    let mut value = String::new();
    let mut in_value = false;
    let mut chars = dn.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' if in_value => {
                let e = chars.next()?;
                if e.is_ascii_hexdigit() {
                    // \XX: one octet in hex. Values here are ASCII.
                    let lo = chars.next()?;
                    let byte = u8::from_str_radix(&format!("{e}{lo}"), 16).ok()?;
                    value.push(char::from(byte));
                } else {
                    value.push(e);
                }
            }
            '=' if !in_value => in_value = true,
            '+' if in_value => return None,
            ',' => {
                if !in_value {
                    return None;
                }
                out.push((name.trim().to_owned(), value.trim_start().to_owned()));
                name.clear();
                value.clear();
                in_value = false;
            }
            c if in_value => value.push(c),
            c => name.push(c),
        }
    }
    if !in_value {
        return None;
    }
    out.push((name.trim().to_owned(), value.trim_start().to_owned()));
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_round_trip() {
        let supi = "imsi-001010000000001";
        assert_eq!(Dn::end_user(supi), "supi=imsi-001010000000001,ou=subscribers,o=udc");
        assert_eq!(Dn::parse(&Dn::end_user(supi)), Some(Dn::EndUser { supi: supi.into() }));
        let dn = Dn::document(supi, "ims-repository-data", "svc,1=a");
        assert_eq!(
            dn,
            "key=svc\\,1\\=a,cn=ims-repository-data,supi=imsi-001010000000001,ou=subscribers,o=udc"
        );
        assert_eq!(
            Dn::parse(&dn),
            Some(Dn::Document {
                supi: supi.into(),
                resource: "ims-repository-data".into(),
                key: "svc,1=a".into()
            })
        );
        assert_eq!(Dn::parse("O=udc"), Some(Dn::Base));
        assert_eq!(Dn::parse("ou=subscribers, o=udc"), Some(Dn::Subscribers));
        assert_eq!(
            Dn::parse("supi=x\\2cy,ou=subscribers,o=udc"),
            Some(Dn::EndUser { supi: "x,y".into() })
        );
    }

    #[test]
    fn foreign_dns_are_not_ours() {
        for dn in [
            "o=other",
            "ou=people,o=udc",
            "uid=x,ou=subscribers,o=udc",
            "a=b,key=k,cn=r,supi=s,ou=subscribers,o=udc",
            "cn=a+sn=b,supi=s,ou=subscribers,o=udc",
            "supi,ou=subscribers,o=udc",
        ] {
            assert_eq!(Dn::parse(dn), None, "{dn}");
        }
    }

    #[test]
    fn escaping_covers_edges() {
        assert_eq!(escape(" #a "), "\\ #a\\ ");
        assert_eq!(escape("#a"), "\\#a");
        assert_eq!(escape("sip:a@b;x=y"), "sip:a@b\\;x\\=y");
    }
}
