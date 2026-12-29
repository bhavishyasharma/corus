//! SUCIs as character strings, as the SBIs carry them (TS 29.503 Annex C,
//! TS 29.571 `SupiOrSuci`), and the characters an NAI has in a SUPI.

/// The fields of a `suci-…` string.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Suci<'a> {
    /// 0 for an IMSI, 1 for a network specific identifier (an NAI), 2 for a
    /// GLI, 3 for a GCI.
    pub supi_type: u8,
    /// `<mcc>-<mnc>` of an IMSI; else the realm.
    pub home_network: &'a str,
    pub routing_indicator: &'a str,
    pub protection_scheme: &'a str,
    pub home_network_public_key_id: &'a str,
    /// The MSIN's digits or the user name with the null scheme; else the
    /// scheme's output in hex.
    pub scheme_output: &'a str,
}

impl<'a> Suci<'a> {
    /// `suci-<type>-<home network>-<routing indicator>-<scheme>-<key
    /// id>-<output>`. A realm and a user name may have a `-` too: the
    /// fields are at the first place where they match the pattern of TS
    /// 29.571, so a user name cannot pass for a part of the realm.
    pub fn parse(suci: &'a str) -> Option<Self> {
        let (supi_type, rest) = suci.strip_prefix("suci-")?.split_once('-')?;
        let supi_type = match supi_type.as_bytes() {
            [digit @ b'0'..=b'7'] => digit - b'0',
            _ => return None,
        };
        // After an IMSI's MCC and MNC, or after any `-` of the realm.
        let ends = rest.match_indices('-').map(|(at, _)| at);
        let mut ends: Box<dyn Iterator<Item = usize>> = if supi_type == 0 {
            Box::new(ends.skip(1).take(1))
        } else {
            Box::new(ends.filter(|&at| at > 0))
        };
        ends.find_map(|end| {
            let mut fields = rest[end + 1..].splitn(4, '-');
            let suci = Suci {
                supi_type,
                home_network: &rest[..end],
                routing_indicator: fields.next()?,
                protection_scheme: fields.next()?,
                home_network_public_key_id: fields.next()?,
                scheme_output: fields.next()?,
            };
            suci.well_formed().then_some(suci)
        })
    }

    fn well_formed(&self) -> bool {
        let digits = |s: &str, max| (1..=max).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit());
        let scheme = self.protection_scheme;
        digits(self.routing_indicator, 4)
            && scheme.len() == 1
            && scheme.bytes().all(|b| b.is_ascii_hexdigit())
            && digits(self.home_network_public_key_id, 3)
            && if scheme == "0" && self.supi_type != 0 {
                self.home_network_public_key_id == "0"
            } else {
                !self.scheme_output.contains('-')
            }
    }
}

/// Whether a part of an NAI (RFC 7542: the user name, or the realm) can be
/// in a SUPI, which is a part of URIs (TS 29.571 `Supi`): no more than
/// their unreserved characters, sub-delims and `:` (RFC 3986), so that it
/// is not encoded and cannot name another resource. An `@` parts the two.
pub fn is_nai_part(part: &str) -> bool {
    part.len() <= 253
        && part
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:".contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fields(suci: &str) -> Option<(u8, &str, &str, &str, &str, &str)> {
        Suci::parse(suci).map(|s| {
            (
                s.supi_type,
                s.home_network,
                s.routing_indicator,
                s.protection_scheme,
                s.home_network_public_key_id,
                s.scheme_output,
            )
        })
    }

    /// The examples of TS 29.503 Annex C.
    #[test]
    fn examples() {
        assert_eq!(
            fields("suci-0-123-45-012-0-0-0123456789"),
            Some((0, "123-45", "012", "0", "0", "0123456789"))
        );
        assert_eq!(
            fields("suci-1-example.com-84-2-250-e9b9916c"),
            Some((1, "example.com", "84", "2", "250", "e9b9916c"))
        );
        assert_eq!(
            fields("suci-3-operator.com-012-0-0-00-00-5E-00-53-00"),
            Some((3, "operator.com", "012", "0", "0", "00-00-5E-00-53-00"))
        );
        assert_eq!(
            fields("suci-1-operator.com-3456-0-0-anonymous"),
            Some((1, "operator.com", "3456", "0", "0", "anonymous"))
        );
        assert_eq!(
            fields("suci-1-operator.com-3456-0-0-"),
            Some((1, "operator.com", "3456", "0", "0", ""))
        );
    }

    #[test]
    fn hyphens_in_the_realm_and_the_user_name() {
        assert_eq!(
            fields("suci-1-site-5.my-plant.example-0-0-0-robot-7"),
            Some((1, "site-5.my-plant.example", "0", "0", "0", "robot-7"))
        );
        assert_eq!(
            fields("suci-1-example.com-12-0-0-x-34-0-0-y"),
            Some((1, "example.com", "12", "0", "0", "x-34-0-0-y")),
            "the user name does not change the realm"
        );
    }

    #[test]
    fn others() {
        for bad in [
            "imsi-001010000000001",
            "suci-0-001-01",
            "suci-0-001-01-00000-0-0-1",
            "suci-0-001-01-0-0-0-12-34",
            "suci-8-example.com-0-0-0-a",
            "suci-1--0-0-0-a",
            "suci-1-example.com-0-0-1-a",
            "suci-1-example.com-0-1-1-ab-cd",
        ] {
            assert_eq!(fields(bad), None, "{bad}");
        }
    }

    #[test]
    fn nai_parts() {
        assert!(is_nai_part("00-00-5E.a_b+c"));
        for bad in ["a/b", "a@b", "a%2fb", "a?b", "a#b", "a b", "é"] {
            assert!(!is_nai_part(bad), "{bad}");
        }
    }
}
