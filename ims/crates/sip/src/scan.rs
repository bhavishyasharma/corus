//! Lexical rules of RFC 3261 §25.1 that the parsers share.

use crate::{Error, Result};

/// A `token` character (RFC 3261 §25.1).
pub(crate) fn is_token_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '!' | '%' | '*' | '_' | '+' | '`' | '\'' | '~')
}

pub(crate) fn is_token(s: &str) -> bool {
    !s.is_empty() && s.chars().all(is_token_char)
}

/// SP or HTAB.
pub(crate) fn is_wsp(c: char) -> bool {
    c == ' ' || c == '\t'
}

pub(crate) fn trim(s: &str) -> &str {
    s.trim_matches(is_wsp)
}

/// `unreserved` (alphanum and `mark`).
pub(crate) fn is_unreserved(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '!' | '~' | '*' | '\'' | '(' | ')')
}

/// Checks that `s` is made of characters `allowed` accepts and of `escaped`
/// octets (`%` and two hex digits).
pub(crate) fn check_escaped(s: &str, allowed: impl Fn(char) -> bool, what: &'static str) -> Result<()> {
    let b = s.as_bytes();
    let mut i = 0;
    for (at, c) in s.char_indices() {
        if at < i {
            continue;
        }
        if c == '%' {
            let hex = |k: usize| b.get(k).is_some_and(u8::is_ascii_hexdigit);
            if !(hex(at + 1) && hex(at + 2)) {
                return Err(Error::Malformed(what));
            }
            i = at + 3;
        } else if !allowed(c) {
            return Err(Error::Malformed(what));
        }
    }
    Ok(())
}

/// Splits `s` at each `sep` that is outside quoted strings and `<...>`.
pub(crate) fn split_top(s: &str, sep: char) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0;
    let (mut quoted, mut escaped, mut angle) = (false, false, false);
    for (i, c) in s.char_indices() {
        if quoted {
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                quoted = false;
            }
            continue;
        }
        match c {
            '"' if !angle => quoted = true,
            '<' => angle = true,
            '>' => angle = false,
            _ if c == sep && !angle => {
                parts.push(&s[start..i]);
                start = i + c.len_utf8();
            }
            _ => {}
        }
    }
    parts.push(&s[start..]);
    parts
}

/// The index of the first `c` outside quoted strings.
pub(crate) fn find_unquoted(s: &str, target: char) -> Option<usize> {
    let (mut quoted, mut escaped) = (false, false);
    for (i, c) in s.char_indices() {
        if quoted {
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                quoted = false;
            }
        } else if c == '"' {
            quoted = true;
        } else if c == target {
            return Some(i);
        }
    }
    None
}

/// Reads a `quoted-string` at the start of `s`: its unescaped content and
/// what follows it.
pub(crate) fn quoted_string(s: &str) -> Result<(String, &str)> {
    let mut chars = s.char_indices();
    if chars.next().map(|(_, c)| c) != Some('"') {
        return Err(Error::Malformed("quoted string"));
    }
    let mut out = String::new();
    while let Some((i, c)) = chars.next() {
        match c {
            '"' => return Ok((out, &s[i + 1..])),
            // quoted-pair: any octet but CR and LF.
            '\\' => match chars.next() {
                Some((_, '\r' | '\n')) | None => break,
                Some((_, e)) => out.push(e),
            },
            '\r' | '\n' => break,
            c => out.push(c),
        }
    }
    Err(Error::Malformed("unterminated quoted string"))
}

/// Writes `s` as a `quoted-string`.
pub(crate) fn quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        if c == '"' || c == '\\' {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('"');
    out
}

/// A cursor over a header value, for grammars with SWS around separators.
#[derive(Debug)]
pub(crate) struct Cursor<'a> {
    rest: &'a str,
}

impl<'a> Cursor<'a> {
    pub(crate) fn new(s: &'a str) -> Self {
        Cursor { rest: s }
    }

    pub(crate) fn rest(&self) -> &'a str {
        self.rest
    }

    /// Skips optional whitespace.
    pub(crate) fn sws(&mut self) {
        self.rest = self.rest.trim_start_matches(is_wsp);
    }

    /// Skips whitespace that must be there.
    pub(crate) fn lws(&mut self, what: &'static str) -> Result<()> {
        if !self.rest.starts_with(is_wsp) {
            return Err(Error::Malformed(what));
        }
        self.sws();
        Ok(())
    }

    pub(crate) fn token(&mut self, what: &'static str) -> Result<&'a str> {
        let end = self.rest.find(|c: char| !is_token_char(c)).unwrap_or(self.rest.len());
        if end == 0 {
            return Err(Error::Malformed(what));
        }
        let (token, rest) = self.rest.split_at(end);
        self.rest = rest;
        Ok(token)
    }

    pub(crate) fn expect(&mut self, c: char, what: &'static str) -> Result<()> {
        self.rest = self.rest.strip_prefix(c).ok_or(Error::Malformed(what))?;
        Ok(())
    }
}

/// One `generic-param` (`name[=value]`). The value is kept as written, with
/// its quotes if it is a quoted string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Param {
    pub name: String,
    pub value: Option<String>,
}

/// The `;`-separated parameters of a header value or a URI, in order.
/// Names compare case-insensitively.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Params(pub Vec<Param>);

impl Params {
    pub fn get(&self, name: &str) -> Option<&Param> {
        self.0.iter().find(|p| p.name.eq_ignore_ascii_case(name))
    }

    /// Whether the parameter is present, with or without a value.
    pub fn has(&self, name: &str) -> bool {
        self.get(name).is_some()
    }

    /// The parameter's value as written (quoted strings keep their quotes).
    pub fn value(&self, name: &str) -> Option<&str> {
        self.get(name)?.value.as_deref()
    }

    /// Sets a parameter, replacing any with the same name.
    pub fn set(&mut self, name: &str, value: Option<&str>) {
        let value = value.map(str::to_owned);
        match self.0.iter_mut().find(|p| p.name.eq_ignore_ascii_case(name)) {
            Some(p) => p.value = value,
            None => self.0.push(Param {
                name: name.to_owned(),
                value,
            }),
        }
    }

    pub fn remove(&mut self, name: &str) -> Option<Param> {
        let i = self.0.iter().position(|p| p.name.eq_ignore_ascii_case(name))?;
        Some(self.0.remove(i))
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = &Param> {
        self.0.iter()
    }
}

impl std::fmt::Display for Params {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for p in &self.0 {
            match &p.value {
                Some(v) => write!(f, ";{}={v}", p.name)?,
                None => write!(f, ";{}", p.name)?,
            }
        }
        Ok(())
    }
}

/// Header parameters: `*( SEMI generic-param )`, with whitespace allowed
/// around `;` and `=`. `s` is empty or starts (after whitespace) with `;`.
pub(crate) fn header_params(s: &str) -> Result<Params> {
    let s = trim(s);
    if s.is_empty() {
        return Ok(Params::default());
    }
    let mut parts = split_top(s, ';').into_iter();
    if !trim(parts.next().unwrap_or_default()).is_empty() {
        return Err(Error::Malformed("header parameters"));
    }
    let mut params = Vec::new();
    for part in parts {
        let part = trim(part);
        let (name, value) = match find_unquoted(part, '=') {
            Some(eq) => (trim(&part[..eq]), Some(trim(&part[eq + 1..]))),
            None => (part, None),
        };
        if !is_token(name) {
            return Err(Error::Malformed("header parameter name"));
        }
        let value = match value {
            None => None,
            Some(v) if v.starts_with('"') => {
                let (_, rest) = quoted_string(v)?;
                if !trim(rest).is_empty() {
                    return Err(Error::Malformed("header parameter value"));
                }
                Some(v.to_owned())
            }
            // token or host (an IPv6 reference adds `[`, `]` and `:`).
            Some(v) => {
                if v.is_empty() || !v.chars().all(|c| is_token_char(c) || matches!(c, '[' | ']' | ':')) {
                    return Err(Error::Malformed("header parameter value"));
                }
                Some(v.to_owned())
            }
        };
        params.push(Param {
            name: name.to_owned(),
            value,
        });
    }
    Ok(Params(params))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_outside_quotes_and_angles() {
        assert_eq!(
            split_top(r#""a,b" <sip:x@y;p=1,2>, c"#, ','),
            vec![r#""a,b" <sip:x@y;p=1,2>"#, " c"]
        );
    }

    #[test]
    fn quoted_strings_unescape() {
        let (s, rest) = quoted_string(r#""J Rosenberg \\\"" <x>"#).unwrap();
        assert_eq!(s, r#"J Rosenberg \""#);
        assert_eq!(rest, " <x>");
        assert!(quoted_string(r#""open"#).is_err());
    }

    #[test]
    fn header_params_allow_whitespace() {
        let p = header_params(" ;   tag    = 1918181833n ; lr ; q=0.5").unwrap();
        assert_eq!(p.value("TAG"), Some("1918181833n"));
        assert!(p.has("lr"));
        assert_eq!(p.to_string(), ";tag=1918181833n;lr;q=0.5");
        assert!(header_params(";;").is_err());
        assert!(header_params("x;a=b").is_err());
    }

    #[test]
    fn escapes_need_two_hex_digits() {
        assert!(check_escaped("a%41b", is_unreserved, "x").is_ok());
        assert!(check_escaped("a%4", is_unreserved, "x").is_err());
        assert!(check_escaped("a b", is_unreserved, "x").is_err());
    }
}
