//! `multipart/related` bodies (RFC 2387, TS 29.500 §6.1.2.2.2): a JSON root
//! part and binary parts (such as NAS in `application/vnd.3gpp.5gnas` and
//! NGAP in `application/vnd.3gpp.ngap`), which the JSON refers to by
//! Content-ID (`RefToBinaryData`).

use axum::extract::{FromRequest, Request};
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use http::{StatusCode, header};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::{APPLICATION_JSON, Cause, SbiError, parse_json};

/// Media type of NAS binary parts (TS 29.502 §6.1.6.4.2).
pub const NAS: &str = "application/vnd.3gpp.5gnas";
/// Media type of NGAP binary parts (TS 29.502 §6.1.6.4.3).
pub const NGAP: &str = "application/vnd.3gpp.ngap";
/// SMS (TS 29.540 §6.1.2.2.2): CP messages over NAS.
pub const SMS: &str = "application/vnd.3gpp.sms";

/// A binary part.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Part {
    pub content_id: String,
    pub content_type: String,
    pub body: Vec<u8>,
}

impl Part {
    pub fn new(content_id: impl Into<String>, content_type: &str, body: Vec<u8>) -> Self {
        Part {
            content_id: content_id.into(),
            content_type: content_type.into(),
            body,
        }
    }
}

/// A body that is either JSON alone or `multipart/related` with a JSON root
/// part. As an extractor it accepts both; as a response it sends JSON alone
/// when there are no parts.
#[derive(Debug, Clone)]
pub struct Multipart<T> {
    pub json: T,
    pub parts: Vec<Part>,
}

impl<T> Multipart<T> {
    pub fn new(json: T, parts: Vec<Part>) -> Self {
        Multipart { json, parts }
    }

    /// The part with this Content-ID.
    pub fn part(&self, content_id: &str) -> Option<&Part> {
        self.parts.iter().find(|p| p.content_id == content_id)
    }
}

/// Encode a multipart/related body; returns its Content-Type and octets.
pub fn encode(json: &[u8], parts: &[Part]) -> (String, Vec<u8>) {
    let boundary = boundary(json, parts);
    let mut out = Vec::new();
    let mut part = |headers: String, body: &[u8]| {
        out.extend_from_slice(format!("--{boundary}\r\n{headers}\r\n").as_bytes());
        out.extend_from_slice(body);
        out.extend_from_slice(b"\r\n");
    };
    part(format!("Content-Type: {APPLICATION_JSON}\r\n"), json);
    for p in parts {
        part(
            format!("Content-Type: {}\r\nContent-Id: {}\r\n", p.content_type, p.content_id),
            &p.body,
        );
    }
    out.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
    let content_type = format!("multipart/related; type=\"{APPLICATION_JSON}\"; boundary={boundary}");
    (content_type, out)
}

/// Encode a `multipart/mixed` body (RFC 2046 §5.1.3) of `parts`, each with
/// its Content-Type and Content-Id (and, for other than JSON, a binary
/// Content-Transfer-Encoding), as the UDSF's records are (TS 29.598
/// §6.1.2.2.2); returns its Content-Type and octets.
pub fn encode_mixed(parts: &[Part]) -> (String, Vec<u8>) {
    let boundary = boundary(&[], parts);
    let mut out = Vec::new();
    for p in parts {
        let mut headers = format!("Content-Type: {}\r\nContent-Id: {}\r\n", p.content_type, p.content_id);
        if !p.content_type.starts_with(APPLICATION_JSON) {
            headers.push_str("Content-Transfer-Encoding: binary\r\n");
        }
        out.extend_from_slice(format!("--{boundary}\r\n{headers}\r\n").as_bytes());
        out.extend_from_slice(&p.body);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
    (format!("multipart/mixed; boundary={boundary}"), out)
}

/// Decode a `multipart/mixed` body: all of its parts, in order.
pub fn decode_mixed(content_type: &str, body: &[u8]) -> Result<Vec<Part>, SbiError> {
    if !content_type
        .split(';')
        .next()
        .is_some_and(|e| e.trim().eq_ignore_ascii_case("multipart/mixed"))
    {
        return Err(invalid("expected multipart/mixed"));
    }
    split(content_type, body)
}

/// A boundary that occurs in none of the parts.
fn boundary(json: &[u8], parts: &[Part]) -> String {
    let mut n: u64 = 0x0063_6f72_7573;
    loop {
        let b = format!("corus-{n:016x}");
        let needle = b.as_bytes();
        let clash = std::iter::once(json)
            .chain(parts.iter().map(|p| p.body.as_slice()))
            .any(|body| body.windows(needle.len()).any(|w| w == needle));
        if !clash {
            return b;
        }
        n = n.wrapping_mul(6364136223846793005).wrapping_add(1);
    }
}

/// Is this a multipart/related Content-Type?
pub fn is_multipart(content_type: &str) -> bool {
    content_type
        .split(';')
        .next()
        .is_some_and(|e| e.trim().eq_ignore_ascii_case("multipart/related"))
}

/// Decode a multipart/related body: the JSON root part (the first part, or
/// the one named by the `start` parameter) and the other parts.
pub fn decode(content_type: &str, body: &[u8]) -> Result<(Vec<u8>, Vec<Part>), SbiError> {
    let start = param(content_type, "start").map(|s| s.trim_matches(|c| c == '<' || c == '>').to_string());
    let mut parts = split(content_type, body)?;
    let root = match &start {
        Some(s) => parts.iter().position(|p| p.content_id == *s),
        None => (!parts.is_empty()).then_some(0),
    }
    .ok_or_else(|| invalid("multipart/related without a root part"))?;
    let root = parts.remove(root).body;
    Ok((root, parts))
}

/// A parameter of a Content-Type.
fn param(content_type: &str, name: &str) -> Option<String> {
    content_type.split(';').skip(1).find_map(|p| {
        let (k, v) = p.split_once('=')?;
        k.trim()
            .eq_ignore_ascii_case(name)
            .then(|| v.trim().trim_matches('"').to_string())
    })
}

/// Every part of a multipart body, in order, with its Content-Id and
/// Content-Type.
fn split(content_type: &str, body: &[u8]) -> Result<Vec<Part>, SbiError> {
    let boundary = param(content_type, "boundary").ok_or_else(|| invalid("multipart without a boundary"))?;
    let delimiter = format!("--{boundary}");
    let delimiter = delimiter.as_bytes();

    // Split at each delimiter that starts a line.
    let mut sections = Vec::new();
    let mut at = find(body, delimiter, 0).ok_or_else(|| invalid("no multipart boundary"))?;
    loop {
        let after = at + delimiter.len();
        if body.get(after..after + 2) == Some(b"--") {
            break;
        }
        let content_start = after + line_end(&body[after..]).ok_or_else(|| invalid("truncated multipart"))?;
        let next = find_line_start(body, delimiter, content_start).ok_or_else(|| invalid("unterminated multipart"))?;
        // The CRLF before the delimiter belongs to the delimiter.
        let end = if next >= 2 && &body[next - 2..next] == b"\r\n" {
            next - 2
        } else {
            next
        };
        sections.push(&body[content_start..end]);
        at = next;
    }

    let mut parts = Vec::new();
    for section in sections {
        // A part without headers starts with the blank line.
        let (headers, content) = if section.starts_with(b"\r\n") {
            (&section[..0], &section[2..])
        } else {
            let split = find(section, b"\r\n\r\n", 0).ok_or_else(|| invalid("multipart part without headers"))?;
            (&section[..split], &section[split + 4..])
        };
        let (mut content_type, mut content_id) = (String::new(), String::new());
        for line in String::from_utf8_lossy(headers).split("\r\n") {
            if let Some((k, v)) = line.split_once(':') {
                let v = v.trim();
                if k.trim().eq_ignore_ascii_case("content-type") {
                    content_type = v.to_string();
                } else if k.trim().eq_ignore_ascii_case("content-id") {
                    content_id = v.trim_matches(|c| c == '<' || c == '>').to_string();
                }
            }
        }
        parts.push(Part {
            content_id,
            content_type,
            body: content.to_vec(),
        });
    }
    Ok(parts)
}

fn find(haystack: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    haystack
        .get(from..)?
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|p| p + from)
}

/// The next `needle` at the start of a line (after CRLF) from `from`.
fn find_line_start(haystack: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    let mut at = from;
    loop {
        let p = find(haystack, needle, at)?;
        if p >= 2 && &haystack[p - 2..p] == b"\r\n" {
            return Some(p);
        }
        at = p + 1;
    }
}

/// The offset just after the end of the current line.
fn line_end(s: &[u8]) -> Option<usize> {
    find(s, b"\r\n", 0).map(|p| p + 2)
}

fn invalid(detail: &str) -> SbiError {
    SbiError::new(Cause::InvalidMsgFormat, detail)
}

impl<T, S> FromRequest<S> for Multipart<T>
where
    T: DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = SbiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        let content_type = req
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let body = Bytes::from_request(req, state)
            .await
            .map_err(|e| SbiError::new(Cause::UnspecifiedMsgFailure, e.body_text()))?;
        if is_multipart(&content_type) {
            let (json, parts) = decode(&content_type, &body)?;
            Ok(Multipart {
                json: parse_json(&json)?,
                parts,
            })
        } else if crate::json::is_json(&content_type) {
            Ok(Multipart {
                json: parse_json(&body)?,
                parts: Vec::new(),
            })
        } else {
            Err(SbiError::new(
                Cause::Other(StatusCode::UNSUPPORTED_MEDIA_TYPE, "UNSUPPORTED_MEDIA_TYPE".into()),
                format!("expected JSON or multipart/related, got {content_type:?}"),
            ))
        }
    }
}

impl<T: Serialize> IntoResponse for Multipart<T> {
    fn into_response(self) -> Response {
        let json = match serde_json::to_vec(&self.json) {
            Ok(j) => j,
            Err(e) => {
                return SbiError::new(Cause::SystemFailure, format!("serializing response: {e}")).into_response();
            }
        };
        if self.parts.is_empty() {
            return ([(header::CONTENT_TYPE, APPLICATION_JSON.to_string())], json).into_response();
        }
        let (content_type, body) = encode(&json, &self.parts);
        ([(header::CONTENT_TYPE, content_type)], body).into_response()
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn mixed_round_trip() {
        let parts = vec![
            Part::new("meta", "application/json", br#"{"tags":{"supi":["imsi-1"]}}"#.to_vec()),
            Part::new("ctx", "application/octet-stream", vec![0, 1, 2, b'\r', b'\n', 255]),
        ];
        let (content_type, body) = encode_mixed(&parts);
        assert!(content_type.starts_with("multipart/mixed; boundary="));
        assert!(String::from_utf8_lossy(&body).contains("Content-Transfer-Encoding: binary"));
        assert_eq!(decode_mixed(&content_type, &body).unwrap(), parts);
        assert!(decode_mixed("multipart/related; boundary=x", &body).is_err());
    }

    use super::*;

    #[test]
    fn round_trip() {
        let parts = vec![
            Part::new("n1SmMsg", NAS, vec![0x2e, 0x01, 0x01, 0xc1, 0xff, 0xff]),
            // Binary that contains CRLF and dashes.
            Part::new("n2SmInfo", NGAP, b"\r\n--\r\n\x00\x01".to_vec()),
        ];
        let (content_type, body) = encode(br#"{"a":1}"#, &parts);
        assert!(is_multipart(&content_type));
        let (json, decoded) = decode(&content_type, &body).unwrap();
        assert_eq!(json, br#"{"a":1}"#);
        assert_eq!(decoded, parts);
    }

    #[test]
    fn root_by_start_parameter() {
        let body = b"--b\r\nContent-Type: application/vnd.3gpp.5gnas\r\nContent-Id: <n1>\r\n\r\n\x7e\x00\r\n\
--b\r\nContent-Type: application/json\r\nContent-Id: <root>\r\n\r\n{}\r\n--b--\r\n";
        let (json, parts) = decode("multipart/related; boundary=b; start=\"<root>\"", body).unwrap();
        assert_eq!(json, b"{}");
        assert_eq!(parts.len(), 1);
        assert_eq!(parts[0].content_id, "n1");
        assert_eq!(parts[0].body, b"\x7e\x00");
    }

    #[test]
    fn malformed() {
        assert!(decode("multipart/related", b"").is_err());
        assert!(decode("multipart/related; boundary=b", b"--b\r\nContent-Type: x\r\n\r\nabc").is_err());
    }
}
