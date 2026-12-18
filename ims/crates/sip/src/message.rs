//! SIP messages (RFC 3261 §7): start lines, framing on datagram and stream
//! transports (§18.3), and serialisation.

use std::fmt;

use crate::header::{Header, Headers};
use crate::scan::{is_token, is_wsp, trim};
use crate::typed::{CSeq, Contacts, NameAddr, Via, digits, parse_call_id, parse_max_forwards};
use crate::uri::Uri;
use crate::{Error, Result};

/// The largest header section accepted, so that a stream peer cannot make
/// us buffer without end.
pub const MAX_HEADER_BYTES: usize = 64 * 1024;
/// The largest body accepted.
pub const MAX_BODY_BYTES: usize = 1024 * 1024;

/// A request method. Methods are case-sensitive (RFC 3261 §7.1).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Method {
    Ack,
    Bye,
    Cancel,
    Info,
    Invite,
    Message,
    Notify,
    Options,
    Prack,
    Publish,
    Refer,
    Register,
    Subscribe,
    Update,
    /// An extension method (a `token`).
    Other(String),
}

impl Method {
    pub fn parse(s: &str) -> Result<Method> {
        Ok(match s {
            "ACK" => Method::Ack,
            "BYE" => Method::Bye,
            "CANCEL" => Method::Cancel,
            "INFO" => Method::Info,
            "INVITE" => Method::Invite,
            "MESSAGE" => Method::Message,
            "NOTIFY" => Method::Notify,
            "OPTIONS" => Method::Options,
            "PRACK" => Method::Prack,
            "PUBLISH" => Method::Publish,
            "REFER" => Method::Refer,
            "REGISTER" => Method::Register,
            "SUBSCRIBE" => Method::Subscribe,
            "UPDATE" => Method::Update,
            other if is_token(other) => Method::Other(other.to_owned()),
            _ => return Err(Error::Malformed("method")),
        })
    }

    pub fn as_str(&self) -> &str {
        match self {
            Method::Ack => "ACK",
            Method::Bye => "BYE",
            Method::Cancel => "CANCEL",
            Method::Info => "INFO",
            Method::Invite => "INVITE",
            Method::Message => "MESSAGE",
            Method::Notify => "NOTIFY",
            Method::Options => "OPTIONS",
            Method::Prack => "PRACK",
            Method::Publish => "PUBLISH",
            Method::Refer => "REFER",
            Method::Register => "REGISTER",
            Method::Subscribe => "SUBSCRIBE",
            Method::Update => "UPDATE",
            Method::Other(m) => m,
        }
    }
}

impl fmt::Display for Method {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub method: Method,
    pub uri: Uri,
    pub headers: Headers,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    /// 100 to 699.
    pub status: u16,
    pub reason: String,
    pub headers: Headers,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    Request(Request),
    Response(Response),
}

/// The typed accessors shared by requests and responses.
macro_rules! accessors {
    () => {
        /// The Via header values, topmost first.
        pub fn vias(&self) -> Result<Vec<Via>> {
            let mut vias = Vec::new();
            for v in self.headers.get_all("Via") {
                vias.extend(Via::parse_list(v)?);
            }
            Ok(vias)
        }

        pub fn from(&self) -> Result<NameAddr> {
            NameAddr::parse(single(&self.headers, "From")?)
        }

        pub fn to(&self) -> Result<NameAddr> {
            NameAddr::parse(single(&self.headers, "To")?)
        }

        pub fn call_id(&self) -> Result<&str> {
            parse_call_id(single(&self.headers, "Call-ID")?)
        }

        pub fn cseq(&self) -> Result<CSeq> {
            CSeq::parse(single(&self.headers, "CSeq")?)
        }

        /// The Contact headers, if there are any.
        pub fn contacts(&self) -> Result<Option<Contacts>> {
            if !self.headers.contains("Contact") {
                return Ok(None);
            }
            Contacts::parse(self.headers.get_all("Contact")).map(Some)
        }

        /// A list of name-addrs: Route, Record-Route, Path, Service-Route.
        pub fn name_addrs(&self, header: &str) -> Result<Vec<NameAddr>> {
            let mut out = Vec::new();
            for v in self.headers.get_all(header) {
                out.extend(NameAddr::parse_list(v)?);
            }
            Ok(out)
        }

        /// Replaces the body and sets Content-Length (and Content-Type, or
        /// removes it for an empty body).
        pub fn set_body(&mut self, content_type: Option<&str>, body: Vec<u8>) {
            match content_type {
                Some(ct) if !body.is_empty() => self.headers.set("Content-Type", ct),
                _ => self.headers.remove_all("Content-Type"),
            }
            self.headers.set("Content-Length", body.len().to_string());
            self.body = body;
        }

        /// Checks the headers every message needs (RFC 3261 §8.1.1, §20):
        /// one To, From, CSeq and Call-ID, at least one Via, each well
        /// formed.
        fn check_common(&self) -> Result<CSeq> {
            for name in ["To", "From", "CSeq", "Call-ID"] {
                single(&self.headers, name)?;
            }
            if self.vias()?.is_empty() {
                return Err(Error::MissingHeader("Via"));
            }
            self.to()?;
            self.from()?;
            self.call_id()?;
            self.contacts()?;
            self.cseq()
        }
    };
}

/// The value of a header that must appear exactly once.
fn single<'a>(headers: &'a Headers, name: &'static str) -> Result<&'a str> {
    let mut values = headers.get_all(name);
    let first = values.next().ok_or(Error::MissingHeader(name))?;
    if values.next().is_some() {
        return Err(Error::DuplicateHeader(name));
    }
    Ok(first)
}

impl Request {
    accessors!();

    /// A response to this request (RFC 3261 §8.2.6.2): its Via headers,
    /// From, To, Call-ID, CSeq and Timestamp copied, and an empty body.
    /// The UAS adds a To tag to responses other than 100.
    pub fn response(&self, status: u16, reason: &str) -> Response {
        let mut headers = Headers::default();
        for name in ["Via", "From", "To", "Call-ID", "CSeq"] {
            for v in self.headers.get_all(name) {
                headers.push(name, v);
            }
        }
        if status == 100
            && let Some(ts) = self.headers.get("Timestamp")
        {
            headers.push("Timestamp", ts);
        }
        headers.push("Content-Length", "0");
        Response {
            status,
            reason: reason.to_owned(),
            headers,
            body: Vec::new(),
        }
    }

    /// The Max-Forwards header, if present.
    pub fn max_forwards(&self) -> Result<Option<u8>> {
        match self.headers.count("Max-Forwards") {
            0 => Ok(None),
            1 => parse_max_forwards(single(&self.headers, "Max-Forwards")?).map(Some),
            _ => Err(Error::DuplicateHeader("Max-Forwards")),
        }
    }

    /// Checks what a request must satisfy beyond its syntax (RFC 3261
    /// §8.2): the mandatory headers, the CSeq method matching the request
    /// method, and no headers in the Request-URI (§19.1.1). An element
    /// answers a request that fails with 400.
    ///
    /// Max-Forwards may be missing: a proxy adds it (§16.6).
    pub fn check(&self) -> Result<()> {
        let cseq = self.check_common()?;
        if cseq.method != self.method {
            return Err(Error::Mismatch("CSeq method"));
        }
        self.max_forwards()?;
        if let Uri::Sip(u) = &self.uri
            && !u.headers.is_empty()
        {
            return Err(Error::Malformed("headers in the Request-URI"));
        }
        Ok(())
    }
}

impl Response {
    accessors!();

    /// Removes the topmost Via value and returns it: what a proxy does
    /// before it forwards a response (RFC 3261 §16.7 step 3). A header
    /// line holding several values keeps the rest.
    pub fn pop_via(&mut self) -> Result<Option<Via>> {
        let Some(i) = self
            .headers
            .0
            .iter()
            .position(|h| crate::header::same_name(&h.name, "Via"))
        else {
            return Ok(None);
        };
        let mut vias = Via::parse_list(&self.headers.0[i].value)?;
        let top = vias.remove(0);
        if vias.is_empty() {
            self.headers.0.remove(i);
        } else {
            self.headers.0[i].value = vias.iter().map(Via::to_string).collect::<Vec<_>>().join(", ");
        }
        Ok(Some(top))
    }

    /// Checks the mandatory headers of a response.
    pub fn check(&self) -> Result<()> {
        self.check_common().map(drop)
    }
}

impl Message {
    /// Parses a message received in one datagram (UDP). Without
    /// Content-Length the body is the rest of the datagram; octets beyond
    /// Content-Length are discarded (RFC 3261 §18.3).
    pub fn parse_datagram(data: &[u8]) -> Result<Message> {
        let data = skip_leading_crlf(data);
        let end = find_header_end(data).ok_or(Error::Malformed("no end of header section"))?;
        let (start, headers) = parse_head(&data[..end])?;
        let rest = &data[end + 4..];
        let body = match content_length(&headers)? {
            Some(n) if n > rest.len() => return Err(Error::ContentLength),
            Some(n) => rest[..n].to_vec(),
            None => rest.to_vec(),
        };
        Ok(start.into_message(headers, body))
    }

    /// Parses the next message from a stream transport (TCP, TLS).
    /// `Ok(None)` means more data is needed. Otherwise returns the message
    /// and how many bytes of `data` it used, including CRLFs before it
    /// (keep-alives, RFC 5626 §4.4.1).
    pub fn parse_stream(data: &[u8]) -> Result<Option<(Message, usize)>> {
        let skipped = data.len() - skip_leading_crlf(data).len();
        let data = &data[skipped..];
        let Some(end) = find_header_end(data) else {
            if data.len() > MAX_HEADER_BYTES {
                return Err(Error::TooLarge);
            }
            return Ok(None);
        };
        if end > MAX_HEADER_BYTES {
            return Err(Error::TooLarge);
        }
        let (start, headers) = parse_head(&data[..end])?;
        // Content-Length is mandatory on stream transports (§20.14).
        let len = content_length(&headers)?.ok_or(Error::MissingHeader("Content-Length"))?;
        if len > MAX_BODY_BYTES {
            return Err(Error::TooLarge);
        }
        let total = end + 4 + len;
        if data.len() < total {
            return Ok(None);
        }
        let body = data[end + 4..total].to_vec();
        Ok(Some((start.into_message(headers, body), skipped + total)))
    }

    /// The message as sent on the wire. Headers are written as they are;
    /// callers keep Content-Length right (`set_body`).
    pub fn to_bytes(&self) -> Vec<u8> {
        let (start, headers, body) = match self {
            Message::Request(r) => (format!("{} {} SIP/2.0\r\n", r.method, r.uri), &r.headers, &r.body),
            Message::Response(r) => (format!("SIP/2.0 {} {}\r\n", r.status, r.reason), &r.headers, &r.body),
        };
        let mut out = start.into_bytes();
        for h in headers.iter() {
            out.extend_from_slice(h.name.as_bytes());
            out.extend_from_slice(b": ");
            out.extend_from_slice(h.value.as_bytes());
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(body);
        out
    }

    pub fn headers(&self) -> &Headers {
        match self {
            Message::Request(r) => &r.headers,
            Message::Response(r) => &r.headers,
        }
    }

    pub fn headers_mut(&mut self) -> &mut Headers {
        match self {
            Message::Request(r) => &mut r.headers,
            Message::Response(r) => &mut r.headers,
        }
    }

    /// Request or response [`check`](Request::check).
    pub fn check(&self) -> Result<()> {
        match self {
            Message::Request(r) => r.check(),
            Message::Response(r) => r.check(),
        }
    }
}

fn skip_leading_crlf(mut data: &[u8]) -> &[u8] {
    while let Some(rest) = data.strip_prefix(b"\r\n") {
        data = rest;
    }
    data
}

fn find_header_end(data: &[u8]) -> Option<usize> {
    data.windows(4).position(|w| w == b"\r\n\r\n")
}

enum StartLine {
    Request(Method, Uri),
    Response(u16, String),
}

impl StartLine {
    fn into_message(self, headers: Headers, body: Vec<u8>) -> Message {
        match self {
            StartLine::Request(method, uri) => Message::Request(Request {
                method,
                uri,
                headers,
                body,
            }),
            StartLine::Response(status, reason) => Message::Response(Response {
                status,
                reason,
                headers,
                body,
            }),
        }
    }
}

/// `SIP/2.0`, case-insensitively. Another well-formed version is
/// [`Error::Version`].
fn check_version(v: &str) -> Result<()> {
    if v.eq_ignore_ascii_case("SIP/2.0") {
        return Ok(());
    }
    let well_formed = v.get(..4).is_some_and(|p| p.eq_ignore_ascii_case("SIP/"))
        && v[4..].split_once('.').is_some_and(|(a, b)| {
            !a.is_empty()
                && !b.is_empty()
                && a.bytes().all(|c| c.is_ascii_digit())
                && b.bytes().all(|c| c.is_ascii_digit())
        });
    Err(if well_formed {
        Error::Version(v.to_owned())
    } else {
        Error::Malformed("SIP version")
    })
}

/// The start line and the header fields.
fn parse_head(head: &[u8]) -> Result<(StartLine, Headers)> {
    let head = std::str::from_utf8(head).map_err(|_| Error::Malformed("header section is not UTF-8"))?;
    let mut lines = head.split("\r\n");
    let start = lines.next().unwrap_or_default();

    let start = if start.get(..4).is_some_and(|p| p.eq_ignore_ascii_case("SIP/")) {
        // Status-Line: SIP-Version SP Status-Code SP Reason-Phrase. Some
        // senders leave out the SP before an empty reason phrase.
        let mut parts = start.splitn(3, ' ');
        check_version(parts.next().unwrap_or_default())?;
        let code = parts.next().unwrap_or_default();
        if code.len() != 3 {
            return Err(Error::Malformed("status code"));
        }
        let status = digits::<u16>(code, "status code")?;
        if !(100..=699).contains(&status) {
            return Err(Error::Malformed("status code"));
        }
        StartLine::Response(status, parts.next().unwrap_or_default().to_owned())
    } else {
        // Request-Line: Method SP Request-URI SP SIP-Version, single spaces.
        let mut parts = start.splitn(3, ' ');
        let method = Method::parse(parts.next().unwrap_or_default())?;
        let uri = parts.next().unwrap_or_default();
        let version = parts.next().ok_or(Error::Malformed("request line"))?;
        if uri.is_empty() || version.contains(is_wsp) {
            return Err(Error::Malformed("request line"));
        }
        check_version(version)?;
        StartLine::Request(method, Uri::parse(uri)?)
    };

    let mut headers: Vec<Header> = Vec::new();
    for line in lines {
        if line.starts_with(is_wsp) {
            // Line folding (LWS): the line continues the previous value.
            let last = headers.last_mut().ok_or(Error::Malformed("folded first header"))?;
            let more = trim(line);
            if !more.is_empty() {
                if !last.value.is_empty() {
                    last.value.push(' ');
                }
                last.value.push_str(more);
            }
            continue;
        }
        let colon = line.find(':').ok_or(Error::Malformed("header line without colon"))?;
        // HCOLON allows whitespace before the colon.
        let name = line[..colon].trim_end_matches(is_wsp);
        if !is_token(name) {
            return Err(Error::Malformed("header name"));
        }
        headers.push(Header {
            name: name.to_owned(),
            value: trim(&line[colon + 1..]).to_owned(),
        });
    }
    Ok((start, Headers(headers)))
}

/// Content-Length, which may appear at most once.
fn content_length(headers: &Headers) -> Result<Option<usize>> {
    let mut values = headers.get_all("Content-Length");
    let Some(first) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(Error::DuplicateHeader("Content-Length"));
    }
    digits(first, "Content-Length").map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;

    const REGISTER: &str = "REGISTER sip:ims.example.com SIP/2.0\r\n\
        Via: SIP/2.0/UDP [2001:db8::1]:5060;branch=z9hG4bKnashds7\r\n\
        Max-Forwards: 70\r\n\
        From: <sip:alice@ims.example.com>;tag=a73kszlfl\r\n\
        To: <sip:alice@ims.example.com>\r\n\
        Call-ID: 1j9FpLxk3uxtm8tn@2001:db8::1\r\n\
        CSeq: 1 REGISTER\r\n\
        Contact: <sip:alice@[2001:db8::1]:5060>;expires=600000\r\n\
        Content-Length: 0\r\n\r\n";

    #[test]
    fn round_trip() {
        let m = Message::parse_datagram(REGISTER.as_bytes()).unwrap();
        m.check().unwrap();
        assert_eq!(m.to_bytes(), REGISTER.as_bytes());
        let Message::Request(r) = m else { panic!() };
        assert_eq!(r.method, Method::Register);
        assert_eq!(r.from().unwrap().tag(), Some("a73kszlfl"));
        assert_eq!(r.vias().unwrap()[0].branch(), Some("z9hG4bKnashds7"));
        assert_eq!(r.max_forwards().unwrap(), Some(70));
    }

    #[test]
    fn stream_framing() {
        let two = format!("\r\n\r\n{REGISTER}{REGISTER}");
        let data = two.as_bytes();
        assert!(Message::parse_stream(&data[..30]).unwrap().is_none());
        let (_, used) = Message::parse_stream(data).unwrap().unwrap();
        assert_eq!(used, 4 + REGISTER.len());
        let (_, used2) = Message::parse_stream(&data[used..]).unwrap().unwrap();
        assert_eq!(used + used2, data.len());

        let no_cl = REGISTER.replace("Content-Length: 0\r\n", "");
        assert_eq!(
            Message::parse_stream(no_cl.as_bytes()).unwrap_err(),
            Error::MissingHeader("Content-Length")
        );
    }

    #[test]
    fn responses_and_bodies() {
        let mut r = Response {
            status: 200,
            reason: "OK".into(),
            headers: Headers::default(),
            body: Vec::new(),
        };
        r.headers.push("Via", "SIP/2.0/TCP a.example.com;branch=z9hG4bK1");
        r.set_body(Some("application/sdp"), b"v=0\r\n".to_vec());
        let bytes = Message::Response(r).to_bytes();
        let Message::Response(back) = Message::parse_datagram(&bytes).unwrap() else {
            panic!()
        };
        assert_eq!(back.status, 200);
        assert_eq!(back.body, b"v=0\r\n");
        assert_eq!(back.headers.get("l"), Some("5"));
    }
}
