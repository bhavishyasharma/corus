//! Dialogs (RFC 3261 §12): the state a UA keeps to send requests inside a
//! dialog — ACK and BYE of a call, NOTIFY of a subscription.

use crate::header::Headers;
use crate::message::{Method, Request, Response};
use crate::typed::NameAddr;
use crate::uri::Uri;
use crate::{Error, Result};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dialog {
    pub call_id: String,
    /// This UA's From (its tag included).
    pub local: NameAddr,
    /// The peer's To (its tag included).
    pub remote: NameAddr,
    /// The peer's Contact: the Request-URI of requests in the dialog.
    pub remote_target: Uri,
    /// The route set (§12.1.1, §12.1.2), first hop first.
    pub route_set: Vec<NameAddr>,
    /// The CSeq number of the last request this UA sent.
    pub local_seq: u32,
}

impl Dialog {
    /// The dialog a UAC is in after a 2xx (or 101–199 with a To tag) to
    /// the request it sent (§12.1.2): the route set is the Record-Route
    /// of the response, reversed.
    pub fn as_uac(request: &Request, response: &Response) -> Result<Dialog> {
        let remote = response.to()?;
        if remote.tag().is_none() {
            return Err(Error::Malformed("no To tag"));
        }
        let mut route_set = response.name_addrs("Record-Route")?;
        route_set.reverse();
        Ok(Dialog {
            call_id: request.call_id()?.to_owned(),
            local: request.from()?,
            remote,
            remote_target: contact(response.contacts()?)?,
            route_set,
            local_seq: request.cseq()?.seq,
        })
    }

    /// The dialog a UAS is in after sending a 2xx to `request`, whose To
    /// tag is in `response` (§12.1.1): the route set is the Record-Route
    /// of the request, in order.
    pub fn as_uas(request: &Request, response: &Response) -> Result<Dialog> {
        let local = response.to()?;
        if local.tag().is_none() {
            return Err(Error::Malformed("no To tag"));
        }
        Ok(Dialog {
            call_id: request.call_id()?.to_owned(),
            local,
            remote: request.from()?,
            remote_target: contact(request.contacts()?)?,
            route_set: request.name_addrs("Record-Route")?,
            local_seq: 0,
        })
    }

    /// A new request in the dialog (§12.2.1.1), with the next CSeq (the
    /// INVITE's for an ACK). Loose routing: the Request-URI is the remote
    /// target and the route set goes in Route. Without Via: the endpoint
    /// adds it.
    pub fn request(&mut self, method: Method) -> Request {
        let seq = if method == Method::Ack {
            self.local_seq
        } else {
            self.local_seq += 1;
            self.local_seq
        };
        let mut headers = Headers::default();
        headers.push("Max-Forwards", "70");
        for r in &self.route_set {
            headers.push("Route", r.to_string());
        }
        headers.push("From", self.local.to_string());
        headers.push("To", self.remote.to_string());
        headers.push("Call-ID", self.call_id.clone());
        headers.push("CSeq", format!("{seq} {method}"));
        headers.push("Content-Length", "0");
        Request {
            method,
            uri: self.remote_target.clone(),
            headers,
            body: Vec::new(),
        }
    }

    /// Where requests in the dialog go first: the first route, else the
    /// remote target.
    pub fn next_hop(&self) -> &Uri {
        self.route_set.first().map_or(&self.remote_target, |r| &r.uri)
    }
}

fn contact(contacts: Option<crate::Contacts>) -> Result<Uri> {
    match contacts {
        Some(crate::Contacts::List(list)) if !list.is_empty() => Ok(list[0].uri.clone()),
        _ => Err(Error::MissingHeader("Contact")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Message;

    fn invite() -> Request {
        let text = "INVITE sip:bob@ims.example SIP/2.0\r\nVia: SIP/2.0/UDP 192.0.2.1;branch=z9hG4bKa\r\n\
                    Record-Route: <sip:p2.example;lr>, <sip:s.example;lr>\r\nRecord-Route: <sip:p1.example;lr>\r\n\
                    From: <sip:alice@ims.example>;tag=a\r\nTo: <sip:bob@ims.example>\r\nCall-ID: c1\r\n\
                    CSeq: 5 INVITE\r\nContact: <sip:alice@192.0.2.1>\r\nContent-Length: 0\r\n\r\n";
        match Message::parse_datagram(text.as_bytes()).unwrap() {
            Message::Request(r) => r,
            _ => unreachable!(),
        }
    }

    #[test]
    fn both_sides() {
        let req = invite();
        let mut ok = req.response(200, "OK");
        ok.headers.set("To", "<sip:bob@ims.example>;tag=b");
        ok.headers.push("Contact", "<sip:bob@192.0.2.2:5070>");
        for v in req.headers.get_all("Record-Route") {
            ok.headers.push("Record-Route", v);
        }

        let mut uac = Dialog::as_uac(&req, &ok).unwrap();
        assert_eq!(uac.next_hop().to_string(), "sip:p1.example;lr");
        let ack = uac.request(Method::Ack);
        assert_eq!(ack.headers.get("CSeq"), Some("5 ACK"));
        let bye = uac.request(Method::Bye);
        assert_eq!(bye.headers.get("CSeq"), Some("6 BYE"));
        assert_eq!(bye.uri.to_string(), "sip:bob@192.0.2.2:5070");
        assert_eq!(bye.to().unwrap().tag(), Some("b"));
        assert_eq!(bye.name_addrs("Route").unwrap().len(), 3);

        let mut uas = Dialog::as_uas(&req, &ok).unwrap();
        assert_eq!(uas.next_hop().to_string(), "sip:p2.example;lr");
        let bye = uas.request(Method::Bye);
        assert_eq!(bye.headers.get("CSeq"), Some("1 BYE"));
        assert_eq!(bye.to().unwrap().tag(), Some("a"));
        assert_eq!(bye.from().unwrap().tag(), Some("b"));
        assert_eq!(bye.uri.to_string(), "sip:alice@192.0.2.1");

        let mut no_tag = ok.clone();
        no_tag.headers.set("To", "<sip:bob@ims.example>");
        assert!(Dialog::as_uac(&req, &no_tag).is_err());
    }
}
