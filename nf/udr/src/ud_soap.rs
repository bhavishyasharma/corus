//! Ud's subscriptions and notifications (TS 29.335 §6.6, §6.7, Annex A):
//! SOAP over HTTP.
//!
//! A front end posts a Subscribe request naming entries of the directory
//! ([`corus_ud::schema`]) and the changes it wants: add, modify, delete.
//! The UDR follows the store's change feed, and posts a Notify request to
//! the front end's configured notification URI for each change to a
//! subscribed entry or an entry below it.
//!
//! Choices the specification leaves open:
//! - The notification URI is configured per front end, found by the
//!   Subscribe request's `frontEndID`.
//! - The WS-Security UsernameToken (§5.5) is required, with the front end's
//!   bind name and password.
//! - Subscriptions are held in memory: after a restart, front ends
//!   subscribe again, as an HSS does when it starts.
//! - `notifyAnyFE` and `notifySubscribingFE` both notify the subscribing
//!   front end; an HSS group shares one notification URI behind its load
//!   balancer.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};
use corus_subscriber_store::{Change, Key, Op, SubscriberStore};
use corus_ud::schema::{self, Dn};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::broadcast;

use crate::config::FrontEnd;

const SOAP_12: &str = "http://www.w3.org/2003/05/soap-envelope";
const SOAP_11: &str = "http://schemas.xmlsoap.org/soap/envelope/";
const SUBSCRIPTION_NS: &str = "http://www.3gpp.org/udc/subscription";
const NOTIFICATION_NS: &str = "http://www.3gpp.org/udc/notification";

/// One requested entry of one front end's subscription.
#[derive(Debug, Clone, PartialEq)]
struct Subscription {
    front_end: String,
    service_name: Option<String>,
    dn: Dn,
    object_class: Option<String>,
    add: bool,
    modify: bool,
    delete: bool,
    expires: Option<DateTime<Utc>>,
}

/// The front ends' subscriptions.
#[derive(Debug)]
pub struct Soap {
    front_ends: Vec<FrontEnd>,
    subscriptions: Mutex<Vec<Subscription>>,
    msg_id: AtomicU64,
}

impl Soap {
    pub fn new(front_ends: Vec<FrontEnd>) -> Arc<Soap> {
        Arc::new(Soap {
            front_ends,
            subscriptions: Mutex::default(),
            msg_id: AtomicU64::new(1),
        })
    }
}

/// Serves Subscribe requests on `listener` and sends notifications for
/// the changes on `changes`, until the task is dropped.
pub async fn serve(
    listener: tokio::net::TcpListener,
    soap: Arc<Soap>,
    store: SubscriberStore,
    changes: broadcast::Receiver<Change>,
) -> std::io::Result<()> {
    tokio::spawn(notify_changes(soap.clone(), store, changes));
    let router = axum::Router::new()
        .route("/", axum::routing::post(subscribe))
        .with_state(soap);
    axum::serve(listener, router).await
}

/// A SOAP Fault (SOAP 1.2 §5.4; 1.1's faultcode and faultstring for 1.1
/// requests).
fn fault(envelope_ns: &str, header: &str, sender: bool, reason: &str) -> Response {
    let reason = escape(reason);
    let body = if envelope_ns == SOAP_11 {
        let code = if sender { "env:Client" } else { "env:Server" };
        format!("<env:Fault><faultcode>{code}</faultcode><faultstring>{reason}</faultstring></env:Fault>")
    } else {
        let code = if sender { "env:Sender" } else { "env:Receiver" };
        format!(
            "<env:Fault><env:Code><env:Value>{code}</env:Value></env:Code>\
             <env:Reason><env:Text xml:lang=\"en\">{reason}</env:Text></env:Reason></env:Fault>"
        )
    };
    let status = if sender {
        StatusCode::BAD_REQUEST
    } else {
        StatusCode::INTERNAL_SERVER_ERROR
    };
    soap_response(status, envelope_ns, header, &body)
}

fn soap_response(status: StatusCode, envelope_ns: &str, header: &str, body: &str) -> Response {
    let content_type = if envelope_ns == SOAP_11 {
        "text/xml; charset=utf-8"
    } else {
        "application/soap+xml; charset=utf-8"
    };
    let xml = envelope(envelope_ns, header, body);
    (status, [(header::CONTENT_TYPE, content_type)], xml).into_response()
}

fn envelope(envelope_ns: &str, header: &str, body: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <env:Envelope xmlns:env=\"{envelope_ns}\"><env:Header>{header}</env:Header><env:Body>{body}</env:Body></env:Envelope>"
    )
}

/// The Subscribe operation (§6.6): all of a request's requested data is
/// accepted, or none.
async fn subscribe(State(soap): State<Arc<Soap>>, body: Bytes) -> Response {
    let Ok(text) = std::str::from_utf8(&body) else {
        return fault(SOAP_12, "", true, "not UTF-8");
    };
    let doc = match roxmltree::Document::parse(text) {
        Ok(d) => d,
        Err(e) => return fault(SOAP_12, "", true, &format!("not XML: {e}")),
    };
    let root = doc.root_element();
    let envelope_ns = root.tag_name().namespace().unwrap_or(SOAP_12).to_owned();
    if root.tag_name().name() != "Envelope" || ![SOAP_12, SOAP_11].contains(&envelope_ns.as_str()) {
        return fault(SOAP_12, "", true, "not a SOAP envelope");
    }
    let header_node = child(root, "Header");
    // The CorrelationHeader goes back unmodified.
    let correlation = header_node
        .and_then(|h| child(h, "CorrelationHeader"))
        .map(|c| text[c.range()].to_owned())
        .unwrap_or_default();
    let fail = |reason: &str| fault(&envelope_ns, &correlation, true, reason);

    let token = header_node
        .and_then(|h| child(h, "Security"))
        .and_then(|s| child(s, "UsernameToken"));
    let text_of =
        |n: Option<roxmltree::Node<'_, '_>>| n.and_then(|n| n.text()).map(str::trim).unwrap_or_default().to_owned();
    let username = text_of(token.and_then(|t| child(t, "Username")));
    let password = text_of(token.and_then(|t| child(t, "Password")));

    let Some(subscription) = root
        .descendants()
        .find(|n| n.has_tag_name((SUBSCRIPTION_NS, "subscription")))
    else {
        return fail("no subscription element");
    };
    let front_end_id = text_of(child(subscription, "frontEndID"));
    let Some(front_end) = soap.front_ends.iter().find(|f| f.front_end_id() == front_end_id) else {
        return fail("unknown frontEndID");
    };
    let password_ok: bool = front_end.password.as_bytes().ct_eq(password.as_bytes()).into();
    if !(front_end.name.eq_ignore_ascii_case(&username) & password_ok) {
        return fail("UsernameToken does not authenticate the front end");
    }
    if front_end.notify_uri.is_none() {
        return fault(
            &envelope_ns,
            &correlation,
            false,
            "no notification URI for this front end",
        );
    }
    let service_name = child(subscription, "serviceName").map(|n| text_of(Some(n)));
    if service_name.as_ref().is_some_and(|s| s.chars().count() > 20) {
        return fail("serviceName is up to 20 characters");
    }
    let expires = match subscription.attribute("expiryTime") {
        Some(t) => match DateTime::parse_from_rfc3339(t) {
            Ok(t) => Some(t.with_timezone(&Utc)),
            Err(_) => return fail("expiryTime is not an xs:dateTime"),
        },
        None => None,
    };
    let unsubscribe = match subscription.attribute("typeOfSubscription") {
        None | Some("subscribe") => false,
        Some("unsubscribe") => true,
        Some(_) => return fail("typeOfSubscription"),
    };

    let mut wanted = Vec::new();
    for data in subscription
        .children()
        .filter(|n| n.has_tag_name((SUBSCRIPTION_NS, "requestedData")))
    {
        let Some(dn) = data.attribute("DN").and_then(Dn::parse) else {
            return fail("requestedData DN is not an entry of this directory");
        };
        if !matches!(dn, Dn::EndUser { .. } | Dn::Document { .. }) {
            return fail("subscribe to a subscriber or one of its documents");
        }
        let object_class = data.attribute("objectClass").map(str::to_owned);
        if object_class
            .as_deref()
            .is_some_and(|c| !c.eq_ignore_ascii_case(schema::END_USER) && !c.eq_ignore_ascii_case(schema::DOCUMENT))
        {
            return fail("objectClass is udcEndUser or udcDocument");
        }
        let mut s = Subscription {
            front_end: front_end_id.clone(),
            service_name: service_name.clone(),
            dn,
            object_class,
            add: false,
            modify: false,
            delete: false,
            expires,
        };
        for c in data
            .children()
            .filter(|n| n.tag_name().name() == "notificationCondition")
        {
            match c.text().map(str::trim) {
                Some("add") => s.add = true,
                Some("modify") => s.modify = true,
                Some("delete") => s.delete = true,
                _ => return fail("notificationCondition is add, modify or delete"),
            }
        }
        if !(s.add || s.modify || s.delete) && !unsubscribe {
            return fail("requestedData needs a notificationCondition");
        }
        wanted.push(s);
    }
    if wanted.is_empty() {
        return fail("no requestedData");
    }
    {
        let mut subscriptions = soap.subscriptions.lock().expect("subscriptions");
        for s in wanted {
            // One subscription per front end and entry: a new one replaces it.
            subscriptions.retain(|x| !(x.front_end == s.front_end && x.dn == s.dn));
            if !unsubscribe {
                subscriptions.push(s);
            }
        }
    }
    soap_response(StatusCode::OK, &envelope_ns, &correlation, "")
}

/// Follows the store's changes and notifies the subscribed front ends.
async fn notify_changes(soap: Arc<Soap>, store: SubscriberStore, mut changes: broadcast::Receiver<Change>) {
    let mut connections: HashMap<String, u64> = HashMap::new();
    loop {
        let change = match changes.recv().await {
            Ok(c) => c,
            Err(broadcast::error::RecvError::Lagged(missed)) => {
                tracing::warn!(missed, "Ud: data changes missed; front ends are not notified of them");
                continue;
            }
            Err(broadcast::error::RecvError::Closed) => return,
        };
        if schema::document_kind(&change.key.resource).is_none() {
            continue;
        }
        let doc_dn = Dn::Document {
            supi: change.key.ue_id.clone(),
            resource: change.key.resource.to_string(),
            key: change.key.key.clone(),
        };
        let now = Utc::now();
        let targets: Vec<Subscription> = {
            let mut subscriptions = soap.subscriptions.lock().expect("subscriptions");
            subscriptions.retain(|s| s.expires.is_none_or(|e| e > now));
            subscriptions
                .iter()
                .filter(|s| covers(&s.dn, &doc_dn))
                .filter(|s| {
                    s.object_class
                        .as_deref()
                        .is_none_or(|c| c.eq_ignore_ascii_case(schema::DOCUMENT))
                })
                .filter(|s| match change.op {
                    Op::Create => s.add,
                    Op::Update => s.modify,
                    Op::Delete => s.delete,
                })
                .cloned()
                .collect()
        };
        if targets.is_empty() {
            continue;
        }
        let current = match change.op {
            Op::Delete => None,
            _ => match store.get(&change.key).await {
                Ok(doc) => doc,
                Err(e) => {
                    tracing::warn!(error = %e, "Ud: reading a changed document");
                    continue;
                }
            },
        };
        let body = notification(&change.key, change.op, current.as_ref());
        for s in targets {
            let Some(front_end) = soap.front_ends.iter().find(|f| f.front_end_id() == s.front_end) else {
                continue;
            };
            let Some(uri) = front_end.notify_uri.clone() else {
                continue;
            };
            let msg_id = soap.msg_id.fetch_add(1, Ordering::Relaxed);
            let next = connections.len() as u64 + 1;
            let conn_id = *connections.entry(s.front_end.clone()).or_insert(next);
            let mut header =
                String::from("<hb:CorrelationHeader xmlns:hb=\"urn:headerblock\" env:mustUnderstand=\"true\">");
            if let Some(name) = &s.service_name {
                header.push_str(&format!("<hb:serviceName>{}</hb:serviceName>", escape(name)));
            }
            header.push_str(&format!(
                "<hb:msgId>{msg_id}</hb:msgId><hb:connId>{conn_id}</hb:connId></hb:CorrelationHeader>"
            ));
            let xml = envelope(SOAP_12, &header, &body);
            tokio::spawn(async move {
                match post(&uri, &xml).await {
                    Ok(status) if (200..300).contains(&status) => {}
                    Ok(status) => tracing::warn!(%uri, status, "Ud: notification refused"),
                    Err(e) => tracing::warn!(%uri, error = %e, "Ud: notification not delivered"),
                }
            });
        }
    }
}

/// Whether a subscription to `subscribed` covers a change to `changed`:
/// the entry itself or one below it.
fn covers(subscribed: &Dn, changed: &Dn) -> bool {
    match (subscribed, changed) {
        (Dn::EndUser { supi: a }, Dn::Document { supi: b, .. }) => a == b,
        (a, b) => a == b,
    }
}

/// The Notify request body (Annex A.3).
fn notification(key: &Key, op: Op, current: Option<&serde_json::Value>) -> String {
    let dn = Dn::document(&key.ue_id, &key.resource, &key.key);
    let (operation, modification) = match op {
        Op::Create => ("add", "add"),
        Op::Update => ("modify", "replace"),
        Op::Delete => ("delete", "delete"),
    };
    let mut attributes = String::new();
    if let Some(doc) = current {
        let json = serde_json::to_string(doc).unwrap_or_default();
        attributes = format!(
            "<n:attribute name=\"{}\" modification=\"{modification}\"><n:currentValue>{}</n:currentValue></n:attribute>",
            schema::DOCUMENT_DATA,
            escape(&json)
        );
    }
    format!(
        "<n:notification xmlns:n=\"{NOTIFICATION_NS}\">\
         <n:object objectClass=\"{}\" DN=\"{}\" operation=\"{operation}\">{attributes}</n:object></n:notification>",
        schema::DOCUMENT,
        escape(&dn),
    )
}

/// Posts a SOAP message over HTTP/1.1 and returns the status code. Ud runs
/// inside the operator's network (ADR 0020), so this is plain http:.
async fn post(uri: &str, xml: &str) -> std::io::Result<u16> {
    let invalid = || {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "notification URI must be http://host:port/path",
        )
    };
    let rest = uri.strip_prefix("http://").ok_or_else(invalid)?;
    let (authority, path) = rest
        .split_once('/')
        .map_or((rest, "/".to_owned()), |(a, p)| (a, format!("/{p}")));
    let addr: SocketAddr = match authority.parse() {
        Ok(a) => a,
        Err(_) => tokio::net::lookup_host(if authority.contains(':') {
            authority.to_owned()
        } else {
            format!("{authority}:80")
        })
        .await?
        .next()
        .ok_or_else(invalid)?,
    };
    let request = format!(
        "POST {path} HTTP/1.1\r\nHost: {authority}\r\nContent-Type: application/soap+xml; charset=utf-8\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{xml}",
        xml.len()
    );
    let mut stream = tokio::time::timeout(std::time::Duration::from_secs(5), tokio::net::TcpStream::connect(addr))
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "connect"))??;
    stream.write_all(request.as_bytes()).await?;
    let mut head = Vec::new();
    let mut buf = [0u8; 256];
    while !head.windows(2).any(|w| w == b"\r\n") {
        let n = tokio::time::timeout(std::time::Duration::from_secs(5), stream.read(&mut buf))
            .await
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "response"))??;
        if n == 0 {
            break;
        }
        head.extend_from_slice(&buf[..n]);
    }
    let line = String::from_utf8_lossy(&head);
    line.split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "no HTTP status line"))
}

/// The first child element with this local name.
fn child<'a, 'i>(n: roxmltree::Node<'a, 'i>, name: &str) -> Option<roxmltree::Node<'a, 'i>> {
    n.children().find(|c| c.tag_name().name() == name)
}

/// Escapes text for XML content and attribute values.
fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}
