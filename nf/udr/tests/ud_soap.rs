//! Ud subscriptions and notifications (TS 29.335 §6.6, §6.7): a front end
//! subscribes over SOAP and is notified of changes to the store.

use std::time::Duration;

use axum::body::Bytes;
use corus_subscriber_store::{Key, SubscriberStore};
use corus_ud::schema::Dn;
use corus_udr::config::FrontEnd;
use corus_udr::ud_soap;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

const SUPI: &str = "imsi-001010000000077";

/// A front end's notification service: records each Notify body.
async fn front_end() -> (String, mpsc::UnboundedReceiver<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let uri = format!("http://{}/UDRNotificationService", listener.local_addr().unwrap());
    let (tx, rx) = mpsc::unbounded_channel();
    let router = axum::Router::new().route(
        "/UDRNotificationService",
        axum::routing::post(move |body: Bytes| {
            let tx = tx.clone();
            async move {
                tx.send(String::from_utf8(body.to_vec()).unwrap()).unwrap();
                ""
            }
        }),
    );
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    (uri, rx)
}

async fn post(addr: std::net::SocketAddr, xml: &str) -> (u16, String) {
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    let req = format!(
        "POST / HTTP/1.1\r\nHost: udr\r\nContent-Type: application/soap+xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{xml}",
        xml.len()
    );
    s.write_all(req.as_bytes()).await.unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).await.unwrap();
    let status = out.split_whitespace().nth(1).unwrap().parse().unwrap();
    (status, out)
}

fn subscribe(password: &str, kind: &str, conditions: &[&str]) -> String {
    let conditions: String = conditions
        .iter()
        .map(|c| format!("<notificationCondition>{c}</notificationCondition>"))
        .collect();
    format!(
        r#"<?xml version="1.0"?>
<env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope">
  <env:Header>
    <wsse:Security xmlns:wsse="http://schemas.xmlsoap.org/ws/2003/06/secext">
      <wsse:UsernameToken><wsse:Username>cn=hss-1</wsse:Username>
      <wsse:Password Type="wsse:PasswordText">{password}</wsse:Password></wsse:UsernameToken>
    </wsse:Security>
    <hb:CorrelationHeader xmlns:hb="urn:headerblock" env:mustUnderstand="true"><hb:msgId>25409</hb:msgId><hb:connId>2</hb:connId></hb:CorrelationHeader>
  </env:Header>
  <env:Body>
    <subscription xmlns="http://www.3gpp.org/udc/subscription" typeOfSubscription="{kind}">
      <frontEndID>hss-1</frontEndID>
      <serviceName>HSS-FE</serviceName>
      <requestedData DN="{dn}" objectClass="udcDocument">{conditions}</requestedData>
    </subscription>
  </env:Body>
</env:Envelope>"#,
        dn = Dn::end_user(SUPI),
    )
}

async fn next(rx: &mut mpsc::UnboundedReceiver<String>) -> String {
    tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .unwrap()
        .unwrap()
}

#[tokio::test]
async fn subscribe_and_be_notified() {
    let (notify_uri, mut notes) = front_end().await;
    let store = SubscriberStore::memory();
    let soap = ud_soap::Soap::new(vec![FrontEnd {
        name: "cn=hss-1".into(),
        password: "secret".into(),
        id: Some("hss-1".into()),
        notify_uri: Some(notify_uri),
    }]);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let changes = store.changes().await.unwrap();
    tokio::spawn(ud_soap::serve(listener, soap, store.clone(), changes));

    let (status, body) = post(addr, &subscribe("wrong", "subscribe", &["add"])).await;
    assert_eq!(status, 400);
    assert!(body.contains("env:Sender"), "{body}");
    let (status, body) = post(addr, "<not-soap/>").await;
    assert_eq!(status, 400, "{body}");

    let (status, body) = post(addr, &subscribe("secret", "subscribe", &["add", "delete"])).await;
    assert_eq!(status, 200, "{body}");
    assert!(
        body.contains("<hb:msgId>25409</hb:msgId><hb:connId>2</hb:connId>"),
        "header copied: {body}"
    );

    // add and delete are notified; modify is not subscribed.
    let key = Key::new(SUPI, "ims-scscf-registration");
    let reg = json!({ "cscfServerName": "sip:scscf1.ims", "imsRegistrationType": "INITIAL_REGISTRATION" });
    store.put(&key, reg.clone()).await.unwrap();
    let note = next(&mut notes).await;
    assert!(note.contains("<hb:serviceName>HSS-FE</hb:serviceName>"), "{note}");
    assert!(note.contains(r#"operation="add""#), "{note}");
    assert!(
        note.contains(&format!(r#"DN="{}""#, Dn::document(SUPI, "ims-scscf-registration", ""))),
        "{note}"
    );
    assert!(
        note.contains("&quot;cscfServerName&quot;:&quot;sip:scscf1.ims&quot;"),
        "{note}"
    );
    store.put(&key, reg.clone()).await.unwrap();
    // Changes outside the directory's documents are not notified either.
    store.put(&Key::new(SUPI, "am-data"), json!({})).await.unwrap();
    store.delete(&key).await.unwrap();
    let note = next(&mut notes).await;
    assert!(note.contains(r#"operation="delete""#), "the update was skipped: {note}");
    assert!(!note.contains("currentValue"), "{note}");

    // Unsubscribed: nothing more.
    let (status, _) = post(addr, &subscribe("secret", "unsubscribe", &[])).await;
    assert_eq!(status, 200);
    store.put(&key, reg).await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(300), notes.recv())
            .await
            .is_err()
    );
}
