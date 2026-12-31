//! A roaming intermediary, for tests: it passes on N32-c as it is, reads
//! N32-f, and changes, signs, refuses or spoils what it is told to.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use corus_sbi::interconnect::PlmnAnchors;
use corus_sbi::tls::Tls;
use corus_sbi::tls::test_pki::TestCa;
use corus_sepp::config::{Intermediary, Node};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::client::conn::http2::SendRequest;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::pki_types::ServerName;
use serde_json::{Value, json};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

use super::{Network, Scratch, plmn};

/// What it does to messages.
#[derive(Clone, Default)]
pub struct Act {
    /// The patches it signs.
    pub request: Option<Value>,
    pub response: Option<Value>,
    pub fault: Option<Fault>,
    /// It refuses connections, with this.
    pub refuse: Option<(u16, Value)>,
    /// The header of its answer to `CONNECT`.
    pub allows: Option<&'static str>,
    /// It answers N32-f itself: with an error of its own...
    pub error: Option<(u16, Value)>,
    /// ... or, as the partner's NF, with a message made by this patch.
    pub answer: Option<Value>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Fault {
    /// It appends nothing.
    Unsigned,
    /// It signs with another key.
    OtherKey,
    /// It signs for another message.
    OtherTag,
    /// It takes away what the one before it signed.
    TakesAway,
    /// It says it is another.
    OtherName,
    /// It appends twice.
    Twice,
    /// It changes what the SEPP sent, not by a patch.
    InPlace,
}

pub struct Ri {
    pub fqdn: String,
    pub port: u16,
    pub act: Mutex<Act>,
    /// The `CONNECT`s to it: the authority and the header.
    pub connects: Mutex<Vec<(String, String)>>,
    /// All it could read.
    pub read: Mutex<Vec<String>>,
    ca: TestCa,
    certificate: String,
    tls: Tls,
    other: Tls,
    /// Where it sends what is for a SEPP: to its port, or to another RI.
    next: HashMap<String, (String, u16)>,
}

fn text(status: u16, body: Value) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header("content-type", "application/problem+json")
        .body(Full::from(body.to_string()))
        .unwrap()
}

type Http = SendRequest<Full<Bytes>>;

/// One not started yet: others need its certificate first.
pub struct Idle {
    pub fqdn: String,
    pub port: u16,
    pub ca: TestCa,
    listener: TcpListener,
}

pub async fn idle(fqdn: &str) -> Idle {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    corus_sbi::client::learn(fqdn, "127.0.0.1".parse().unwrap());
    Idle {
        fqdn: fqdn.into(),
        port: listener.local_addr().unwrap().port(),
        ca: TestCa::new(fqdn),
        listener,
    }
}

pub fn domain(fqdn: &str) -> &str {
    fqdn.split_once('.').unwrap().1
}

impl Idle {
    /// Between these networks; to the second by way of `through`, if there
    /// is another RI.
    pub fn start(self, scratch: &Scratch, networks: [&Network; 2], through: Option<(&str, u16, String)>) -> Arc<Ri> {
        let Idle {
            fqdn,
            port,
            ca,
            listener,
        } = self;
        let cas = networks.map(|n| (vec![plmn(n.mnc).domain().unwrap()], n.ca.certificate()));
        let cas = cas.each_ref().map(|(p, c)| (p.clone(), c.as_str()));
        let mut anchors = PlmnAnchors::new(&cas).unwrap();
        let mut next: HashMap<_, _> = networks.map(|n| (n.fqdn(), (n.fqdn(), n.n32_port))).into();
        for n in networks {
            corus_sbi::client::learn(&n.fqdn(), "127.0.0.1".parse().unwrap());
        }
        if let Some((other, at, certificate)) = through {
            anchors = anchors.with_intermediaries(&[(domain(other), &certificate)]).unwrap();
            next.insert(networks[1].fqdn(), (other.to_string(), at));
        }
        let anchors = Arc::new(anchors);
        let files = ca.write(&scratch.0.join(&fqdn), &[&fqdn], None);
        let other = ca.write(&scratch.0.join(format!("{fqdn}.other")), &[&fqdn], None);
        let ri = Arc::new(Ri {
            port,
            act: Mutex::default(),
            connects: Mutex::default(),
            read: Mutex::default(),
            certificate: std::fs::read_to_string(&files.certificate).unwrap(),
            tls: Tls::load_by_plmn(files, anchors.clone()).unwrap(),
            other: Tls::load_by_plmn(other, anchors).unwrap(),
            fqdn,
            ca,
            next,
        });
        tokio::spawn(ri.clone().serve(listener));
        ri
    }
}

impl Ri {
    pub fn intermediary(&self) -> Intermediary {
        Intermediary {
            fqdn: self.fqdn.clone(),
            port: self.port,
            address: None,
            domain: None,
            trust_anchors: self.ca.certificate(),
            nodes: vec![Node {
                fqdn: self.fqdn.clone(),
                certificates: vec![self.certificate.clone()],
                public_keys: vec![],
            }],
        }
    }

    pub fn does(&self, act: Act) {
        *self.act.lock().unwrap() = act;
    }

    async fn serve(self: Arc<Self>, listener: TcpListener) {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            let this = self.clone();
            tokio::spawn(async move {
                let Ok(tls) = TlsAcceptor::from(this.tls.server_config()).accept(tcp).await else {
                    return;
                };
                let service = hyper::service::service_fn(move |request| {
                    let this = this.clone();
                    async move { Ok::<_, std::convert::Infallible>(this.handle(request).await) }
                });
                let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(tls), service)
                    .await;
            });
        }
    }

    async fn dial(&self, fqdn: &str, port: u16) -> Http {
        let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let name = ServerName::try_from(fqdn.to_string()).unwrap();
        let connector = TlsConnector::from(Arc::new(self.tls.client_config()));
        let tls = connector.connect(name, tcp).await.unwrap();
        let (http, connection) = hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
            .await
            .unwrap();
        tokio::spawn(connection);
        http
    }

    async fn handle(self: Arc<Self>, request: Request<Incoming>) -> Response<Full<Bytes>> {
        let authority = request.uri().authority().unwrap().clone();
        let (next, port) = self.next[authority.host()].clone();
        if request.method() == Method::CONNECT {
            return self.connect(request, authority.to_string(), next, port).await;
        }
        assert_eq!(request.uri().scheme_str(), Some("http"));
        let (parts, body) = request.into_parts();
        let message: Value = serde_json::from_slice(&body.collect().await.unwrap().to_bytes()).unwrap();
        let act = self.act.lock().unwrap().clone();
        if let Some((status, problem)) = act.error {
            return text(status, problem);
        }
        if let Some(patch) = act.answer {
            let mut meta = clear(&message)["metaData"].clone();
            meta["authorizedIpxId"] = json!("");
            return text(200, self.made(meta, patch, act.fault));
        }
        let message = self.pass(message, act.request, act.fault);
        let (status, answer) = self.post(&next, port, parts.uri.to_string(), &message).await;
        if status != 200 {
            return text(status, answer);
        }
        text(200, self.pass(answer, act.response, act.fault))
    }

    async fn post(&self, next: &str, port: u16, uri: String, message: &Value) -> (u16, Value) {
        let request = Request::post(uri)
            .header("content-type", "application/json")
            .body(Full::from(message.to_string()))
            .unwrap();
        let mut http = self.dial(next, port).await;
        let answer = http.send_request(request).await.unwrap();
        let status = answer.status().as_u16();
        let body = answer.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&body).unwrap_or_default())
    }

    /// Send the SEPP of `to` a message of its own.
    pub async fn originate(&self, to: &Network, meta: Value, patch: Value, fault: Option<Fault>) -> (u16, Value) {
        let uri = format!("http://{}:{}{}", to.fqdn(), to.n32_port, corus_sepp::n32f::PROCESS);
        let message = self.made(meta, patch, fault);
        self.post(&to.fqdn(), to.n32_port, uri, &message).await
    }

    async fn connect(
        self: Arc<Self>,
        request: Request<Incoming>,
        authority: String,
        next: String,
        port: u16,
    ) -> Response<Full<Bytes>> {
        let info = request.headers()["3gpp-connect-req-info"].to_str().unwrap().to_string();
        self.connects.lock().unwrap().push((authority.clone(), info.clone()));
        let act = self.act.lock().unwrap().clone();
        if let Some((status, problem)) = act.refuse {
            let mut answer = text(status, problem);
            let server = format!("RI-{}", self.fqdn).parse().unwrap();
            answer.headers_mut().insert("server", server);
            return answer;
        }
        if authority.starts_with(&next) {
            let mut tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            tokio::spawn(async move {
                let mut io = TokioIo::new(hyper::upgrade::on(request).await.unwrap());
                let _ = tokio::io::copy_bidirectional(&mut io, &mut tcp).await;
            });
        } else {
            let mut http = self.dial(&next, port).await;
            let info = info.split(';').map(|p| match p.split_once('=') {
                Some(("sender-fqdn", _)) => format!("sender-fqdn={}", self.fqdn),
                _ => p.to_string(),
            });
            let onward = Request::connect(authority)
                .header("3gpp-connect-req-info", info.collect::<Vec<_>>().join(";"))
                .body(Full::default())
                .unwrap();
            let mut answer = http.send_request(onward).await.unwrap();
            if answer.status() != StatusCode::OK {
                let (parts, body) = answer.into_parts();
                let body = body.collect().await.unwrap().to_bytes();
                return Response::from_parts(parts, Full::from(body));
            }
            tokio::spawn(async move {
                let mut far = TokioIo::new(hyper::upgrade::on(&mut answer).await.unwrap());
                let mut near = TokioIo::new(hyper::upgrade::on(request).await.unwrap());
                let _ = tokio::io::copy_bidirectional(&mut near, &mut far).await;
                drop(http);
            });
        }
        let mut answer = Response::new(Full::default());
        if let Some(allows) = act.allows {
            let allows = allows.parse().unwrap();
            answer.headers_mut().insert("3gpp-connect-resp-info", allows);
        }
        answer
    }

    /// `message` with what this one signs.
    fn pass(&self, mut message: Value, patch: Option<Value>, fault: Option<Fault>) -> Value {
        self.read.lock().unwrap().push(clear(&message).to_string());
        if fault == Some(Fault::Unsigned) {
            return message;
        }
        let tag = match fault {
            Some(Fault::OtherTag) => json!(URL_SAFE_NO_PAD.encode([0; 16])),
            _ => message["reformattedData"]["tag"].clone(),
        };
        let entry = self.sign(patch, Some(tag), fault);
        let entries = message["modificationsBlock"].as_array().cloned().unwrap_or_default();
        let mut entries = if fault == Some(Fault::TakesAway) {
            vec![]
        } else {
            entries
        };
        if fault == Some(Fault::Twice) {
            entries.push(entry.clone());
        }
        entries.push(entry);
        message["modificationsBlock"] = entries.into();
        if fault == Some(Fault::InPlace) {
            let mut clear = clear(&message);
            clear["headers"] = json!([]);
            message["reformattedData"]["aad"] = json!(URL_SAFE_NO_PAD.encode(clear.to_string()));
        }
        message
    }

    /// A message of its own (TS 29.573 §5.5.3.3.2).
    fn made(&self, meta: Value, patch: Value, fault: Option<Fault>) -> Value {
        let aad = URL_SAFE_NO_PAD.encode(json!({ "metaData": meta }).to_string());
        json!({
            "reformattedData": { "aad": aad, "ciphertext": "" },
            "modificationsBlock": [self.sign(Some(patch), None, fault)],
        })
    }

    fn sign(&self, patch: Option<Value>, tag: Option<Value>, fault: Option<Fault>) -> Value {
        let identity = match fault {
            Some(Fault::OtherName) => "ri9.another.example",
            _ => &self.fqdn,
        };
        let mut modifications = json!({ "identity": identity, "operations": patch });
        if let Some(tag) = tag {
            modifications["tag"] = tag;
        }
        let payload = URL_SAFE_NO_PAD.encode(modifications.to_string());
        let protected = URL_SAFE_NO_PAD.encode(r#"{"alg":"ES256"}"#);
        let key = if fault == Some(Fault::OtherKey) {
            &self.other
        } else {
            &self.tls
        };
        let signature = key.sign_es256(format!("{protected}.{payload}").as_bytes()).unwrap();
        json!({ "payload": payload, "protected": protected, "signature": URL_SAFE_NO_PAD.encode(signature) })
    }
}

/// What is in the clear in a message.
fn clear(message: &Value) -> Value {
    let aad = message["reformattedData"]["aad"].as_str().unwrap();
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(aad).unwrap()).unwrap()
}
