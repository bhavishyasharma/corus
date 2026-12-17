//! The front end's side of Ud: one LDAP connection with any number of
//! operations outstanding on it (RFC 4511 §4.1.1.1 message IDs).

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use tokio::net::TcpStream;
use tokio::net::tcp::OwnedWriteHalf;
use tokio::sync::mpsc;

use crate::codec::{self, Reader};
use crate::ldap::{
    AddRequest, Attribute, AuthenticationChoice, BindRequest, ChangeOperation, Control, DelRequest, Filter,
    LdapMessage, LdapResult, ModifyRequest, ModifyRequestChanges, PartialAttribute, ProtocolOp, ResultCode,
    SearchRequest, SearchRequestDerefAliases, SearchRequestScope, UnbindRequest,
};
use crate::{Error, Result, txn};

/// An entry a search returned.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Entry {
    pub dn: String,
    /// Values by attribute name, lower-cased.
    pub attributes: BTreeMap<String, Vec<Vec<u8>>>,
}

impl Entry {
    pub fn values(&self, attribute: &str) -> &[Vec<u8>] {
        self.attributes
            .get(&attribute.to_ascii_lowercase())
            .map(Vec::as_slice)
            .unwrap_or_default()
    }

    /// The values that are UTF-8.
    pub fn strings(&self, attribute: &str) -> Vec<&str> {
        self.values(attribute)
            .iter()
            .filter_map(|v| std::str::from_utf8(v).ok())
            .collect()
    }

    /// A document entry's data (see [`crate::schema`]).
    pub fn document(&self) -> Result<serde_json::Value> {
        let data = self
            .values(crate::schema::DOCUMENT_DATA)
            .first()
            .ok_or(Error::Unexpected("entry without document data"))?;
        serde_json::from_slice(data).map_err(|e| Error::Decode(e.to_string()))
    }
}

/// A change to one attribute.
#[derive(Debug, Clone)]
pub enum Change {
    Add(String, Vec<Vec<u8>>),
    Delete(String, Vec<Vec<u8>>),
    Replace(String, Vec<Vec<u8>>),
}

/// An LDAP connection. Clones share it.
#[derive(Debug, Clone)]
pub struct Client {
    inner: Arc<Inner>,
}

#[derive(Debug)]
struct Inner {
    writer: tokio::sync::Mutex<OwnedWriteHalf>,
    pending: Mutex<HashMap<u32, mpsc::UnboundedSender<LdapMessage>>>,
    next_id: AtomicU32,
}

impl Client {
    /// Connects; the caller binds next.
    pub async fn connect(addr: SocketAddr) -> Result<Client> {
        let stream = TcpStream::connect(addr).await?;
        let _ = stream.set_nodelay(true);
        let (reader, writer) = stream.into_split();
        let client = Client {
            inner: Arc::new(Inner {
                writer: tokio::sync::Mutex::new(writer),
                pending: Mutex::default(),
                next_id: AtomicU32::new(1),
            }),
        };
        tokio::spawn(read(Reader::new(reader), Arc::downgrade(&client.inner)));
        Ok(client)
    }

    /// A simple bind (RFC 4511 §4.2), which TS 29.335 §6.1.1 uses with the
    /// front end's identity as the name.
    pub async fn bind(&self, name: &str, password: &str) -> Result<()> {
        let op = ProtocolOp::BindRequest(BindRequest::new(
            3,
            name.into(),
            AuthenticationChoice::Simple(password.as_bytes().to_vec().into()),
        ));
        let mut rx = self.send(op, None).await?;
        match rx.recv().await.ok_or(Error::Closed)?.protocol_op {
            ProtocolOp::BindResponse(r) => check("bind", r.result_code, &r.diagnostic_message),
            _ => Err(Error::Unexpected("answer to a bind")),
        }
    }

    /// Searches, and returns every entry found. Scope `base` reads one entry;
    /// a missing entry is `noSuchObject`.
    pub async fn search(
        &self,
        base: &str,
        scope: SearchRequestScope,
        filter: Filter,
        attributes: &[&str],
    ) -> Result<Vec<Entry>> {
        let op = ProtocolOp::SearchRequest(SearchRequest::new(
            base.into(),
            scope,
            SearchRequestDerefAliases::NeverDerefAliases,
            0,
            0,
            false,
            filter,
            attributes.iter().map(|a| (*a).into()).collect(),
        ));
        let mut rx = self.send(op, None).await?;
        let mut entries = Vec::new();
        loop {
            match rx.recv().await.ok_or(Error::Closed)?.protocol_op {
                ProtocolOp::SearchResEntry(e) => {
                    let mut entry = Entry {
                        dn: e.object_name.0,
                        ..Entry::default()
                    };
                    for a in e.attributes {
                        entry
                            .attributes
                            .entry(a.r#type.to_ascii_lowercase())
                            .or_default()
                            .extend(a.vals.into_vec().into_iter().map(|v| v.to_vec()));
                    }
                    entries.push(entry);
                }
                // Referrals are not followed: the UDR is one directory.
                ProtocolOp::SearchResRef(_) => {}
                ProtocolOp::SearchResDone(done) => {
                    check_result("search", &done.0)?;
                    return Ok(entries);
                }
                _ => return Err(Error::Unexpected("answer to a search")),
            }
        }
    }

    /// Reads one entry, or None if there is none.
    pub async fn read(&self, dn: &str, attributes: &[&str]) -> Result<Option<Entry>> {
        match self
            .search(dn, SearchRequestScope::BaseObject, present("objectClass"), attributes)
            .await
        {
            Ok(mut entries) => Ok(entries.pop()),
            Err(Error::Result {
                code: ResultCode::NoSuchObject,
                ..
            }) => Ok(None),
            Err(e) => Err(e),
        }
    }

    pub async fn add(&self, dn: &str, attributes: Vec<(String, Vec<Vec<u8>>)>, txn: Option<&[u8]>) -> Result<()> {
        let op = ProtocolOp::AddRequest(AddRequest {
            entry: dn.into(),
            attributes: attributes
                .into_iter()
                .map(|(name, vals)| Attribute::new(name.into(), set_of(vals)))
                .collect(),
        });
        self.simple("add", op, txn).await
    }

    pub async fn modify(&self, dn: &str, changes: Vec<Change>, txn: Option<&[u8]>) -> Result<()> {
        let op = ProtocolOp::ModifyRequest(ModifyRequest {
            object: dn.into(),
            changes: changes
                .into_iter()
                .map(|c| {
                    let (operation, name, vals) = match c {
                        Change::Add(n, v) => (ChangeOperation::Add, n, v),
                        Change::Delete(n, v) => (ChangeOperation::Delete, n, v),
                        Change::Replace(n, v) => (ChangeOperation::Replace, n, v),
                    };
                    ModifyRequestChanges {
                        operation,
                        modification: PartialAttribute::new(name.into(), set_of(vals)),
                    }
                })
                .collect(),
        });
        self.simple("modify", op, txn).await
    }

    pub async fn delete(&self, dn: &str, txn: Option<&[u8]>) -> Result<()> {
        self.simple("delete", ProtocolOp::DelRequest(DelRequest(dn.into())), txn)
            .await
    }

    /// Starts a transaction (RFC 5805 §2.1) and returns its identifier.
    pub async fn start_txn(&self) -> Result<Vec<u8>> {
        let mut rx = self.send(ProtocolOp::ExtendedReq(txn::start_request()), None).await?;
        match rx.recv().await.ok_or(Error::Closed)?.protocol_op {
            ProtocolOp::ExtendedResp(r) => {
                check("start transaction", r.result_code, &r.diagnostic_message)?;
                r.response_value
                    .map(|v| v.to_vec())
                    .ok_or(Error::Unexpected("transaction without an identifier"))
            }
            _ => Err(Error::Unexpected("answer to a start transaction")),
        }
    }

    /// Commits or aborts a transaction (RFC 5805 §2.3).
    pub async fn end_txn(&self, id: &[u8], commit: bool) -> Result<()> {
        let mut rx = self
            .send(ProtocolOp::ExtendedReq(txn::end_request(commit, id)?), None)
            .await?;
        match rx.recv().await.ok_or(Error::Closed)?.protocol_op {
            ProtocolOp::ExtendedResp(r) => check("end transaction", r.result_code, &r.diagnostic_message),
            _ => Err(Error::Unexpected("answer to an end transaction")),
        }
    }

    /// Ends the session (RFC 4511 §4.3).
    pub async fn unbind(&self) -> Result<()> {
        let id = self.inner.next_id.fetch_add(1, Ordering::Relaxed);
        let message = LdapMessage::new(id, ProtocolOp::UnbindRequest(UnbindRequest));
        codec::write(&mut *self.inner.writer.lock().await, &message).await
    }

    async fn simple(&self, operation: &'static str, op: ProtocolOp, txn: Option<&[u8]>) -> Result<()> {
        let controls = txn.map(|id| vec![txn::spec_control(id)]);
        let mut rx = self.send(op, controls).await?;
        let reply = rx.recv().await.ok_or(Error::Closed)?.protocol_op;
        let result = match &reply {
            ProtocolOp::AddResponse(r) => &r.0,
            ProtocolOp::ModifyResponse(r) => &r.0,
            ProtocolOp::DelResponse(r) => &r.0,
            _ => return Err(Error::Unexpected("answer to an update")),
        };
        check_result(operation, result)
    }

    async fn send(
        &self,
        op: ProtocolOp,
        controls: Option<Vec<Control>>,
    ) -> Result<mpsc::UnboundedReceiver<LdapMessage>> {
        // Message ID 0 is for unsolicited notifications; IDs wrap below 2^31.
        let id = self.inner.next_id.fetch_add(1, Ordering::Relaxed) % 0x7fff_ffff + 1;
        let (tx, rx) = mpsc::unbounded_channel();
        self.inner.pending.lock().expect("pending").insert(id, tx);
        let mut message = LdapMessage::new(id, op);
        message.controls = controls;
        if let Err(e) = codec::write(&mut *self.inner.writer.lock().await, &message).await {
            self.inner.pending.lock().expect("pending").remove(&id);
            return Err(e);
        }
        Ok(rx)
    }
}

/// Routes each response to the operation with its message ID. When the
/// connection ends, every outstanding operation sees it closed.
async fn read(mut reader: Reader<tokio::net::tcp::OwnedReadHalf>, inner: std::sync::Weak<Inner>) {
    loop {
        let message = match reader.next().await {
            Ok(Some(m)) => m,
            Ok(None) => break,
            Err(e) => {
                tracing::debug!(error = %e, "Ud connection ended");
                break;
            }
        };
        let Some(inner) = inner.upgrade() else { return };
        let id = message.message_id;
        if id == 0 {
            // Such as the Notice of Disconnection or RFC 5805's Aborted
            // Transaction; the server closes the connection after either.
            tracing::debug!(?message.protocol_op, "Ud unsolicited notification");
            continue;
        }
        let mut pending = inner.pending.lock().expect("pending");
        let done = !matches!(
            message.protocol_op,
            ProtocolOp::SearchResEntry(_) | ProtocolOp::SearchResRef(_)
        );
        let tx = if done {
            pending.remove(&id)
        } else {
            pending.get(&id).cloned()
        };
        if let Some(tx) = tx {
            let _ = tx.send(message);
        }
    }
    if let Some(inner) = inner.upgrade() {
        inner.pending.lock().expect("pending").clear();
    }
}

fn check_result(operation: &'static str, r: &LdapResult) -> Result<()> {
    check(operation, r.result_code, &r.diagnostic_message)
}

fn check(operation: &'static str, code: ResultCode, message: &str) -> Result<()> {
    if code == ResultCode::Success {
        Ok(())
    } else {
        Err(Error::Result {
            operation,
            code,
            message: message.to_owned(),
        })
    }
}

/// Attribute values as LDAP's SET OF.
pub fn set_of(values: Vec<Vec<u8>>) -> rasn::types::SetOf<rasn::types::OctetString> {
    rasn::types::SetOf::from_vec(values.into_iter().map(Into::into).collect())
}

/// `(attribute=value)`
pub fn equal(attribute: &str, value: &str) -> Filter {
    Filter::EqualityMatch(crate::ldap::AttributeValueAssertion::new(
        attribute.into(),
        value.as_bytes().to_vec().into(),
    ))
}

/// `(attribute=*)`
pub fn present(attribute: &str) -> Filter {
    Filter::Present(attribute.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ldap::{BindResponse, ExtendedResponse, SearchResultDone, SearchResultEntry};
    use crate::schema;

    fn result(code: ResultCode) -> LdapResult {
        LdapResult::new(code, "".into(), "".into())
    }

    fn reply(id: u32, op: ProtocolOp) -> LdapMessage {
        LdapMessage::new(id, op)
    }

    /// A directory with one subscriber, answering as a UDR would.
    async fn serve(stream: TcpStream) {
        let (r, mut w) = stream.into_split();
        let mut reader = Reader::new(r);
        let supi = "imsi-001010000000001";
        let mut in_txn = Vec::new();
        while let Some(m) = reader.next().await.unwrap() {
            let id = m.message_id;
            let out: Vec<ProtocolOp> = match m.protocol_op {
                ProtocolOp::BindRequest(b) => {
                    let ok = matches!(&b.authentication, AuthenticationChoice::Simple(p) if p.as_ref() == b"secret");
                    let code = if ok {
                        ResultCode::Success
                    } else {
                        ResultCode::InvalidCredentials
                    };
                    vec![ProtocolOp::BindResponse(BindResponse::new(
                        code,
                        "".into(),
                        "".into(),
                        None,
                        None,
                    ))]
                }
                ProtocolOp::SearchRequest(s) if s.base_object.0 == schema::SUBSCRIBERS => {
                    let hit = matches!(&s.filter, Filter::EqualityMatch(a)
                        if a.attribute_desc.eq_ignore_ascii_case("impu") && a.assertion_value.as_ref() == b"tel:+1555");
                    let mut out = Vec::new();
                    if hit {
                        let attrs = vec![
                            PartialAttribute::new("supi".into(), set_of(vec![supi.as_bytes().to_vec()])),
                            PartialAttribute::new(
                                "IMPU".into(),
                                set_of(vec![b"sip:a@b".to_vec(), b"tel:+1555".to_vec()]),
                            ),
                        ];
                        out.push(ProtocolOp::SearchResEntry(SearchResultEntry::new(
                            schema::Dn::end_user(supi).into(),
                            attrs,
                        )));
                    }
                    out.push(ProtocolOp::SearchResDone(SearchResultDone(result(ResultCode::Success))));
                    out
                }
                ProtocolOp::SearchRequest(_) => vec![ProtocolOp::SearchResDone(SearchResultDone(result(
                    ResultCode::NoSuchObject,
                )))],
                ProtocolOp::ExtendedReq(e) if e.request_name.as_ref() == txn::START_TXN.as_bytes() => {
                    vec![ProtocolOp::ExtendedResp(ExtendedResponse {
                        result_code: ResultCode::Success,
                        matched_dn: "".into(),
                        diagnostic_message: "".into(),
                        referral: None,
                        response_name: None,
                        response_value: Some(b"t1".to_vec().into()),
                    })]
                }
                ProtocolOp::ExtendedReq(e) => {
                    let (commit, txn_id) = txn::parse_end_request(e.request_value.as_ref().unwrap()).unwrap();
                    assert!(commit && txn_id == b"t1" && in_txn.len() == 2, "{in_txn:?}");
                    vec![ProtocolOp::ExtendedResp(ExtendedResponse {
                        result_code: ResultCode::Success,
                        matched_dn: "".into(),
                        diagnostic_message: "".into(),
                        referral: None,
                        response_name: None,
                        response_value: None,
                    })]
                }
                ProtocolOp::ModifyRequest(r) => {
                    in_txn.push((
                        r.object.0.clone(),
                        txn::spec_of(m.controls.as_ref()).map(<[u8]>::to_vec),
                    ));
                    vec![ProtocolOp::ModifyResponse(crate::ldap::ModifyResponse(result(
                        ResultCode::Success,
                    )))]
                }
                ProtocolOp::DelRequest(_) => {
                    in_txn.push(("del".into(), txn::spec_of(m.controls.as_ref()).map(<[u8]>::to_vec)));
                    vec![ProtocolOp::DelResponse(crate::ldap::DelResponse(result(
                        ResultCode::InsufficientAccessRights,
                    )))]
                }
                ProtocolOp::UnbindRequest(_) => return,
                _ => unreachable!(),
            };
            for op in out {
                codec::write(&mut w, &reply(id, op)).await.unwrap();
            }
        }
    }

    async fn pair() -> Client {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            serve(stream).await;
        });
        Client::connect(addr).await.unwrap()
    }

    #[tokio::test]
    async fn bind_search_and_a_transaction() {
        let client = pair().await;
        assert!(matches!(
            client.bind("cn=hss-1", "wrong").await,
            Err(Error::Result {
                code: ResultCode::InvalidCredentials,
                ..
            })
        ));
        client.bind("cn=hss-1", "secret").await.unwrap();

        let found = client
            .search(
                schema::SUBSCRIBERS,
                SearchRequestScope::SingleLevel,
                equal(schema::IMPU, "tel:+1555"),
                &[schema::SUPI, schema::IMPU],
            )
            .await
            .unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].strings("supi"), ["imsi-001010000000001"]);
        assert_eq!(found[0].strings(schema::IMPU), ["sip:a@b", "tel:+1555"]);
        assert!(client.read("cn=nothing,o=udc", &[]).await.unwrap().is_none());

        let t = client.start_txn().await.unwrap();
        let dn = schema::Dn::document("imsi-001010000000001", "ims-profile-data", "");
        client
            .modify(
                &dn,
                vec![Change::Replace("udcDocumentData".into(), vec![b"{}".to_vec()])],
                Some(&t),
            )
            .await
            .unwrap();
        assert!(client.delete(&dn, Some(&t)).await.is_err(), "read-only");
        client.end_txn(&t, true).await.unwrap();
        client.unbind().await.unwrap();
    }

    #[tokio::test]
    async fn operations_overlap_on_one_connection() {
        let client = pair().await;
        client.bind("cn=hss-1", "secret").await.unwrap();
        let searches = (0..20).map(|_| {
            let c = client.clone();
            tokio::spawn(async move {
                c.search(
                    schema::SUBSCRIBERS,
                    SearchRequestScope::SingleLevel,
                    equal(schema::IMPU, "tel:+1555"),
                    &[],
                )
                .await
                .unwrap()
                .len()
            })
        });
        for s in searches {
            assert_eq!(s.await.unwrap(), 1);
        }
    }
}
