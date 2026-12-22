//! Ud (TS 29.335): the UDR's LDAP server for the HSS (ADR 0020).
//!
//! It presents the subscriber store as the directory of
//! [`corus_ud::schema`]: end users with their identifiers, and their IMS
//! documents. Front ends bind with a name and password from the
//! deployment. Provisioned data is read-only; the HSS writes its run-time
//! documents, alone or in RFC 5805 transactions that the store applies
//! whole.
//!
//! Each connection's requests are answered in order.

use std::collections::HashMap;
use std::sync::Arc;

use corus_subscriber_store::{Key, SubscriberStore, Write, resource};
use corus_ud::codec::{self, Reader};
use corus_ud::ldap::{
    AddRequest, BindRequest, BindResponse, CompareResponse, DelResponse, ExtendedRequest, ExtendedResponse, Filter,
    LdapMessage, LdapResult, ModifyDnResponse, ModifyRequest, ModifyResponse, PartialAttribute, ProtocolOp, ResultCode,
    SearchRequest, SearchRequestScope, SearchResultDone, SearchResultEntry,
};
use corus_ud::schema::{self, Dn};
use corus_ud::{client::set_of, txn};
use serde_json::Value;
use subtle::ConstantTimeEq;
use tokio::net::{TcpListener, TcpStream};

use crate::config::FrontEnd;

/// Serves Ud on `listener` until the task is dropped.
pub async fn serve(listener: TcpListener, store: SubscriberStore, front_ends: Vec<FrontEnd>) {
    let front_ends = Arc::new(front_ends);
    loop {
        match listener.accept().await {
            Ok((stream, from)) => {
                let session = Session {
                    store: store.clone(),
                    front_ends: front_ends.clone(),
                    bound: None,
                    txns: HashMap::new(),
                    next_txn: 1,
                };
                tokio::spawn(async move {
                    if let Err(e) = session.run(stream).await {
                        tracing::debug!(%from, error = %e, "Ud session ended");
                    }
                });
            }
            Err(e) => {
                tracing::warn!(error = %e, "Ud accept");
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
        }
    }
}

/// An entry as the server builds it.
#[derive(Debug, Clone)]
struct Entry {
    dn: String,
    attributes: Vec<(&'static str, Vec<Vec<u8>>)>,
}

impl Entry {
    fn values(&self, name: &str) -> Option<&[Vec<u8>]> {
        self.attributes
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_slice())
    }
}

type Failure = (ResultCode, String);

fn fail<T>(code: ResultCode, message: impl Into<String>) -> Result<T, Failure> {
    Err((code, message.into()))
}

struct Session {
    store: SubscriberStore,
    front_ends: Arc<Vec<FrontEnd>>,
    /// The front end bound on this connection.
    bound: Option<String>,
    /// Open transactions: their updates, with each one's message ID.
    txns: HashMap<Vec<u8>, Vec<(u32, Write)>>,
    next_txn: u64,
}

impl Session {
    async fn run(mut self, stream: TcpStream) -> corus_ud::Result<()> {
        let _ = stream.set_nodelay(true);
        let (r, mut w) = stream.into_split();
        let mut reader = Reader::new(r);
        while let Some(message) = reader.next().await? {
            let id = message.message_id;
            let Some(replies) = self.handle(message).await else {
                // Unbind: close without a response (RFC 4511 §4.3).
                break;
            };
            for op in replies {
                codec::write(&mut w, &LdapMessage::new(id, op)).await?;
            }
        }
        Ok(())
    }

    /// The responses to one request; None to close the connection.
    async fn handle(&mut self, message: LdapMessage) -> Option<Vec<ProtocolOp>> {
        let LdapMessage {
            message_id,
            protocol_op: op,
            controls,
            ..
        } = message;
        if matches!(op, ProtocolOp::UnbindRequest(_)) {
            return None;
        }
        // Abandon has no response; requests are answered before the next
        // is read, so there is nothing left to abandon.
        if matches!(op, ProtocolOp::AbandonRequest(_)) {
            return Some(Vec::new());
        }
        let txn = txn::spec_of(controls.as_ref()).map(<[u8]>::to_vec);
        let unknown_critical = controls
            .iter()
            .flatten()
            .any(|c| c.criticality && c.control_type.as_ref() != txn::TXN_SPEC.as_bytes());
        if unknown_critical {
            return Some(vec![respond(
                &op,
                ResultCode::UnavailableCriticalExtension,
                "critical control",
            )]);
        }
        if self.bound.is_none() && !matches!(op, ProtocolOp::BindRequest(_)) {
            return Some(vec![respond(&op, ResultCode::InsufficientAccessRights, "bind first")]);
        }
        let result = match &op {
            ProtocolOp::BindRequest(b) => self.bind(b),
            ProtocolOp::SearchRequest(s) => {
                return Some(match self.search(s).await {
                    Ok(mut entries) => {
                        let mut out: Vec<ProtocolOp> = entries.drain(..).map(ProtocolOp::SearchResEntry).collect();
                        out.push(respond(&op, ResultCode::Success, ""));
                        out
                    }
                    Err((code, msg)) => vec![respond(&op, code, &msg)],
                });
            }
            ProtocolOp::AddRequest(a) => match self.add(a).await {
                Ok(w) => self.apply(w, message_id, txn).await,
                Err(e) => Err(e),
            },
            ProtocolOp::ModifyRequest(m) => match self.modify(m) {
                Ok(w) => self.apply(w, message_id, txn).await,
                Err(e) => Err(e),
            },
            ProtocolOp::DelRequest(d) => match self.writable(&d.0).await {
                Ok((key, _)) => self.apply(Write::Delete(key), message_id, txn).await,
                Err(e) => Err(e),
            },
            ProtocolOp::ExtendedReq(e) => return Some(vec![self.extended(e).await]),
            _ => fail(ResultCode::UnwillingToPerform, "operation not offered over Ud"),
        };
        Some(vec![match result {
            Ok(()) => respond(&op, ResultCode::Success, ""),
            Err((code, msg)) => respond(&op, code, &msg),
        }])
    }

    fn bind(&mut self, b: &BindRequest) -> Result<(), Failure> {
        // A new bind ends the previous session's authorization (RFC 4511 §4.2.1).
        self.bound = None;
        if b.version != 3 {
            return fail(ResultCode::ProtocolError, "LDAPv3 only");
        }
        let corus_ud::ldap::AuthenticationChoice::Simple(password) = &b.authentication else {
            return fail(ResultCode::AuthMethodNotSupported, "simple bind only");
        };
        if b.name.is_empty() || password.is_empty() {
            // Anonymous and unauthenticated binds (RFC 4513 §5.1).
            return fail(ResultCode::InappropriateAuthentication, "name and password needed");
        }
        let known = self.front_ends.iter().any(|f| {
            let name = f.name.eq_ignore_ascii_case(&b.name);
            let pw: bool = f.password.as_bytes().ct_eq(password.as_ref()).into();
            name & pw
        });
        if !known {
            return fail(ResultCode::InvalidCredentials, "");
        }
        tracing::debug!(front_end = %b.name.0, "Ud bind");
        self.bound = Some(b.name.0.clone());
        Ok(())
    }

    async fn search(&self, s: &SearchRequest) -> Result<Vec<SearchResultEntry>, Failure> {
        let Some(base) = Dn::parse(&s.base_object) else {
            return fail(ResultCode::NoSuchObject, "not in this directory");
        };
        let scope = s.scope;
        let mut entries = Vec::new();
        match &base {
            Dn::Base | Dn::Subscribers => {
                let top = matches!(base, Dn::Base);
                let base_entry = |dn: &Dn| match dn {
                    Dn::Base => Entry {
                        dn: schema::BASE.into(),
                        attributes: vec![("objectClass", strs(&["top", "organization"])), ("o", strs(&["udc"]))],
                    },
                    _ => Entry {
                        dn: schema::SUBSCRIBERS.into(),
                        attributes: vec![
                            ("objectClass", strs(&["top", "organizationalUnit"])),
                            ("ou", strs(&["subscribers"])),
                        ],
                    },
                };
                match scope {
                    SearchRequestScope::BaseObject => entries.push(base_entry(&base)),
                    SearchRequestScope::SingleLevel if top => entries.push(base_entry(&Dn::Subscribers)),
                    _ => {
                        if top {
                            entries.push(base_entry(&Dn::Base));
                            entries.push(base_entry(&Dn::Subscribers));
                        } else if scope == SearchRequestScope::WholeSubtree {
                            entries.push(base_entry(&Dn::Subscribers));
                        }
                        // Below ou=subscribers only by identity: there is
                        // no listing every subscriber over Ud.
                        let Some(supis) = self.candidates(&s.filter).await? else {
                            if entries.iter().any(|e| matches(&s.filter, e)) {
                                return Ok(select(entries, s));
                            }
                            return fail(
                                ResultCode::UnwillingToPerform,
                                "search subscribers by supi, imsi, msisdn, impi or impu",
                            );
                        };
                        let deep = scope == SearchRequestScope::WholeSubtree || top;
                        for supi in supis {
                            entries.extend(self.end_user(&supi).await?);
                            if deep {
                                entries.extend(self.documents(&supi, true).await?);
                            }
                        }
                    }
                }
            }
            Dn::EndUser { supi } => {
                let Some(user) = self.end_user(supi).await? else {
                    return Err((ResultCode::NoSuchObject, "no such subscriber".into()));
                };
                if scope != SearchRequestScope::SingleLevel {
                    entries.push(user);
                }
                match scope {
                    SearchRequestScope::BaseObject => {}
                    SearchRequestScope::SingleLevel => entries.extend(self.documents(supi, false).await?),
                    _ => entries.extend(self.documents(supi, true).await?),
                }
            }
            Dn::Document { supi, resource, key } => {
                let all = self.documents(supi, true).await?;
                let dn = Dn::document(supi, resource, key);
                let Some(doc) = all.iter().find(|e| e.dn == dn).cloned() else {
                    return fail(ResultCode::NoSuchObject, "no such document");
                };
                if scope != SearchRequestScope::SingleLevel {
                    entries.push(doc);
                }
                // Under a keyed resource: its documents.
                if scope != SearchRequestScope::BaseObject && key.is_empty() {
                    let suffix = format!(",{dn}");
                    entries.extend(all.into_iter().filter(|e| e.dn.ends_with(&suffix)));
                }
            }
        }
        Ok(select(
            entries.into_iter().filter(|e| matches(&s.filter, e)).collect(),
            s,
        ))
    }

    /// The subscribers an identity in the filter names: from an equality
    /// on an identifier, alone, in an AND, or in each branch of an OR.
    async fn candidates(&self, filter: &Filter) -> Result<Option<Vec<String>>, Failure> {
        match filter {
            Filter::EqualityMatch(a) => {
                let value = String::from_utf8_lossy(&a.assertion_value).into_owned();
                let attr = a.attribute_desc.to_ascii_lowercase();
                let found = match attr.as_str() {
                    schema::SUPI => vec![value],
                    schema::IMSI => vec![format!("imsi-{value}")],
                    schema::MSISDN => self
                        .store
                        .ue_ids_with_gpsi(&format!("msisdn-{value}"))
                        .await
                        .map_err(db)?,
                    schema::IMPI => self.store.ue_ids_with_impi(&value).await.map_err(db)?,
                    schema::IMPU => self.store.ue_ids_with_impu(&value).await.map_err(db)?,
                    _ => return Ok(None),
                };
                Ok(Some(found))
            }
            Filter::And(parts) => {
                for p in parts.iter() {
                    if let Some(found) = Box::pin(self.candidates(p)).await? {
                        return Ok(Some(found));
                    }
                }
                Ok(None)
            }
            Filter::Or(parts) => {
                let mut all = Vec::new();
                for p in parts.iter() {
                    match Box::pin(self.candidates(p)).await? {
                        Some(found) => all.extend(found),
                        None => return Ok(None),
                    }
                }
                all.sort();
                all.dedup();
                Ok(Some(all))
            }
            _ => Ok(None),
        }
    }

    /// A subscriber's entry, if the store has any of its data.
    async fn end_user(&self, supi: &str) -> Result<Option<Entry>, Failure> {
        let all = self.store.all(supi).await.map_err(db)?;
        if all.is_empty() {
            return Ok(None);
        }
        let doc = |resource: &str| {
            all.iter()
                .find(|(k, _)| k.resource == resource && k.key.is_empty())
                .map(|(_, v)| v)
        };
        let mut attributes = vec![
            ("objectClass", strs(&["top", schema::END_USER])),
            (schema::SUPI, strs(&[supi])),
        ];
        if let Some(imsi) = supi.strip_prefix("imsi-") {
            attributes.push((schema::IMSI, strs(&[imsi])));
        }
        let msisdns: Vec<&str> = doc(resource::AM_DATA)
            .and_then(|am| am["gpsis"].as_array())
            .into_iter()
            .flatten()
            .filter_map(|g| g.as_str()?.strip_prefix("msisdn-"))
            .collect();
        let impis: Vec<&str> = doc(resource::IMS_PRIVATE_IDENTITIES)
            .and_then(|d| d["privateIdentities"].as_array())
            .into_iter()
            .flatten()
            .filter(|i| i["privateIdentityType"] == "IMPI")
            .filter_map(|i| i["privateIdentity"].as_str())
            .collect();
        let impus: Vec<&str> = doc(resource::IMS_PROFILE_DATA)
            .and_then(|d| d["imsServiceProfiles"].as_array())
            .into_iter()
            .flatten()
            .flat_map(|p| p["publicIdentifierList"].as_array().into_iter().flatten())
            .filter_map(|i| i["publicIdentity"]["imsPublicId"].as_str())
            .collect();
        for (name, values) in [(schema::MSISDN, msisdns), (schema::IMPI, impis), (schema::IMPU, impus)] {
            if !values.is_empty() {
                attributes.push((name, strs(&values)));
            }
        }
        Ok(Some(Entry {
            dn: Dn::end_user(supi),
            attributes,
        }))
    }

    /// A subscriber's documents, in the order of [`schema::DOCUMENTS`]. A
    /// keyed resource is an entry without data, there for an IMS
    /// subscription; with `deep`, its documents follow it.
    async fn documents(&self, supi: &str, deep: bool) -> Result<Vec<Entry>, Failure> {
        let all = self.store.all(supi).await.map_err(db)?;
        let ims = all
            .iter()
            .any(|(k, _)| k.resource == resource::IMS_PROFILE_DATA && k.key.is_empty());
        let mut out = Vec::new();
        for kind in schema::DOCUMENTS {
            let entry = |key: &str, doc: Option<&Value>| {
                let mut attributes = vec![
                    ("objectClass", strs(&["top", schema::DOCUMENT])),
                    (schema::CN, strs(&[kind.resource])),
                    (schema::DOCUMENT_TYPE, strs(&[kind.data_type])),
                ];
                if !key.is_empty() {
                    attributes.push((schema::KEY, strs(&[key])));
                }
                if let Some(doc) = doc {
                    attributes.push((schema::DOCUMENT_DATA, vec![serde_json::to_vec(doc).unwrap_or_default()]));
                }
                Entry {
                    dn: Dn::document(supi, kind.resource, key),
                    attributes,
                }
            };
            if !kind.keyed {
                if let Some((_, doc)) = all
                    .iter()
                    .find(|(k, _)| k.resource == kind.resource && k.key.is_empty())
                {
                    out.push(entry("", Some(doc)));
                }
                continue;
            }
            if !ims {
                continue;
            }
            out.push(entry("", None));
            if deep {
                for (k, doc) in all
                    .iter()
                    .filter(|(k, _)| k.resource == kind.resource && !k.key.is_empty())
                {
                    out.push(entry(&k.key, Some(doc)));
                }
            }
        }
        Ok(out)
    }

    /// The store key of a document the front end may write, and its kind.
    async fn writable(&self, dn: &str) -> Result<(Key, &'static schema::DocumentKind), Failure> {
        let Some(parsed) = Dn::parse(dn) else {
            return fail(ResultCode::NoSuchObject, "not in this directory");
        };
        let Dn::Document { supi, resource, key } = parsed else {
            return fail(
                ResultCode::InsufficientAccessRights,
                "only documents are written over Ud",
            );
        };
        let Some(kind) = schema::document_kind(&resource) else {
            return fail(ResultCode::NamingViolation, format!("no document kind {resource}"));
        };
        if !kind.writable {
            return fail(
                ResultCode::InsufficientAccessRights,
                "provisioned data is read-only over Ud",
            );
        }
        if kind.keyed == key.is_empty() {
            let why = if kind.keyed {
                format!("{resource} is keyed: its documents are below it")
            } else {
                format!("{resource} is not keyed")
            };
            return fail(ResultCode::NamingViolation, why);
        }
        // Run-time documents belong to an IMS subscription.
        let profile = Key::new(supi.as_str(), resource::IMS_PROFILE_DATA);
        if self.store.get(&profile).await.map_err(db)?.is_none() {
            return fail(ResultCode::NoSuchObject, "no such IMS subscriber");
        }
        Ok((Key::new(supi, kind.resource).with_key(key), kind))
    }

    async fn add(&self, a: &AddRequest) -> Result<Write, Failure> {
        let (key, _) = self.writable(&a.entry).await?;
        let mut data = None;
        for attr in &a.attributes {
            let name = attr.r#type.to_ascii_lowercase();
            if name == schema::DOCUMENT_DATA.to_ascii_lowercase() {
                data = Some(one_value(&attr.vals)?);
            } else if name == "objectclass"
                && !attr
                    .vals
                    .iter()
                    .any(|v| v.eq_ignore_ascii_case(schema::DOCUMENT.as_bytes()))
            {
                return fail(ResultCode::ObjectClassViolation, "a document is a udcDocument");
            }
        }
        let data = data.ok_or((
            ResultCode::ObjectClassViolation,
            "udcDocumentData is required".to_owned(),
        ))?;
        Ok(Write::Create(key.clone(), document(&key, &data)?))
    }

    fn modify(&self, m: &ModifyRequest) -> Result<Write, Failure> {
        // Checked again at the write, in `apply` or the commit.
        let Some(Dn::Document { supi, resource, key }) = Dn::parse(&m.object) else {
            return fail(
                ResultCode::InsufficientAccessRights,
                "only documents are written over Ud",
            );
        };
        let kind = schema::document_kind(&resource).filter(|k| k.writable && k.keyed != key.is_empty());
        let Some(kind) = kind else {
            return fail(
                ResultCode::InsufficientAccessRights,
                "provisioned data is read-only over Ud",
            );
        };
        let [change] = m.changes.as_slice() else {
            return fail(ResultCode::UnwillingToPerform, "replace udcDocumentData, alone");
        };
        let replaces_data = change.operation == corus_ud::ldap::ChangeOperation::Replace
            && change.modification.r#type.eq_ignore_ascii_case(schema::DOCUMENT_DATA);
        if !replaces_data {
            return fail(ResultCode::UnwillingToPerform, "replace udcDocumentData, alone");
        }
        let key = Key::new(supi, kind.resource).with_key(key);
        let data = one_value(&change.modification.vals)?;
        Ok(Write::Replace(key.clone(), document(&key, &data)?))
    }

    /// Applies an update now, or adds it to its transaction.
    async fn apply(&mut self, write: Write, message_id: u32, txn: Option<Vec<u8>>) -> Result<(), Failure> {
        if let Write::Replace(key, _) | Write::Delete(key) = &write
            && txn.is_none()
        {
            // Modify skipped the subscriber check; make it here.
            self.writable(&Dn::document(&key.ue_id, &key.resource, &key.key))
                .await?;
        }
        match txn {
            Some(id) => match self.txns.get_mut(&id) {
                Some(updates) => {
                    updates.push((message_id, write));
                    Ok(())
                }
                None => fail(ResultCode::UnwillingToPerform, "no such transaction"),
            },
            None => match self.store.write_all(std::slice::from_ref(&write)).await.map_err(db)? {
                Ok(()) => Ok(()),
                Err(_) => Err(conflict(&write)),
            },
        }
    }

    async fn extended(&mut self, e: &ExtendedRequest) -> ProtocolOp {
        let name = e.request_name.as_ref();
        let (code, message, value) = if name == txn::START_TXN.as_bytes() {
            let id = format!("txn-{}", self.next_txn).into_bytes();
            self.next_txn += 1;
            self.txns.insert(id.clone(), Vec::new());
            (ResultCode::Success, String::new(), Some(id))
        } else if name == txn::END_TXN.as_bytes() {
            match self.end_txn(e.request_value.as_deref()).await {
                Ok(()) => (ResultCode::Success, String::new(), None),
                Err((code, message, failed)) => (code, message, txn::end_response_value(failed).ok()),
            }
        } else {
            (ResultCode::ProtocolError, "unknown extended operation".into(), None)
        };
        ProtocolOp::ExtendedResp(ExtendedResponse {
            result_code: code,
            matched_dn: "".into(),
            diagnostic_message: message.into(),
            referral: None,
            response_name: None,
            response_value: value.map(Into::into),
        })
    }

    async fn end_txn(&mut self, value: Option<&[u8]>) -> Result<(), (ResultCode, String, Option<u32>)> {
        let (commit, id) = value.and_then(|v| txn::parse_end_request(v).ok()).ok_or((
            ResultCode::ProtocolError,
            "bad End Transaction request".to_owned(),
            None,
        ))?;
        let updates =
            self.txns
                .remove(&id)
                .ok_or((ResultCode::UnwillingToPerform, "no such transaction".to_owned(), None))?;
        if !commit {
            return Ok(());
        }
        for (message_id, w) in &updates {
            if let Write::Replace(key, _) | Write::Delete(key) = w {
                let dn = Dn::document(&key.ue_id, &key.resource, &key.key);
                self.writable(&dn).await.map_err(|(c, m)| (c, m, Some(*message_id)))?;
            }
        }
        let writes: Vec<Write> = updates.iter().map(|(_, w)| w.clone()).collect();
        match self.store.write_all(&writes).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(i)) => {
                let (code, message) = conflict(&writes[i]);
                Err((code, message, Some(updates[i].0)))
            }
            Err(e) => Err((ResultCode::Unavailable, e.to_string(), None)),
        }
    }
}

/// The response to `op` with this result.
fn respond(op: &ProtocolOp, code: ResultCode, message: &str) -> ProtocolOp {
    let r = LdapResult::new(code, "".into(), message.into());
    match op {
        ProtocolOp::BindRequest(_) => {
            ProtocolOp::BindResponse(BindResponse::new(code, "".into(), message.into(), None, None))
        }
        ProtocolOp::SearchRequest(_) => ProtocolOp::SearchResDone(SearchResultDone(r)),
        ProtocolOp::ModifyRequest(_) => ProtocolOp::ModifyResponse(ModifyResponse(r)),
        ProtocolOp::AddRequest(_) => ProtocolOp::AddResponse(corus_ud::ldap::AddResponse(r)),
        ProtocolOp::DelRequest(_) => ProtocolOp::DelResponse(DelResponse(r)),
        ProtocolOp::ModDnRequest(_) => ProtocolOp::ModDnResponse(ModifyDnResponse(r)),
        ProtocolOp::CompareRequest(_) => ProtocolOp::CompareResponse(CompareResponse(r)),
        _ => ProtocolOp::ExtendedResp(ExtendedResponse {
            result_code: code,
            matched_dn: "".into(),
            diagnostic_message: message.into(),
            referral: None,
            response_name: None,
            response_value: None,
        }),
    }
}

/// The result for a write whose condition failed.
fn conflict(write: &Write) -> Failure {
    match write {
        Write::Create(..) => (ResultCode::EntryAlreadyExists, "the document exists".into()),
        _ => (ResultCode::NoSuchObject, "no such document".into()),
    }
}

fn one_value(vals: &rasn::types::SetOf<rasn::types::OctetString>) -> Result<Vec<u8>, Failure> {
    match vals.to_vec().as_slice() {
        [v] => Ok(v.to_vec()),
        _ => fail(ResultCode::ConstraintViolation, "udcDocumentData has one value"),
    }
}

/// A document's JSON, checked against its TS 29.562 model.
fn document(key: &Key, data: &[u8]) -> Result<Value, Failure> {
    let doc: Value =
        serde_json::from_slice(data).or_else(|e| fail(ResultCode::InvalidAttributeSyntax, e.to_string()))?;
    if let Some(Err(e)) = resource::check(&key.resource, &doc) {
        return fail(ResultCode::InvalidAttributeSyntax, e);
    }
    Ok(doc)
}

fn strs(values: &[&str]) -> Vec<Vec<u8>> {
    values.iter().map(|v| v.as_bytes().to_vec()).collect()
}

fn db(e: corus_sbi::SbiError) -> Failure {
    (ResultCode::Unavailable, e.to_string())
}

/// Whether an entry matches a filter. Attribute names compare without
/// case; values exactly, except objectClass names. Filter items this
/// directory has no matching rules for (substrings, ordering, approximate,
/// extensible) are Undefined, which RFC 4511 §4.5.1.7 treats as not
/// matching.
fn matches(filter: &Filter, entry: &Entry) -> bool {
    match filter {
        Filter::And(parts) => parts.iter().all(|p| matches(p, entry)),
        Filter::Or(parts) => parts.iter().any(|p| matches(p, entry)),
        Filter::Not(p) => !matches(p, entry),
        Filter::Present(attr) => entry.values(attr).is_some(),
        Filter::EqualityMatch(a) => entry.values(&a.attribute_desc).is_some_and(|vals| {
            vals.iter().any(|v| {
                if a.attribute_desc.eq_ignore_ascii_case("objectClass") {
                    v.eq_ignore_ascii_case(&a.assertion_value)
                } else {
                    v.as_slice() == a.assertion_value.as_ref()
                }
            })
        }),
        _ => false,
    }
}

/// The requested attributes of each entry (RFC 4511 §4.5.1.8): none for
/// "1.1", all for an empty list or "*", else those named.
fn select(entries: Vec<Entry>, s: &SearchRequest) -> Vec<SearchResultEntry> {
    let wanted: Vec<String> = s.attributes.iter().map(|a| a.to_ascii_lowercase()).collect();
    let all = wanted.is_empty() || wanted.iter().any(|a| a == "*");
    let none = wanted.len() == 1 && wanted[0] == "1.1";
    entries
        .into_iter()
        .map(|e| {
            let attributes = e
                .attributes
                .into_iter()
                .filter(|(n, _)| !none && (all || wanted.contains(&n.to_ascii_lowercase())))
                .map(|(n, v)| {
                    PartialAttribute::new(n.into(), if s.types_only { set_of(Vec::new()) } else { set_of(v) })
                })
                .collect();
            SearchResultEntry::new(e.dn.into(), attributes)
        })
        .collect()
}
