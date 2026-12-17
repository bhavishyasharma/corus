//! The provisioning MnS (TS 28.532 §11.1.1, RESTful HTTP solution set
//! §12.1.1, TS 32.158) that every corus NF produces for its own managed
//! objects (ADR 0006).
//!
//! An NF starts with an empty NRM root (TS 32.158 §4.4.4) and serves
//! nothing else until its managing EM has created its managed objects. Every
//! change is checked against the NRM and by the NF, stored, and only then
//! applied and answered; subscribers (`NtfSubscriptionControl`) are
//! notified. On start, a stored tree is applied as it was.
//!
//! Served under `{MnSRoot}/ProvMnS/v19`: GET (scope, attributes), PUT,
//! POST, PATCH (`application/merge-patch+json`, `application/json-patch+json`)
//! and DELETE. Not yet: `filter`, `fields`, and the 3GPP patch formats.

pub mod error;
pub mod host;
pub mod ims_nrm;
pub mod ntf;
pub mod peers;
pub mod store;
pub mod tree;
pub mod validate;
pub mod vsdata;

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use http::{HeaderMap, StatusCode, header};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use tokio::sync::{Mutex as AsyncMutex, watch};

pub use error::MnsError;
pub use store::{Store, StoreConfig};
pub use tree::{Change, Ldn, Rdn, Scope, Tree};

/// `{MnSVersion}`: "v" and the first field of the ProvMnS definition's
/// version, 19.2.0 (TS 32.158 §4.6.2).
pub const MNS_VERSION: &str = "v19";
/// The path of the NRM root.
pub const BASE_PATH: &str = "/ProvMnS/v19";

const MERGE_PATCH: &str = "application/merge-patch+json";
const JSON_PATCH: &str = "application/json-patch+json";

/// What an NF does with its managed objects.
pub trait ManagedNf: Send + Sync + 'static {
    /// Whether this NF can take `tree` as its new managed-object tree:
    /// the whole tree, after a change, before it is stored. A change that
    /// cannot be applied without a restart is refused here.
    fn check(&self, current: &Tree, proposed: &Tree) -> Result<(), MnsError>;

    /// Apply `tree`, already checked and stored. Called once at start with
    /// the stored tree, if any, and after every change, whichever of the
    /// NF's workers committed it.
    fn apply(&self, tree: &Tree);

    /// Complete `proposed` before it is checked and stored, with values
    /// the NF assigns, so that every worker gets them with the change.
    fn prepare(&self, _proposed: &mut Tree) {}
}

/// The bootstrap's `[mns]` table: what an NF needs before its EM can
/// configure it (ADR 0006 §3).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct MnsConfig {
    /// Where the provisioning MnS listens.
    pub bind: SocketAddr,
    /// Where this NF keeps its managed objects.
    #[serde(default)]
    pub store: StoreConfig,
    /// This NF's key in the store. Defaults to the NF's name.
    pub store_key: Option<String>,
    /// The MnS root as consumers reach it, such as
    /// `http://amf-mns.example:8080/ProvMnS/v19`: the base of the `href` of
    /// notifications. Defaults to the bound address.
    pub uri: Option<String>,
}

/// One NF's provisioning MnS producer: one worker of the NF. Several
/// workers may share a store ([`store`]); each applies every commit, and
/// one of them sends the notifications.
pub struct Mns {
    nf: Arc<dyn ManagedNf>,
    store: Store,
    notifier: ntf::Notifier,
    worker: store::Worker,
    /// This worker's writes are serialised; readers see the last tree this
    /// worker has applied.
    write: AsyncMutex<()>,
    current: watch::Sender<Tree>,
    /// The version of `current` in the store; 0 before the first commit.
    version: Mutex<i64>,
    /// Ids for MOIs created with POST.
    next_id: Mutex<u64>,
}

impl std::fmt::Debug for Mns {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Mns")
            .field("store", &self.store)
            .finish_non_exhaustive()
    }
}

/// A write to the tree in progress: no other worker writes meanwhile.
#[derive(Debug)]
pub struct Writing<'a> {
    _local: tokio::sync::MutexGuard<'a, ()>,
    store: store::Write,
}

impl Mns {
    /// Load the stored tree, apply it, and get ready to serve. `base_uri`
    /// is this producer's `{MnSRoot}/ProvMnS/v19`, for notifications.
    /// `tls`: the VNF OAM certificate, which notifications present to
    /// their recipients (ADR 0006 §7).
    pub async fn start(
        nf: Arc<dyn ManagedNf>,
        store: Store,
        base_uri: String,
        tls: Option<corus_sbi::tls::Tls>,
    ) -> anyhow::Result<Arc<Self>> {
        let stored = store.load_versioned().await?;
        let (tree, version) = match stored {
            Some(s) => (
                Tree::from_value(s.tree).map_err(|e| anyhow::anyhow!("the stored tree is unreadable: {e}"))?,
                s.version,
            ),
            None => (Tree::default(), 0),
        };
        let worker = store.join().await;
        let mns = Arc::new(Mns {
            nf,
            notifier: ntf::Notifier::new(base_uri, worker.notifier(), tls.as_ref()),
            worker,
            store,
            write: AsyncMutex::new(()),
            current: watch::channel(tree.clone()).0,
            version: Mutex::new(version),
            next_id: Mutex::new(1),
        });
        if !tree.is_empty() {
            tracing::info!(version, "managed objects loaded from the store");
            mns.nf.apply(&tree);
        }
        mns.notifier.reconcile(&tree);
        mns.follow().await?;
        Ok(mns)
    }

    /// Follow the other workers: apply what they commit, and, as the
    /// notifier, deliver the outbox.
    async fn follow(self: &Arc<Self>) -> anyhow::Result<()> {
        let mut changes = self.store.changes().await?;
        let mut notifier = self.worker.notifier();
        let me = Arc::downgrade(self);
        tokio::spawn(async move {
            // Announcements can be missed (a lost connection): look anyway
            // now and then.
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(30));
            loop {
                tokio::select! {
                    r = changes.changed() => if r.is_err() { return },
                    r = notifier.changed() => if r.is_err() { return },
                    _ = tick.tick() => {}
                }
                let Some(mns) = me.upgrade() else { return };
                if let Err(e) = mns.sync().await {
                    tracing::warn!(error = %e, "loading the other workers' changes failed");
                }
                mns.drain().await;
            }
        });
        Ok(())
    }

    /// Take up the latest commit if another worker made it.
    async fn sync(&self) -> anyhow::Result<()> {
        let _local = self.write.lock().await;
        if let Some(stored) = self.store.load_versioned().await? {
            self.adopt(stored)?;
        }
        Ok(())
    }

    /// Apply a commit newer than this worker's tree; no notifications: the
    /// committing worker made them.
    fn adopt(&self, stored: store::Stored) -> anyhow::Result<()> {
        if stored.version <= *self.version.lock().expect("version lock") {
            return Ok(());
        }
        let tree = Tree::from_value(stored.tree).map_err(|e| anyhow::anyhow!("the stored tree is unreadable: {e}"))?;
        tracing::info!(version = stored.version, "managed objects changed by another worker");
        *self.version.lock().expect("version lock") = stored.version;
        self.current.send_replace(tree.clone());
        self.nf.apply(&tree);
        self.notifier.reconcile(&tree);
        Ok(())
    }

    /// As the notifier, deliver what the outbox holds.
    async fn drain(&self) {
        if !self.store.is_shared() || !self.notifier.is_active() {
            return;
        }
        match self.store.take_outbox().await {
            Ok(outgoing) => {
                for o in outgoing {
                    self.notifier.deliver(o);
                }
            }
            Err(e) => tracing::warn!(error = %e, "reading the notification outbox failed"),
        }
    }

    /// Start a write: wait for other writers, and take up the latest commit.
    pub async fn begin(&self) -> Result<Writing<'_>, MnsError> {
        let local = self.write.lock().await;
        let write = self.store.begin().await.map_err(store_error)?;
        if let Some(stored) = write.stored().cloned() {
            self.adopt(stored).map_err(|e| MnsError::limitation(e.to_string()))?;
        }
        Ok(Writing {
            _local: local,
            store: write,
        })
    }

    /// The committed tree.
    pub fn tree(&self) -> Tree {
        self.current.borrow().clone()
    }

    /// Wait for the tree to change.
    pub fn subscribe(&self) -> watch::Receiver<Tree> {
        self.current.subscribe()
    }

    /// The other workers of this NF serving now.
    pub async fn other_workers(&self) -> anyhow::Result<i64> {
        self.worker.others().await
    }

    /// Change the tree: check, store, apply, notify.
    async fn commit(
        &self,
        writing: Writing<'_>,
        mut proposed: Tree,
        trigger: Option<Ldn>,
    ) -> Result<Vec<Change>, MnsError> {
        let current = self.tree();
        for (ldn, node) in proposed.walk() {
            let class = &ldn.last().expect("walked MOIs have an LDN").class;
            validate::check_class(class, &Value::Object(node.clone())).map_err(|e| {
                MnsError::validation(format!("{}: {e}", tree::dn(&ldn))).with_bad("badObjects", vec![tree::dn(&ldn)])
            })?;
        }
        self.nf.prepare(&mut proposed);
        self.nf.check(&current, &proposed)?;
        let changes = tree::diff(&current, &proposed);
        let mut outgoing = self.notifier.changes(&proposed, &current, &changes);
        outgoing.extend(trigger.and_then(|sub| self.notifier.trigger(&proposed, &sub)));
        self.store_commit(writing, &proposed, &outgoing).await?;
        self.nf.apply(&proposed);
        Ok(changes)
    }

    /// Store `proposed` with its notifications, and make it current.
    async fn store_commit(
        &self,
        writing: Writing<'_>,
        proposed: &Tree,
        outgoing: &[store::Outgoing],
    ) -> Result<(), MnsError> {
        let shared = self.store.is_shared();
        let version = writing
            .store
            .commit(&proposed.to_value(), if shared { outgoing } else { &[] })
            .await
            .map_err(store_error)?;
        *self.version.lock().expect("version lock") = version;
        self.current.send_replace(proposed.clone());
        self.notifier.reconcile(proposed);
        if shared {
            self.drain().await;
        } else {
            for o in outgoing {
                self.notifier.deliver(o.clone());
            }
        }
        Ok(())
    }

    /// Set attributes of a MOI from inside the NF, e.g. read-only values
    /// such as `managedNFProfile.nfInstanceID`, or state.
    pub async fn report(&self, ldn: &[Rdn], attributes: Map<String, Value>) -> Result<(), MnsError> {
        let writing = self.begin().await?;
        let mut proposed = self.tree();
        let mut node = proposed
            .get(ldn)
            .cloned()
            .ok_or_else(|| MnsError::not_found(tree::dn(ldn)))?;
        let attrs = node.entry("attributes").or_insert_with(|| json!({}));
        let mut changed = false;
        for (k, v) in attributes {
            if attrs.get(&k) != Some(&v) {
                attrs[&k] = v;
                changed = true;
            }
        }
        if !changed {
            return Ok(());
        }
        proposed.put(ldn, node).map_err(put_error)?;
        // The NF's own values pass the NF's own check.
        let current = self.tree();
        let changes = tree::diff(&current, &proposed);
        let outgoing = self.notifier.changes(&proposed, &current, &changes);
        self.store_commit(writing, &proposed, &outgoing).await
    }
}

fn store_error(e: anyhow::Error) -> MnsError {
    MnsError::limitation(format!("storing the managed objects failed: {e}"))
}

fn put_error(e: tree::PutError) -> MnsError {
    match e {
        tree::PutError::Root => MnsError::not_allowed("the NRM root is created by the producer"),
        tree::PutError::NoParent => MnsError::tree_mismatch("the parent of the managed object does not exist"),
        tree::PutError::IdMismatch => MnsError::validation("the id in the body differs from the one in the URI"),
    }
}

/// The routes of the provisioning MnS.
pub fn router(mns: Arc<Mns>) -> Router {
    Router::new()
        .route(BASE_PATH, get(read_root).post(create_root))
        .route(
            &format!("{BASE_PATH}/{{*ldn}}"),
            get(read).put(put).patch(patch).delete(delete).post(create),
        )
        .with_state(mns)
}

/// Serve the provisioning MnS until `shutdown`.
///
/// With `tls`, the VNF OAM certificate, over mutually authenticated TLS
/// (TS 28.532; TS 33.210): only clients whose certificates chain to its
/// trust anchors may manage the NF (ADR 0006 §7).
pub async fn serve<F>(
    listener: tokio::net::TcpListener,
    mns: Arc<Mns>,
    tls: Option<corus_sbi::tls::Tls>,
    shutdown: F,
) -> std::io::Result<()>
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    corus_sbi::server::serve_with(listener, router(mns), tls, shutdown).await
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ReadQuery {
    scope: Option<String>,
    scope_type: Option<String>,
    scope_level: Option<u32>,
    attributes: Option<String>,
    fields: Option<String>,
    filter: Option<String>,
}

fn parse_read(q: &ReadQuery) -> Result<(Scope, Option<Vec<String>>), MnsError> {
    if q.filter.is_some() || q.fields.is_some() {
        let mut bad = Vec::new();
        if q.filter.is_some() {
            bad.push("filter".to_string());
        }
        if q.fields.is_some() {
            bad.push("fields".to_string());
        }
        return Err(MnsError::limitation("filter and fields are not supported")
            .with_reason("QUERY_PARAMS_TOO_COMPLEX")
            .with_bad("badQueryParams", bad));
    }
    let bad_scope = || {
        MnsError::validation("invalid scope")
            .with_reason("QUERY_PARAM_VALUES_INVALID")
            .with_bad("badQueryParams", vec!["scope".into()])
    };
    let scope = match &q.scope {
        Some(json) => {
            let s: Value = serde_json::from_str(json).map_err(|_| bad_scope())?;
            Scope::parse(
                s.get("scopeType").and_then(Value::as_str),
                s.get("scopeLevel").and_then(Value::as_u64).map(|l| l as u32),
            )
            .map_err(|_| bad_scope())?
        }
        None => Scope::parse(q.scope_type.as_deref(), q.scope_level).map_err(|_| bad_scope())?,
    };
    let attributes = q
        .attributes
        .as_ref()
        .map(|a| a.split(',').filter(|s| !s.is_empty()).map(str::to_string).collect());
    Ok((scope, attributes))
}

fn json_response(status: StatusCode, body: Value) -> Response {
    (status, [(header::CONTENT_TYPE, "application/json")], body.to_string()).into_response()
}

fn parse_path(raw: &str) -> Result<Ldn, MnsError> {
    tree::parse_ldn(raw).map_err(MnsError::validation)
}

async fn read_root(State(mns): State<Arc<Mns>>, Query(q): Query<ReadQuery>) -> Result<Response, MnsError> {
    let (scope, attributes) = parse_read(&q)?;
    // "Attempts to read the NRM root only shall return 204 No Content".
    let tree = mns.tree();
    let root = tree.get(&[]).expect("the NRM root exists");
    match tree::select(root, scope, attributes.as_deref()) {
        Some(v @ Value::Object(_)) if v.as_object().is_some_and(|m| m.keys().any(|k| tree::is_child_class(k))) => {
            Ok(json_response(StatusCode::OK, tree::to_schema(&v)))
        }
        _ => Ok(StatusCode::NO_CONTENT.into_response()),
    }
}

async fn read(
    State(mns): State<Arc<Mns>>,
    Path(raw): Path<String>,
    Query(q): Query<ReadQuery>,
) -> Result<Response, MnsError> {
    let ldn = parse_path(&raw)?;
    let (scope, attributes) = parse_read(&q)?;
    let tree = mns.tree();
    let node = tree.get(&ldn).ok_or_else(|| MnsError::not_found(tree::dn(&ldn)))?;
    match tree::select(node, scope, attributes.as_deref()) {
        Some(v) => Ok(json_response(StatusCode::OK, tree::to_schema(&v))),
        None if attributes.is_some() => Err(MnsError::not_found("no managed object has the attributes")),
        None => Ok(StatusCode::NO_CONTENT.into_response()),
    }
}

fn body_json(body: &Bytes) -> Result<Value, MnsError> {
    serde_json::from_slice(body).map_err(|e| MnsError::validation(format!("the body is not JSON: {e}")))
}

/// The subscription (`NtfSubscriptionControl`) that a written
/// `triggerHeartbeatNtf` fires for: the written MOI or its nearest
/// ancestor of that class. (The trigger sits on a `HeartbeatControl`
/// inside the subscription, or in the subscription written whole.)
fn triggered_subscription(ldn: &Ldn, triggered: bool) -> Option<Ldn> {
    if !triggered {
        return None;
    }
    let at = ldn.iter().rposition(|r| r.class == "NtfSubscriptionControl")?;
    Some(ldn[..=at].to_vec())
}

/// createMOI or modifyMOIAttributes by PUT (TS 28.532 §12.1.1.1.2).
async fn put(State(mns): State<Arc<Mns>>, Path(raw): Path<String>, body: Bytes) -> Result<Response, MnsError> {
    let ldn = parse_path(&raw)?;
    let mut node = tree::normalize(&body_json(&body)?).map_err(MnsError::validation)?;
    let triggered = ntf::take_trigger(&mut node);
    let writing = mns.begin().await?;
    let mut proposed = mns.tree();
    let created = proposed.put(&ldn, node).map_err(put_error)?;
    let trigger = triggered_subscription(&ldn, triggered);
    mns.commit(writing, proposed, trigger).await?;
    let body = tree::to_schema(&Value::Object(mns.tree().get(&ldn).cloned().unwrap_or_default()));
    tracing::info!(dn = %tree::dn(&ldn), created, "managed object written");
    Ok(json_response(
        if created { StatusCode::CREATED } else { StatusCode::OK },
        body,
    ))
}

/// createMOI by POST: the producer names the new MOI (TS 32.158 §5.1.1).
async fn create(State(mns): State<Arc<Mns>>, Path(raw): Path<String>, body: Bytes) -> Result<Response, MnsError> {
    let parent = parse_path(&raw)?;
    create_under(mns, parent, body).await
}

async fn create_root(State(mns): State<Arc<Mns>>, body: Bytes) -> Result<Response, MnsError> {
    create_under(mns, Vec::new(), body).await
}

async fn create_under(mns: Arc<Mns>, parent: Ldn, body: Bytes) -> Result<Response, MnsError> {
    let value = body_json(&body)?;
    let class = value
        .get("objectClass")
        .and_then(Value::as_str)
        .ok_or_else(|| MnsError::validation("POST needs the objectClass of the new managed object"))?
        .to_string();
    let mut node = tree::normalize(&value).map_err(MnsError::validation)?;
    node.remove("id");
    let triggered = ntf::take_trigger(&mut node);
    let writing = mns.begin().await?;
    let mut proposed = mns.tree();
    let id = {
        let mut next = mns.next_id.lock().expect("id lock");
        loop {
            let id = next.to_string();
            *next += 1;
            let mut candidate = parent.clone();
            candidate.push(Rdn {
                class: class.clone(),
                id: id.clone(),
            });
            if proposed.get(&candidate).is_none() {
                break id;
            }
        }
    };
    let mut ldn = parent;
    ldn.push(Rdn { class, id });
    proposed.put(&ldn, node).map_err(put_error)?;
    let trigger = triggered_subscription(&ldn, triggered);
    mns.commit(writing, proposed, trigger).await?;
    let body = tree::to_schema(&Value::Object(mns.tree().get(&ldn).cloned().unwrap_or_default()));
    tracing::info!(dn = %tree::dn(&ldn), "managed object created");
    Ok((
        StatusCode::CREATED,
        [
            (header::CONTENT_TYPE, "application/json".to_string()),
            (header::LOCATION, format!("{BASE_PATH}/{}", tree::uri_ldn(&ldn))),
        ],
        body.to_string(),
    )
        .into_response())
}

/// modifyMOIAttributes by PATCH on one MOI (TS 32.158 §6.3).
async fn patch(
    State(mns): State<Arc<Mns>>,
    Path(raw): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, MnsError> {
    let ldn = parse_path(&raw)?;
    let media = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.split(';').next().unwrap_or_default().trim().to_string())
        .unwrap_or_default();
    let patch = body_json(&body)?;
    let writing = mns.begin().await?;
    let mut proposed = mns.tree();
    let current = proposed
        .get(&ldn)
        .cloned()
        .ok_or_else(|| MnsError::not_found(tree::dn(&ldn)))?;
    let mut doc = tree::to_schema(&Value::Object(current));
    match media.as_str() {
        MERGE_PATCH => json_patch::merge(&mut doc, &patch),
        JSON_PATCH => {
            let ops: json_patch::Patch =
                serde_json::from_value(patch).map_err(|e| MnsError::validation(format!("not a JSON Patch: {e}")))?;
            json_patch::patch(&mut doc, &ops).map_err(|e| MnsError::validation(e.to_string()))?;
        }
        other => {
            return Err(MnsError::unsupported_media(format!(
                "{other:?} is not supported: use {MERGE_PATCH} or {JSON_PATCH}"
            )));
        }
    }
    let mut node = tree::normalize(&doc).map_err(MnsError::validation)?;
    let triggered = ntf::take_trigger(&mut node);
    proposed.put(&ldn, node).map_err(put_error)?;
    let trigger = triggered_subscription(&ldn, triggered);
    mns.commit(writing, proposed, trigger).await?;
    tracing::info!(dn = %tree::dn(&ldn), "managed object modified");
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// deleteMOI (TS 28.532 §12.1.1.1.5).
async fn delete(State(mns): State<Arc<Mns>>, Path(raw): Path<String>) -> Result<Response, MnsError> {
    let ldn = parse_path(&raw)?;
    let writing = mns.begin().await?;
    let mut proposed = mns.tree();
    proposed
        .delete(&ldn)
        .ok_or_else(|| MnsError::not_found(tree::dn(&ldn)))?;
    mns.commit(writing, proposed, None).await?;
    tracing::info!(dn = %tree::dn(&ldn), "managed object deleted");
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// For tests and the test EM: the request bodies an EM would send.
pub mod moi {
    use serde_json::{Value, json};

    /// A MOI with `attributes` and name-contained MOIs.
    pub fn new(id: &str, attributes: Value) -> Value {
        json!({ "id": id, "attributes": attributes })
    }
}

/// Group a tree's MOIs of `class` by their LDN, for NFs reading their
/// configuration.
pub fn find<'a>(tree: &'a Tree, class: &str) -> Vec<(Ldn, &'a Map<String, Value>)> {
    tree.walk()
        .into_iter()
        .filter(|(ldn, _)| ldn.last().is_some_and(|r| r.class == class))
        .collect()
}

/// The attributes of a MOI.
pub fn attributes(node: &Map<String, Value>) -> &Map<String, Value> {
    static EMPTY: std::sync::OnceLock<Map<String, Value>> = std::sync::OnceLock::new();
    node.get("attributes")
        .and_then(Value::as_object)
        .unwrap_or_else(|| EMPTY.get_or_init(Map::new))
}

/// The children of `node` of `class`.
pub fn children<'a>(node: &'a Map<String, Value>, class: &str) -> Vec<&'a Map<String, Value>> {
    node.get(class)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_object)
        .collect()
}
