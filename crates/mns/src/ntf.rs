//! Notifications (TS 28.532 §11.1.1, §12.1.1.2) and heartbeats (TS 28.537
//! §4; TS 28.532 §11.6). Subscriptions are managed objects
//! (`NtfSubscriptionControl`, TS 28.623), so they come from the tree: a
//! consumer subscribes by creating one, with an optional `HeartbeatControl`
//! inside it.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Map, Value, json};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;

use crate::store::Outgoing;
use crate::tree::{Change, Ldn, Scope, Tree, dn, is_child_class, uri_ldn};

/// One subscription, as read from an `NtfSubscriptionControl`.
#[derive(Debug, Clone, PartialEq)]
struct Subscription {
    /// Its DN, sent as `subscriptionId`.
    id: String,
    /// The MOI that contains it: the base of its scope.
    base: Ldn,
    recipient: String,
    /// Empty: every type.
    types: Vec<String>,
    scope: Scope,
    /// Seconds; 0 or absent: no heartbeats.
    heartbeat: u64,
}

fn subscriptions(tree: &Tree) -> Vec<Subscription> {
    tree.walk()
        .into_iter()
        .filter(|(ldn, _)| ldn.last().is_some_and(|r| r.class == "NtfSubscriptionControl"))
        .filter_map(|(ldn, node)| {
            let attrs = node.get("attributes")?;
            let recipient = attrs.get("notificationRecipientAddress")?.as_str()?.to_string();
            let types = attrs
                .get("notificationTypes")
                .and_then(Value::as_array)
                .map(|t| t.iter().filter_map(Value::as_str).map(str::to_string).collect())
                .unwrap_or_default();
            let scope = attrs
                .get("scope")
                .and_then(|s| {
                    Scope::parse(
                        s.get("scopeType").and_then(Value::as_str),
                        s.get("scopeLevel").and_then(Value::as_u64).map(|l| l as u32),
                    )
                    .ok()
                })
                .unwrap_or(Scope::BaseAll);
            let heartbeat = node
                .get("HeartbeatControl")
                .and_then(Value::as_array)
                .and_then(|h| h.first())
                .and_then(|h| h["attributes"]["heartbeatNtfPeriod"].as_u64())
                .unwrap_or(0);
            Some(Subscription {
                id: dn(&ldn),
                base: ldn[..ldn.len() - 1].to_vec(),
                recipient,
                types,
                scope,
                heartbeat,
            })
        })
        .collect()
}

/// Sends notifications, in order per subscription, and heartbeats.
#[derive(Debug, Clone)]
pub struct Notifier {
    inner: Arc<Inner>,
}

#[derive(Debug)]
struct Inner {
    /// The producer's `{MnSRoot}/ProvMnS/{MnSVersion}`, for `href`.
    base_uri: String,
    client: reqwest::Client,
    next_id: AtomicU64,
    /// Per subscription: its queue and next sequence number, which starts
    /// at zero "when the producer is started/restarted" (TS 28.532 §11.0.2).
    queues: Mutex<HashMap<String, (mpsc::UnboundedSender<Value>, u64)>>,
    heartbeats: Mutex<HashMap<String, (u64, JoinHandle<()>)>>,
    /// Whether this worker sends: the notifier of the NF's workers
    /// ([`crate::store::Worker::notifier`]). Heartbeats are skipped while
    /// it is not.
    active: watch::Receiver<bool>,
}

impl Notifier {
    /// Notifications present `tls`, if given, to recipients that ask for
    /// a client certificate, and check "https" recipients against its
    /// trust anchors.
    pub fn new(base_uri: String, active: watch::Receiver<bool>, tls: Option<&corus_sbi::tls::Tls>) -> Self {
        Notifier {
            inner: Arc::new(Inner {
                base_uri,
                client: {
                    corus_sbi::tls::crypto_provider();
                    let builder = reqwest::Client::builder();
                    match tls {
                        Some(tls) => builder.tls_backend_preconfigured(tls.client_config_any_http()),
                        None => builder,
                    }
                    .build()
                    .expect("a notification client")
                },
                next_id: AtomicU64::new(1),
                queues: Mutex::default(),
                heartbeats: Mutex::default(),
                active,
            }),
        }
    }

    /// Whether this worker is the one that sends.
    pub fn is_active(&self) -> bool {
        *self.inner.active.borrow()
    }

    fn header(&self, ty: &str, ldn: &[crate::tree::Rdn], sub: &Subscription) -> Map<String, Value> {
        let system = ldn.first().map(|r| dn(std::slice::from_ref(r))).unwrap_or_default();
        let mut h = Map::new();
        h.insert(
            "href".into(),
            json!(format!("{}/{}", self.inner.base_uri, uri_ldn(ldn))),
        );
        h.insert("notificationType".into(), json!(ty));
        h.insert("eventTime".into(), json!(chrono::Utc::now().to_rfc3339()));
        h.insert("systemDN".into(), json!(system));
        h.insert("subscriptionId".into(), json!(sub.id));
        h
    }

    fn outgoing(sub: &Subscription, body: Map<String, Value>) -> Outgoing {
        Outgoing {
            subscription: sub.id.clone(),
            recipient: sub.recipient.clone(),
            body: Value::Object(body),
        }
    }

    /// Deliver a notification: it gets its `notificationId` and its
    /// subscription's next `sequenceNo` here, so they follow the order of
    /// delivery.
    pub fn deliver(&self, o: Outgoing) {
        let Value::Object(mut body) = o.body else { return };
        body.insert(
            "notificationId".into(),
            json!(self.inner.next_id.fetch_add(1, Ordering::Relaxed)),
        );
        let mut queues = self.inner.queues.lock().expect("ntf lock");
        let (queue, seq) = queues.entry(o.subscription.clone()).or_insert_with(|| {
            let (tx, mut rx) = mpsc::unbounded_channel::<Value>();
            let client = self.inner.client.clone();
            let recipient = o.recipient.clone();
            tokio::spawn(async move {
                while let Some(body) = rx.recv().await {
                    deliver(&client, &recipient, &body).await;
                }
            });
            (tx, 0)
        });
        body.insert("sequenceNo".into(), json!(*seq));
        *seq += 1;
        let _ = queue.send(Value::Object(body));
    }

    /// The notifications for every subscription whose scope and types
    /// cover `changes`.
    pub fn changes(&self, tree: &Tree, before: &Tree, changes: &[Change]) -> Vec<Outgoing> {
        let mut out = Vec::new();
        // A deleted subscription still hears about its own deletion.
        let mut subs = subscriptions(tree);
        for s in subscriptions(before) {
            if !subs.iter().any(|t| t.id == s.id) {
                subs.push(s);
            }
        }
        for sub in &subs {
            for change in changes {
                let ldn = change.ldn();
                if !ldn.starts_with(&sub.base) {
                    continue;
                }
                let depth = (ldn.len() - sub.base.len()) as u32;
                if !sub.scope.selects(depth) {
                    continue;
                }
                let (ty, extra) = match change {
                    Change::Created { attributes, .. } => (
                        "notifyMOICreation",
                        json!({ "attributeList": attributes, "sourceIndicator": "RESOURCE_OPERATION" }),
                    ),
                    Change::Deleted { .. } => ("notifyMOIDeletion", json!({ "sourceIndicator": "RESOURCE_OPERATION" })),
                    Change::Attributes { new, old, .. } => (
                        "notifyMOIAttributeValueChanges",
                        json!({ "attributeListValueChanges": [new, old], "sourceIndicator": "RESOURCE_OPERATION" }),
                    ),
                };
                if !sub.types.is_empty() && !sub.types.iter().any(|t| t == ty) {
                    continue;
                }
                let mut body = self.header(ty, ldn, sub);
                body.insert("objectClass".into(), json!(ldn.last().map(|r| r.class.as_str())));
                body.insert("objectInstance".into(), json!(dn(ldn)));
                if let Value::Object(extra) = extra {
                    body.extend(extra);
                }
                out.push(Self::outgoing(sub, body));
            }
        }
        out
    }

    /// Start, change or stop heartbeats to match the tree, and drop the
    /// queues of subscriptions that are gone.
    pub fn reconcile(&self, tree: &Tree) {
        let subs = subscriptions(tree);
        self.inner
            .queues
            .lock()
            .expect("ntf lock")
            .retain(|id, _| subs.iter().any(|s| &s.id == id));
        let mut beats = self.inner.heartbeats.lock().expect("ntf lock");
        beats.retain(|id, (period, task)| {
            let keep = subs.iter().any(|s| &s.id == id && s.heartbeat == *period);
            if !keep {
                task.abort();
            }
            keep
        });
        let new: Vec<&Subscription> = subs
            .iter()
            .filter(|s| s.heartbeat > 0 && !beats.contains_key(&s.id))
            .collect();
        for sub in new {
            let me = self.clone();
            let s = sub.clone();
            let task = tokio::spawn(async move {
                let mut tick = tokio::time::interval(Duration::from_secs(s.heartbeat));
                loop {
                    tick.tick().await;
                    if me.is_active() {
                        me.deliver(me.heartbeat(&s));
                    }
                }
            });
            beats.insert(sub.id.clone(), (sub.heartbeat, task));
        }
    }

    fn heartbeat(&self, sub: &Subscription) -> Outgoing {
        let mut body = self.header("notifyHeartbeat", &sub.base, sub);
        body.insert("heartbeatNtfPeriod".into(), json!(sub.heartbeat));
        Self::outgoing(sub, body)
    }

    /// An immediate heartbeat, for `triggerHeartbeatNtf` (TS 28.537
    /// §4.2.1.2) on the subscription at `subscription`.
    pub fn trigger(&self, tree: &Tree, subscription: &Ldn) -> Option<Outgoing> {
        let id = dn(subscription);
        subscriptions(tree)
            .into_iter()
            .find(|s| s.id == id)
            .map(|sub| self.heartbeat(&sub))
    }
}

async fn deliver(client: &reqwest::Client, recipient: &str, body: &Value) {
    let mut wait = Duration::from_millis(200);
    for attempt in 0..5 {
        match client.post(recipient).json(body).send().await {
            Ok(r) if r.status().is_success() => return,
            Ok(r) => tracing::warn!(%recipient, status = %r.status(), attempt, "notification refused"),
            Err(e) => tracing::warn!(%recipient, error = %e, attempt, "notification not delivered"),
        }
        tokio::time::sleep(wait).await;
        wait *= 2;
    }
}

/// Remove write-only attributes before a MOI is stored, returning whether
/// `triggerHeartbeatNtf` was set (TS 28.623 `HeartbeatControl`).
pub fn take_trigger(node: &mut Map<String, Value>) -> bool {
    let mut fired = false;
    if let Some(attrs) = node.get_mut("attributes").and_then(Value::as_object_mut) {
        fired = attrs
            .remove("triggerHeartbeatNtf")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
    }
    for (_, children) in node.iter_mut().filter(|(k, _)| is_child_class(k)) {
        for child in children.as_array_mut().into_iter().flatten() {
            if let Some(child) = child.as_object_mut() {
                fired |= take_trigger(child);
            }
        }
    }
    fired
}
