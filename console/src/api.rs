//! The console's API, under `/api/v1`. It is corus's own management API
//! for operators and their GUI, not a 3GPP service: documents are the
//! TS 29.505 and TS 29.519 data models, checked against the loaded spec, against what
//! this build's UDR reads, and against each other.
//!
//! - `GET /api/v1/resources`: the provisionable resources.
//! - `GET /api/v1/resources/{resource}/schema`: a resource's JSON Schema.
//! - `GET /api/v1/subscribers?prefix=&after=&limit=`: subscribers whose
//!   SUPI starts with `prefix`, in order, a page at a time.
//! - `POST /api/v1/subscribers`: create a subscriber from credentials and a
//!   service profile.
//! - `GET`, `DELETE /api/v1/subscribers/{supi}`: all of a subscriber's
//!   documents; remove the subscriber.
//! - `GET`, `PUT`, `DELETE /api/v1/subscribers/{supi}/{resource}`: one
//!   document. A `PUT` may leave out write-only fields (the keys) to keep
//!   the stored ones. Keys are given in the clear, and stored protected
//!   if the console has a key for that (`[key-protection]`).

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Extension, Json, Router, middleware};
use corus_crypto::protection::ProtectionKey;
use corus_sbi::SbiError;
use corus_subscriber_store::protect::{KEYS, PARAMETER_ID, is_clear, protect};
use corus_subscriber_store::provision::{self, Credentials, OperatorCode, Profile};
use corus_subscriber_store::{Key, resource};
use http::{StatusCode, header};
use serde::Deserialize;
use serde_json::{Map, Value, json};

use crate::auth::{self, OperatorName};
use crate::spec::{Resource, write_only};
use crate::{Console, consistency};

pub fn router(console: Arc<Console>) -> Router {
    Router::new()
        .route("/api/v1/resources", get(resources))
        .route("/api/v1/resources/{resource}/schema", get(schema))
        .route("/api/v1/subscribers", get(list).post(create))
        .route("/api/v1/subscribers/{supi}", get(show).delete(remove))
        .route(
            "/api/v1/subscribers/{supi}/{resource}",
            get(get_document).put(put_document).delete(delete_document),
        )
        .route_layer(middleware::from_fn_with_state(console.clone(), auth::require))
        .with_state(console)
}

fn problem(status: StatusCode, detail: impl Into<String>) -> SbiError {
    SbiError::without_cause(status, detail)
}

fn check_supi(supi: &str) -> Result<(), SbiError> {
    if provision::is_supi(supi) {
        Ok(())
    } else {
        Err(problem(
            StatusCode::BAD_REQUEST,
            format!("{supi:?} is not a SUPI (imsi-… or nai-…)"),
        )
        .with_invalid_param("supi", "not a SUPI"))
    }
}

fn lookup<'a>(console: &'a Console, name: &str) -> Result<&'a Resource, SbiError> {
    console
        .catalogue
        .get(name)
        .ok_or_else(|| problem(StatusCode::NOT_FOUND, format!("{name} is not a provisionable resource")))
}

/// Without the write-only fields.
fn redact(name: &str, mut doc: Value) -> Value {
    if let Some(obj) = doc.as_object_mut() {
        for field in write_only(name) {
            obj.remove(*field);
        }
    }
    doc
}

/// The subscriber's provisionable documents, by resource.
async fn documents(console: &Console, supi: &str) -> Result<BTreeMap<String, Value>, SbiError> {
    Ok(console
        .store
        .all(supi)
        .await?
        .into_iter()
        .filter(|(k, _)| k.key.is_empty() && console.catalogue.get(&k.resource).is_some())
        .map(|(k, v)| (k.resource.into_owned(), v))
        .collect())
}

async fn resources(State(console): State<Arc<Console>>) -> Json<Value> {
    let list: Vec<Value> = console
        .catalogue
        .resources
        .values()
        .map(|r| {
            json!({
                "name": r.name,
                "model": r.model,
                "servedByUdr": resource::SERVED.contains(&r.name.as_str()),
                "writeOnly": write_only(&r.name),
            })
        })
        .collect();
    Json(json!({ "spec": console.catalogue.spec, "resources": list }))
}

async fn schema(State(console): State<Arc<Console>>, Path(name): Path<String>) -> Result<Json<Value>, SbiError> {
    Ok(Json(lookup(&console, &name)?.schema.clone()))
}

#[derive(Debug, Deserialize)]
struct ListQuery {
    #[serde(default)]
    prefix: String,
    after: Option<String>,
    limit: Option<usize>,
}

async fn list(State(console): State<Arc<Console>>, Query(q): Query<ListQuery>) -> Result<Json<Value>, SbiError> {
    let limit = q.limit.unwrap_or(100).clamp(1, 1000);
    let ids = console.store.ue_ids(&q.prefix, q.after.as_deref(), limit).await?;
    let next = (ids.len() == limit).then(|| ids.last().cloned()).flatten();
    Ok(Json(json!({ "subscribers": ids, "next": next })))
}

/// A new subscriber: 5G-AKA credentials and the services they get.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct NewSubscriber {
    supi: String,
    k: String,
    /// OPc, for MILENAGE; or else TOPc, for TUAK.
    opc: Option<String>,
    topc: Option<String>,
    /// The UDM's name for the parameters of the subscriber's TUAK, by
    /// default `tuak`.
    algorithm_id: Option<String>,
    #[serde(default = "default_amf")]
    amf: String,
    #[serde(default = "default_sqn")]
    sqn: String,
    /// Authenticate with EAP-AKA' rather than 5G-AKA.
    #[serde(default)]
    eap_aka_prime: bool,
    /// The subscriber may use AKMA (TS 33.535).
    #[serde(default)]
    akma: bool,
    #[serde(default)]
    slices: Vec<String>,
    #[serde(default)]
    dnns: Vec<String>,
    ue_ambr: Option<String>,
    session_ambr: Option<String>,
    five_qi: Option<u8>,
    arp_priority: Option<u8>,
    /// The subscriber's MSISDN; with one, SMS over NAS.
    msisdn: Option<String>,
    /// Subscriber categories for the PCF's rules; with any, the subscriber
    /// gets policy data (TS 29.519).
    #[serde(default)]
    subscriber_categories: Vec<String>,
    /// Mobility restrictions: TACs (4 or 6 hex digits) where the subscriber
    /// may use services (only those), may not, or may not go at all; RATs
    /// it may not use.
    #[serde(default)]
    allowed_tacs: Vec<String>,
    #[serde(default)]
    not_allowed_tacs: Vec<String>,
    #[serde(default)]
    forbidden_tacs: Vec<String>,
    #[serde(default)]
    restricted_rats: Vec<String>,
    /// Subscribed slices subject to network slice-specific authentication
    /// and authorization.
    #[serde(default)]
    nssaa_slices: Vec<String>,
}

fn default_amf() -> String {
    "8000".into()
}

fn default_sqn() -> String {
    "000000000000".into()
}

async fn create(
    State(console): State<Arc<Console>>,
    Extension(op): Extension<OperatorName>,
    Json(new): Json<NewSubscriber>,
) -> Result<Response, SbiError> {
    check_supi(&new.supi)?;
    if !console.store.all(&new.supi).await?.is_empty() {
        return Err(problem(StatusCode::CONFLICT, format!("{} exists", new.supi)));
    }
    let defaults = Profile::default();
    let profile = Profile {
        slices: if new.slices.is_empty() {
            defaults.slices.clone()
        } else {
            new.slices
        },
        dnns: if new.dnns.is_empty() {
            defaults.dnns.clone()
        } else {
            new.dnns
        },
        ue_ambr: new.ue_ambr.unwrap_or(defaults.ue_ambr.clone()),
        session_ambr: new.session_ambr.unwrap_or(defaults.session_ambr.clone()),
        five_qi: new.five_qi.unwrap_or(defaults.five_qi),
        arp_priority: new.arp_priority.unwrap_or(defaults.arp_priority),
        msisdn: new.msisdn.filter(|m| !m.is_empty()),
        allowed_tacs: new.allowed_tacs,
        not_allowed_tacs: new.not_allowed_tacs,
        forbidden_tacs: new.forbidden_tacs,
        restricted_rats: new.restricted_rats,
        nssaa_slices: new.nssaa_slices,
    };
    let credentials = Credentials {
        supi: new.supi.clone(),
        k: new.k,
        opc: OperatorCode::new(new.opc, new.topc, new.algorithm_id)
            .map_err(|e| problem(StatusCode::BAD_REQUEST, e.to_string()).with_invalid_param("opc", e.to_string()))?,
        amf: new.amf,
        sqn: new.sqn,
        eap_aka_prime: new.eap_aka_prime,
        akma: new.akma,
    };
    // Check everything before writing anything.
    let staging = corus_subscriber_store::SubscriberStore::memory();
    let bad = |e: anyhow::Error| problem(StatusCode::BAD_REQUEST, e.to_string());
    provision::add_with(&staging, &credentials, console.key_protection.as_ref())
        .await
        .map_err(bad)?;
    provision::set_profile(&staging, &new.supi, &profile)
        .await
        .map_err(bad)?;
    if !new.subscriber_categories.is_empty() {
        provision::set_policy(
            &staging,
            &new.supi,
            &profile.slices,
            &profile.dnns,
            &new.subscriber_categories,
        )
        .await
        .map_err(bad)?;
    }
    let staged = staging.all(&new.supi).await?;
    for (key, doc) in &staged {
        if let Some(r) = console.catalogue.get(&key.resource) {
            invalid(r, doc)?;
        }
    }
    for (key, doc) in staged {
        console.store.put(&key, doc).await?;
    }
    tracing::info!(operator = %op.0, supi = %new.supi, "subscriber created");
    let location = format!("/api/v1/subscribers/{}", new.supi);
    Ok((StatusCode::CREATED, [(header::LOCATION, location)]).into_response())
}

async fn show(State(console): State<Arc<Console>>, Path(supi): Path<String>) -> Result<Json<Value>, SbiError> {
    check_supi(&supi)?;
    let docs = documents(&console, &supi).await?;
    if docs.is_empty() {
        return Err(problem(StatusCode::NOT_FOUND, format!("no subscriber {supi}")));
    }
    let out: Map<String, Value> = docs
        .into_iter()
        .map(|(name, doc)| (name.clone(), redact(&name, doc)))
        .collect();
    Ok(Json(Value::Object(out)))
}

async fn remove(
    State(console): State<Arc<Console>>,
    Extension(op): Extension<OperatorName>,
    Path(supi): Path<String>,
) -> Result<StatusCode, SbiError> {
    check_supi(&supi)?;
    if console.store.delete_all(&supi).await? == 0 {
        return Err(problem(StatusCode::NOT_FOUND, format!("no subscriber {supi}")));
    }
    tracing::info!(operator = %op.0, %supi, "subscriber deleted");
    Ok(StatusCode::NO_CONTENT)
}

async fn get_document(
    State(console): State<Arc<Console>>,
    Path((supi, name)): Path<(String, String)>,
) -> Result<Json<Value>, SbiError> {
    check_supi(&supi)?;
    lookup(&console, &name)?;
    match console.store.get(&Key::new(&supi, name.clone())).await? {
        Some(doc) => Ok(Json(redact(&name, doc))),
        None => Err(problem(StatusCode::NOT_FOUND, format!("no {name} for {supi}"))),
    }
}

/// Put the stored keys that `doc` leaves out in it, and protect those in
/// the clear if the console has a key for that. All have to be protected
/// the same way, as `protectionParameterId` is for all of them.
fn keep_keys(doc: &mut Value, current: &Value, supi: &str, with: Option<&ProtectionKey>) -> Result<(), SbiError> {
    let refused = |param: &str, reason: &str| {
        problem(StatusCode::BAD_REQUEST, reason).with_invalid_param(format!("/{param}"), reason)
    };
    let given: Vec<&str> = KEYS.into_iter().filter(|k| !doc[k].is_null()).collect();
    let kept: Vec<&str> = KEYS
        .into_iter()
        .filter(|k| doc[k].is_null() && !current[k].is_null())
        .collect();
    // The console protects the keys it is given itself. Otherwise they can
    // be protected before.
    let given_as = match with {
        Some(_) => Value::Null,
        None => doc[PARAMETER_ID].clone(),
    };
    for name in &given {
        if with.is_some() && !is_clear(&doc[name]) {
            return Err(refused(name, "not a key of 128 or 256 bits in hex"));
        }
        if !given_as.is_null() && is_clear(&doc[name]) {
            return Err(refused(
                name,
                "in the clear, with a protectionParameterId; the console has no key to protect it with",
            ));
        }
    }
    let kept_as = &current[PARAMETER_ID];
    let mut protected_as = if kept.is_empty() {
        given_as.clone()
    } else {
        kept_as.clone()
    };
    if !given.is_empty() && !kept.is_empty() && *kept_as != given_as {
        // Those kept are protected with the console's key: so are these.
        match with {
            Some(key) if *kept_as == key.id() => {
                let mut new = json!({});
                for name in &given {
                    new[name] = doc[name].take();
                }
                protect(&mut new, supi, key).map_err(|e| problem(StatusCode::BAD_REQUEST, e.to_string()))?;
                for name in &given {
                    doc[name] = new[name].take();
                }
            }
            _ => {
                return Err(refused(
                    PARAMETER_ID,
                    "the stored keys that are left out are protected differently; give all of them",
                ));
            }
        }
    }
    for name in kept {
        doc[name] = current[name].clone();
    }
    if let Some(doc) = doc.as_object_mut() {
        doc.remove(PARAMETER_ID);
    }
    if let (Some(key), true) = (with, protected_as.is_null()) {
        return protect(doc, supi, key).map_err(|e| problem(StatusCode::BAD_REQUEST, e.to_string()));
    }
    if !protected_as.is_null() {
        doc[PARAMETER_ID] = protected_as.take();
    }
    Ok(())
}

/// 400 if `doc` does not fit the resource's model, in the loaded spec or
/// in this build.
fn invalid(r: &Resource, doc: &Value) -> Result<(), SbiError> {
    let violations = r.violations(doc, 20);
    if !violations.is_empty() {
        let mut e = problem(
            StatusCode::BAD_REQUEST,
            format!("the document does not match {}", r.model),
        );
        for (pointer, reason) in violations {
            e = e.with_invalid_param(pointer, reason);
        }
        return Err(e);
    }
    if let Some(Err(reason)) = resource::check(&r.name, doc) {
        return Err(problem(
            StatusCode::BAD_REQUEST,
            format!("the document matches the loaded spec, but this build of corus cannot read it: {reason}"),
        ));
    }
    Ok(())
}

async fn put_document(
    State(console): State<Arc<Console>>,
    Extension(op): Extension<OperatorName>,
    Path((supi, name)): Path<(String, String)>,
    Json(mut doc): Json<Value>,
) -> Result<Response, SbiError> {
    check_supi(&supi)?;
    let r = lookup(&console, &name)?;
    let key = Key::new(&supi, name.clone());
    // Write-only fields left out keep their stored values.
    let fields = write_only(&name);
    if !fields.is_empty() && doc.is_object() {
        let current = console.store.get(&key).await?.unwrap_or_default();
        // As given, before the keys are protected.
        invalid(r, &doc)?;
        keep_keys(&mut doc, &current, &supi, console.key_protection.as_ref())?;
    }
    invalid(r, &doc)?;
    let mut docs = documents(&console, &supi).await?;
    docs.insert(name.clone(), doc.clone());
    let problems = consistency::check(&docs);
    if !problems.is_empty() {
        let mut e = problem(
            StatusCode::CONFLICT,
            "the subscriber's documents would not agree with each other",
        );
        for (pointer, reason) in problems {
            e = e.with_invalid_param(pointer, reason);
        }
        return Err(e);
    }
    let created = console.store.put(&key, doc).await?;
    tracing::info!(operator = %op.0, %supi, resource = %name, created, "document written");
    Ok(if created {
        let location = format!("/api/v1/subscribers/{supi}/{name}");
        (StatusCode::CREATED, [(header::LOCATION, location)]).into_response()
    } else {
        StatusCode::NO_CONTENT.into_response()
    })
}

async fn delete_document(
    State(console): State<Arc<Console>>,
    Extension(op): Extension<OperatorName>,
    Path((supi, name)): Path<(String, String)>,
) -> Result<StatusCode, SbiError> {
    check_supi(&supi)?;
    lookup(&console, &name)?;
    if !console.store.delete(&Key::new(&supi, name.clone())).await? {
        return Err(problem(StatusCode::NOT_FOUND, format!("no {name} for {supi}")));
    }
    tracing::info!(operator = %op.0, %supi, resource = %name, "document deleted");
    Ok(StatusCode::NO_CONTENT)
}
