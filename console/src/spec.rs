//! The TS 29.505 subscription data and TS 29.519 policy data models,
//! loaded at run time from the 3GPP OpenAPI files and turned into
//! self-contained JSON Schemas (draft 2020-12): one per resource, for the
//! GUI to build forms from and the console to validate writes with.
//!
//! A resource's model is what its GET returns in its spec. Policy data
//! resources are named `policy-` and their TS 29.519 name
//! (`policy-am-data`), apart from the subscription data of the same name. OpenAPI 3.0
//! schemas are not quite JSON Schema, so loading rewrites `$ref`s to
//! `$defs` and converts `nullable` and boolean `exclusiveMinimum` and
//! `exclusiveMaximum`.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;

use anyhow::{Context, anyhow, bail};
use serde_json::{Map, Value, json};

include!(concat!(env!("OUT_DIR"), "/specs.rs"));

/// The specs resources come from: (OpenAPI file, the path prefix of a UE's
/// resources, the prefix of their names).
const ROOTS: &[(&str, &str, &str)] = &[
    ("TS29505_Subscription_Data.yaml", "/subscription-data/{ueId}/", ""),
    ("TS29519_Policy_Data.yaml", "/policy-data/ues/{ueId}/", "policy-"),
];

/// Fields stored but never returned, by resource: the long-term keys.
pub const WRITE_ONLY: &[(&str, &[&str])] = &[(
    "authentication-subscription",
    &["encPermanentKey", "encOpcKey", "encTopcKey"],
)];

pub fn write_only(resource: &str) -> &'static [&'static str] {
    WRITE_ONLY
        .iter()
        .find(|(r, _)| *r == resource)
        .map_or(&[], |(_, fields)| fields)
}

/// Where the OpenAPI files come from.
#[derive(Debug, Clone)]
pub enum Source {
    /// The files this build was generated from.
    Embedded,
    /// A directory of OpenAPI files.
    Dir(PathBuf),
}

struct Loader {
    source: Source,
    docs: HashMap<String, Value>,
}

impl Loader {
    fn doc(&mut self, file: &str) -> anyhow::Result<&Value> {
        if !self.docs.contains_key(file) {
            if file.contains(['/', '\\']) || !file.ends_with(".yaml") {
                bail!("bad spec file name {file:?}");
            }
            let text: Cow<str> = match &self.source {
                Source::Embedded => EMBEDDED
                    .iter()
                    .find(|(name, _)| *name == file)
                    .map(|(_, text)| Cow::Borrowed(*text))
                    .ok_or_else(|| anyhow!("{file} is not embedded"))?,
                Source::Dir(dir) => {
                    Cow::Owned(std::fs::read_to_string(dir.join(file)).with_context(|| format!("reading {file}"))?)
                }
            };
            let doc: Value = serde_norway::from_str(&text).with_context(|| format!("parsing {file}"))?;
            self.docs.insert(file.to_string(), doc);
        }
        Ok(&self.docs[file])
    }
}

/// One provisionable resource.
#[derive(Debug)]
pub struct Resource {
    pub name: String,
    /// Where its model is defined, such as
    /// `TS29505_Subscription_Data.yaml#/components/schemas/AuthenticationSubscription`.
    pub model: String,
    /// The self-contained JSON Schema.
    pub schema: Value,
    validator: jsonschema::Validator,
}

impl Resource {
    /// Schema violations of `doc`: (JSON pointer, reason), at most `max`.
    ///
    /// A document that matches none of a schema's alternatives (`anyOf`,
    /// `oneOf`, which 3GPP uses for nullable and extensible types) is
    /// reported through the alternative that got deepest into it, so the
    /// reason names the field at fault rather than its parent.
    pub fn violations(&self, doc: &Value, max: usize) -> Vec<(String, String)> {
        let mut out = Vec::new();
        for e in self.validator.iter_errors(doc) {
            explain(&e, &mut out);
            if out.len() >= max {
                break;
            }
        }
        out.truncate(max);
        out
    }
}

fn explain(e: &jsonschema::ValidationError, out: &mut Vec<(String, String)>) {
    use jsonschema::error::ValidationErrorKind as K;
    let deepest = |errors: &[jsonschema::ValidationError]| {
        errors
            .iter()
            .map(|e| e.instance_path().as_str().len())
            .max()
            .unwrap_or(0)
    };
    if let K::AnyOf { context } | K::OneOfNotValid { context } = e.kind() {
        let here = e.instance_path().as_str().len();
        let best = context.iter().max_by_key(|branch| deepest(branch));
        if let Some(branch) = best.filter(|b| deepest(b) > here) {
            for inner in branch {
                explain(inner, out);
            }
            return;
        }
    }
    out.push((e.instance_path().to_string(), e.to_string()));
}

/// The provisionable resources.
#[derive(Debug)]
pub struct Catalogue {
    /// The specification the models come from, such as
    /// `3GPP TS 29.505 V19.5.0` (from the file's `externalDocs`; its
    /// `info.version` is `-`).
    pub spec: String,
    pub resources: BTreeMap<String, Resource>,
}

impl Catalogue {
    pub fn load(source: Source, names: &[String]) -> anyhow::Result<Self> {
        let mut loader = Loader {
            source,
            docs: HashMap::new(),
        };
        let mut specs = Vec::new();
        let mut available = BTreeMap::new();
        for (file, ue_prefix, name_prefix) in ROOTS {
            let root = loader.doc(file)?.clone();
            specs.push(
                root["externalDocs"]["description"]
                    .as_str()
                    .and_then(|d| d.split(';').next())
                    .unwrap_or(file)
                    .trim()
                    .to_string(),
            );
            for (name, schema) in models(&root, ue_prefix) {
                available.insert(format!("{name_prefix}{name}"), (*file, schema));
            }
        }
        let spec = specs.join(", ");
        let mut resources = BTreeMap::new();
        for name in names {
            let (file, schema) = available
                .get(name.as_str())
                .ok_or_else(|| anyhow!("TS 29.505 and TS 29.519 have no UE resource {name:?} with a JSON model"))?;
            let model = match schema["$ref"].as_str() {
                Some(r) if r.starts_with('#') => format!("{file}{r}"),
                Some(r) => r.to_string(),
                None => format!("{file} (inline)"),
            };
            let mut schema = bundle(&mut loader, file, schema).with_context(|| format!("resource {name}"))?;
            mark_write_only(&mut schema, write_only(name));
            let validator = jsonschema::draft202012::new(&schema)
                .map_err(|e| anyhow!("resource {name}: compiling its schema: {e}"))?;
            resources.insert(
                name.clone(),
                Resource {
                    name: name.clone(),
                    model,
                    schema,
                    validator,
                },
            );
        }
        Ok(Catalogue { spec, resources })
    }

    pub fn get(&self, name: &str) -> Option<&Resource> {
        self.resources.get(name)
    }
}

/// Per-UE resources of a spec that have a JSON model on GET, by name: the
/// last segment of the path (`am-data`, `authentication-subscription`,
/// `operator-specific-data`), for paths with no parameter but the UE and
/// (in TS 29.505) the serving PLMN.
fn models(root: &Value, ue_prefix: &str) -> BTreeMap<String, Value> {
    let mut out = BTreeMap::new();
    let Some(paths) = root["paths"].as_object() else {
        return out;
    };
    for (path, item) in paths {
        let Some(rest) = path.strip_prefix(ue_prefix) else {
            continue;
        };
        let rest = rest
            .strip_prefix("{servingPlmnId}/provisioned-data/")
            .or_else(|| rest.strip_prefix("authentication-data/"))
            .unwrap_or(rest);
        if rest.contains(['{', '/']) || rest.is_empty() {
            continue;
        }
        let schema = &item["get"]["responses"]["200"]["content"]["application/json"]["schema"];
        if !schema.is_null() {
            out.insert(rest.to_string(), schema.clone());
        }
    }
    out
}

/// `schema` (found in `file`) with every schema it references, as one
/// JSON Schema document.
fn bundle(loader: &mut Loader, file: &str, schema: &Value) -> anyhow::Result<Value> {
    let mut todo = Vec::new();
    let root = convert(file, schema, &mut todo);
    let mut defs = Map::new();
    while let Some((file, name)) = todo.pop() {
        let id = def_id(&file, &name);
        if defs.contains_key(&id) {
            continue;
        }
        let node = loader.doc(&file)?["components"]["schemas"][&name].clone();
        if node.is_null() {
            bail!("{file} has no schema {name}");
        }
        defs.insert(id, convert(&file, &node, &mut todo));
    }
    let mut out = json!({ "$schema": "https://json-schema.org/draft/2020-12/schema" });
    match root {
        Value::Object(m) => out.as_object_mut().unwrap().extend(m),
        other => bail!("schema is not an object: {other}"),
    }
    out["$defs"] = Value::Object(defs);
    Ok(out)
}

fn def_id(file: &str, name: &str) -> String {
    format!("{}.{name}", file.trim_end_matches(".yaml"))
}

/// Keywords OpenAPI adds that are not validation.
const DROPPED: &[&str] = &["example", "examples", "discriminator", "externalDocs", "xml", "x-"];

/// Convert an OpenAPI 3.0 schema found in `file` to JSON Schema, queueing
/// the component schemas it references.
fn convert(file: &str, node: &Value, todo: &mut Vec<(String, String)>) -> Value {
    let Value::Object(obj) = node else {
        return node.clone();
    };
    let nullable = obj.get("nullable") == Some(&Value::Bool(true));
    if let Some(Value::String(r)) = obj.get("$ref") {
        let (target, pointer) = r.split_once('#').unwrap_or((r, ""));
        let target = if target.is_empty() { file } else { target };
        let reference = match pointer.strip_prefix("/components/schemas/") {
            Some(name) => {
                todo.push((target.to_string(), name.to_string()));
                json!({ "$ref": format!("#/$defs/{}", def_id(target, name)) })
            }
            // Not a schema reference; accept anything rather than guess.
            None => json!({}),
        };
        return if nullable {
            json!({ "anyOf": [reference, { "type": "null" }] })
        } else {
            reference
        };
    }
    let mut out = Map::new();
    for (key, value) in obj {
        if key == "nullable"
            || DROPPED
                .iter()
                .any(|d| key == d || (d.ends_with('-') && key.starts_with(d)))
        {
            continue;
        }
        let converted = match key.as_str() {
            // Maps of names to schemas: the names are not keywords.
            "properties" | "patternProperties" => Value::Object(
                value
                    .as_object()
                    .into_iter()
                    .flatten()
                    .map(|(name, s)| (name.clone(), convert(file, s, todo)))
                    .collect(),
            ),
            "allOf" | "anyOf" | "oneOf" => Value::Array(
                value
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|s| convert(file, s, todo))
                    .collect(),
            ),
            "items" | "additionalProperties" | "not" => convert(file, value, todo),
            // Values, not schemas.
            _ => value.clone(),
        };
        out.insert(key.clone(), converted);
    }
    for (bound, exclusive) in [("minimum", "exclusiveMinimum"), ("maximum", "exclusiveMaximum")] {
        match out.get(exclusive) {
            Some(Value::Bool(true)) => {
                if let Some(b) = out.remove(bound) {
                    out.insert(exclusive.to_string(), b);
                } else {
                    out.remove(exclusive);
                }
            }
            Some(Value::Bool(false)) => {
                out.remove(exclusive);
            }
            _ => {}
        }
    }
    if nullable {
        match out.get_mut("type") {
            Some(Value::String(t)) => {
                let t = t.clone();
                out.insert("type".into(), json!([t, "null"]));
                if let Some(Value::Array(values)) = out.get_mut("enum") {
                    values.push(Value::Null);
                }
            }
            _ => return json!({ "anyOf": [Value::Object(out), { "type": "null" }] }),
        }
    }
    Value::Object(out)
}

/// Mark `fields` of the resource's top-level model `writeOnly`, following
/// `$ref`s from the root to the model that defines them.
fn mark_write_only(schema: &mut Value, fields: &[&str]) {
    if fields.is_empty() {
        return;
    }
    let mut target = schema.get("$ref").and_then(Value::as_str).map(str::to_string);
    for _ in 0..8 {
        let Some(id) = target
            .as_deref()
            .and_then(|r| r.strip_prefix("#/$defs/"))
            .map(str::to_string)
        else {
            return;
        };
        let Some(def) = schema.get_mut("$defs").and_then(|d| d.get_mut(&id)) else {
            return;
        };
        if let Some(props) = def.get_mut("properties").and_then(Value::as_object_mut) {
            for field in fields {
                if let Some(Value::Object(p)) = props.get_mut(*field) {
                    p.insert("writeOnly".into(), Value::Bool(true));
                }
            }
            return;
        }
        target = def.get("$ref").and_then(Value::as_str).map(str::to_string);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn served() -> Vec<String> {
        corus_subscriber_store::resource::SERVED
            .iter()
            .map(|s| s.to_string())
            .collect()
    }

    #[test]
    fn loads_the_served_resources() {
        let c = Catalogue::load(Source::Embedded, &served()).unwrap();
        assert!(c.spec.starts_with("3GPP TS 29.505 V19."), "{}", c.spec);
        let auth = c.get("authentication-subscription").unwrap();
        assert!(auth.model.ends_with("#/components/schemas/AuthenticationSubscription"));
        let def = &auth.schema["$defs"]["TS29505_Subscription_Data.AuthenticationSubscription"];
        assert_eq!(def["properties"]["encPermanentKey"]["writeOnly"], true);
        let valid = json!({
            "authenticationMethod": "5G_AKA",
            "encPermanentKey": "465b5ce8b199b49faa5f0a2ee238a6bc",
            "sequenceNumber": { "sqnScheme": "NON_TIME_BASED", "sqn": "000000000020" },
        });
        assert_eq!(auth.violations(&valid, 5), vec![]);
        assert!(!auth.violations(&json!({ "encPermanentKey": 5 }), 5).is_empty());
        let am = c.get("am-data").unwrap();
        assert!(
            am.violations(
                &json!({ "subscribedUeAmbr": { "uplink": "1 Gbps", "downlink": "1 Gbps" } }),
                5
            )
            .is_empty()
        );
        let bad = am.violations(
            &json!({ "subscribedUeAmbr": { "uplink": "fast", "downlink": "1 Gbps" } }),
            5,
        );
        assert_eq!(bad.len(), 1, "{bad:?}");
        assert_eq!(bad[0].0, "/subscribedUeAmbr/uplink", "{bad:?}");
        assert!(bad[0].1.contains("does not match"), "{bad:?}");
        let sm = c.get("sm-data").unwrap();
        assert!(sm.violations(&json!([{ "singleNssai": { "sst": 1 } }]), 5).is_empty());
        assert!(!sm.violations(&json!([{ "singleNssai": { "sst": 300 } }]), 5).is_empty());
    }

    #[test]
    fn loads_policy_data() {
        let c = Catalogue::load(Source::Embedded, &served()).unwrap();
        assert!(c.spec.contains(", 3GPP TS 29.519 V19."), "{}", c.spec);
        let am = c.get("policy-am-data").unwrap();
        assert!(
            am.model
                .ends_with("TS29519_Policy_Data.yaml#/components/schemas/AmPolicyData")
        );
        assert!(am.violations(&json!({ "subscCats": ["gold"] }), 5).is_empty());
        assert!(!am.violations(&json!({ "subscCats": "gold" }), 5).is_empty());
        let sm = c.get("policy-sm-data").unwrap();
        let doc = json!({ "smPolicySnssaiData": { "01": {
            "snssai": { "sst": 1 },
            "smPolicyDnnData": { "internet": { "dnn": "internet", "subscCats": ["gold"] } },
        } } });
        assert!(sm.violations(&doc, 5).is_empty(), "{:?}", sm.violations(&doc, 5));
        assert!(
            !sm.violations(&json!({}), 5).is_empty(),
            "smPolicySnssaiData is mandatory"
        );
        let more = Catalogue::load(Source::Embedded, &["policy-ue-policy-set".into()]).unwrap();
        assert_eq!(more.resources.len(), 1);
    }

    #[test]
    fn unknown_resources_are_refused() {
        assert!(Catalogue::load(Source::Embedded, &["no-such-data".into()]).is_err());
    }

    #[test]
    fn other_resources_load_too() {
        let names = [
            "sms-data",
            "operator-determined-barring-data",
            "operator-specific-data",
            "trace-data",
        ];
        let c = Catalogue::load(Source::Embedded, &names.map(String::from)).unwrap();
        assert_eq!(c.resources.len(), names.len());
    }

    #[test]
    fn nullable_and_exclusive_bounds() {
        let mut todo = Vec::new();
        let s = convert(
            "x.yaml",
            &json!({ "type": "integer", "minimum": 0, "exclusiveMinimum": true, "nullable": true }),
            &mut todo,
        );
        assert_eq!(s, json!({ "type": ["integer", "null"], "exclusiveMinimum": 0 }));
        let s = convert(
            "x.yaml",
            &json!({ "$ref": "y.yaml#/components/schemas/A", "nullable": true }),
            &mut todo,
        );
        assert_eq!(s, json!({ "anyOf": [{ "$ref": "#/$defs/y.A" }, { "type": "null" }] }));
        assert_eq!(todo, vec![("y.yaml".to_string(), "A".to_string())]);
    }
}
