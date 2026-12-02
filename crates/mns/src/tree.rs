//! The managed-object tree in its TS 28.532 JSON representation: each
//! managed object instance (MOI) is an object with an `id`, its
//! `attributes`, and one array per class of name-contained MOIs
//! (`"AmfFunction": [ … ]`). The NRM root (TS 32.158 §4.4.4) is an object
//! with only such arrays.

use serde_json::{Map, Value};

/// One relative distinguished name: `Class=id`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rdn {
    pub class: String,
    pub id: String,
}

/// A local DN (TS 32.158 §4.2.3), from the NRM root down.
pub type Ldn = Vec<Rdn>;

/// Classes that the NRM name-contains as a single object, not an array.
/// The tree keeps every class as an array; [`to_schema`] turns these back.
const SINGLE_CLASSES: &[&str] = &["HeartbeatControl", "AlarmList", "MnsRegistry"];

/// A MOI representation as the NRM's JSON schema has it: single-valued
/// name-contained classes as objects (TS 28.623).
pub fn to_schema(node: &Value) -> Value {
    let Value::Object(map) = node else { return node.clone() };
    let mut out = Map::new();
    for (key, value) in map {
        if !is_child_class(key) {
            out.insert(key.clone(), value.clone());
            continue;
        }
        let items: Vec<Value> = value.as_array().into_iter().flatten().map(to_schema).collect();
        if SINGLE_CLASSES.contains(&key.as_str()) && items.len() == 1 {
            out.insert(key.clone(), items.into_iter().next().expect("one item"));
        } else {
            out.insert(key.clone(), Value::Array(items));
        }
    }
    Value::Object(out)
}

/// The keys of a MOI that are not name-contained MOIs.
const OWN_KEYS: &[&str] = &["id", "attributes", "objectClass", "objectInstance"];

pub fn is_child_class(key: &str) -> bool {
    !OWN_KEYS.contains(&key)
}

/// Parse a URI-LDN: `ManagedElement=a/AmfFunction=1` (TS 32.158 §4.2.3).
pub fn parse_ldn(path: &str) -> Result<Ldn, String> {
    path.split('/')
        .filter(|s| !s.is_empty())
        .map(|segment| {
            let (class, id) = segment
                .split_once('=')
                .ok_or_else(|| format!("{segment:?} is not Class=id"))?;
            if class.is_empty() || id.is_empty() || !class.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                return Err(format!("{segment:?} is not Class=id"));
            }
            Ok(Rdn {
                class: class.to_string(),
                id: id.to_string(),
            })
        })
        .collect()
}

/// The DN of a MOI: `ManagedElement=a,AmfFunction=1`.
pub fn dn(ldn: &[Rdn]) -> String {
    ldn.iter()
        .map(|r| format!("{}={}", r.class, r.id))
        .collect::<Vec<_>>()
        .join(",")
}

/// The URI-LDN of a MOI: `ManagedElement=a/AmfFunction=1`.
pub fn uri_ldn(ldn: &[Rdn]) -> String {
    ldn.iter()
        .map(|r| format!("{}={}", r.class, r.id))
        .collect::<Vec<_>>()
        .join("/")
}

/// Bring a MOI representation into the tree's form: no `objectClass` or
/// `objectInstance`, `attributes` an object, every child class an array
/// (a single name-contained MOI such as `HeartbeatControl` may be sent as
/// an object), recursively.
pub fn normalize(node: &Value) -> Result<Map<String, Value>, String> {
    let Value::Object(map) = node else {
        return Err("a managed object instance must be an object".into());
    };
    let mut out = Map::new();
    for (key, value) in map {
        match key.as_str() {
            "objectClass" | "objectInstance" => {}
            "id" => {
                let id = value.as_str().ok_or("id must be a string")?;
                out.insert(key.clone(), Value::String(id.to_string()));
            }
            "attributes" => {
                if !value.is_object() {
                    return Err("attributes must be an object".into());
                }
                out.insert(key.clone(), value.clone());
            }
            class => {
                let items: Vec<&Value> = match value {
                    Value::Array(items) => items.iter().collect(),
                    Value::Object(_) => vec![value],
                    _ => return Err(format!("{class} must be an array of managed object instances")),
                };
                let mut children = Vec::new();
                for item in items {
                    let child = normalize(item)?;
                    if !child.get("id").is_some_and(Value::is_string) {
                        return Err(format!("every {class} needs an id"));
                    }
                    if children.iter().any(|c: &Value| c["id"] == child["id"]) {
                        return Err(format!(
                            "{class}={} appears twice",
                            child["id"].as_str().unwrap_or_default()
                        ));
                    }
                    children.push(Value::Object(child));
                }
                out.insert(class.to_string(), Value::Array(children));
            }
        }
    }
    Ok(out)
}

/// The whole tree, from the NRM root.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Tree {
    root: Map<String, Value>,
}

impl Tree {
    pub fn from_value(value: Value) -> Result<Self, String> {
        Ok(Tree {
            root: normalize(&value)?,
        })
    }

    pub fn to_value(&self) -> Value {
        Value::Object(self.root.clone())
    }

    pub fn is_empty(&self) -> bool {
        self.root.values().all(|v| v.as_array().is_none_or(Vec::is_empty))
    }

    /// The MOI at `ldn`, or the NRM root for an empty LDN.
    pub fn get(&self, ldn: &[Rdn]) -> Option<&Map<String, Value>> {
        let mut node = &self.root;
        for rdn in ldn {
            node = node
                .get(&rdn.class)?
                .as_array()?
                .iter()
                .find(|c| c["id"] == rdn.id.as_str())?
                .as_object()?;
        }
        Some(node)
    }

    fn get_mut(&mut self, ldn: &[Rdn]) -> Option<&mut Map<String, Value>> {
        let mut node = &mut self.root;
        for rdn in ldn {
            node = node
                .get_mut(&rdn.class)?
                .as_array_mut()?
                .iter_mut()
                .find(|c| c["id"] == rdn.id.as_str())?
                .as_object_mut()?;
        }
        Some(node)
    }

    /// Create or replace the MOI at `ldn` with `node` (already
    /// normalized). Returns whether it was created. The parent must exist.
    pub fn put(&mut self, ldn: &[Rdn], mut node: Map<String, Value>) -> Result<bool, PutError> {
        let (last, parent) = ldn.split_last().ok_or(PutError::Root)?;
        match node.get("id").and_then(Value::as_str) {
            Some(id) if id != last.id => return Err(PutError::IdMismatch),
            Some(_) => {}
            None => {
                node.insert("id".into(), Value::String(last.id.clone()));
            }
        }
        let parent = self.get_mut(parent).ok_or(PutError::NoParent)?;
        let siblings = parent
            .entry(last.class.clone())
            .or_insert_with(|| Value::Array(Vec::new()))
            .as_array_mut()
            .expect("child classes are arrays");
        match siblings.iter_mut().find(|c| c["id"] == last.id.as_str()) {
            Some(existing) => {
                *existing = Value::Object(node);
                Ok(false)
            }
            None => {
                siblings.push(Value::Object(node));
                Ok(true)
            }
        }
    }

    /// Delete the MOI at `ldn` and everything it contains.
    pub fn delete(&mut self, ldn: &[Rdn]) -> Option<Value> {
        let (last, parent) = ldn.split_last()?;
        let parent = self.get_mut(parent)?;
        let siblings = parent.get_mut(&last.class)?.as_array_mut()?;
        let at = siblings.iter().position(|c| c["id"] == last.id.as_str())?;
        let removed = siblings.remove(at);
        if siblings.is_empty() {
            parent.remove(&last.class);
        }
        Some(removed)
    }

    /// Every MOI with its LDN, parents before children.
    pub fn walk(&self) -> Vec<(Ldn, &Map<String, Value>)> {
        let mut out = Vec::new();
        walk(&self.root, &mut Vec::new(), &mut out);
        out
    }
}

fn walk<'a>(node: &'a Map<String, Value>, at: &mut Ldn, out: &mut Vec<(Ldn, &'a Map<String, Value>)>) {
    for (class, children) in node.iter().filter(|(k, _)| is_child_class(k)) {
        for child in children.as_array().into_iter().flatten() {
            let Some(child) = child.as_object() else { continue };
            at.push(Rdn {
                class: class.clone(),
                id: child["id"].as_str().unwrap_or_default().to_string(),
            });
            out.push((at.clone(), child));
            walk(child, at, out);
            at.pop();
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PutError {
    /// The NRM root cannot be replaced.
    Root,
    /// The parent of the MOI does not exist.
    NoParent,
    /// The `id` in the body differs from the one in the URI.
    IdMismatch,
}

/// A change to one MOI between two versions of the tree.
#[derive(Debug, Clone, PartialEq)]
pub enum Change {
    Created {
        ldn: Ldn,
        attributes: Map<String, Value>,
    },
    Deleted {
        ldn: Ldn,
    },
    /// Attributes whose values changed: new values, old values.
    Attributes {
        ldn: Ldn,
        new: Map<String, Value>,
        old: Map<String, Value>,
    },
}

impl Change {
    pub fn ldn(&self) -> &Ldn {
        match self {
            Change::Created { ldn, .. } | Change::Deleted { ldn } | Change::Attributes { ldn, .. } => ldn,
        }
    }
}

/// The changes from `old` to `new`.
pub fn diff(old: &Tree, new: &Tree) -> Vec<Change> {
    let before: Vec<_> = old.walk();
    let after: Vec<_> = new.walk();
    let mut changes = Vec::new();
    for (ldn, node) in &after {
        let attributes = node
            .get("attributes")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        match before.iter().find(|(l, _)| l == ldn) {
            None => changes.push(Change::Created {
                ldn: ldn.clone(),
                attributes,
            }),
            Some((_, was)) => {
                let previous = was
                    .get("attributes")
                    .and_then(Value::as_object)
                    .cloned()
                    .unwrap_or_default();
                let mut new = Map::new();
                let mut old = Map::new();
                for (name, value) in &attributes {
                    if previous.get(name) != Some(value) {
                        new.insert(name.clone(), value.clone());
                        old.insert(name.clone(), previous.get(name).cloned().unwrap_or(Value::Null));
                    }
                }
                for (name, value) in &previous {
                    if !attributes.contains_key(name) {
                        new.insert(name.clone(), Value::Null);
                        old.insert(name.clone(), value.clone());
                    }
                }
                if !new.is_empty() {
                    changes.push(Change::Attributes {
                        ldn: ldn.clone(),
                        new,
                        old,
                    });
                }
            }
        }
    }
    for (ldn, _) in &before {
        if !after.iter().any(|(l, _)| l == ldn) {
            changes.push(Change::Deleted { ldn: ldn.clone() });
        }
    }
    changes
}

/// Which MOIs a read or a subscription covers (TS 32.158 §6.1.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Scope {
    #[default]
    BaseOnly,
    BaseAll,
    /// Only the MOIs `n` levels below the base.
    BaseNthLevel(u32),
    /// The base and the MOIs down to `n` levels below it.
    BaseSubtree(u32),
}

impl Scope {
    pub fn parse(kind: Option<&str>, level: Option<u32>) -> Result<Self, String> {
        Ok(match kind.unwrap_or("BASE_ONLY") {
            "BASE_ONLY" => Scope::BaseOnly,
            "BASE_ALL" => Scope::BaseAll,
            "BASE_NTH_LEVEL" => Scope::BaseNthLevel(level.ok_or("BASE_NTH_LEVEL needs scopeLevel")?),
            "BASE_SUBTREE" => Scope::BaseSubtree(level.ok_or("BASE_SUBTREE needs scopeLevel")?),
            other => return Err(format!("unknown scopeType {other:?}")),
        })
    }

    /// Whether a MOI `depth` levels below the base is selected.
    pub fn selects(&self, depth: u32) -> bool {
        match *self {
            Scope::BaseOnly => depth == 0,
            Scope::BaseAll => true,
            Scope::BaseNthLevel(n) => depth == n,
            Scope::BaseSubtree(n) => depth <= n,
        }
    }

    fn reaches(&self, depth: u32) -> bool {
        match *self {
            Scope::BaseOnly => depth == 0,
            Scope::BaseAll => true,
            Scope::BaseNthLevel(n) | Scope::BaseSubtree(n) => depth <= n,
        }
    }
}

/// The hierarchical representation (TS 32.158 §6.1.4) of the MOIs under
/// `base` selected by `scope`, keeping only `attributes` if given. MOIs
/// that are not selected but lead to selected ones keep only their `id`.
/// `None` if nothing is selected.
pub fn select(base: &Map<String, Value>, scope: Scope, attributes: Option<&[String]>) -> Option<Value> {
    select_at(base, 0, scope, attributes)
}

fn select_at(node: &Map<String, Value>, depth: u32, scope: Scope, attributes: Option<&[String]>) -> Option<Value> {
    let mut out = Map::new();
    if let Some(id) = node.get("id") {
        out.insert("id".into(), id.clone());
    }
    let mut selected = scope.selects(depth);
    if selected && let Some(attrs) = node.get("attributes").and_then(Value::as_object) {
        let kept: Map<String, Value> = match attributes {
            Some(names) => attrs
                .iter()
                .filter(|(k, _)| names.iter().any(|n| n == *k))
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            None => attrs.clone(),
        };
        if attributes.is_some() && kept.is_empty() {
            selected = false;
        } else {
            out.insert("attributes".into(), Value::Object(kept));
        }
    }
    let mut any_child = false;
    if scope.reaches(depth + 1) {
        for (class, children) in node.iter().filter(|(k, _)| is_child_class(k)) {
            let kept: Vec<Value> = children
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_object)
                .filter_map(|c| select_at(c, depth + 1, scope, attributes))
                .collect();
            if !kept.is_empty() {
                any_child = true;
                out.insert(class.clone(), Value::Array(kept));
            }
        }
    }
    (selected || any_child).then_some(Value::Object(out))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn ldn(s: &str) -> Ldn {
        parse_ldn(s).unwrap()
    }

    fn sample() -> Tree {
        Tree::from_value(json!({
            "ManagedElement": [{
                "id": "amf-0",
                "attributes": { "userLabel": "lab" },
                "AmfFunction": [{
                    "id": "1",
                    "attributes": { "sBIFqdn": "amf.lab" },
                    "EP_N2": { "id": "n2", "attributes": { "localAddress": { "port": 38412 } } },
                }],
            }],
        }))
        .unwrap()
    }

    #[test]
    fn parses_ldns() {
        assert_eq!(
            dn(&ldn("/ManagedElement=a/AmfFunction=1")),
            "ManagedElement=a,AmfFunction=1"
        );
        assert!(parse_ldn("ManagedElement").is_err());
        assert!(parse_ldn("Managed-Element=a").is_err());
    }

    #[test]
    fn normalizes_single_children() {
        let tree = sample();
        let n2 = tree.get(&ldn("ManagedElement=amf-0/AmfFunction=1/EP_N2=n2")).unwrap();
        assert_eq!(n2["attributes"]["localAddress"]["port"], 38412);
    }

    #[test]
    fn puts_and_deletes() {
        let mut tree = sample();
        let node = normalize(&json!({ "attributes": { "userLabel": "x" } })).unwrap();
        assert_eq!(
            tree.put(&ldn("ManagedElement=amf-0/VsDataContainer=1"), node.clone()),
            Ok(true)
        );
        assert_eq!(
            tree.put(&ldn("ManagedElement=amf-0/VsDataContainer=1"), node.clone()),
            Ok(false)
        );
        assert_eq!(
            tree.put(&ldn("ManagedElement=b/X=1"), node.clone()),
            Err(PutError::NoParent)
        );
        assert_eq!(
            tree.put(
                &ldn("ManagedElement=amf-0/X=1"),
                normalize(&json!({"id": "2"})).unwrap()
            ),
            Err(PutError::IdMismatch)
        );
        assert!(tree.delete(&ldn("ManagedElement=amf-0/AmfFunction=1")).is_some());
        assert!(tree.get(&ldn("ManagedElement=amf-0/AmfFunction=1/EP_N2=n2")).is_none());
    }

    #[test]
    fn diffs() {
        let old = sample();
        let mut new = old.clone();
        let mut f = new.get(&ldn("ManagedElement=amf-0/AmfFunction=1")).unwrap().clone();
        f["attributes"] = json!({ "sBIFqdn": "amf2.lab" });
        new.put(&ldn("ManagedElement=amf-0/AmfFunction=1"), f).unwrap();
        new.delete(&ldn("ManagedElement=amf-0/AmfFunction=1/EP_N2=n2"));
        let changes = diff(&old, &new);
        assert_eq!(changes.len(), 2, "{changes:?}");
        assert!(matches!(&changes[0], Change::Attributes { new, .. } if new["sBIFqdn"] == "amf2.lab"));
        assert!(matches!(&changes[1], Change::Deleted { .. }));
    }

    #[test]
    fn selects_by_scope() {
        let tree = sample();
        let me = tree.get(&ldn("ManagedElement=amf-0")).unwrap();
        let only = select(me, Scope::BaseOnly, None).unwrap();
        assert!(only.get("AmfFunction").is_none());
        let all = select(me, Scope::BaseAll, None).unwrap();
        assert_eq!(all["AmfFunction"][0]["EP_N2"][0]["id"], "n2");
        let second = select(me, Scope::BaseNthLevel(2), None).unwrap();
        assert!(
            second.get("attributes").is_none(),
            "the base only leads to the selection"
        );
        assert!(second["AmfFunction"][0].get("attributes").is_none());
        assert_eq!(
            second["AmfFunction"][0]["EP_N2"][0]["attributes"]["localAddress"]["port"],
            38412
        );
        let names = vec!["sBIFqdn".to_string()];
        let by_attr = select(me, Scope::BaseAll, Some(&names)).unwrap();
        assert_eq!(by_attr["AmfFunction"][0]["attributes"]["sBIFqdn"], "amf.lab");
        assert!(by_attr.get("attributes").is_none());
    }
}
