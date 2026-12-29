//! The console's JSON Schemas, read as the shapes of form fields.
//!
//! `corus-console` serves each TS 29.505 model as one JSON Schema document
//! with its referenced models under `$defs`. The web GUI builds a form from
//! it: this crate says what kind of field a schema is. It follows `$ref`s,
//! merges `allOf`, drops `null` alternatives, reads 3GPP's extensible
//! enumerations (`anyOf` of an `enum` and a plain string) as text with
//! suggested values, and treats an object with only `additionalProperties`
//! as a map. Anything else falls back to raw JSON.
//!
//! It has no UI dependency, so it builds and is tested with the workspace;
//! the GUI (`console/gui`) depends on it by path.

use serde_json::{Map, Value};

/// How deep [`Schemas::initial`] fills in required members.
const INITIAL_DEPTH: usize = 6;

/// A field's shape.
#[derive(Debug, Clone, PartialEq)]
pub enum Shape {
    /// Named members.
    Object {
        properties: Vec<Property>,
    },
    /// Members under keys the user chooses, each of the `values` schema
    /// (such as `dnnConfigurations`, keyed by DNN).
    Map {
        values: Value,
    },
    /// A list of `items`.
    Array {
        items: Value,
        min_items: usize,
    },
    /// A string. `choices` are its enumerated values; if `open`, other
    /// values are allowed too (3GPP's extensible enumerations).
    Text {
        choices: Vec<String>,
        open: bool,
    },
    Integer {
        minimum: Option<i64>,
        maximum: Option<i64>,
    },
    Number,
    Boolean,
    /// One of several different shapes (`oneOf` or `anyOf`).
    Choice {
        alternatives: Vec<Value>,
    },
    /// Not understood: edit as JSON.
    Any,
}

/// A member of an object.
#[derive(Debug, Clone, PartialEq)]
pub struct Property {
    pub name: String,
    pub schema: Value,
    pub required: bool,
    /// Stored but never returned (the keys); empty means "keep".
    pub write_only: bool,
}

/// A bundled schema document: its root and `$defs`.
#[derive(Debug, Clone, Copy)]
pub struct Schemas<'a> {
    doc: &'a Value,
}

impl<'a> Schemas<'a> {
    pub fn new(doc: &'a Value) -> Self {
        Schemas { doc }
    }

    /// The document's root schema.
    pub fn root(&self) -> &'a Value {
        self.doc
    }

    /// `schema` with its `$ref`s followed.
    pub fn deref<'s>(&self, mut schema: &'s Value) -> &'s Value
    where
        'a: 's,
    {
        for _ in 0..32 {
            let Some(target) = schema
                .get("$ref")
                .and_then(Value::as_str)
                .and_then(|r| r.strip_prefix("#/$defs/"))
            else {
                break;
            };
            match self.doc.get("$defs").and_then(|d| d.get(target)) {
                Some(next) => schema = next,
                None => break,
            }
        }
        schema
    }

    /// The name of the model `schema` refers to, after its `$ref`s: the
    /// last one's name without its file (`DnnConfiguration` for
    /// `#/$defs/TS29503_Nudm_SDM.DnnConfiguration`). `None` inline.
    pub fn model(&self, schema: &Value) -> Option<String> {
        let mut s = schema;
        let mut name = None;
        for _ in 0..32 {
            let Some(target) = s
                .get("$ref")
                .and_then(Value::as_str)
                .and_then(|r| r.strip_prefix("#/$defs/"))
            else {
                break;
            };
            name = Some(target.rsplit_once('.').map_or(target, |(_, n)| n).to_string());
            match self.doc.get("$defs").and_then(|d| d.get(target)) {
                Some(next) => s = next,
                None => break,
            }
        }
        name
    }

    /// The first description along `schema`'s `$ref`s.
    pub fn description(&self, schema: &Value) -> Option<String> {
        let mut s = schema;
        for _ in 0..32 {
            if let Some(d) = s.get("description").and_then(Value::as_str) {
                let d = d.trim();
                if !d.is_empty() {
                    return Some(d.to_string());
                }
            }
            let next = self.deref_once(s)?;
            s = next;
        }
        None
    }

    fn deref_once(&self, schema: &Value) -> Option<&'a Value> {
        let target = schema.get("$ref")?.as_str()?.strip_prefix("#/$defs/")?;
        self.doc.get("$defs")?.get(target)
    }

    pub fn shape(&self, schema: &Value) -> Shape {
        self.shape_at(schema, 0)
    }

    fn shape_at(&self, schema: &Value, depth: usize) -> Shape {
        if depth > 32 {
            return Shape::Any;
        }
        let s = self.deref(schema);
        let has_own_type = s.get("type").is_some() || s.get("properties").is_some();
        // Alternatives, unless they only constrain an object's members.
        if !has_own_type {
            for key in ["anyOf", "oneOf"] {
                if let Some(alts) = s.get(key).and_then(Value::as_array) {
                    return self.alternatives(alts, depth);
                }
            }
        }
        if let Some(parts) = s.get("allOf").and_then(Value::as_array) {
            let shape = self.all_of(s, parts, depth);
            // Of a type of its own, the parts can be constraints only
            // (`Ipv6Addr`: two patterns).
            if shape != Shape::Any || first_type(s).is_none() {
                return shape;
            }
        }
        match first_type(s) {
            Some("object") => self.object(s, &[]),
            Some("array") => Shape::Array {
                items: s.get("items").cloned().unwrap_or(Value::Bool(true)),
                min_items: s.get("minItems").and_then(Value::as_u64).unwrap_or(0) as usize,
            },
            Some("string") => Shape::Text {
                choices: strings(s.get("enum")),
                open: s.get("enum").is_none(),
            },
            Some("integer") => Shape::Integer {
                minimum: bound(s, "minimum", "exclusiveMinimum", 1),
                maximum: bound(s, "maximum", "exclusiveMaximum", -1),
            },
            Some("number") => Shape::Number,
            Some("boolean") => Shape::Boolean,
            _ if s.get("properties").is_some() => self.object(s, &[]),
            _ if s.get("enum").is_some() => Shape::Text {
                choices: strings(s.get("enum")),
                open: false,
            },
            _ => Shape::Any,
        }
    }

    fn alternatives(&self, alts: &[Value], depth: usize) -> Shape {
        let alts: Vec<&Value> = alts.iter().filter(|a| !is_null_type(self.deref(a))).collect();
        if alts.len() == 1 {
            return self.shape_at(alts[0], depth + 1);
        }
        let shapes: Vec<Shape> = alts.iter().map(|a| self.shape_at(a, depth + 1)).collect();
        // All text: one text field, with every enumerated value suggested.
        if !shapes.is_empty() && shapes.iter().all(|s| matches!(s, Shape::Text { .. })) {
            let mut choices = Vec::new();
            let mut open = false;
            for shape in shapes {
                if let Shape::Text { choices: c, open: o } = shape {
                    open |= o;
                    for v in c {
                        if !choices.contains(&v) {
                            choices.push(v);
                        }
                    }
                }
            }
            return Shape::Text { choices, open };
        }
        Shape::Choice {
            alternatives: alts.into_iter().cloned().collect(),
        }
    }

    fn all_of(&self, s: &Value, parts: &[Value], depth: usize) -> Shape {
        let mut objects = Vec::new();
        let mut other = Vec::new();
        for part in parts {
            match self.shape_at(part, depth + 1) {
                Shape::Object { properties } => objects.push(properties),
                shape => other.push(shape),
            }
        }
        if objects.is_empty() && s.get("properties").is_none() {
            return if other.len() == 1 { other.remove(0) } else { Shape::Any };
        }
        let merged: Vec<Property> = objects.into_iter().flatten().collect();
        self.object(s, &merged)
    }

    /// An object from `s`'s own members and `inherited` ones.
    fn object(&self, s: &Value, inherited: &[Property]) -> Shape {
        let required = strings(s.get("required"));
        let mut properties: Vec<Property> = inherited.to_vec();
        for (name, schema) in s.get("properties").and_then(Value::as_object).into_iter().flatten() {
            let property = Property {
                name: name.clone(),
                schema: schema.clone(),
                required: required.contains(name),
                write_only: schema.get("writeOnly") == Some(&Value::Bool(true)),
            };
            match properties.iter_mut().find(|p| p.name == *name) {
                Some(p) => {
                    p.required |= property.required;
                    p.write_only |= property.write_only;
                }
                None => properties.push(property),
            }
        }
        for p in &mut properties {
            p.required |= required.contains(&p.name);
        }
        if properties.is_empty()
            && let Some(values) = s.get("additionalProperties").filter(|v| v.is_object())
        {
            return Shape::Map { values: values.clone() };
        }
        Shape::Object { properties }
    }

    /// A starting value for a new field: required members filled in, the
    /// first enumerated value, the minimum, and so on.
    pub fn initial(&self, schema: &Value) -> Value {
        self.initial_at(schema, 0)
    }

    fn initial_at(&self, schema: &Value, depth: usize) -> Value {
        match self.shape(schema) {
            Shape::Object { properties } => {
                let mut out = Map::new();
                if depth < INITIAL_DEPTH {
                    for p in properties.iter().filter(|p| p.required && !p.write_only) {
                        out.insert(p.name.clone(), self.initial_at(&p.schema, depth + 1));
                    }
                }
                Value::Object(out)
            }
            Shape::Map { .. } => Value::Object(Map::new()),
            Shape::Array { items, min_items } => {
                let n = if depth < INITIAL_DEPTH { min_items.min(1) } else { 0 };
                Value::Array((0..n).map(|_| self.initial_at(&items, depth + 1)).collect())
            }
            Shape::Text { choices, .. } => Value::String(choices.first().cloned().unwrap_or_default()),
            Shape::Integer { minimum, .. } => Value::from(minimum.unwrap_or(0).max(0)),
            Shape::Number => Value::from(0),
            Shape::Boolean => Value::Bool(false),
            Shape::Choice { alternatives } => alternatives
                .first()
                .map_or(Value::Null, |a| self.initial_at(a, depth + 1)),
            Shape::Any => Value::Null,
        }
    }

    /// Which of `alternatives` `value` is: the first whose shape fits its
    /// JSON type, preferring, among objects, the one sharing most members.
    pub fn pick(&self, alternatives: &[Value], value: &Value) -> usize {
        let mut best = (0, -1i64);
        for (i, alt) in alternatives.iter().enumerate() {
            let score = match (self.shape(alt), value) {
                (Shape::Object { properties }, Value::Object(m)) => {
                    1 + properties.iter().filter(|p| m.contains_key(&p.name)).count() as i64
                }
                (Shape::Map { .. }, Value::Object(_)) => 1,
                (Shape::Array { .. }, Value::Array(_))
                | (Shape::Text { .. }, Value::String(_))
                | (Shape::Integer { .. } | Shape::Number, Value::Number(_))
                | (Shape::Boolean, Value::Bool(_)) => 1,
                _ => -1,
            };
            if score > best.1 {
                best = (i, score);
            }
        }
        best.0
    }
}

fn first_type(s: &Value) -> Option<&str> {
    match s.get("type") {
        Some(Value::String(t)) => Some(t),
        Some(Value::Array(ts)) => ts.iter().filter_map(Value::as_str).find(|t| *t != "null"),
        _ => None,
    }
}

fn is_null_type(s: &Value) -> bool {
    s.get("type") == Some(&Value::String("null".into()))
        || s.get("enum")
            .and_then(Value::as_array)
            .is_some_and(|e| e.iter().all(Value::is_null))
}

fn strings(v: Option<&Value>) -> Vec<String> {
    v.and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|s| s.as_str().map(str::to_string))
        .collect()
}

/// An inclusive integer bound from `inclusive`, or from `exclusive` moved
/// by `step`.
fn bound(s: &Value, inclusive: &str, exclusive: &str, step: i64) -> Option<i64> {
    s.get(inclusive)
        .and_then(Value::as_i64)
        .or_else(|| s.get(exclusive).and_then(Value::as_i64).map(|b| b + step))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn doc() -> Value {
        json!({
            "$ref": "#/$defs/Root",
            "$defs": {
                "Root": {
                    "type": "object",
                    "required": ["kind"],
                    "properties": {
                        "kind": { "$ref": "#/$defs/Kind" },
                        "key": { "type": "string", "writeOnly": true },
                        "count": { "type": "integer", "minimum": 1, "maximum": 15 },
                        "configs": { "type": "object", "additionalProperties": { "$ref": "#/$defs/Config" } },
                        "list": { "type": "array", "items": { "type": "boolean" }, "minItems": 1 },
                        "maybe": { "anyOf": [{ "$ref": "#/$defs/Config" }, { "type": "null" }] },
                    },
                },
                "Kind": {
                    "description": "A kind.",
                    "anyOf": [{ "type": "string", "enum": ["A", "B"] }, { "type": "string" }],
                },
                "Config": {
                    "allOf": [
                        { "$ref": "#/$defs/Base" },
                        { "type": "object", "required": ["x"], "properties": { "x": { "type": "number" } } },
                    ],
                },
                "Base": { "type": "object", "properties": { "name": { "type": "string" } } },
                "Either": { "oneOf": [{ "type": "array", "items": { "type": "string" } }, { "$ref": "#/$defs/Base" }] },
            },
        })
    }

    #[test]
    fn shapes() {
        let doc = doc();
        let s = Schemas::new(&doc);
        let Shape::Object { properties } = s.shape(s.root()) else {
            panic!()
        };
        // Members keep the schema's order, which depends on serde_json's
        // `preserve_order` feature; compare as a set.
        let mut names: Vec<&str> = properties.iter().map(|p| p.name.as_str()).collect();
        names.sort_unstable();
        assert_eq!(names, ["configs", "count", "key", "kind", "list", "maybe"]);
        let p = |n: &str| properties.iter().find(|p| p.name == n).unwrap();
        assert!(p("kind").required && !p("count").required);
        assert!(p("key").write_only);
        assert_eq!(
            s.shape(&p("kind").schema),
            Shape::Text {
                choices: vec!["A".into(), "B".into()],
                open: true
            }
        );
        assert_eq!(s.description(&p("kind").schema).as_deref(), Some("A kind."));
        assert_eq!(s.model(&p("kind").schema).as_deref(), Some("Kind"));
        assert_eq!(s.model(&p("count").schema), None);
        assert_eq!(
            s.shape(&p("count").schema),
            Shape::Integer {
                minimum: Some(1),
                maximum: Some(15)
            }
        );
        assert!(matches!(s.shape(&p("configs").schema), Shape::Map { .. }));
        // Nullable: the non-null alternative; allOf: merged members.
        let Shape::Object { properties: config } = s.shape(&p("maybe").schema) else {
            panic!()
        };
        let names: Vec<(&str, bool)> = config.iter().map(|p| (p.name.as_str(), p.required)).collect();
        assert_eq!(names, [("name", false), ("x", true)]);
        // Constraints on a type of its own.
        let address = json!({ "type": "string", "allOf": [{ "pattern": "^a" }, { "pattern": "b$" }] });
        assert_eq!(
            s.shape(&address),
            Shape::Text {
                choices: vec![],
                open: true
            }
        );
        let either = json!({ "$ref": "#/$defs/Either" });
        let Shape::Choice { alternatives } = s.shape(&either) else {
            panic!()
        };
        assert_eq!(s.pick(&alternatives, &json!(["a"])), 0);
        assert_eq!(s.pick(&alternatives, &json!({ "name": "n" })), 1);
    }

    #[test]
    fn initial_values() {
        let doc = doc();
        let s = Schemas::new(&doc);
        assert_eq!(s.initial(s.root()), json!({ "kind": "A" }));
        let list = json!({ "type": "array", "items": { "type": "integer", "minimum": 5 }, "minItems": 3 });
        assert_eq!(s.initial(&list), json!([5]));
    }
}
