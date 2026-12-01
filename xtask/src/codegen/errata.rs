//! Fixes applied to 3GPP OpenAPI schemas before code generation.
//!
//! Each fix handles a pattern that is valid OpenAPI but that typify or Rust's
//! `regex` cannot use, or an error in the specs themselves. Fixes never change
//! the shape of a Rust type; they only drop validation details. Every fix
//! applied is counted and reported when codegen runs.

use std::collections::BTreeMap;

use serde_json::{Map, Value};

/// Counts of each fix applied, keyed by a short description.
#[derive(Debug, Default)]
pub struct Report(BTreeMap<&'static str, usize>);

impl Report {
    pub fn note(&mut self, what: &'static str) {
        *self.0.entry(what).or_default() += 1;
    }

    pub fn print(&self) {
        for (what, n) in &self.0 {
            eprintln!("  errata: {what}: {n}");
        }
    }
}

/// Apply every fix to one converted schema object, in place.
///
/// `original` is the schema as written in the spec, `out` is the converted
/// schema being built from it.
/// `hint` is a unique name for this schema, used to name inline types.
pub fn apply(original: &Map<String, Value>, out: &mut Map<String, Value>, report: &mut Report, hint: &str) {
    // ECMA-262 patterns that Rust's `regex` rejects, such as `\@`.
    if let Some(Value::String(pattern)) = original.get("pattern") {
        let fixed = unescape_punctuation(pattern);
        if regex::Regex::new(&fixed).is_ok() {
            if &fixed != pattern {
                report.note("pattern: removed escapes that Rust regex rejects");
            }
            out.insert("pattern".into(), Value::String(fixed));
        } else {
            report.note("pattern: dropped, not valid for Rust regex");
            out.remove("pattern");
        }
    }

    // A schema with properties but no type, such as TS 29.222's
    // `AccessTokenReq`, which gives `format: x-www-form-urlencoded` (a media
    // type) instead of `type: object`: an object, as its properties say.
    if original.get("type").is_none()
        && original.get("properties").is_some_and(Value::is_object)
        && !["oneOf", "anyOf", "allOf", "$ref"]
            .iter()
            .any(|k| original.contains_key(*k))
    {
        out.insert("type".into(), Value::String("object".into()));
        if out.get("format").and_then(Value::as_str) == Some("x-www-form-urlencoded") {
            out.remove("format");
        }
        report.note("object: added the missing type of a schema with properties");
    }

    // `oneOf`/`anyOf`/`not` branches that only list required properties are
    // validation rules on an object, not alternative types.
    for keyword in ["oneOf", "anyOf"] {
        if let Some(Value::Array(branches)) = original.get(keyword)
            && !branches.is_empty()
            && branches.iter().all(is_required_only)
        {
            out.remove(keyword);
            report.note("oneOf/anyOf: dropped branches that only list required properties");
        }
    }
    // `anyOf` with a `NullValue` branch means "or null". Take it out here and
    // wrap the remaining schema below, so typify generates an `Option`.
    let null_ref = Value::String("#/definitions/NullValue".into());
    let mut or_null = false;
    if let Some(Value::Array(branches)) = out.get_mut("anyOf")
        && branches.len() > 1
        && branches.iter().any(|b| b.get("$ref") == Some(&null_ref))
    {
        branches.retain(|b| b.get("$ref") != Some(&null_ref));
        or_null = true;
        report.note("anyOf with NullValue: generated as Option");
    }
    // typify generates `anyOf` as a struct that merges every branch, which only
    // works when each branch is an inline object. Generate anything else as
    // `oneOf`: an untagged enum that tries each branch in order. This covers
    // 3GPP's extensible enums (`anyOf: [{enum: [...]}, {type: string}]`), so
    // values added in later releases still parse.
    if let Some(Value::Array(branches)) = out.get("anyOf")
        && branches.len() > 1
        && !branches
            .iter()
            .all(|b| b.get("type") == Some(&Value::String("object".into())) || b.get("properties").is_some())
    {
        let extensible = branches.iter().all(|b| {
            matches!(
                b.get("type").and_then(Value::as_str),
                Some("string" | "integer" | "number")
            )
        });
        let mut branches = out.remove("anyOf").unwrap();
        // Name the variants: `Known` for the listed values, `Other` for the fallback.
        if extensible
            && let Value::Array(list) = &mut branches
            && list.len() == 2
        {
            // typify names the variants after the titles, and the generated enum
            // of known values after the first title, so that one must be unique.
            if let Value::Object(b) = &mut list[0] {
                b.insert("title".into(), Value::String(format!("{hint}Known")));
            }
            if let Value::Object(b) = &mut list[1] {
                b.insert("title".into(), Value::String("Other".into()));
            }
        }
        out.insert("oneOf".into(), branches);
        report.note(if extensible {
            "anyOf: generated as oneOf (extensible enum)"
        } else {
            "anyOf: generated as oneOf (branches are not all inline objects)"
        });
    }
    if original.get("not").is_some_and(is_required_only) {
        out.remove("not");
        report.note("not: dropped, only lists required properties");
    }

    // Spec errors: `enum` or `default` values that do not match `type`.
    if let Some(Value::String(ty)) = original.get("type") {
        let fits = |v: &Value| match ty.as_str() {
            "string" => v.is_string(),
            "integer" => v.is_i64() || v.is_u64(),
            "number" => v.is_number(),
            "boolean" => v.is_boolean(),
            "array" => v.is_array(),
            "object" => v.is_object(),
            _ => true,
        };
        if let Some(Value::Array(values)) = original.get("enum")
            && !values.iter().all(fits)
        {
            out.remove("enum");
            report.note("enum: dropped, values do not match the declared type");
        }
        if original.get("default").is_some_and(|v| !fits(v)) {
            out.remove("default");
            report.note("default: dropped, value does not match the declared type");
        }
    }

    if or_null {
        let inner = Value::Object(std::mem::take(out));
        out.insert(
            "anyOf".into(),
            Value::Array(vec![inner, serde_json::json!({ "type": "null" })]),
        );
    }
}

/// A schema whose only content is `required` lists, possibly nested in
/// `oneOf`, `anyOf`, `allOf` or `not`.
fn is_required_only(v: &Value) -> bool {
    let Some(obj) = v.as_object() else { return false };
    obj.iter().all(|(k, x)| match k.as_str() {
        "required" => true,
        "not" => is_required_only(x),
        "oneOf" | "anyOf" | "allOf" => x.as_array().is_some_and(|a| a.iter().all(is_required_only)),
        _ => false,
    })
}

/// Remove backslashes before punctuation that has no meaning in a regex.
/// ECMA-262 accepts these escapes as identity escapes; Rust's `regex` does not.
fn unescape_punctuation(pattern: &str) -> String {
    const META: &str = "\\.+*?()|[]{}^$#&-~/";
    let mut out = String::with_capacity(pattern.len());
    let mut chars = pattern.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\'
            && let Some(&next) = chars.peek()
            && next.is_ascii_punctuation()
            && !META.contains(next)
        {
            continue;
        }
        out.push(c);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unescapes_at_sign() {
        assert_eq!(unescape_punctuation(r"a\@b\.c"), r"a@b\.c");
    }

    #[test]
    fn required_only_branches() {
        let v: Value = serde_json::json!({ "required": ["a"] });
        assert!(is_required_only(&v));
        let v: Value = serde_json::json!({ "not": { "required": ["a"] } });
        assert!(is_required_only(&v));
        let v: Value = serde_json::json!({ "type": "string" });
        assert!(!is_required_only(&v));
    }
}
