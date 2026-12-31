//! Bundle 3GPP OpenAPI 3.0 component schemas into one JSON Schema set and
//! generate Rust types from it with typify.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;
use std::time::Instant;

use anyhow::{Context, bail};
use serde_json::{Map, Value, json};

use super::errata;

/// Output of [`generate`].
#[derive(Debug)]
pub struct Generated {
    /// All generated Rust code, unformatted.
    pub code: String,
    /// Each definition's final name, and the spec file (stem) that defines it.
    pub origin: BTreeMap<String, String>,
}

/// A schema location: spec file stem and schema name in that file.
type SchemaKey = (String, String);

pub fn generate(spec_dir: &Path, roots: &[String]) -> anyhow::Result<Generated> {
    let started = Instant::now();
    let roots = expand_roots(spec_dir, roots)?;
    let files = load_closure(spec_dir, &roots)?;
    let names = assign_names(&files);

    let mut report = errata::Report::default();
    let mut defs: BTreeMap<String, Value> = BTreeMap::new();
    let mut origin = BTreeMap::new();
    for ((file, name), final_name) in &names {
        if defs.contains_key(final_name) {
            continue; // identical schema already taken from another file
        }
        let schema = &files[file]["components"]["schemas"][name];
        // A top-level `nullable` would wrap the definition in a union with null
        // that typify names like the definition itself. Fields that refer to it
        // are optional anyway, so generate the plain type.
        let mut top = schema.clone();
        if let Some(obj) = top.as_object_mut()
            && obj.remove("nullable").is_some()
        {
            report.note("nullable: ignored on a top-level definition");
        }
        let mut converted = convert(&top, file, &names, &mut report, final_name)?;
        // Same for an "or null" union that errata produced at the top level.
        if let Some(Value::Array(branches)) = converted.get("anyOf")
            && converted.as_object().is_some_and(|o| o.len() == 1)
            && branches.len() == 2
            && branches[1] == json!({ "type": "null" })
        {
            converted = branches[0].clone();
        }
        defs.insert(final_name.clone(), converted);
        origin.insert(final_name.clone(), file.clone());
    }
    // Debugging aid: CORUS_CODEGEN_ONLY=<schema> generates only that schema and
    // what it references.
    if let Ok(only) = std::env::var("CORUS_CODEGEN_ONLY") {
        let mut keep = BTreeSet::new();
        let mut stack = vec![only];
        while let Some(n) = stack.pop() {
            if !keep.insert(n.clone()) {
                continue;
            }
            let text = defs.get(&n).with_context(|| format!("no schema {n}"))?.to_string();
            for part in text.split("\"#/definitions/").skip(1) {
                stack.push(part.split('"').next().unwrap_or_default().to_string());
            }
        }
        defs.retain(|k, _| keep.contains(k));
        origin.retain(|k, _| keep.contains(k));
    }
    eprintln!(
        "sbi-models: {} root files, {} files with dependencies, {} types",
        roots.len(),
        files.len(),
        defs.len()
    );
    report.print();

    let code = run_typify(&mut defs, &mut origin)?;
    eprintln!("sbi-models: generated in {:.1?}", started.elapsed());
    Ok(Generated { code, origin })
}

pub(super) fn expand_roots(spec_dir: &Path, patterns: &[String]) -> anyhow::Result<Vec<String>> {
    let mut roots = BTreeSet::new();
    for pattern in patterns {
        let full = spec_dir.join(format!("{pattern}.yaml"));
        let mut matched = false;
        for path in glob::glob(&full.to_string_lossy())? {
            let path = path?;
            roots.insert(path.file_stem().unwrap().to_string_lossy().into_owned());
            matched = true;
        }
        if !matched {
            bail!("root {pattern:?} matches no file in {}", spec_dir.display());
        }
    }
    Ok(roots.into_iter().collect())
}

/// Load the root files and every file they reference, transitively.
pub(super) fn load_closure(spec_dir: &Path, roots: &[String]) -> anyhow::Result<BTreeMap<String, Value>> {
    let mut files = BTreeMap::new();
    let mut queue: VecDeque<String> = roots.iter().cloned().collect();
    while let Some(stem) = queue.pop_front() {
        if files.contains_key(&stem) {
            continue;
        }
        let path = spec_dir.join(format!("{stem}.yaml"));
        let text = std::fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
        let doc: Value = serde_norway::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
        let mut refs = BTreeSet::new();
        referenced_files(&doc, &mut refs);
        queue.extend(refs);
        files.insert(stem, doc);
    }
    Ok(files)
}

fn referenced_files(v: &Value, out: &mut BTreeSet<String>) {
    match v {
        Value::Object(m) => {
            for (k, x) in m {
                if k == "$ref"
                    && let Some((file, _)) = x.as_str().and_then(|s| s.split_once(".yaml#"))
                {
                    out.insert(file.to_string());
                }
                referenced_files(x, out);
            }
        }
        Value::Array(a) => a.iter().for_each(|x| referenced_files(x, out)),
        _ => {}
    }
}

/// Give every schema a unique name.
///
/// 3GPP reuses schema names across specs, sometimes for different types
/// (`NFProfile` in NF management and in NF discovery, `NFType` in TS 29.510
/// and TS 28.541). Names are compared the way they become Rust identifiers:
/// case and punctuation do not count.
///
/// - A name used by only one distinct schema keeps that name.
/// - When the schemas differ, the version in a common-definitions file
///   (TS 29.571 first, then TS 28.623 ComDefs) keeps the plain name, and every other
///   version is prefixed with its API name: `NnrfNFManagementNFProfile`.
///   No API's type silently takes the plain name.
fn assign_names(files: &BTreeMap<String, Value>) -> BTreeMap<SchemaKey, String> {
    let schemas = || {
        files.iter().flat_map(|(file, doc)| {
            doc.pointer("/components/schemas")
                .and_then(Value::as_object)
                .into_iter()
                .flatten()
                .map(move |(name, schema)| (file, name, schema))
        })
    };

    // Distinct schema bodies per name.
    let mut variants: BTreeMap<String, Vec<&Value>> = BTreeMap::new();
    for (_, name, schema) in schemas() {
        let v = variants.entry(rust_key(name)).or_default();
        if !v.contains(&schema) {
            v.push(schema);
        }
    }

    let mut names = BTreeMap::new();
    for (file, name, schema) in schemas() {
        let key = rust_key(name);
        let shared = variants[&key].len() == 1;
        // The plain name goes to the common-definitions version, if there is one.
        let common = COMMON
            .iter()
            .find_map(|c| schemas().find(|(f, n, _)| f.starts_with(c) && rust_key(n) == key))
            .map(|(_, _, s)| s);
        let final_name = if shared || common == Some(schema) {
            name.clone()
        } else {
            format!("{}{name}", api_prefix(file))
        };
        names.insert((file.clone(), name.clone()), final_name);
    }
    names
}

/// Common-definitions files, in priority order for plain names.
const COMMON: &[&str] = &["TS29571_CommonData", "TS28623_ComDefs"];

/// `TS29510_Nnrf_NFManagement` -> `NnrfNFManagement`
fn api_prefix(file: &str) -> String {
    file.split(['_', '-'])
        .skip(1)
        .map(|part| {
            let mut c = part.chars();
            c.next()
                .map(|f| f.to_ascii_uppercase().to_string() + c.as_str())
                .unwrap_or_default()
        })
        .collect()
}

/// The part of a name that survives conversion to a Rust identifier.
pub fn rust_key(name: &str) -> String {
    name.chars()
        .filter(char::is_ascii_alphanumeric)
        .collect::<String>()
        .to_ascii_lowercase()
}

/// Convert an OpenAPI 3.0 schema into JSON Schema (draft 7) for typify.
/// `hint` names the schema being converted: the definition name, extended
/// with the property path for inline schemas. Errata use it to name inline
/// types uniquely.
fn convert(
    v: &Value,
    file: &str,
    names: &BTreeMap<SchemaKey, String>,
    report: &mut errata::Report,
    hint: &str,
) -> anyhow::Result<Value> {
    Ok(match v {
        Value::Object(m) => {
            let mut out = Map::new();
            for (k, x) in m {
                match k.as_str() {
                    // Property names are data, not keywords.
                    "properties" | "patternProperties" if x.is_object() => {
                        let mut props = Map::new();
                        for (name, schema) in x.as_object().unwrap() {
                            props.insert(
                                name.clone(),
                                convert(schema, file, names, report, &format!("{hint}{}", upper_first(name)))?,
                            );
                        }
                        out.insert(k.clone(), Value::Object(props));
                    }
                    "$ref" => {
                        let target = resolve_ref(x.as_str().unwrap_or_default(), file, names)?;
                        out.insert(k.clone(), json!(format!("#/definitions/{target}")));
                    }
                    // OpenAPI-only keywords with no JSON Schema meaning for the Rust type.
                    "nullable" | "discriminator" | "example" | "externalDocs" | "xml" | "deprecated" => {}
                    // A default would make typify generate a plain field that always
                    // serializes, so "absent" and "set to the default" look the same on
                    // the wire. Keep the field optional; code applies the default.
                    "default" => {}
                    _ if k.starts_with("x-") => {}
                    _ => {
                        let hint = match k.as_str() {
                            "items" => format!("{hint}Item"),
                            "additionalProperties" => format!("{hint}Value"),
                            _ => hint.to_string(),
                        };
                        out.insert(k.clone(), convert(x, file, names, report, &hint)?);
                    }
                }
            }
            errata::apply(m, &mut out, report, hint);
            let out = Value::Object(out);
            if m.get("nullable") == Some(&Value::Bool(true)) {
                json!({ "anyOf": [out, { "type": "null" }] })
            } else {
                out
            }
        }
        // Branches of allOf/oneOf/anyOf: number them so inline names stay unique.
        Value::Array(a) => Value::Array(
            a.iter()
                .enumerate()
                .map(|(i, x)| {
                    convert(
                        x,
                        file,
                        names,
                        report,
                        &if i == 0 { hint.to_string() } else { format!("{hint}{i}") },
                    )
                })
                .collect::<Result<_, _>>()?,
        ),
        _ => v.clone(),
    })
}

fn resolve_ref(r: &str, file: &str, names: &BTreeMap<SchemaKey, String>) -> anyhow::Result<String> {
    let (target_file, name) = match r.split_once(".yaml#/components/schemas/") {
        Some((f, n)) => (f, n),
        None => match r.strip_prefix("#/components/schemas/") {
            Some(n) => (file, n),
            None => bail!("unsupported $ref {r:?} in {file}"),
        },
    };
    names
        .get(&(target_file.to_string(), name.to_string()))
        .cloned()
        .with_context(|| format!("unresolved $ref {r:?} in {file}"))
}

/// Run typify over all definitions.
///
/// typify names inline types after their parent and property, which can clash
/// with a definition of the same name. The clashing definition gets a `Def`
/// suffix and typify runs again; the count of reruns is reported.
fn run_typify(defs: &mut BTreeMap<String, Value>, origin: &mut BTreeMap<String, String>) -> anyhow::Result<String> {
    let mut reruns = 0;
    loop {
        let schemas = defs
            .iter()
            .map(|(k, v)| {
                Ok((
                    k.clone(),
                    serde_json::from_value::<schemars::schema::Schema>(v.clone()).with_context(|| k.clone())?,
                ))
            })
            .collect::<anyhow::Result<Vec<_>>>()?;
        let mut space = typify::TypeSpace::new(&typify::TypeSpaceSettings::default());
        space
            .add_ref_types(schemas)
            .map_err(|e| anyhow::anyhow!("typify: {e:?}"))?;
        match space.to_stream() {
            Ok(tokens) => {
                if reruns > 0 {
                    eprintln!("  typify reruns for inline name clashes: {reruns}");
                }
                return Ok(tokens.to_string());
            }
            Err(e) => {
                let msg = format!("{e:?}");
                eprintln!("  typify error: {msg}");
                let Some(clash) = msg
                    .contains("DuplicateTypeName")
                    .then(|| msg.split('"').nth(1))
                    .flatten()
                else {
                    bail!("typify: {msg}");
                };
                let key = rust_key(clash);
                let Some(def) = defs
                    .keys()
                    .find(|d| rust_key(d) == key || format!("x{}", rust_key(d)) == key)
                    .cloned()
                else {
                    bail!("typify: {msg}");
                };
                if def.ends_with("Def") {
                    bail!("typify: renaming {def} did not resolve the clash: {msg}");
                }
                rename(defs, origin, &def, &format!("{def}Def"));
                eprintln!("  renamed {def} to {def}Def (clashes with an inline type)");
                reruns += 1;
            }
        }
    }
}

fn rename(defs: &mut BTreeMap<String, Value>, origin: &mut BTreeMap<String, String>, from: &str, to: &str) {
    let old_ref = json!(format!("#/definitions/{from}"));
    let new_ref = json!(format!("#/definitions/{to}"));
    fn walk(v: &mut Value, old: &Value, new: &Value) {
        match v {
            Value::Object(m) => {
                if m.get("$ref") == Some(old) {
                    m.insert("$ref".into(), new.clone());
                }
                m.values_mut().for_each(|x| walk(x, old, new));
            }
            Value::Array(a) => a.iter_mut().for_each(|x| walk(x, old, new)),
            _ => {}
        }
    }
    let schema = defs.remove(from).expect("renamed definition exists");
    defs.values_mut().for_each(|v| walk(v, &old_ref, &new_ref));
    defs.insert(to.to_string(), schema);
    let file = origin.remove(from).expect("renamed definition has an origin");
    origin.insert(to.to_string(), file);
}

fn upper_first(s: &str) -> String {
    let mut c = s.chars();
    c.next()
        .map(|f| f.to_ascii_uppercase().to_string() + c.as_str())
        .unwrap_or_default()
}
