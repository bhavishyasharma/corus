//! A check of a VNFD against the TOSCA types it imports (ETSI GS NFV-SOL
//! 001; TOSCA Simple Profile in YAML v1.3), as an NFVO parses it at
//! onboarding: every node template, artifact and policy of a known type,
//! with only the properties its type defines, every required one present,
//! and values of the declared types and constraints. Requirements must name
//! a requirement of the node's type and a node of the template.
//!
//! Interfaces, capabilities and attributes are not checked. TOSCA's own
//! normative types (`tosca.nodes.Root` and the like), which the SOL 001
//! files derive from without defining, are taken as roots with no
//! properties.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, bail};
use serde_norway::{Mapping, Value};

const SECTIONS: [&str; 8] = [
    "data_types",
    "node_types",
    "artifact_types",
    "policy_types",
    "capability_types",
    "relationship_types",
    "interface_types",
    "group_types",
];

/// Properties the SOL 001 V5.4.1 YAML files leave without `required`, so
/// required by TOSCA's default, that the normative tables of SOL 001 make
/// optional: (type, property, table).
const OPTIONAL_ERRATA: [(&str, &str, &str); 1] = [(
    "tosca.datatypes.nfv.VirtualBlockStorageData",
    "size_of_storage_valid_values",
    "table 6.2.39.2-1",
)];

/// The types of a service template and everything it imports.
#[derive(Debug, Default)]
pub struct Types {
    sections: BTreeMap<&'static str, BTreeMap<String, Value>>,
}

fn s(v: &Value) -> Option<&str> {
    v.as_str()
}

fn get<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    v.as_mapping().and_then(|m| m.get(key))
}

impl Types {
    /// Load `file` and its imports, read through `open` by the path
    /// relative to the importing file's directory.
    pub fn load(file: &str, open: &dyn Fn(&str) -> anyhow::Result<String>) -> anyhow::Result<(Types, Value)> {
        let mut types = Types::default();
        let mut seen = BTreeSet::new();
        let main = types.load_one(file, open, &mut seen)?;
        Ok((types, main))
    }

    fn load_one(
        &mut self,
        file: &str,
        open: &dyn Fn(&str) -> anyhow::Result<String>,
        seen: &mut BTreeSet<String>,
    ) -> anyhow::Result<Value> {
        seen.insert(file.to_string());
        let text = open(file)?;
        let doc: Value = serde_norway::from_str(&text).with_context(|| format!("parsing {file}"))?;
        let dir = file.rsplit_once('/').map(|(d, _)| format!("{d}/")).unwrap_or_default();
        for import in get(&doc, "imports").and_then(Value::as_sequence).into_iter().flatten() {
            let target = s(import)
                .or_else(|| get(import, "file").and_then(s))
                .with_context(|| format!("{file}: an import without a file"))?;
            if target.contains("://") {
                bail!("{file}: import {target} is not in the package");
            }
            let path = format!("{dir}{target}");
            if !seen.contains(&path) {
                self.load_one(&path, open, seen)?;
            }
        }
        for section in SECTIONS {
            for (name, def) in get(&doc, section).and_then(Value::as_mapping).into_iter().flatten() {
                let name = s(name).with_context(|| format!("{file}: {section}: a non-string name"))?;
                self.sections
                    .entry(section)
                    .or_default()
                    .insert(name.to_string(), def.clone());
            }
        }
        Ok(doc)
    }

    fn def(&self, section: &str, name: &str) -> Option<&Value> {
        self.sections.get(section).and_then(|m| m.get(name))
    }

    /// The chain of `name` and its ancestors, root first.
    fn chain(&self, section: &str, name: &str) -> Vec<&Value> {
        let mut out = Vec::new();
        let mut at = Some(name.to_string());
        while let Some(n) = at {
            let Some(def) = self.def(section, &n) else { break };
            out.push(def);
            at = get(def, "derived_from").and_then(s).map(str::to_string);
            if out.len() > 32 {
                break;
            }
        }
        out.reverse();
        out
    }

    /// Whether `name` is `ancestor` or derives from it.
    pub fn derives(&self, section: &str, name: &str, ancestor: &str) -> bool {
        let mut at = Some(name.to_string());
        for _ in 0..32 {
            let Some(n) = at else { return false };
            if n == ancestor {
                return true;
            }
            at = self
                .def(section, &n)
                .and_then(|d| get(d, "derived_from"))
                .and_then(s)
                .map(str::to_string);
        }
        false
    }

    /// The property definitions of a type, a derived type's refinements
    /// merged over its parent's.
    fn properties(&self, section: &str, name: &str) -> BTreeMap<String, Mapping> {
        let mut props: BTreeMap<String, Mapping> = BTreeMap::new();
        for def in self.chain(section, name) {
            for (k, v) in get(def, "properties").and_then(Value::as_mapping).into_iter().flatten() {
                let (Some(k), Some(v)) = (s(k), v.as_mapping()) else {
                    continue;
                };
                let merged = props.entry(k.to_string()).or_default();
                for (fk, fv) in v {
                    merged.insert(fk.clone(), fv.clone());
                }
            }
        }
        for (ty, prop, _table) in OPTIONAL_ERRATA {
            if self.derives(section, name, ty)
                && let Some(def) = props.get_mut(prop)
                && !def.contains_key("required")
            {
                def.insert("required".into(), Value::Bool(false));
            }
        }
        props
    }

    /// The requirement names of a node type.
    fn requirements(&self, name: &str) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        for def in self.chain("node_types", name) {
            for r in get(def, "requirements")
                .and_then(Value::as_sequence)
                .into_iter()
                .flatten()
            {
                for k in r.as_mapping().into_iter().flat_map(Mapping::keys) {
                    if let Some(k) = s(k) {
                        out.insert(k.to_string());
                    }
                }
            }
        }
        out
    }
}

/// Problems found, each with where.
#[derive(Debug, Default)]
pub struct Report(pub Vec<String>);

impl Report {
    fn add(&mut self, at: &str, what: impl std::fmt::Display) {
        self.0.push(format!("{at}: {what}"));
    }
}

fn is_scalar_size(v: &str) -> bool {
    let v = v.trim();
    let Some(split) = v.find(|c: char| !(c.is_ascii_digit() || c == '.')) else {
        return false;
    };
    let (n, unit) = v.split_at(split);
    !n.is_empty()
        && n.parse::<f64>().is_ok()
        && ["B", "kB", "KiB", "MB", "MiB", "GB", "GiB", "TB", "TiB"].contains(&unit.trim())
}

/// A `type`/`entry_schema` reference: a type name, or a map with `type`
/// and `constraints`.
fn schema(v: &Value) -> (Option<&str>, Option<&Value>, Option<&Value>) {
    match v {
        Value::String(t) => (Some(t.as_str()), None, None),
        _ => (
            get(v, "type").and_then(s),
            get(v, "constraints"),
            get(v, "entry_schema"),
        ),
    }
}

impl Types {
    fn check_constraints(&self, at: &str, constraints: Option<&Value>, value: &Value, report: &mut Report) {
        for c in constraints.and_then(Value::as_sequence).into_iter().flatten() {
            let Some(c) = c.as_mapping() else { continue };
            for (op, arg) in c {
                match s(op) {
                    Some("valid_values") => {
                        if !arg.as_sequence().is_some_and(|vs| vs.contains(value)) {
                            report.add(at, format!("{value:?} is not one of {arg:?}"));
                        }
                    }
                    Some("equal") if arg != value => report.add(at, format!("{value:?} must equal {arg:?}")),
                    Some("greater_or_equal") => {
                        if let (Some(v), Some(min)) = (value.as_f64(), arg.as_f64())
                            && v < min
                        {
                            report.add(at, format!("{v} is less than {min}"));
                        }
                    }
                    Some("pattern") => {
                        if let (Some(v), Some(p)) = (value.as_str(), arg.as_str())
                            && !regex::Regex::new(p).is_ok_and(|re| re.is_match(v))
                        {
                            report.add(at, format!("{v:?} does not match {p}"));
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    /// Check `value` against a property definition (`type`, `entry_schema`,
    /// `constraints`).
    fn check_value(&self, at: &str, def: &Value, value: &Value, report: &mut Report) {
        let (ty, constraints, entry) = schema(def);
        let entry = entry.or_else(|| get(def, "entry_schema"));
        let Some(ty) = ty else { return };
        self.check_constraints(at, constraints.or_else(|| get(def, "constraints")), value, report);
        match ty {
            "string" if !value.is_string() => report.add(at, "must be a string"),
            "integer" if !(value.is_i64() || value.is_u64()) => report.add(at, "must be an integer"),
            "float" if !value.is_number() => report.add(at, "must be a number"),
            "boolean" if !value.is_bool() => report.add(at, "must be a boolean"),
            "scalar-unit.size" if !value.as_str().is_some_and(is_scalar_size) => {
                report.add(at, "must be a size such as \"1 GiB\"")
            }
            "list" => match value.as_sequence() {
                None => report.add(at, "must be a list"),
                Some(items) => {
                    if let Some(entry) = entry {
                        for (i, item) in items.iter().enumerate() {
                            self.check_value(&format!("{at}[{i}]"), entry, item, report);
                        }
                    }
                }
            },
            "map" => match value.as_mapping() {
                None => report.add(at, "must be a map"),
                Some(items) => {
                    if let Some(entry) = entry {
                        for (k, item) in items {
                            self.check_value(&format!("{at}.{}", s(k).unwrap_or("?")), entry, item, report);
                        }
                    }
                }
            },
            data if self.def("data_types", data).is_some() => match value.as_mapping() {
                None => report.add(at, format!("must be a {data}")),
                Some(fields) => self.check_properties(at, &self.properties("data_types", data), fields, report),
            },
            _ => {}
        }
    }

    /// Check assigned `values` against property definitions: no unknown
    /// ones, every required one present, each of its type.
    fn check_properties(&self, at: &str, defs: &BTreeMap<String, Mapping>, values: &Mapping, report: &mut Report) {
        for (k, v) in values {
            let Some(k) = s(k) else { continue };
            match defs.get(k) {
                None => report.add(at, format!("property {k} is not defined by its type")),
                Some(def) => self.check_value(&format!("{at}.{k}"), &Value::Mapping(def.clone()), v, report),
            }
        }
        for (k, def) in defs {
            // TOSCA: properties are required unless they say otherwise.
            let required = def.get("required").and_then(Value::as_bool).unwrap_or(true);
            if required && !def.contains_key("default") && !values.contains_key(k.as_str()) {
                report.add(at, format!("required property {k} is missing"));
            }
        }
    }

    /// Check a service template (a VNFD).
    pub fn check(&self, template: &Value) -> Report {
        let mut report = Report::default();
        let topology = get(template, "topology_template");
        let nodes = topology
            .and_then(|t| get(t, "node_templates"))
            .and_then(Value::as_mapping);
        let names: BTreeSet<&str> = nodes.into_iter().flatten().filter_map(|(k, _)| s(k)).collect();
        if names.is_empty() {
            report.add("topology_template", "no node templates");
        }
        for (name, node) in nodes.into_iter().flatten() {
            let name = s(name).unwrap_or("?");
            let at = format!("node {name}");
            let Some(ty) = get(node, "type").and_then(s) else {
                report.add(&at, "no type");
                continue;
            };
            if self.def("node_types", ty).is_none() {
                report.add(&at, format!("unknown node type {ty}"));
                continue;
            }
            let empty = Mapping::new();
            let props = get(node, "properties").and_then(Value::as_mapping).unwrap_or(&empty);
            self.check_properties(&at, &self.properties("node_types", ty), props, &mut report);
            let reqs = self.requirements(ty);
            for r in get(node, "requirements")
                .and_then(Value::as_sequence)
                .into_iter()
                .flatten()
            {
                for (rname, target) in r.as_mapping().into_iter().flatten() {
                    let rname = s(rname).unwrap_or("?");
                    if !reqs.contains(rname) {
                        report.add(&at, format!("requirement {rname} is not defined by {ty}"));
                    }
                    let target = s(target).or_else(|| get(target, "node").and_then(s));
                    if let Some(target) = target
                        && !names.contains(target)
                    {
                        report.add(&at, format!("requirement {rname}: no node {target}"));
                    }
                }
            }
            for (aname, artifact) in get(node, "artifacts").and_then(Value::as_mapping).into_iter().flatten() {
                let at = format!("{at} artifact {}", s(aname).unwrap_or("?"));
                let Some(aty) = get(artifact, "type").and_then(s) else {
                    report.add(&at, "no type");
                    continue;
                };
                if self.def("artifact_types", aty).is_none() {
                    report.add(&at, format!("unknown artifact type {aty}"));
                    continue;
                }
                if get(artifact, "file").and_then(s).is_none() {
                    report.add(&at, "no file");
                }
                let props = get(artifact, "properties")
                    .and_then(Value::as_mapping)
                    .unwrap_or(&empty);
                self.check_properties(&at, &self.properties("artifact_types", aty), props, &mut report);
            }
        }
        for policy in topology
            .and_then(|t| get(t, "policies"))
            .and_then(Value::as_sequence)
            .into_iter()
            .flatten()
        {
            for (pname, p) in policy.as_mapping().into_iter().flatten() {
                let at = format!("policy {}", s(pname).unwrap_or("?"));
                let Some(ty) = get(p, "type").and_then(s) else {
                    report.add(&at, "no type");
                    continue;
                };
                if self.def("policy_types", ty).is_none() {
                    report.add(&at, format!("unknown policy type {ty}"));
                    continue;
                }
                let empty = Mapping::new();
                let props = get(p, "properties").and_then(Value::as_mapping).unwrap_or(&empty);
                self.check_properties(&at, &self.properties("policy_types", ty), props, &mut report);
                for t in get(p, "targets").and_then(Value::as_sequence).into_iter().flatten() {
                    if let Some(t) = s(t)
                        && !names.contains(t)
                    {
                        report.add(&at, format!("no target node {t}"));
                    }
                }
            }
        }
        if let Some(sub) = topology.and_then(|t| get(t, "substitution_mappings")) {
            let ty = get(sub, "node_type").and_then(s).unwrap_or_default();
            if self.def("node_types", ty).is_none() {
                report.add("substitution_mappings", format!("unknown node type {ty:?}"));
            }
            for (req, target) in get(sub, "requirements")
                .and_then(Value::as_mapping)
                .into_iter()
                .flatten()
            {
                let req = s(req).unwrap_or("?");
                if !self.requirements(ty).contains(req) {
                    report.add(
                        "substitution_mappings",
                        format!("requirement {req} is not defined by {ty}"),
                    );
                }
                match target.as_sequence().map(Vec::as_slice) {
                    Some([node, r]) if s(node).is_some_and(|n| names.contains(n)) && s(r).is_some() => {}
                    _ => report.add(
                        "substitution_mappings",
                        format!("requirement {req}: not [node, requirement]"),
                    ),
                }
            }
        }
        report
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn types(extra: &str) -> (Types, Value) {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../specs/etsi/sol001");
        let open = move |path: &str| -> anyhow::Result<String> {
            if path == "main.yaml" {
                Ok(extra.to_string())
            } else {
                Ok(std::fs::read_to_string(format!("{dir}/{path}"))?)
            }
        };
        Types::load("main.yaml", &open).unwrap()
    }

    #[test]
    fn finds_what_a_template_gets_wrong() {
        let (types, doc) = types(
            r#"
tosca_definitions_version: tosca_simple_yaml_1_3
imports: [ etsi_nfv_sol001_vnfd_types.yaml ]
topology_template:
  node_templates:
    vdu:
      type: tosca.nodes.nfv.Vdu.OsContainerDeployableUnit
      properties:
        name: vdu
        description: d
        colour: red
        vdu_profile: { min_number_of_instances: one }
        mcio_identification_data: { name: x, type: Pod }
      requirements:
        - container: nowhere
        - wheels: vdu
    disk:
      type: tosca.nodes.nfv.Vdu.VirtualBlockStorage
      properties:
        virtual_block_storage_data: { size_of_storage: lots }
"#,
        );
        let report = types.check(&doc).0.join("\n");
        for want in [
            "property colour is not defined",
            "vdu_profile.min_number_of_instances: must be an integer",
            "vdu_profile: required property max_number_of_instances is missing",
            "mcio_identification_data.type: String(\"Pod\") is not one of",
            "requirement container: no node nowhere",
            "requirement wheels is not defined",
            "size_of_storage: must be a size",
        ] {
            assert!(report.contains(want), "missing {want:?} in:\n{report}");
        }
    }
}
