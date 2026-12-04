//! `cargo xtask check-package`: check a VNF package as an NFVO does when it
//! onboards one (ETSI GS NFV-SOL 004 V5.1.1):
//!
//! - `TOSCA.meta` and its entries (§4.1.2);
//! - the manifest's metadata (§4.3.2) and signature against a trust anchor
//!   the package does not carry (§5.1);
//! - every file has a digest in the manifest, every digest a file, and the
//!   digests match (§5.2);
//! - every artifact is signed individually (§5.4), and an external one has
//!   its signature in the package;
//! - the VNFD against the SOL 001 types it imports, and its identity
//!   against the manifest's;
//! - that its scaling policies agree with its VDUs' instance limits (SOL 001
//!   §6.10.6–6.10.8: initial delta plus every step at most the maximum);
//! - that the Helm chart references the images the VNFD declares.
//!
//! External artifacts are not fetched: their signatures are present but
//! not verified.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{Context, bail};
use serde_norway::Value;

use super::csar::{self, Manifest};
use super::oci::{self, sha256_hex};
use super::{sign, tosca};

const METADATA: [&str; 8] = [
    "vnfd_id",
    "vnf_provider_id",
    "vnf_product_name",
    "vnf_release_date_time",
    "vnf_software_version",
    "vnf_package_version",
    "compatible_specification_versions",
    "vnfm_info",
];

/// `base/../x` → `x`.
fn resolve(base_dir: &str, rel: &str) -> String {
    let mut parts: Vec<&str> = base_dir.split('/').filter(|p| !p.is_empty()).collect();
    for p in rel.split('/') {
        match p {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            p => parts.push(p),
        }
    }
    parts.join("/")
}

fn strings(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::String(s) => out.push(s.clone()),
        Value::Sequence(items) => items.iter().for_each(|i| strings(i, out)),
        Value::Mapping(m) => m.values().for_each(|i| strings(i, out)),
        _ => {}
    }
}

fn str_of<'a>(v: &'a Value, path: &[&str]) -> Option<&'a str> {
    let mut at = v;
    for p in path {
        at = at.get(*p)?;
    }
    at.as_str()
}

/// The VNFD's policies by name: (type, definition).
fn policies(vnfd: &Value) -> Vec<(String, &Value, &Value)> {
    vnfd.get("topology_template")
        .and_then(|t| t.get("policies"))
        .and_then(Value::as_sequence)
        .into_iter()
        .flatten()
        .filter_map(Value::as_mapping)
        .flatten()
        .filter_map(|(name, def)| Some((name.as_str()?.to_string(), def.get("type")?, def)))
        .collect()
}

fn int(v: Option<&Value>) -> Option<u64> {
    v.and_then(Value::as_u64)
}

/// Horizontal scaling: for each VDU a VduScalingAspectDeltas targets, its
/// initial delta plus the deltas of every step of the aspect equals its
/// vdu_profile's max_number_of_instances, and its initial delta is at least
/// its min; instantiation levels stay within each aspect's levels.
fn check_scaling(vnfd: &Value, problems: &mut Vec<String>) {
    let policies = policies(vnfd);
    let of = |ty: &'static str| {
        policies
            .iter()
            .filter(move |(_, t, _)| t.as_str() == Some(ty))
            .map(|(n, _, d)| (n.as_str(), *d))
    };
    let mut aspects = BTreeMap::new();
    for (_, def) in of("tosca.policies.nfv.ScalingAspects") {
        for (id, a) in def
            .get("properties")
            .and_then(|p| p.get("aspects"))
            .and_then(Value::as_mapping)
            .into_iter()
            .flatten()
        {
            if let Some(id) = id.as_str() {
                aspects.insert(id.to_string(), a);
            }
        }
    }
    let targets = |def: &Value| -> Vec<String> {
        def.get("targets")
            .and_then(Value::as_sequence)
            .into_iter()
            .flatten()
            .filter_map(|t| t.as_str().map(str::to_string))
            .collect()
    };
    let mut initial = BTreeMap::new();
    for (_, def) in of("tosca.policies.nfv.VduInitialDelta") {
        let n = int(def
            .get("properties")
            .and_then(|p| p.get("initial_delta"))
            .and_then(|d| d.get("number_of_instances")));
        for t in targets(def) {
            initial.insert(t, n.unwrap_or(0));
        }
    }
    let nodes = vnfd.get("topology_template").and_then(|t| t.get("node_templates"));
    for (name, def) in of("tosca.policies.nfv.VduScalingAspectDeltas") {
        let props = def.get("properties");
        let Some(aspect_id) = props.and_then(|p| p.get("aspect")).and_then(Value::as_str) else {
            continue;
        };
        let Some(aspect) = aspects.get(aspect_id) else {
            problems.push(format!("VNFD: {name}: no scaling aspect {aspect_id}"));
            continue;
        };
        let levels = int(aspect.get("max_scale_level")).unwrap_or(0);
        let steps: Vec<&str> = aspect
            .get("step_deltas")
            .and_then(Value::as_sequence)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        // One delta for every step, or the one delta repeated (IFA 011
        // §7.1.10.2: uniform deltas).
        if !(steps.len() as u64 == levels || steps.len() == 1) {
            problems.push(format!(
                "VNFD: aspect {aspect_id}: {} step deltas for {levels} levels",
                steps.len()
            ));
            continue;
        }
        let delta = |id: &str| {
            int(props
                .and_then(|p| p.get("deltas"))
                .and_then(|d| d.get(id))
                .and_then(|d| d.get("number_of_instances")))
        };
        let mut added = 0;
        for level in 0..levels as usize {
            let id = steps.get(level).or(steps.first()).copied().unwrap_or_default();
            match delta(id) {
                Some(n) => added += n,
                None => problems.push(format!("VNFD: {name}: no delta {id}")),
            }
        }
        for vdu in targets(def) {
            let profile = nodes
                .and_then(|n| n.get(vdu.as_str()))
                .and_then(|n| n.get("properties"))
                .and_then(|p| p.get("vdu_profile"));
            let (min, max) = (
                int(profile.and_then(|p| p.get("min_number_of_instances"))),
                int(profile.and_then(|p| p.get("max_number_of_instances"))),
            );
            let Some(first) = initial.get(&vdu) else {
                problems.push(format!("VNFD: {vdu} scales but has no VduInitialDelta"));
                continue;
            };
            if Some(first + added) != max {
                problems.push(format!(
                    "VNFD: {vdu}: {first} initial and {added} by aspect {aspect_id} make {}, \
                     but its max_number_of_instances is {max:?}",
                    first + added
                ));
            }
            if min.is_some_and(|m| *first < m) {
                problems.push(format!(
                    "VNFD: {vdu}: initial delta {first} below min_number_of_instances"
                ));
            }
        }
    }
    for (name, def) in of("tosca.policies.nfv.InstantiationLevels") {
        for (level, l) in def
            .get("properties")
            .and_then(|p| p.get("levels"))
            .and_then(Value::as_mapping)
            .into_iter()
            .flatten()
        {
            for (aspect_id, info) in l.get("scale_info").and_then(Value::as_mapping).into_iter().flatten() {
                let aspect_id = aspect_id.as_str().unwrap_or("?");
                let max = aspects.get(aspect_id).and_then(|a| int(a.get("max_scale_level")));
                let at = int(info.get("scale_level"));
                if max.is_none() || at > max {
                    problems.push(format!(
                        "VNFD: {name}: level {}: aspect {aspect_id} at {at:?} beyond its levels {max:?}",
                        level.as_str().unwrap_or("?")
                    ));
                }
            }
        }
    }
}

/// Check the package at `path`; `trust` is the root the provider's
/// certificate must chain to. Returns a one-line summary, or every problem
/// found.
pub fn check_package(path: &Path, trust: &Path) -> anyhow::Result<String> {
    let bytes = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    let files = csar::read_zip(&bytes)?;
    let work = super::work_dir("check")?;
    let mut problems = Vec::new();
    let result = check(&files, trust, &work, &mut problems);
    let _ = std::fs::remove_dir_all(&work);
    let summary = result?;
    if problems.is_empty() {
        Ok(format!("{}: {summary}", path.display()))
    } else {
        bail!(
            "{}: not a valid VNF package:\n  - {}",
            path.display(),
            problems.join("\n  - ")
        )
    }
}

fn check(
    files: &BTreeMap<String, Vec<u8>>,
    trust: &Path,
    work: &Path,
    problems: &mut Vec<String>,
) -> anyhow::Result<String> {
    let text = |path: &str| -> anyhow::Result<String> {
        let data = files
            .get(path)
            .with_context(|| format!("{path} is not in the package"))?;
        String::from_utf8(data.clone()).with_context(|| format!("{path} is not UTF-8"))
    };

    // TOSCA.meta.
    let meta = csar::parse_meta(&text("TOSCA-Metadata/TOSCA.meta")?);
    for key in [
        "TOSCA-Meta-File-Version",
        "CSAR-Version",
        "Entry-Definitions",
        "ETSI-Entry-Manifest",
        "ETSI-Entry-Change-Log",
    ] {
        if !meta.contains_key(key) {
            problems.push(format!("TOSCA.meta: {key} is missing"));
        }
    }
    for key in ["ETSI-Entry-Tests", "ETSI-Entry-Licenses"] {
        if let Some(dir) = meta.get(key)
            && !files.keys().any(|f| f.starts_with(&format!("{dir}/")))
        {
            problems.push(format!("TOSCA.meta: {key} {dir} has no files"));
        }
    }
    for key in ["Entry-Definitions", "ETSI-Entry-Change-Log", "ETSI-Entry-Certificate"] {
        if let Some(f) = meta.get(key)
            && !files.contains_key(f)
        {
            problems.push(format!("TOSCA.meta: {key} {f} is not in the package"));
        }
    }
    let manifest_path = meta.get("ETSI-Entry-Manifest").context("no manifest")?.clone();

    // The manifest and its signature.
    let manifest_text = text(&manifest_path)?;
    let (body, signature) = Manifest::split(&manifest_text)?;
    let manifest = Manifest::parse(body).context("the manifest")?;
    let certs = match meta.get("ETSI-Entry-Certificate") {
        Some(f) => files.get(f).cloned().unwrap_or_default(),
        None => Vec::new(),
    };
    if let Err(e) = sign::verify(work, body.as_bytes(), signature.as_bytes(), &certs, trust) {
        problems.push(format!("the manifest's signature: {e}"));
    }
    for name in METADATA {
        if manifest.get(name).is_none() {
            problems.push(format!("manifest: {name} is missing"));
        }
    }
    let version_re = regex::Regex::new(r"^\d+\.\d+\.\d+$").expect("regex");
    let vnfm_re = regex::Regex::new(r"(^etsivnfm:v[0-9]?[0-9]\.[0-9]?[0-9]\.[0-9]?[0-9]$)|(^[0-9]+:[a-zA-Z0-9.-]+$)")
        .expect("regex");
    for (name, value) in &manifest.metadata {
        match name.as_str() {
            n if !METADATA.contains(&n) => problems.push(format!("manifest: {n} is not a package metadata name")),
            "vnf_release_date_time" if chrono::DateTime::parse_from_rfc3339(value).is_err() => {
                problems.push(format!("manifest: vnf_release_date_time {value:?} is not RFC 3339"))
            }
            "compatible_specification_versions" if !value.split(',').all(|v| version_re.is_match(v.trim())) => {
                problems.push(format!("manifest: compatible_specification_versions {value:?}"))
            }
            "vnfm_info" if !value.split(',').all(|v| vnfm_re.is_match(v.trim())) => {
                problems.push(format!("manifest: vnfm_info {value:?}"))
            }
            _ => {}
        }
    }

    // Digests: every file listed, every listed file present and unchanged.
    let mut listed = BTreeMap::new();
    for e in &manifest.entries {
        if listed.insert(e.source.clone(), e).is_some() {
            problems.push(format!("manifest: {} is listed twice", e.source));
        }
        let algorithm = e.algorithm.to_ascii_lowercase();
        if algorithm != "sha-256" && algorithm != "sha-512" {
            problems.push(format!("manifest: {}: algorithm {:?}", e.source, e.algorithm));
        }
        if e.source.contains("://") {
            match &e.signature {
                Some(sig) if files.contains_key(sig.trim_start_matches('/')) => {}
                _ => problems.push(format!(
                    "manifest: external artifact {} has no signature in the package",
                    e.source
                )),
            }
            continue;
        }
        let Some(data) = files.get(&e.source) else {
            problems.push(format!("manifest: {} is not in the package", e.source));
            continue;
        };
        let actual = if algorithm == "sha-512" {
            use sha2::Digest;
            hex::encode(sha2::Sha512::digest(data))
        } else {
            sha256_hex(data)
        };
        if !actual.eq_ignore_ascii_case(&e.hash) {
            problems.push(format!("{}: its digest does not match the manifest", e.source));
        }
    }
    for f in files.keys() {
        if f != &manifest_path && !listed.contains_key(f) {
            problems.push(format!("{f} has no digest in the manifest"));
        }
    }

    // The VNFD.
    let entry = meta.get("Entry-Definitions").context("no Entry-Definitions")?;
    let open = |p: &str| -> anyhow::Result<String> { text(p) };
    let (types, vnfd) = tosca::Types::load(entry, &open)?;
    problems.extend(types.check(&vnfd).0.into_iter().map(|p| format!("VNFD: {p}")));
    check_scaling(&vnfd, problems);
    let vnf_type = vnfd
        .get("node_types")
        .and_then(Value::as_mapping)
        .into_iter()
        .flatten()
        .find(|(name, _)| {
            name.as_str()
                .is_some_and(|n| types.derives("node_types", n, "tosca.nodes.nfv.VNF"))
        })
        .map(|(_, def)| def)
        .context("the VNFD has no node type derived from tosca.nodes.nfv.VNF")?;
    let default = |prop: &str| {
        vnf_type
            .get("properties")
            .and_then(|p| p.get(prop))
            .and_then(|p| p.get("default"))
    };
    for (prop, name) in [
        ("descriptor_id", "vnfd_id"),
        ("provider", "vnf_provider_id"),
        ("product_name", "vnf_product_name"),
        ("software_version", "vnf_software_version"),
        ("descriptor_version", "vnf_package_version"),
    ] {
        let v = default(prop).and_then(Value::as_str);
        if v != manifest.get(name) {
            problems.push(format!(
                "manifest: {name} {:?} differs from the VNFD's {prop} {v:?}",
                manifest.get(name)
            ));
        }
    }
    let vnfm: Vec<String> = default("vnfm_info")
        .and_then(Value::as_sequence)
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str().map(str::to_string))
        .collect();
    let listed_vnfm: Vec<String> = manifest
        .get("vnfm_info")
        .unwrap_or_default()
        .split(',')
        .map(|v| v.trim().to_string())
        .collect();
    if vnfm != listed_vnfm {
        problems.push(format!(
            "manifest: vnfm_info {listed_vnfm:?} differs from the VNFD's {vnfm:?}"
        ));
    }

    // Artifacts: signed, and the images the chart references.
    let defs_dir = entry.rsplit_once('/').map_or("", |(d, _)| d);
    let mut signed = 0;
    let mut images: Vec<(String, String)> = Vec::new(); // (name, digest)
    let mut charts: Vec<String> = Vec::new();
    let nodes = vnfd
        .get("topology_template")
        .and_then(|t| t.get("node_templates"))
        .and_then(Value::as_mapping);
    for (node, def) in nodes.into_iter().flatten() {
        for (name, a) in def.get("artifacts").and_then(Value::as_mapping).into_iter().flatten() {
            let at = format!("{}/{}", node.as_str().unwrap_or("?"), name.as_str().unwrap_or("?"));
            let Some(file) = str_of(a, &["file"]) else { continue };
            let ty = str_of(a, &["type"]).unwrap_or_default();
            let checksum = str_of(a, &["properties", "checksum", "hash"]);
            if file.contains("://") {
                match listed.get(file) {
                    None => problems.push(format!("{at}: {file} is not in the manifest")),
                    Some(e) => {
                        if checksum.is_some_and(|c| !c.eq_ignore_ascii_case(&e.hash)) {
                            problems.push(format!("{at}: its checksum differs from the manifest's"));
                        }
                        if ty == "tosca.artifacts.nfv.SwImage" {
                            images.push((at.clone(), e.hash.to_ascii_lowercase()));
                        }
                    }
                }
                continue;
            }
            let path = resolve(defs_dir, file);
            let Some(data) = files.get(&path) else {
                problems.push(format!("{at}: {path} is not in the package"));
                continue;
            };
            match files.get(&format!("{path}.sig.cms")) {
                None => problems.push(format!("{at}: {path} is not signed")),
                Some(sig) => match sign::verify(work, data, sig, &certs, trust) {
                    Ok(()) => signed += 1,
                    Err(e) => problems.push(format!("{at}: {path}'s signature: {e}")),
                },
            }
            if checksum.is_some_and(|c| !c.eq_ignore_ascii_case(&sha256_hex(data))) {
                problems.push(format!("{at}: its checksum does not match {path}"));
            }
            match ty {
                "tosca.artifacts.nfv.SwImage" => match oci::from_bytes(Path::new(&path), data) {
                    Ok(image) => images.push((at, image.digest)),
                    Err(e) => problems.push(format!("{at}: {e}")),
                },
                "tosca.artifacts.nfv.HelmChart" => charts.push(path),
                _ => {}
            }
        }
    }
    let mut referenced = Vec::new();
    for chart in &charts {
        let chart_files = csar::read_chart(&files[chart]).with_context(|| format!("{chart}: not a chart archive"))?;
        let values: Value = serde_norway::from_slice(chart_files.get("values.yaml").map_or(&[][..], |v| v))
            .with_context(|| format!("{chart}: values.yaml"))?;
        strings(&values, &mut referenced);
    }
    for (at, digest) in &images {
        if !referenced.iter().any(|r| r.ends_with(&format!("@sha256:{digest}"))) {
            problems.push(format!("{at}: no chart references the image sha256:{digest}"));
        }
    }

    Ok(format!(
        "valid: {} files, digests and manifest signature verified, {signed} artifacts' signatures verified, \
         {} images referenced by the chart{}",
        files.len(),
        images.len(),
        if manifest.entries.iter().any(|e| e.source.contains("://")) {
            " (external artifacts not fetched)"
        } else {
            ""
        }
    ))
}

#[cfg(test)]
mod tests {
    #[test]
    fn resolves_relative_paths() {
        assert_eq!(super::resolve("Definitions", "../Artifacts/a.tgz"), "Artifacts/a.tgz");
        assert_eq!(super::resolve("", "Artifacts/./a.tgz"), "Artifacts/a.tgz");
    }

    const SCALING: &str = "
topology_template:
  node_templates:
    w:
      properties:
        vdu_profile: { min_number_of_instances: 1, max_number_of_instances: MAX }
  policies:
    - aspects:
        type: tosca.policies.nfv.ScalingAspects
        properties:
          aspects:
            workers: { name: workers, description: w, max_scale_level: 3, step_deltas: [ one ] }
    - w_initial:
        type: tosca.policies.nfv.VduInitialDelta
        properties: { initial_delta: { number_of_instances: 1 } }
        targets: [ w ]
    - w_deltas:
        type: tosca.policies.nfv.VduScalingAspectDeltas
        properties: { aspect: workers, deltas: { one: { number_of_instances: 1 } } }
        targets: [ w ]
    - levels:
        type: tosca.policies.nfv.InstantiationLevels
        properties:
          levels: { default: { description: d, scale_info: { workers: { scale_level: LEVEL } } } }
          default_level: default
";

    fn scaling(max: u32, level: u32) -> Vec<String> {
        let vnfd = SCALING
            .replace("MAX", &max.to_string())
            .replace("LEVEL", &level.to_string());
        let mut problems = Vec::new();
        super::check_scaling(&serde_norway::from_str(&vnfd).unwrap(), &mut problems);
        problems
    }

    #[test]
    fn scaling_agrees_with_the_vdu_profile() {
        assert_eq!(scaling(4, 0), Vec::<String>::new());
        assert_eq!(
            scaling(2, 3),
            ["VNFD: w: 1 initial and 3 by aspect workers make 4, but its max_number_of_instances is Some(2)"]
        );
        assert_eq!(
            scaling(4, 5),
            ["VNFD: levels: level default: aspect workers at Some(5) beyond its levels Some(3)"]
        );
    }
}
