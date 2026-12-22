//! Checks of the lab's seeds (lab/conf, lab/nrm), which run every NF on
//! one machine: no two may listen at the same address and port.

use std::collections::BTreeMap;
use std::path::Path;

/// Every address an NF listens at: its MnS (lab/conf/<nf>.toml), its SBI
/// Services' `sAP`s and its vendor data's `bind`s (lab/nrm/<nf>.json).
fn listeners(root: &Path) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(root.join("lab/conf")).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_some_and(|e| e == "toml") {
            let conf: toml::Table = toml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
            if let Some(bind) = conf.get("mns").and_then(|m| m.get("bind")).and_then(|b| b.as_str()) {
                out.push((bind.to_string(), format!("{} mns.bind", path.display())));
            }
        }
    }
    for entry in std::fs::read_dir(root.join("lab/nrm")).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_some_and(|e| e == "json") {
            let seed: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
            walk(&seed, &path.display().to_string(), &mut out);
        }
    }
    out
}

fn walk(value: &serde_json::Value, file: &str, out: &mut Vec<(String, String)>) {
    match value {
        serde_json::Value::Object(map) => {
            for (key, v) in map {
                match (key.as_str(), v) {
                    ("sAP", serde_json::Value::Object(sap)) => {
                        if let (Some(host), Some(port)) = (sap["host"].as_str(), sap["port"].as_u64()) {
                            out.push((format!("{host}:{port}"), format!("{file} sAP")));
                        }
                    }
                    ("bind", serde_json::Value::String(bind)) if !bind.is_empty() => {
                        out.push((bind.clone(), format!("{file} bind")));
                    }
                    _ => walk(v, file, out),
                }
            }
        }
        serde_json::Value::Array(items) => items.iter().for_each(|v| walk(v, file, out)),
        _ => {}
    }
}

#[test]
fn no_two_lab_nfs_listen_at_the_same_address() {
    let mut seen: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (addr, at) in listeners(&crate::workspace_root()) {
        seen.entry(addr).or_default().push(at);
    }
    let clashes: Vec<_> = seen.iter().filter(|(_, at)| at.len() > 1).collect();
    assert!(clashes.is_empty(), "{clashes:#?}");
    assert!(seen.len() > 20, "the lab's seeds: {seen:#?}");
}
