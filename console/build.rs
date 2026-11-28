//! Embed the TS 29.505 OpenAPI file and every file it references, directly
//! or not, so the console has the spec version this build of corus was
//! generated from. `spec-dir` in the configuration loads others instead.

use std::collections::BTreeSet;
use std::fmt::Write;
use std::path::PathBuf;

const ROOT: &str = "TS29505_Subscription_Data.yaml";

fn main() {
    let dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap()).join("../specs/5g-apis");
    let dir = dir.canonicalize().expect("specs/5g-apis");
    let mut seen = BTreeSet::new();
    let mut todo = vec![ROOT.to_string()];
    while let Some(file) = todo.pop() {
        if !seen.insert(file.clone()) {
            continue;
        }
        let path = dir.join(&file);
        println!("cargo:rerun-if-changed={}", path.display());
        let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        todo.extend(references(&text).into_iter().filter(|f| !seen.contains(f)));
    }
    let mut out = String::from(
        "/// The embedded spec files: (file name, contents).\npub static EMBEDDED: &[(&str, &str)] = &[\n",
    );
    for file in &seen {
        writeln!(
            out,
            "    ({file:?}, include_str!({:?})),",
            dir.join(file).display().to_string()
        )
        .unwrap();
    }
    out.push_str("];\n");
    std::fs::write(PathBuf::from(std::env::var("OUT_DIR").unwrap()).join("specs.rs"), out).unwrap();
}

/// The files named in `$ref`s, such as `TS29571_CommonData.yaml`.
fn references(text: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for (i, _) in text.match_indices(".yaml#") {
        let start = text[..i]
            .rfind(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.'))
            .map_or(0, |p| p + 1);
        out.insert(format!("{}.yaml", &text[start..i]));
    }
    out
}
