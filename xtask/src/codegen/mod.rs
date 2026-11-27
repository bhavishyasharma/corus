//! `cargo xtask codegen`: generate Rust code from the vendored 3GPP specs.

mod errata;
mod openapi;
mod split;

use std::path::Path;

use anyhow::Context;
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct Config {
    #[serde(rename = "sbi-models")]
    sbi_models: OpenApiTarget,
}

/// One crate generated from OpenAPI files.
#[derive(Debug, Deserialize)]
struct OpenApiTarget {
    /// Directory, relative to the workspace root, that receives the generated files.
    output: String,
    /// File stems in `specs/5g-apis`, globs allowed.
    roots: Vec<String>,
}

pub fn run(root: &Path) -> anyhow::Result<()> {
    let config_path = root.join("specs/codegen.toml");
    let config: Config = toml::from_str(
        &std::fs::read_to_string(&config_path).with_context(|| format!("reading {}", config_path.display()))?,
    )?;
    let target = &config.sbi_models;
    let generated = openapi::generate(&root.join("specs/5g-apis"), &target.roots)?;
    let output = root.join(&target.output);
    split::write_modules(&generated, &output)?;
    eprintln!("wrote {}", output.display());
    Ok(())
}
