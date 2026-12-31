//! `cargo xtask codegen`: generate Rust code from the vendored 3GPP specs.

mod asn1;
mod errata;
mod openapi;
mod placement;
mod scopes;
mod split;

use std::path::Path;

use anyhow::Context;
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct Config {
    #[serde(rename = "sbi-models")]
    sbi_models: OpenApiTarget,
    ngap: Asn1Target,
    scopes: OpenApiTarget,
    placement: OpenApiTarget,
}

/// One module generated from ASN.1 files.
#[derive(Debug, Deserialize)]
struct Asn1Target {
    /// ASN.1 files, relative to the workspace root.
    inputs: Vec<String>,
    /// The Rust file that receives the generated module.
    output: String,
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
    let only = std::env::var("CORUS_CODEGEN_TARGET").ok();
    let wanted = |name: &str| only.as_deref().is_none_or(|o| o == name);

    if wanted("sbi-models") {
        let target = &config.sbi_models;
        let generated = openapi::generate(&root.join("specs/5g-apis"), &target.roots)?;
        let output = root.join(&target.output);
        split::write_modules(&generated, &output)?;
        eprintln!("wrote {}", output.display());
    }

    if wanted("scopes") {
        let target = &config.scopes;
        scopes::generate(&root.join("specs/5g-apis"), &target.roots, &root.join(&target.output))?;
    }

    if wanted("placement") {
        let target = &config.placement;
        placement::generate(&root.join("specs/5g-apis"), &target.roots, &root.join(&target.output))?;
    }

    if wanted("ngap") {
        let target = &config.ngap;
        let inputs: Vec<_> = target.inputs.iter().map(|i| root.join(i)).collect();
        let inputs: Vec<&Path> = inputs.iter().map(|p| p.as_path()).collect();
        let output = root.join(&target.output);
        asn1::generate(&inputs, &output)?;
        eprintln!("wrote {}", output.display());
    }
    Ok(())
}
