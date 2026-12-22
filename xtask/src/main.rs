//! Development tasks. Run with `cargo xtask <task>`.

mod codegen;
#[cfg(test)]
mod lab;
mod vnf;

use std::path::{Path, PathBuf};

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("codegen") => codegen::run(&workspace_root()),
        Some("package") => vnf::run_package(&workspace_root(), &args[1..]),
        Some("check-package") => vnf::run_check(&args[1..]),
        Some("chart") => vnf::run_chart(&workspace_root(), &args[1..]),
        _ => {
            eprintln!("usage: cargo xtask codegen\n{}", vnf::usage());
            std::process::exit(2);
        }
    }
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("xtask is inside the workspace")
        .to_path_buf()
}
