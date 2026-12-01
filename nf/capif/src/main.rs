//! CAPIF core function (TS 23.222, TS 29.222).
//!
//! `corus-capif [--config <file>]`. Without a config file, the defaults are used.
//! `corus-capif keygen` prints a new token signing key pair: the private key
//! for `signing-key`, and the public key for the API exposing functions.
//! Set `RUST_LOG` to change logging (default `info`).

use std::path::PathBuf;

use anyhow::{Context, bail};
use corus_capif::Config;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    if std::env::args().nth(1).as_deref() == Some("keygen") {
        let (signer, private) = corus_sbi::token::TokenSigner::generate();
        println!("signing-key = \"{private}\"");
        println!("# for the API exposing functions (the NEF's [capif] public-key):");
        println!("public-key = \"{}\"", signer.public_key());
        return Ok(());
    }
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
        .init();

    let config = match config_path()? {
        Some(path) => {
            let text = std::fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
            Config::from_toml(&text).with_context(|| format!("parsing {}", path.display()))?
        }
        None => Config::default(),
    };
    corus_capif::run(config, shutdown_signal()).await
}

fn config_path() -> anyhow::Result<Option<PathBuf>> {
    let mut args = std::env::args_os().skip(1);
    match (args.next(), args.next(), args.next()) {
        (None, _, _) => Ok(None),
        (Some(flag), Some(path), None) if flag == "--config" => Ok(Some(path.into())),
        _ => bail!("usage: corus-capif [--config <file>] | corus-capif keygen"),
    }
}

/// Complete on Ctrl-C or SIGTERM.
async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let term = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(_) => std::future::pending().await,
        }
    };
    #[cfg(not(unix))]
    let term = std::future::pending::<()>();
    tokio::select! {
        () = ctrl_c => {}
        () = term => {}
    }
    tracing::info!("shutting down");
}
