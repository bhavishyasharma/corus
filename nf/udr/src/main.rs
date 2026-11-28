//! Unified Data Repository.
//!
//! `corus-udr [--config <file>]` serves the UDR. `corus-udr [--config <file>]
//! subscriber …` provisions subscribers in the configured store.
//! Set `RUST_LOG` to change logging (default `info`).

use std::path::PathBuf;

use anyhow::{Context, bail};
use clap::{Parser, Subcommand};
use corus_udr::Config;
use corus_udr::config::StoreConfig;
use corus_udr::provision::{self, Credentials};
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(version, about = "corus Unified Data Repository")]
struct Cli {
    /// TOML configuration file; defaults apply without one.
    #[arg(long, global = true)]
    config: Option<PathBuf>,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Manage subscribers in the configured store.
    #[command(subcommand)]
    Subscriber(SubscriberCommand),
}

#[derive(Debug, Subcommand)]
enum SubscriberCommand {
    /// Add or replace a subscriber's 5G-AKA (MILENAGE) credentials.
    Add {
        /// SUPI, such as imsi-001010000000001.
        #[arg(long)]
        supi: String,
        /// Long-term key K (32 hex digits).
        #[arg(long)]
        k: String,
        /// OPc (32 hex digits).
        #[arg(long)]
        opc: String,
        /// Authentication management field (4 hex digits).
        #[arg(long, default_value = "8000")]
        amf: String,
        /// Last SQN used (12 hex digits).
        #[arg(long, default_value = "000000000000")]
        sqn: String,
    },
    /// Print a subscriber's authentication subscription as JSON.
    Show {
        #[arg(long)]
        supi: String,
    },
    /// Remove a subscriber's authentication data.
    Delete {
        #[arg(long)]
        supi: String,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
        .with_writer(std::io::stderr)
        .init();

    let config = match &cli.config {
        Some(path) => {
            let text = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
            Config::from_toml(&text).with_context(|| format!("parsing {}", path.display()))?
        }
        None => Config::default(),
    };

    match cli.command {
        None => corus_udr::run(config, shutdown_signal()).await,
        Some(Command::Subscriber(command)) => {
            if matches!(config.store, StoreConfig::Memory) {
                bail!("the configured store is in memory; provisioning needs a [store] of kind \"postgres\"");
            }
            let store = corus_udr::open_store(&config.store).await?;
            match command {
                SubscriberCommand::Add { supi, k, opc, amf, sqn } => {
                    let created = provision::add(
                        &store,
                        &Credentials {
                            supi: supi.clone(),
                            k,
                            opc,
                            amf,
                            sqn,
                        },
                    )
                    .await?;
                    println!("{} {supi}", if created { "added" } else { "replaced" });
                }
                SubscriberCommand::Show { supi } => match provision::show(&store, &supi).await? {
                    Some(doc) => println!("{}", serde_json::to_string_pretty(&doc)?),
                    None => bail!("no subscriber {supi}"),
                },
                SubscriberCommand::Delete { supi } => {
                    if !provision::delete(&store, &supi).await? {
                        bail!("no subscriber {supi}");
                    }
                    println!("deleted {supi}");
                }
            }
            Ok(())
        }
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
