//! corus operator console.
//!
//! `corus-console [--config <file>]` serves the console. `corus-console
//! token --name <operator>` makes a bearer token and the configuration
//! entry that accepts it. Set `RUST_LOG` to change logging (default `info`).

use std::path::PathBuf;

use anyhow::Context;
use clap::{Parser, Subcommand};
use corus_console::{Config, Console};
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(version, about = "corus operator console")]
struct Cli {
    /// TOML configuration file; defaults apply without one.
    #[arg(long, global = true)]
    config: Option<PathBuf>,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Make an operator's bearer token.
    Token {
        #[arg(long)]
        name: String,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
        .with_writer(std::io::stderr)
        .init();
    if let Some(Command::Token { name }) = cli.command {
        let (token, hash) = corus_console::auth::new_token()?;
        println!("token: {token}\n\n[[operators]]\nname = {name:?}\ntoken-sha256 = \"{hash}\"");
        return Ok(());
    }
    let config = match &cli.config {
        Some(path) => {
            let text = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
            Config::from_toml(&text).with_context(|| format!("parsing {}", path.display()))?
        }
        None => Config::default(),
    };
    if config.operators.is_empty() {
        tracing::warn!("no [[operators]] configured; the API is open to local users");
    }
    let console = Console::start(&config).await?;
    let listener = tokio::net::TcpListener::bind(config.bind)
        .await
        .with_context(|| format!("binding {}", config.bind))?;
    corus_console::serve(listener, console, async {
        let _ = tokio::signal::ctrl_c().await;
    })
    .await
}
