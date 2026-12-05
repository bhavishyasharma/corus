//! A stand-in for an operator's EM, for labs and tests only (ADR 0006
//! §10): it creates an NF's managed objects through the NF's provisioning
//! MnS, as an EM does after the NF is instantiated (TS 28.511 §4.4.1;
//! TS 28.531 §7.10).
//!
//! `corus-test-em <MnS root> <ManagedElement.json>…` PUTs each
//! `ManagedElement` (with everything it contains) to
//! `<MnS root>/ManagedElement=<id>`, waiting up to 10 s for the NF to
//! listen. The MnS root is such as `http://127.0.0.1:7900/ProvMnS/v19`.
//!
//! `--tls <dir>` first: reach an "https" MnS root with mutually
//! authenticated TLS, presenting `<dir>/tls.crt` (key `<dir>/tls.key`) and
//! trusting `<dir>/ca.crt`, the files of a Kubernetes TLS Secret.
//! `--resolve <host>=<ip>`: reach `<host>` at `<ip>`, e.g. the MnS's Service
//! name, which its certificate names, through a port-forward.

use std::time::Duration;

use anyhow::{Context, bail};
use serde_json::Value;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let mut args = std::env::args().skip(1).peekable();
    let usage = "usage: corus-test-em [--tls <dir>] [--resolve <host>=<ip>]… <MnS root> <ManagedElement.json>…";
    let mut tls = None;
    let mut resolve = Vec::new();
    loop {
        match args.peek().map(String::as_str) {
            Some("--tls") => {
                args.next();
                let dir = std::path::PathBuf::from(args.next().context(usage)?);
                tls = Some(corus_sbi::tls::Tls::load(corus_sbi::tls::TlsConfig {
                    certificate: dir.join("tls.crt"),
                    private_key: dir.join("tls.key"),
                    trust_anchors: dir.join("ca.crt"),
                })?);
            }
            Some("--resolve") => {
                args.next();
                let arg = args.next().context(usage)?;
                let (host, ip) = arg.split_once('=').context(usage)?;
                let ip: std::net::IpAddr = ip.parse().with_context(|| format!("--resolve {arg}"))?;
                // The port is the URL's.
                resolve.push((host.to_string(), std::net::SocketAddr::new(ip, 0)));
            }
            _ => break,
        }
    }
    let root = args.next().context(usage)?;
    let files: Vec<String> = args.collect();
    if files.is_empty() {
        bail!(usage);
    }
    corus_sbi::tls::crypto_provider();
    let mut http = reqwest::Client::builder();
    for (host, addr) in &resolve {
        http = http.resolve(host, *addr);
    }
    if let Some(tls) = &tls {
        http = http.tls_backend_preconfigured(tls.client_config_any_http());
    }
    let http = http.build()?;
    for file in files {
        let text = std::fs::read_to_string(&file).with_context(|| format!("reading {file}"))?;
        let me: Value = serde_json::from_str(&text).with_context(|| format!("parsing {file}"))?;
        let id = me["id"]
            .as_str()
            .with_context(|| format!("{file}: the ManagedElement needs an id"))?;
        let url = format!("{}/ManagedElement={id}", root.trim_end_matches('/'));
        let mut tries = 0;
        let response = loop {
            match http.put(&url).json(&me).send().await {
                Ok(r) => break r,
                Err(e) if tries < 100 => {
                    tries += 1;
                    if tries == 1 {
                        eprintln!("waiting for {url}: {e}");
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                Err(e) => return Err(e).with_context(|| format!("PUT {url}")),
            }
        };
        let status = response.status();
        let body = response.text().await.unwrap_or_default();
        if !status.is_success() {
            bail!("PUT {url}: {status}: {body}");
        }
        println!("{status} ManagedElement={id}");
    }
    Ok(())
}
