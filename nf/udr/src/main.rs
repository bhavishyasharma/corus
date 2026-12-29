//! Unified Data Repository.
//!
//! `corus-udr --config <bootstrap.toml>` serves the UDR's provisioning MnS
//! and runs the UDR once its EM has created its `UdrFunction` (ADR 0006).
//! `corus-udr --config <bootstrap.toml> subscriber …` provisions
//! subscribers in the store of the bootstrap's `[deployment.store]`, and
//! `corus-udr --config <bootstrap.toml> shared-data …` the data they share,
//! and `corus-udr --config <bootstrap.toml> group …` groups of them.
//! Set `RUST_LOG` to change logging (default `info`).

use std::path::PathBuf;

use anyhow::{Context, bail};
use clap::{Parser, Subcommand};
use corus_crypto::protection::{ProtectionKey, ProtectionKeys};
use corus_mns::host::Bootstrap;
use corus_udr::config::StoreConfig;
use corus_udr::groups;
use corus_udr::managed::{Deployment, Udr};
use corus_udr::protect;
use corus_udr::provision::{self, Credentials, OperatorCode, Profile};
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(version, about = "corus Unified Data Repository")]
struct Cli {
    /// The bootstrap file (TOML). Required.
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
    /// Manage the data that subscribers' data refers to (TS 29.503
    /// `SharedData`) in the configured store.
    #[command(subcommand)]
    SharedData(SharedDataCommand),
    /// Manage groups of subscribers in the configured store.
    #[command(subcommand)]
    Group(GroupCommand),
}

#[derive(Debug, Subcommand)]
enum GroupCommand {
    /// Add a group, or replace the AFs of one.
    Set {
        /// The external group ID, such as extgroupid-meters@example.com.
        #[arg(long)]
        external_id: String,
        /// The internal group ID (TS 23.003 §19.9), such as
        /// 0000000a-001-01-01.
        #[arg(long)]
        internal_id: String,
        /// An AF that may have the group's IDs translated (repeatable);
        /// without any, every AF may.
        #[arg(long = "allowed-af")]
        allowed_afs: Vec<String>,
    },
    /// Put a subscriber in a group.
    AddMember {
        #[arg(long)]
        external_id: String,
        #[arg(long)]
        supi: String,
    },
    /// Take a subscriber out of a group.
    RemoveMember {
        #[arg(long)]
        external_id: String,
        #[arg(long)]
        supi: String,
    },
    /// Print the groups and their members as JSON.
    Show,
    /// Remove a group. Its members stay, without it.
    Delete {
        #[arg(long)]
        external_id: String,
    },
}

#[derive(Debug, Subcommand)]
enum SharedDataCommand {
    /// Add or replace shared data. Those subscribed to it, or to the data
    /// of a subscriber that refers to it, are notified.
    Set {
        /// A file with one `SharedData` as JSON; standard input if `-`.
        #[arg(long)]
        file: PathBuf,
    },
    /// Print all shared data as JSON.
    Show,
    /// Remove shared data. Subscribers that refer to it go without.
    Delete {
        /// The shared data ID, such as 00101-gold.
        #[arg(long)]
        id: String,
    },
}

/// The JSON in a file, or on standard input if `-`.
fn json_of(file: &std::path::Path) -> anyhow::Result<serde_json::Value> {
    let text = if file.as_os_str() == "-" {
        std::io::read_to_string(std::io::stdin())?
    } else {
        std::fs::read_to_string(file).with_context(|| format!("reading {}", file.display()))?
    };
    Ok(serde_json::from_str(&text)?)
}

/// `<ID>=<file>`: a key that protects subscribers' keys, 32 octets in hex;
/// standard input if the file is `-`.
#[derive(Debug, Clone)]
struct KeyArg {
    id: String,
    file: PathBuf,
}

impl std::str::FromStr for KeyArg {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        match s.split_once('=') {
            Some((id, file)) if !id.is_empty() && !file.is_empty() => Ok(KeyArg {
                id: id.into(),
                file: file.into(),
            }),
            _ => Err("not <ID>=<file>".into()),
        }
    }
}

impl KeyArg {
    fn read(&self) -> anyhow::Result<ProtectionKey> {
        let key = if self.file.as_os_str() == "-" {
            ProtectionKey::from_hex(&self.id, &std::io::read_to_string(std::io::stdin())?)
        } else {
            ProtectionKey::from_file(&self.id, &self.file)
        };
        key.with_context(|| format!("protection key {}", self.id))
    }
}

/// The configured store, for provisioning.
async fn store(deployment: &Deployment) -> anyhow::Result<corus_udr::SubscriberStore> {
    if matches!(deployment.store, StoreConfig::Memory) {
        bail!("the store is in memory; provisioning needs a [deployment.store] of kind \"postgres\"");
    }
    corus_udr::open_store(&deployment.store).await
}

#[derive(Debug, Subcommand)]
enum SubscriberCommand {
    /// Add or replace a subscriber's credentials for 5G-AKA or EAP-AKA',
    /// with MILENAGE (`--opc`) or TUAK (`--topc`).
    Add(Box<AddArgs>),
    /// Set a subscriber's policy data (TS 29.519): its subscriber
    /// categories, for each slice and DNN. The PCF is notified of the
    /// change.
    Policy {
        #[arg(long)]
        supi: String,
        /// A subscribed S-NSSAI, `sst` or `sst:sd` (repeatable).
        #[arg(long = "slice", default_values_t = ["1".to_string()])]
        slices: Vec<String>,
        /// A subscribed DNN (repeatable).
        #[arg(long = "dnn", default_values_t = ["internet".to_string()])]
        dnns: Vec<String>,
        /// A subscriber category (repeatable); none clears them.
        #[arg(long = "subscriber-category")]
        categories: Vec<String>,
    },
    /// Set a subscriber's IMS subscription (ADR 0020). The IMPI and a SIP
    /// IMPU are derived from the IMSI (TS 23.003 §13), and a tel: IMPU from
    /// the MSISDN.
    Ims {
        #[arg(long)]
        supi: String,
        /// The home network's MNC, 2 or 3 digits.
        #[arg(long, required_unless_present = "remove")]
        mnc: Option<String>,
        /// A shared iFC set the S-CSCF applies, by ID (repeatable).
        #[arg(long = "ifc-set")]
        ifc_sets: Vec<u64>,
        /// Another public identity, a sip: or tel:+ URI (repeatable).
        #[arg(long = "impu")]
        impus: Vec<String>,
        /// How many registrations may exist at once.
        #[arg(long)]
        max_registrations: Option<u32>,
        /// Remove the IMS subscription instead.
        #[arg(long, conflicts_with_all = ["mnc", "ifc_sets", "impus", "max_registrations"])]
        remove: bool,
    },
    /// Have a subscriber traced (TS 32.422, signalling-based activation),
    /// or no longer. The NFs that serve it are told.
    Trace {
        #[arg(long)]
        supi: String,
        /// A file with the `TraceData` (TS 29.571) as JSON; standard input
        /// if `-`.
        #[arg(long, required_unless_present_any = ["shared", "remove"])]
        file: Option<PathBuf>,
        /// The ID of the shared data that has the trace data, instead.
        #[arg(long, conflicts_with = "file")]
        shared: Option<String>,
        /// End the trace instead.
        #[arg(long, conflicts_with_all = ["file", "shared"])]
        remove: bool,
    },
    /// Protect the keys (K, OPc, TOPc) of all subscribers in the store: those in
    /// the clear, and those protected with an old key. Give the UDMs the
    /// key first; they need the old ones until this is done.
    ProtectKeys {
        /// The key to protect them with, as for `add`.
        #[arg(long, value_name = "ID=FILE")]
        protection_key: KeyArg,
        /// A key that some are protected with now (repeatable).
        #[arg(long, value_name = "ID=FILE")]
        old_protection_key: Vec<KeyArg>,
    },
    /// Print a subscriber's data as JSON.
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

#[derive(Debug, clap::Args)]
struct AddArgs {
    /// SUPI, such as imsi-001010000000001 or nai-alice@example.com.
    #[arg(long)]
    supi: String,
    /// Long-term key K (32 hex digits; or 64, with TUAK).
    #[arg(long)]
    k: String,
    /// OPc (32 hex digits), for MILENAGE.
    #[arg(long, required_unless_present = "topc")]
    opc: Option<String>,
    /// TOPc (64 hex digits), for TUAK.
    #[arg(long, conflicts_with = "opc")]
    topc: Option<String>,
    /// The UDM's name for the parameters of the subscriber's TUAK
    /// (`algorithmId`): `tuak`, or one of its configuration.
    #[arg(long, requires = "topc", default_value = provision::TUAK)]
    tuak_parameters: String,
    /// Protect K and OPc or TOPc in the store with the key in a file, 32 octets in
    /// hex; standard input if `-`. The UDM needs the key, under the same ID. Without it they are
    /// stored in the clear.
    #[arg(long, value_name = "ID=FILE")]
    protection_key: Option<KeyArg>,
    /// Authentication management field (4 hex digits).
    #[arg(long, default_value = "8000")]
    amf: String,
    /// Last SQN used (12 hex digits).
    #[arg(long, default_value = "000000000000")]
    sqn: String,
    /// Authenticate with EAP-AKA' rather than 5G-AKA.
    #[arg(long)]
    eap_aka_prime: bool,
    /// The subscriber may use AKMA (TS 33.535).
    #[arg(long)]
    akma: bool,
    /// A subscribed S-NSSAI, `sst` or `sst:sd` (repeatable).
    #[arg(long = "slice", default_values_t = ["1".to_string()])]
    slices: Vec<String>,
    /// A subscribed DNN; the first is the default (repeatable).
    #[arg(long = "dnn", default_values_t = ["internet".to_string()])]
    dnns: Vec<String>,
    /// UE-AMBR, both directions, as a TS 29.571 bit rate.
    #[arg(long, default_value = "1 Gbps")]
    ue_ambr: String,
    /// Session-AMBR of each DNN, both directions.
    #[arg(long, default_value = "1 Gbps")]
    session_ambr: String,
    /// The subscriber's MSISDN (digits, with country code); with one, the
    /// subscriber has SMS over NAS.
    #[arg(long)]
    msisdn: Option<String>,
    /// A subscriber category for the PCF's rules (repeatable). With
    /// any, the subscriber gets policy data (TS 29.519).
    #[arg(long = "subscriber-category")]
    categories: Vec<String>,
    /// A TAC (4 or 6 hex digits) where the subscriber may use services;
    /// with any, only those (repeatable).
    #[arg(long = "allowed-tac")]
    allowed_tacs: Vec<String>,
    /// A TAC where the subscriber may not use services (repeatable).
    #[arg(long = "not-allowed-tac")]
    not_allowed_tacs: Vec<String>,
    /// A TAC the subscriber may not use at all (repeatable).
    #[arg(long = "forbidden-tac")]
    forbidden_tacs: Vec<String>,
    /// A RAT the subscriber may not use, such as EUTRA (repeatable).
    #[arg(long = "restricted-rat")]
    restricted_rats: Vec<String>,
    /// A subscribed slice subject to network slice-specific authentication
    /// and authorization (repeatable).
    #[arg(long = "nssaa-slice")]
    nssaa_slices: Vec<String>,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
        .with_writer(std::io::stderr)
        .init();

    let Some(path) = &cli.config else {
        bail!("usage: corus-udr --config <bootstrap.toml> [subscriber …|shared-data …|group …]");
    };
    let text = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let bootstrap = Bootstrap::from_toml(&text).with_context(|| format!("parsing {}", path.display()))?;
    let deployment: Deployment = toml::Value::Table(bootstrap.deployment.clone())
        .try_into()
        .with_context(|| format!("{}: [deployment]", path.display()))?;

    match cli.command {
        None => corus_mns::host::run(Udr, bootstrap, shutdown_signal()).await,
        Some(Command::SharedData(command)) => {
            let store = store(&deployment).await?;
            match command {
                SharedDataCommand::Set { file } => {
                    let doc = json_of(&file).context("shared data")?;
                    let (id, created) = provision::set_shared_data(&store, doc).await?;
                    println!("{} {id}", if created { "added" } else { "replaced" });
                }
                SharedDataCommand::Show => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&provision::shared_data(&store).await?)?
                    );
                }
                SharedDataCommand::Delete { id } => {
                    if !provision::delete_shared_data(&store, &id).await? {
                        bail!("no shared data {id}");
                    }
                    println!("deleted {id}");
                }
            }
            Ok(())
        }
        Some(Command::Group(command)) => {
            let store = store(&deployment).await?;
            match command {
                GroupCommand::Set {
                    external_id,
                    internal_id,
                    allowed_afs,
                } => {
                    let created = groups::set(&store, &external_id, &internal_id, &allowed_afs).await?;
                    println!("{} {external_id}", if created { "added" } else { "replaced" });
                }
                GroupCommand::AddMember { external_id, supi } => {
                    match groups::set_member(&store, &external_id, &supi, true).await? {
                        true => println!("added {supi} to {external_id}"),
                        false => println!("{supi} was in {external_id} already"),
                    }
                }
                GroupCommand::RemoveMember { external_id, supi } => {
                    if !groups::set_member(&store, &external_id, &supi, false).await? {
                        bail!("{supi} is not in {external_id}");
                    }
                    println!("removed {supi} from {external_id}");
                }
                GroupCommand::Show => {
                    let mut all = groups::all(&store).await?;
                    for group in &mut all {
                        let members = store
                            .group_members(group["intGroupId"].as_str().unwrap_or_default())
                            .await?;
                        group["members"] = members.into_iter().map(|(supi, _)| supi).collect();
                    }
                    println!("{}", serde_json::to_string_pretty(&all)?);
                }
                GroupCommand::Delete { external_id } => {
                    if !groups::delete(&store, &external_id).await? {
                        bail!("no group {external_id}");
                    }
                    println!("deleted {external_id}");
                }
            }
            Ok(())
        }
        Some(Command::Subscriber(command)) => {
            let store = store(&deployment).await?;
            match command {
                SubscriberCommand::Add(args) => {
                    let AddArgs {
                        supi,
                        k,
                        opc,
                        topc,
                        tuak_parameters,
                        protection_key,
                        amf,
                        sqn,
                        eap_aka_prime,
                        akma,
                        slices,
                        dnns,
                        ue_ambr,
                        session_ambr,
                        msisdn,
                        categories,
                        allowed_tacs,
                        not_allowed_tacs,
                        forbidden_tacs,
                        restricted_rats,
                        nssaa_slices,
                    } = *args;
                    let protection = protection_key.map(|k| k.read()).transpose()?;
                    if protection.is_none() {
                        tracing::warn!(%supi, "no --protection-key: K and OPc or TOPc are stored in the clear");
                    }
                    let created = provision::add_with(
                        &store,
                        &Credentials {
                            supi: supi.clone(),
                            k,
                            opc: OperatorCode::new(opc, topc.clone(), topc.map(|_| tuak_parameters))?,
                            amf,
                            sqn,
                            eap_aka_prime,
                            akma,
                        },
                        protection.as_ref(),
                    )
                    .await?;
                    if !categories.is_empty() {
                        provision::set_policy(&store, &supi, &slices, &dnns, &categories).await?;
                    }
                    let profile = Profile {
                        slices,
                        dnns,
                        ue_ambr,
                        session_ambr,
                        msisdn,
                        allowed_tacs,
                        not_allowed_tacs,
                        forbidden_tacs,
                        restricted_rats,
                        nssaa_slices,
                        ..Default::default()
                    };
                    provision::set_profile(&store, &supi, &profile).await?;
                    println!("{} {supi}", if created { "added" } else { "replaced" });
                }
                SubscriberCommand::Policy {
                    supi,
                    slices,
                    dnns,
                    categories,
                } => {
                    if provision::show(&store, &supi).await?.is_none() {
                        bail!("no subscriber {supi}");
                    }
                    provision::set_policy(&store, &supi, &slices, &dnns, &categories).await?;
                    println!("policy data set for {supi}");
                }
                SubscriberCommand::Ims {
                    supi,
                    mnc,
                    ifc_sets,
                    impus,
                    max_registrations,
                    remove,
                } => {
                    if provision::show(&store, &supi).await?.is_none() {
                        bail!("no subscriber {supi}");
                    }
                    if remove {
                        if !provision::delete_ims(&store, &supi).await? {
                            bail!("{supi} has no IMS subscription");
                        }
                        println!("IMS subscription removed for {supi}");
                    } else {
                        let ims = provision::Ims {
                            mnc: mnc.unwrap_or_default(),
                            ifc_sets,
                            impus,
                            max_simultaneous_registrations: max_registrations,
                        };
                        provision::set_ims(&store, &supi, &ims).await?;
                        println!("IMS subscription set for {supi}");
                    }
                }
                SubscriberCommand::Trace { supi, file, shared, .. } => {
                    if provision::show(&store, &supi).await?.is_none() {
                        bail!("no subscriber {supi}");
                    }
                    let trace = match (file, shared) {
                        (Some(file), _) => Some(json_of(&file).context("trace data")?),
                        (None, shared) => shared.map(Into::into),
                    };
                    let done = if trace.is_some() { "set" } else { "removed" };
                    provision::set_trace(&store, &supi, trace).await?;
                    println!("trace data {done} for {supi}");
                }
                SubscriberCommand::ProtectKeys {
                    protection_key,
                    old_protection_key,
                } => {
                    let old = old_protection_key
                        .iter()
                        .map(KeyArg::read)
                        .collect::<anyhow::Result<Vec<_>>>()?;
                    let result =
                        protect::protect_all(&store, &protection_key.read()?, &ProtectionKeys::new(old)?).await?;
                    println!(
                        "protected {}, {} already were, {} failed",
                        result.done,
                        result.already,
                        result.failed.len()
                    );
                    for (supi, reason) in &result.failed {
                        eprintln!("{supi}: {reason}");
                    }
                    if !result.failed.is_empty() {
                        bail!("some subscribers' keys are as they were");
                    }
                }
                SubscriberCommand::Show { supi } => {
                    let all = provision::show_all(&store, &supi).await?;
                    if all.is_empty() {
                        bail!("no subscriber {supi}");
                    }
                    println!("{}", serde_json::to_string_pretty(&all)?);
                }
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
