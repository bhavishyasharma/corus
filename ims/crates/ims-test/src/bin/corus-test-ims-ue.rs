//! A SIP UE for the Kubernetes test: it registers with IMS AKA through a P-CSCF from
//! its IMS PDU session's address, then answers a call or makes one, and
//! deregisters. Each step is printed on a line of its own, which
//! deploy/test/k8s/run.sh checks; any failure exits non-zero.
//!
//! ```text
//! corus-test-ims-ue --imsi 001010000000002 --msisdn 15551230002 \
//!   --k <K> --opc <OPc> --local 10.45.128.3 --pcscf 10.201.0.1:5060 answer
//! corus-test-ims-ue ... --local 10.45.128.2 call --to tel:+15551230002
//! ```
//!
//! It answers `--calls` calls in turn, or calls each `--to` in turn.
//!
//! The call has one AMR-WB audio stream, so the P-CSCF asks the PCF for
//! its QoS over N5 (TS 29.514).

use std::net::{IpAddr, SocketAddr};
use std::process::ExitCode;
use std::time::Duration;

use clap::{Parser, Subcommand};
use corus_ims_test::{Isim, Subscriber, Ue, calls};

#[derive(Debug, Parser)]
#[command(about = "A SIP UE with IMS AKA, for the Kubernetes test")]
struct Args {
    /// The subscriber's IMSI (its IMPI and SIP IMPU follow, TS 23.003 §13).
    #[arg(long)]
    imsi: String,
    /// Its MSISDN (its tel: IMPU).
    #[arg(long)]
    msisdn: String,
    /// The ISIM's K, 32 hex digits.
    #[arg(long)]
    k: String,
    /// The ISIM's OPc, 32 hex digits.
    #[arg(long)]
    opc: String,
    /// The UE's address: its IMS PDU session's.
    #[arg(long)]
    local: IpAddr,
    /// The P-CSCF's Gm address, as the SMF gave it.
    #[arg(long)]
    pcscf: SocketAddr,
    /// How long to wait for each step, in seconds.
    #[arg(long, default_value_t = 20)]
    wait: u64,
    #[command(subcommand)]
    mode: Mode,
}

#[derive(Debug, Subcommand)]
enum Mode {
    /// Answer a call, and wait for the caller to hang up; `calls` times.
    Answer {
        #[arg(long, default_value_t = 1)]
        calls: u32,
    },
    /// Call `to`, hold the call for `hold` seconds, and hang up; for each
    /// `to` in turn.
    Call {
        #[arg(long, required = true)]
        to: Vec<String>,
        #[arg(long, default_value_t = 2)]
        hold: u64,
    },
}

#[tokio::main]
async fn main() -> ExitCode {
    let args = Args::parse();
    match run(args).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            println!("failed: {e}");
            ExitCode::FAILURE
        }
    }
}

async fn run(args: Args) -> Result<(), String> {
    let key = |name: &str, hex: &str| -> Result<[u8; 16], String> {
        hex::decode(hex)
            .ok()
            .and_then(|v| v.try_into().ok())
            .ok_or(format!("{name} is not 32 hex digits"))
    };
    let subscriber = Subscriber {
        imsi: args.imsi.clone(),
        msisdn: args.msisdn.clone(),
    };
    let wait = Duration::from_secs(args.wait);
    let mut ue = Ue::at(subscriber, args.local, args.pcscf, Duration::from_millis(500)).await;
    ue.isim = Isim::with_keys(&key("K", &args.k)?, &key("OPc", &args.opc)?);

    let registered = ue.register(600).await;
    if registered.status != 200 {
        return Err(format!("registration answered {}", registered.status));
    }
    println!("registered {} at {}", ue.subscriber.impu(), args.local);

    match args.mode {
        Mode::Answer { calls: n } => {
            for _ in 0..n {
                calls::answer(&mut ue, wait, &say).await?;
            }
        }
        Mode::Call { to, hold } => {
            for to in to {
                calls::call(&mut ue, &to, Duration::from_secs(hold), args.pcscf, wait, &say).await?;
            }
        }
    }

    let gone = ue.register(0).await;
    if gone.status != 200 {
        return Err(format!("deregistration answered {}", gone.status));
    }
    println!("deregistered");
    Ok(())
}

fn say(line: &str) {
    println!("{line}");
}
