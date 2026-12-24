//! Another network at the home network's IBCF, for the
//! Kubernetes test: the entry point of a SIP trunk, which answers calls
//! from the home network or makes one into it. Each step is printed on a
//! line of its own; any failure, or a Via, Record-Route or Route that
//! shows the home network's topology (`--hidden`), exits non-zero.
//!
//! ```text
//! corus-test-sip-peer --local 127.0.0.2:5060 --ibcf 127.0.0.1:9060 \
//!   --hidden scscf.ims.mnc001.mcc001.3gppnetwork.org answer
//! corus-test-sip-peer --local 127.0.0.2:5062 --ibcf 127.0.0.1:9060 \
//!   call --from +447700900001 --to tel:+15551230002
//! ```

use std::net::SocketAddr;
use std::process::ExitCode;
use std::time::Duration;

use clap::{Parser, Subcommand};
use corus_ims_test::peer::Network;

#[derive(Debug, Parser)]
#[command(about = "Another network at the IBCF, for the Kubernetes test")]
struct Args {
    /// Where it listens (UDP and TCP): an address the IBCF counts as the
    /// peer's.
    #[arg(long)]
    local: SocketAddr,
    /// The home network's IBCF.
    #[arg(long)]
    ibcf: SocketAddr,
    /// Text that shows the home network's topology (a host's name or
    /// address), which must not appear in any Via, Record-Route or Route
    /// it receives; repeatable.
    #[arg(long)]
    hidden: Vec<String>,
    /// Its own domain.
    #[arg(long, default_value = "peer.example.net")]
    domain: String,
    /// How long to wait for each step, in seconds.
    #[arg(long, default_value_t = 20)]
    wait: u64,
    #[command(subcommand)]
    mode: Mode,
}

#[derive(Debug, Subcommand)]
enum Mode {
    /// Answer one call, and wait for the caller to hang up.
    Answer,
    /// Call `to` as `from`, hold the call for `hold` seconds, and hang up.
    Call {
        #[arg(long)]
        from: String,
        #[arg(long)]
        to: String,
        #[arg(long, default_value_t = 2)]
        hold: u64,
    },
}

/// How long the endpoint outlives the call it answered: past the
/// retransmissions of a lost response's request (T1 doubling to 2 s).
const LINGER: Duration = Duration::from_secs(4);

#[tokio::main]
async fn main() -> ExitCode {
    let args = Args::parse();
    let wait = Duration::from_secs(args.wait);
    let mut net = Network::at(args.local, args.ibcf, args.hidden, args.domain).await;
    println!("listening at {}", args.local);
    let done = match args.mode {
        Mode::Answer => {
            let done = net.answer(wait, &say).await;
            // The 200 to the BYE is only queued: the endpoint stays a
            // while, to send it and answer the BYE if it comes again,
            // rather than leave the caller to time out.
            tokio::time::sleep(LINGER).await;
            done
        }
        Mode::Call { from, to, hold } => net.call(&from, &to, Duration::from_secs(hold), wait, &say).await,
    };
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            println!("failed: {e}");
            ExitCode::FAILURE
        }
    }
}

fn say(line: &str) {
    println!("{line}");
}
