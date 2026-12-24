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
//!
//! With the MRF, calls with G.711 audio, where each UE says a tone and
//! checks the tone it hears: `barred` calls a barred number and hears the
//! announcement before the refusal; `conference` creates a conference and
//! invites others in; `answer` to an INVITE without an offer (the focus's
//! inviting it in) offers G.711, saying `--say` and checking `--hear`.

use std::net::{IpAddr, SocketAddr};
use std::process::ExitCode;
use std::time::Duration;

use clap::{Parser, Subcommand};
use corus_ims_test::audio::{self, Tones};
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
        /// The tone it says in a G.711 call, in Hz.
        #[arg(long, requires = "hear")]
        say: Option<f32>,
        /// The tone it expects to hear in a G.711 call, in Hz.
        #[arg(long, requires = "say")]
        hear: Option<f32>,
    },
    /// Call `to`, which is barred: hear the announcement, a tone of
    /// `hear` Hz, as early media, and be refused with 603.
    Barred {
        #[arg(long)]
        to: String,
        #[arg(long)]
        hear: f32,
    },
    /// Create a conference at `factory`, bring in each `invite` with a
    /// REFER, say `say` Hz and hear `hear` Hz for `hold` seconds, and
    /// leave.
    Conference {
        #[arg(long)]
        factory: String,
        #[arg(long, required = true)]
        invite: Vec<String>,
        #[arg(long)]
        say: f32,
        #[arg(long)]
        hear: f32,
        #[arg(long, default_value_t = 3)]
        hold: u64,
        /// Ask the P-CSCF's IMS-AGW for SRTP (e2ae, TS 33.328): offer
        /// RTP/SAVP with an SDES key.
        #[arg(long)]
        srtp: bool,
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
        Mode::Answer { calls: n, say: s, hear } => {
            let tones = s.zip(hear).map(|(say, hear)| Tones { say, hear });
            for _ in 0..n {
                calls::answer_with(&mut ue, wait, tones, &say).await?;
            }
        }
        Mode::Barred { to, hear } => audio::barred(&mut ue, &to, hear, args.pcscf, wait, &say).await?,
        Mode::Conference {
            factory,
            invite,
            say: s,
            hear,
            hold,
            srtp,
        } => {
            let conference = audio::Conference {
                factory,
                invite,
                tones: Tones { say: s, hear },
                hold: Duration::from_secs(hold),
                srtp,
            };
            audio::conference(&mut ue, &conference, args.pcscf, wait, &say).await?;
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
