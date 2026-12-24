//! The fast path on Linux, with aya.

use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use anyhow::Context;
use aya::maps::{HashMap, MapData, PerCpuHashMap, PerCpuValues};
use aya::programs::{SchedClassifier, TcAttachType, tc};
use corus_media::relay::{FastPath, FastStats, Forward};
use corus_media_common::{Key, PROGRAM, RULES_MAP, Rule, STATS_MAP, Stats};

use crate::{ifindex, key, rule};

/// The TC program on the relay's interfaces, and its maps.
pub struct Tc {
    // Keeps the program attached.
    _ebpf: Mutex<aya::Ebpf>,
    rules: Mutex<HashMap<MapData, [u8; Key::SIZE], [u8; Rule::SIZE]>>,
    stats: Mutex<PerCpuHashMap<MapData, [u8; Key::SIZE], [u8; Stats::SIZE]>>,
    cpus: usize,
}

impl fmt::Debug for Tc {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tc").field("cpus", &self.cpus).finish_non_exhaustive()
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl Tc {
    /// Loads the program from `object` and attaches it to the ingress of
    /// each of `interfaces`.
    pub fn load(object: &Path, interfaces: &[String]) -> anyhow::Result<Tc> {
        let mut ebpf = aya::Ebpf::load_file(object).with_context(|| format!("loading {}", object.display()))?;
        let program: &mut SchedClassifier = ebpf
            .program_mut(PROGRAM)
            .with_context(|| format!("no program {PROGRAM}"))?
            .try_into()?;
        program.load().context("the kernel refused the media relay program")?;
        for name in interfaces {
            let index = ifindex(name)?;
            // TCX (Linux 6.6) needs no qdisc; netlink attachment needs
            // clsact, which may already be there.
            let _ = tc::qdisc_add_clsact(index);
            program
                .attach(index, TcAttachType::Ingress)
                .with_context(|| format!("attaching the media relay program to {name}"))?;
        }
        let rules = HashMap::try_from(
            ebpf.take_map(RULES_MAP)
                .with_context(|| format!("no map {RULES_MAP}"))?,
        )?;
        let stats = PerCpuHashMap::try_from(
            ebpf.take_map(STATS_MAP)
                .with_context(|| format!("no map {STATS_MAP}"))?,
        )?;
        let cpus = aya::util::nr_cpus()
            .map_err(|(what, e)| anyhow::anyhow!("{what}: {e}"))?
            .get() as usize;
        tracing::info!(interfaces = ?interfaces, "media fast path attached");
        Ok(Tc {
            _ebpf: Mutex::new(ebpf),
            rules: Mutex::new(rules),
            stats: Mutex::new(stats),
            cpus,
        })
    }
}

/// CLOCK_MONOTONIC in nanoseconds, the clock of `bpf_ktime_get_ns`.
fn monotonic_ns() -> u64 {
    let t = rustix::time::clock_gettime(rustix::time::ClockId::Monotonic);
    (t.tv_sec as u64).saturating_mul(1_000_000_000) + t.tv_nsec as u64
}

impl FastPath for Tc {
    fn set(&self, to: SocketAddr, forward: &Forward) -> io::Result<()> {
        let k = key(to).to_bytes();
        // Counts stay across a rule's changes; a new key starts at zero.
        let mut stats = lock(&self.stats);
        if stats.get(&k, 0).is_err() {
            let zero = PerCpuValues::try_from(vec![[0u8; Stats::SIZE]; self.cpus])?;
            stats.insert(&k, zero, 0).map_err(io::Error::other)?;
        }
        lock(&self.rules)
            .insert(&k, &rule(forward).to_bytes(), 0)
            .map_err(io::Error::other)
    }

    fn remove(&self, to: SocketAddr) {
        let k = key(to).to_bytes();
        let _ = lock(&self.rules).remove(&k);
        let _ = lock(&self.stats).remove(&k);
    }

    fn stats(&self, to: SocketAddr) -> Option<FastStats> {
        let values = lock(&self.stats).get(&key(to).to_bytes(), 0).ok()?;
        let mut total = Stats::default();
        for v in values.iter() {
            let s = Stats::from_bytes(v);
            total.packets += s.packets;
            total.octets += s.octets;
            total.last_ns = total.last_ns.max(s.last_ns);
        }
        let last = (total.last_ns != 0).then(|| {
            let ago = Duration::from_nanos(monotonic_ns().saturating_sub(total.last_ns));
            Instant::now().checked_sub(ago).unwrap_or_else(Instant::now)
        });
        Some(FastStats {
            packets: total.packets,
            octets: total.octets,
            last,
        })
    }
}
