//! Load and overload control (TS 29.244 §6.2.8, §6.2.9; ADR 0012 step 3).
//!
//! The load metric is the share of `max-sessions` in use. From
//! `overload-threshold` percent on, the UPF is overloaded: the reduction
//! metric is how far the load is from the threshold toward 100, as a
//! percentage, valid for [`OVERLOAD_PERIOD`] and issued again half way
//! through while it lasts. Below the threshold, a metric of 0 (and a Timer
//! of 0) ends it. Each change takes the next sequence number.

use std::time::{Duration, Instant};

use corus_pfcp::ies::{LoadControl, OverloadControl};

/// How long an overload report holds, in seconds.
pub const OVERLOAD_PERIOD: u32 = 60;

#[derive(Debug)]
pub struct Load {
    max: u32,
    threshold: u8,
    sequence: u32,
    load: LoadControl,
    overload: OverloadControl,
    /// When the current overload report was issued.
    issued: Instant,
}

impl Load {
    /// For at most `max` sessions, overloaded from `threshold` percent;
    /// sequence numbers from `base` (the UPF's recovery time stamp, so
    /// that they keep growing across restarts).
    pub fn new(max: u32, threshold: u8, base: u32, now: Instant) -> Self {
        Load {
            max: max.max(1),
            threshold: threshold.min(100),
            sequence: base,
            load: LoadControl {
                sequence: base,
                metric: 0,
            },
            overload: OverloadControl {
                sequence: base,
                metric: 0,
                period: Some(0),
                aoci: true,
            },
            issued: now,
        }
    }

    /// Whether `sessions` is all the UPF takes.
    pub fn full(&self, sessions: usize) -> bool {
        sessions >= self.max as usize
    }

    /// The reduction metric at load `load`.
    fn reduction(&self, load: u8) -> u8 {
        match load {
            l if l < self.threshold => 0,
            _ if self.threshold >= 100 => 100,
            l => (u32::from(l - self.threshold) * 100 / u32::from(100 - self.threshold)).max(1) as u8,
        }
    }

    /// The information for `sessions` sessions, renewed where it changed.
    pub fn update(&mut self, sessions: usize, now: Instant) {
        let metric = (sessions.min(u32::MAX as usize) as u64 * 100 / u64::from(self.max)).min(100) as u8;
        if metric != self.load.metric {
            self.sequence = self.sequence.wrapping_add(1);
            self.load = LoadControl {
                sequence: self.sequence,
                metric,
            };
        }
        let reduction = self.reduction(metric);
        let stale =
            reduction > 0 && now.duration_since(self.issued) >= Duration::from_secs(u64::from(OVERLOAD_PERIOD / 2));
        if reduction != self.overload.metric || stale {
            self.sequence = self.sequence.wrapping_add(1);
            self.overload = OverloadControl {
                sequence: self.sequence,
                metric: reduction,
                period: Some(if reduction > 0 { OVERLOAD_PERIOD } else { 0 }),
                aoci: true,
            };
            self.issued = now;
        }
    }

    pub fn load(&self) -> LoadControl {
        self.load
    }

    pub fn overload(&self) -> OverloadControl {
        self.overload
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn load_and_overload() {
        let t0 = Instant::now();
        let mut l = Load::new(10, 80, 1000, t0);
        assert!(!l.full(9) && l.full(10));
        l.update(5, t0);
        assert_eq!(
            l.load(),
            LoadControl {
                sequence: 1001,
                metric: 50
            }
        );
        assert_eq!(l.overload().metric, 0);
        assert_eq!(l.overload().sequence, 1000, "unchanged");
        // 90%: half way from 80 to 100.
        l.update(9, t0);
        assert_eq!(l.load().metric, 90);
        let o = l.overload();
        assert_eq!((o.metric, o.period, o.aoci), (50, Some(OVERLOAD_PERIOD), true));
        assert!(o.sequence > 1001);
        // The same a moment later; issued again half way through.
        l.update(9, t0 + Duration::from_secs(1));
        assert_eq!(l.overload(), o);
        l.update(9, t0 + Duration::from_secs(30));
        assert!(l.overload().sequence > o.sequence);
        // Below the threshold: ended.
        l.update(7, t0 + Duration::from_secs(31));
        assert_eq!((l.overload().metric, l.overload().period), (0, Some(0)));
        // A threshold of 100: overloaded only when full.
        let mut full = Load::new(4, 100, 0, t0);
        full.update(3, t0);
        assert_eq!(full.overload().metric, 0);
        full.update(4, t0);
        assert_eq!(full.overload().metric, 100);
    }
}
