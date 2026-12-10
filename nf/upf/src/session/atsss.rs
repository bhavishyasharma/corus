//! ATSSS on the UPF (TS 29.244 §5.20, ADR 0014): an MA PDU session's
//! Multi-Access Rules, the state of its two accesses, and how much of each
//! of its QoS flows' downlink goes over 3GPP access.
//!
//! The share folds the steering mode, the accesses' availability, their
//! measurements, the weights, UE assistance and the thresholds into one
//! percentage, which the datapath compares a per-flow hash with
//! (TS 24.193 §6.1.3.1 for the modes).

use std::collections::BTreeMap;
use std::time::Duration;

use corus_pfcp::atsss::{Access, AccessForwarding, AtsssControl, Mar, Thresholds, indicator, mode, priority};
use corus_upf_common::NO_ACCESS;

/// An MA PDU session's ATSSS state; empty for any other session.
#[derive(Debug, Clone)]
pub(super) struct MultiAccess {
    /// Its MARs, by MAR ID.
    pub mars: BTreeMap<u16, Mar>,
    /// What the SMF asked for in Provide ATSSS Control Information.
    pub control: Option<AtsssControl>,
    /// The PMF's UDP ports given to the session, for the session (`None`)
    /// and per QoS flow: [3GPP access, non-3GPP access].
    pub pmf_ports: Vec<(Option<u8>, [u16; 2])>,
    /// Whether each access is available, by [`index`]. It is until the
    /// SMF (Access Availability Information) or the UE (ACCESS REPORT) says
    /// it is not.
    pub available: [bool; 2],
    /// The latest measurements of each access: round trip time and packet
    /// loss rate (percent).
    pub rtt: [Option<Duration>; 2],
    pub plr: [Option<u8>; 2],
    /// The UE's downlink split while it assists (UAD, TS 24.193 §5.5.3):
    /// the percentage over 3GPP access.
    pub ue_split: Option<u8>,
}

impl Default for MultiAccess {
    fn default() -> Self {
        MultiAccess {
            mars: BTreeMap::new(),
            control: None,
            pmf_ports: Vec::new(),
            available: [true; 2],
            rtt: [None; 2],
            plr: [None; 2],
            ue_split: None,
        }
    }
}

/// The index of an access in [`MultiAccess`]'s arrays.
pub(super) fn index(access: Access) -> usize {
    match access {
        Access::ThreeGpp => 0,
        Access::NonThreeGpp => 1,
    }
}

/// The share that sends everything over `access`.
fn all_over(access: Access) -> u8 {
    match access {
        Access::ThreeGpp => 100,
        Access::NonThreeGpp => 0,
    }
}

impl MultiAccess {
    /// Whether the session is an MA PDU session: it has MARs, or an
    /// uplink tunnel over non-3GPP access.
    pub fn is_multi_access(&self, pdrs: &BTreeMap<u16, super::Pdr>) -> bool {
        !self.mars.is_empty() || pdrs.values().any(|p| p.access == Access::NonThreeGpp)
    }

    /// The MAR's Access Forwarding Action Information of `access`.
    pub fn forwarding(mar: &Mar, access: Access) -> Option<&AccessForwarding> {
        match access {
            Access::ThreeGpp => mar.three_gpp.as_ref(),
            Access::NonThreeGpp => mar.non_three_gpp.as_ref(),
        }
    }

    /// The share over 3GPP access of the downlink of a QoS flow steered by
    /// `mar`, in percent, or [`NO_ACCESS`]. `usable` says, by [`index`],
    /// whether each access's FAR forwards down a tunnel.
    ///
    /// Only accesses that are in the MAR, usable and available count.
    /// When none is available, the usable ones still are: availability
    /// may be stale, and the tunnels are there.
    pub fn share(&self, mar: &Mar, usable: [bool; 2]) -> u32 {
        let present = [
            mar.three_gpp.is_some() && usable[0],
            mar.non_three_gpp.is_some() && usable[1],
        ];
        let up = [present[0] && self.available[0], present[1] && self.available[1]];
        let up = if up == [false, false] { present } else { up };
        match up {
            [false, false] => NO_ACCESS,
            [true, false] => 100,
            [false, true] => 0,
            [true, true] => u32::from(self.split(mar)),
        }
    }

    /// The share when both accesses are usable, by the steering mode.
    fn split(&self, mar: &Mar) -> u8 {
        let over = |access: Access| {
            let i = index(access);
            exceeds(mar.thresholds.as_ref(), self.rtt[i], self.plr[i])
        };
        // The access whose priority is `wanted`, if only one has it.
        let with_priority = |wanted: u8| {
            let has = |a| Self::forwarding(mar, a).and_then(|f| f.priority) == Some(wanted);
            match (has(Access::ThreeGpp), has(Access::NonThreeGpp)) {
                (true, false) => Some(Access::ThreeGpp),
                (false, true) => Some(Access::NonThreeGpp),
                _ => None,
            }
        };
        match mar.mode {
            // The active access; the standby one when the active one is
            // over the thresholds and it is not.
            mode::ACTIVE_STANDBY => {
                let active = with_priority(priority::ACTIVE).unwrap_or(Access::ThreeGpp);
                if over(active) && !over(active.other()) {
                    all_over(active.other())
                } else {
                    all_over(active)
                }
            }
            // The access with the smaller RTT; 3GPP access until both are
            // measured.
            mode::SMALLEST_DELAY => match self.rtt {
                [Some(a), Some(b)] if b < a => 0,
                _ => 100,
            },
            // By the weights (or the UE's split), unless one access is over
            // the thresholds and the other is not.
            mode::LOAD_BALANCING => match (over(Access::ThreeGpp), over(Access::NonThreeGpp)) {
                (true, false) => 0,
                (false, true) => 100,
                _ => self.weight(mar),
            },
            // The high-priority access; half the flows spill onto the low
            // one while the high one is over the thresholds and the low
            // one is not.
            mode::PRIORITY_BASED => {
                let high = with_priority(priority::HIGH)
                    .or_else(|| with_priority(priority::LOW).map(Access::other))
                    .unwrap_or(Access::ThreeGpp);
                if over(high) && !over(high.other()) {
                    50
                } else {
                    all_over(high)
                }
            }
            _ => 100,
        }
    }

    /// The Load Balancing share: the UE's split while it assists and the
    /// MAR allows it (UEAI), else the 3GPP access's weight.
    fn weight(&self, mar: &Mar) -> u8 {
        if mar.indicator & indicator::UEAI != 0
            && let Some(split) = self.ue_split
        {
            return split.min(100);
        }
        match (
            mar.three_gpp.as_ref().and_then(|f| f.weight),
            mar.non_three_gpp.as_ref().and_then(|f| f.weight),
        ) {
            (Some(w), _) => w.min(100),
            (None, Some(w)) => 100 - w.min(100),
            (None, None) => 50,
        }
    }
}

/// Whether an access's measurements exceed the thresholds; one without a
/// measurement does not (TS 24.193 §6.1.3.1 NOTE 4).
fn exceeds(thresholds: Option<&Thresholds>, rtt: Option<Duration>, plr: Option<u8>) -> bool {
    let Some(th) = thresholds else {
        return false;
    };
    let rtt_over = matches!((th.rtt_ms, rtt), (Some(limit), Some(r)) if r > Duration::from_millis(u64::from(limit)));
    let plr_over = matches!((th.plr, plr), (Some(limit), Some(p)) if p > limit);
    rtt_over || plr_over
}

#[cfg(test)]
mod tests {
    use super::*;
    use corus_pfcp::atsss::functionality;

    fn access(far_id: u32, weight: Option<u8>, priority: Option<u8>) -> Option<AccessForwarding> {
        Some(AccessForwarding {
            far_id,
            weight,
            priority,
            urr_ids: Vec::new(),
            rat_type: None,
        })
    }

    fn mar(mode: u8, three: Option<AccessForwarding>, non: Option<AccessForwarding>) -> Mar {
        Mar {
            id: 1,
            functionality: functionality::ATSSS_LL,
            mode,
            three_gpp: three,
            non_three_gpp: non,
            thresholds: None,
            indicator: 0,
        }
    }

    const BOTH: [bool; 2] = [true, true];

    #[test]
    fn active_standby_follows_availability() {
        let m = mar(
            mode::ACTIVE_STANDBY,
            access(1, None, Some(priority::STANDBY)),
            access(2, None, Some(priority::ACTIVE)),
        );
        let mut s = MultiAccess::default();
        assert_eq!(s.share(&m, BOTH), 0);
        s.available[1] = false;
        assert_eq!(s.share(&m, BOTH), 100);
        // Neither available: the usable ones still are.
        s.available[0] = false;
        assert_eq!(s.share(&m, BOTH), 0);
        assert_eq!(s.share(&m, [false, false]), NO_ACCESS);
        // Only one access in the MAR.
        let one = mar(mode::ACTIVE_STANDBY, access(1, None, Some(priority::ACTIVE)), None);
        assert_eq!(MultiAccess::default().share(&one, BOTH), 100);
    }

    #[test]
    fn load_balancing_weights_thresholds_and_ue_assistance() {
        let mut m = mar(
            mode::LOAD_BALANCING,
            access(1, Some(70), None),
            access(2, Some(30), None),
        );
        let mut s = MultiAccess::default();
        assert_eq!(s.share(&m, BOTH), 70);
        m.three_gpp.as_mut().unwrap().weight = None;
        assert_eq!(s.share(&m, BOTH), 70);
        m.thresholds = Some(Thresholds {
            rtt_ms: Some(50),
            plr: Some(2),
        });
        s.rtt = [Some(Duration::from_millis(80)), Some(Duration::from_millis(20))];
        assert_eq!(s.share(&m, BOTH), 0);
        s.rtt = [Some(Duration::from_millis(80)), Some(Duration::from_millis(90))];
        assert_eq!(s.share(&m, BOTH), 70);
        s.rtt = [None, None];
        s.plr = [Some(1), Some(5)];
        assert_eq!(s.share(&m, BOTH), 100);
        // UE assistance only with UEAI.
        m.thresholds = None;
        s.ue_split = Some(20);
        assert_eq!(s.share(&m, BOTH), 70);
        m.indicator = indicator::UEAI;
        assert_eq!(s.share(&m, BOTH), 20);
    }

    #[test]
    fn smallest_delay_and_priority_based() {
        let m = mar(mode::SMALLEST_DELAY, access(1, None, None), access(2, None, None));
        let mut s = MultiAccess::default();
        assert_eq!(s.share(&m, BOTH), 100);
        s.rtt = [Some(Duration::from_millis(30)), Some(Duration::from_millis(10))];
        assert_eq!(s.share(&m, BOTH), 0);

        let mut m = mar(
            mode::PRIORITY_BASED,
            access(1, None, Some(priority::LOW)),
            access(2, None, Some(priority::HIGH)),
        );
        m.thresholds = Some(Thresholds {
            rtt_ms: None,
            plr: Some(3),
        });
        let mut s = MultiAccess::default();
        assert_eq!(s.share(&m, BOTH), 0);
        s.plr = [Some(0), Some(10)];
        assert_eq!(s.share(&m, BOTH), 50);
        s.available[1] = false;
        assert_eq!(s.share(&m, BOTH), 100);
        // The high-priority access's FAR does not forward.
        assert_eq!(MultiAccess::default().share(&m, [true, false]), 100);
    }
}
