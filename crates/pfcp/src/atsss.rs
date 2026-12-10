//! ATSSS IEs (TS 29.244 §5.2.7, §5.20): Multi-Access Rules, ATSSS
//! control information and parameters, and access availability.

use std::net::{Ipv4Addr, Ipv6Addr};

use crate::ies::{far_id, read_uint, urr_id};
use crate::types::ie as t;
use crate::{Error, Ie};

/// Steering Functionality values (§8.2.124).
pub mod functionality {
    pub const ATSSS_LL: u8 = 0;
    pub const MPTCP: u8 = 1;
    pub const MPQUIC_UDP: u8 = 2;
    pub const MPQUIC_IP: u8 = 3;
    pub const MPQUIC_E: u8 = 4;
}

/// Steering Mode values (§8.2.125).
pub mod mode {
    pub const ACTIVE_STANDBY: u8 = 0;
    pub const SMALLEST_DELAY: u8 = 1;
    pub const LOAD_BALANCING: u8 = 2;
    pub const PRIORITY_BASED: u8 = 3;
    pub const REDUNDANT: u8 = 4;
}

/// Priority values (§8.2.127).
pub mod priority {
    pub const ACTIVE: u8 = 0;
    pub const STANDBY: u8 = 1;
    pub const NO_STANDBY: u8 = 2;
    pub const HIGH: u8 = 3;
    pub const LOW: u8 = 4;
    pub const PRIMARY: u8 = 5;
    pub const SECONDARY: u8 = 6;
}

/// Steering Mode Indicator flags (§8.2.197).
pub mod indicator {
    /// Autonomous load balancing allowed.
    pub const ALBI: u8 = 0x01;
    /// UE assistance allowed.
    pub const UEAI: u8 = 0x02;
}

/// The two accesses of an MA PDU session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Access {
    ThreeGpp,
    NonThreeGpp,
}

impl Access {
    /// The Access Type value of Access Availability Information
    /// (Table 8.2.153-1).
    pub fn value(self) -> u8 {
        match self {
            Access::ThreeGpp => 0,
            Access::NonThreeGpp => 1,
        }
    }

    pub fn from_value(v: u8) -> Option<Self> {
        match v {
            0 => Some(Access::ThreeGpp),
            1 => Some(Access::NonThreeGpp),
            _ => None,
        }
    }

    /// The other access.
    pub fn other(self) -> Self {
        match self {
            Access::ThreeGpp => Access::NonThreeGpp,
            Access::NonThreeGpp => Access::ThreeGpp,
        }
    }
}

/// A 4-bit value in the low half of a one-octet IE.
fn half(ty: u16, value: u8) -> Ie {
    Ie::new(ty, vec![value & 0x0f])
}

fn read_half(ie: &Ie) -> Result<u8, Error> {
    ie.octets()
        .and_then(|o| o.first())
        .map(|o| o & 0x0f)
        .ok_or(Error::Invalid("empty IE"))
}

fn read_octet(ie: &Ie) -> Result<u8, Error> {
    ie.octets()
        .and_then(|o| o.first())
        .copied()
        .ok_or(Error::Invalid("empty IE"))
}

/// MAR ID (§8.2.123).
pub fn mar_id(id: u16) -> Ie {
    Ie::new(t::MAR_ID, id.to_be_bytes().to_vec())
}

pub fn read_mar_id(ie: &Ie) -> Result<u16, Error> {
    match ie.octets() {
        Some([a, b, ..]) => Ok(u16::from_be_bytes([*a, *b])),
        _ => Err(Error::Invalid("MAR ID length")),
    }
}

/// Access Forwarding Action Information (Tables 7.5.2.8-2 and -3): the
/// FAR sending one access's downlink traffic, and its share or rank.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AccessForwarding {
    pub far_id: u32,
    /// Load Balancing: the percentage over this access.
    pub weight: Option<u8>,
    /// Active-Standby, Priority-based (and Redundant): see [`priority`].
    pub priority: Option<u8>,
    /// URRs measuring this access's traffic only.
    pub urr_ids: Vec<u32>,
    pub rat_type: Option<u8>,
}

impl AccessForwarding {
    fn children(&self) -> Vec<Ie> {
        let mut ies = vec![far_id(self.far_id)];
        ies.extend(self.weight.map(|w| Ie::new(t::WEIGHT, vec![w])));
        ies.extend(self.priority.map(|p| half(t::PRIORITY, p)));
        ies.extend(self.urr_ids.iter().map(|&u| urr_id(u)));
        ies.extend(self.rat_type.map(|r| Ie::new(t::RAT_TYPE, vec![r])));
        ies
    }

    /// As 3GPP (IE 166) or Non-3GPP (IE 167) Access Forwarding Action
    /// Information.
    pub fn to_ie(&self, access: Access) -> Ie {
        let ty = match access {
            Access::ThreeGpp => t::_3GPP_ACCESS_FORWARDING_ACTION_INFORMATION,
            Access::NonThreeGpp => t::NON_3GPP_ACCESS_FORWARDING_ACTION_INFORMATION,
        };
        Ie::grouped(ty, self.children())
    }

    pub fn from_ie(ie: &Ie) -> Result<Self, Error> {
        let far = ie
            .child(t::FAR_ID)
            .ok_or(Error::Invalid("no FAR ID in Access Forwarding Action Information"))?;
        let mut a = AccessForwarding {
            far_id: read_uint(far)? as u32,
            ..Default::default()
        };
        a.apply(ie)?;
        Ok(a)
    }

    /// Apply the IEs present in `ie` (an Update Access Forwarding Action
    /// Information changes only those; its URR IDs are the full list).
    pub fn apply(&mut self, ie: &Ie) -> Result<(), Error> {
        if let Some(f) = ie.child(t::FAR_ID) {
            self.far_id = read_uint(f)? as u32;
        }
        if let Some(w) = ie.child(t::WEIGHT) {
            // Values above 100 are taken as 0 (§8.2.126).
            self.weight = Some(Some(read_octet(w)?).filter(|w| *w <= 100).unwrap_or(0));
        }
        if let Some(p) = ie.child(t::PRIORITY) {
            self.priority = Some(read_half(p)?);
        }
        if ie.child(t::URR_ID).is_some() {
            self.urr_ids = ie
                .all(t::URR_ID)
                .map(|u| read_uint(u).map(|v| v as u32))
                .collect::<Result<_, _>>()?;
        }
        if let Some(r) = ie.child(t::RAT_TYPE) {
            self.rat_type = Some(read_octet(r)?);
        }
        Ok(())
    }
}

/// Thresholds (§8.2.196): a maximum RTT and/or packet loss rate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Thresholds {
    pub rtt_ms: Option<u16>,
    /// Percent, 0 to 100.
    pub plr: Option<u8>,
}

impl Thresholds {
    pub fn to_ie(&self) -> Ie {
        let mut o = vec![u8::from(self.rtt_ms.is_some()) | u8::from(self.plr.is_some()) << 1];
        if let Some(r) = self.rtt_ms {
            o.extend_from_slice(&r.to_be_bytes());
        }
        if let Some(p) = self.plr {
            o.push(p);
        }
        Ie::new(t::THRESHOLDS, o)
    }

    pub fn from_ie(ie: &Ie) -> Result<Self, Error> {
        let o = ie.octets().ok_or(Error::Invalid("grouped Thresholds"))?;
        let flags = *o.first().ok_or(Error::Invalid("empty Thresholds"))?;
        let mut at = 1;
        let mut th = Thresholds::default();
        if flags & 0x01 != 0 {
            let r = o.get(at..at + 2).ok_or(Error::Invalid("Thresholds RTT"))?;
            th.rtt_ms = Some(u16::from_be_bytes([r[0], r[1]]));
            at += 2;
        }
        if flags & 0x02 != 0 {
            let p = *o.get(at).ok_or(Error::Invalid("Thresholds PLR"))?;
            th.plr = Some(if p <= 100 { p } else { 0 });
        }
        Ok(th)
    }
}

/// A Multi-Access Rule, as Create MAR (Table 7.5.2.8-1) gives it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mar {
    pub id: u16,
    pub functionality: u8,
    pub mode: u8,
    pub three_gpp: Option<AccessForwarding>,
    pub non_three_gpp: Option<AccessForwarding>,
    pub thresholds: Option<Thresholds>,
    /// [`indicator`] flags.
    pub indicator: u8,
}

impl Mar {
    pub fn to_ie(&self) -> Ie {
        let mut ies = vec![
            mar_id(self.id),
            half(t::STEERING_FUNCTIONALITY, self.functionality),
            half(t::STEERING_MODE, self.mode),
        ];
        ies.extend(self.three_gpp.as_ref().map(|a| a.to_ie(Access::ThreeGpp)));
        ies.extend(self.non_three_gpp.as_ref().map(|a| a.to_ie(Access::NonThreeGpp)));
        ies.extend(self.thresholds.map(|th| th.to_ie()));
        if self.indicator != 0 {
            ies.push(Ie::new(t::STEERING_MODE_INDICATOR, vec![self.indicator]));
        }
        Ie::grouped(t::CREATE_MAR, ies)
    }

    pub fn from_ie(ie: &Ie) -> Result<Self, Error> {
        let need = |ty, what| ie.child(ty).ok_or(Error::Invalid(what));
        Ok(Mar {
            id: read_mar_id(need(t::MAR_ID, "no MAR ID")?)?,
            functionality: read_half(need(t::STEERING_FUNCTIONALITY, "no Steering Functionality")?)?,
            mode: read_half(need(t::STEERING_MODE, "no Steering Mode")?)?,
            three_gpp: ie
                .child(t::_3GPP_ACCESS_FORWARDING_ACTION_INFORMATION)
                .map(AccessForwarding::from_ie)
                .transpose()?,
            non_three_gpp: ie
                .child(t::NON_3GPP_ACCESS_FORWARDING_ACTION_INFORMATION)
                .map(AccessForwarding::from_ie)
                .transpose()?,
            thresholds: ie.child(t::THRESHOLDS).map(Thresholds::from_ie).transpose()?,
            indicator: ie
                .child(t::STEERING_MODE_INDICATOR)
                .map(read_octet)
                .transpose()?
                .unwrap_or(0)
                & 0x03,
        })
    }

    /// Apply an Update MAR (Table 7.5.4.16-1). An access's update with a
    /// null length removes it: the UE has left that access.
    pub fn update(&mut self, ie: &Ie) -> Result<(), Error> {
        if let Some(f) = ie.child(t::STEERING_FUNCTIONALITY) {
            self.functionality = read_half(f)?;
        }
        if let Some(m) = ie.child(t::STEERING_MODE) {
            self.mode = read_half(m)?;
        }
        for (update, create, slot) in [
            (
                t::UPDATE_3GPP_ACCESS_FORWARDING_ACTION_INFORMATION,
                t::_3GPP_ACCESS_FORWARDING_ACTION_INFORMATION,
                &mut self.three_gpp,
            ),
            (
                t::UPDATE_NON_3GPP_ACCESS_FORWARDING_ACTION_INFORMATION,
                t::NON_3GPP_ACCESS_FORWARDING_ACTION_INFORMATION,
                &mut self.non_three_gpp,
            ),
        ] {
            if let Some(u) = ie.child(update) {
                if u.children().is_empty() {
                    *slot = None;
                } else {
                    slot.as_mut()
                        .ok_or(Error::Invalid("update of an access not provisioned"))?
                        .apply(u)?;
                }
            }
            if let Some(c) = ie.child(create) {
                *slot = Some(AccessForwarding::from_ie(c)?);
            }
        }
        if let Some(th) = ie.child(t::THRESHOLDS) {
            self.thresholds = Some(Thresholds::from_ie(th)?);
        }
        if let Some(i) = ie.child(t::STEERING_MODE_INDICATOR) {
            self.indicator = read_octet(i)? & 0x03;
        }
        Ok(())
    }
}

/// An Update MAR IE: `id` and what changes, built by the CP function.
pub fn update_mar(id: u16, mut ies: Vec<Ie>) -> Ie {
    ies.insert(0, mar_id(id));
    Ie::grouped(t::UPDATE_MAR, ies)
}

/// Remove MAR (Table 7.5.4.15-1).
pub fn remove_mar(id: u16) -> Ie {
    Ie::grouped(t::REMOVE_MAR, vec![mar_id(id)])
}

/// An Update Access Forwarding Action Information with a null length:
/// the access is gone.
pub fn remove_access(access: Access) -> Ie {
    let ty = match access {
        Access::ThreeGpp => t::UPDATE_3GPP_ACCESS_FORWARDING_ACTION_INFORMATION,
        Access::NonThreeGpp => t::UPDATE_NON_3GPP_ACCESS_FORWARDING_ACTION_INFORMATION,
    };
    Ie::grouped(ty, vec![])
}

/// Provide ATSSS Control Information (Table 7.5.2.10-1), as far as
/// ATSSS-LL and the PMF go.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AtsssControl {
    /// ATSSS-LL Control Information, LLI.
    pub atsss_ll: bool,
    /// MPTCP Control Information present (the UPF does not provide it).
    pub mptcp: bool,
    /// MPQUIC Control Information present (the UPF does not provide it).
    pub mpquic: bool,
    pub pmf: Option<PmfControl>,
}

/// PMF Control Information (§8.2.156).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PmfControl {
    /// DRTTI: no PMF RTT measurements.
    pub no_rtt: bool,
    /// PQPM: per QoS flow measurements, over these QoS flows.
    pub qfis: Vec<u8>,
}

impl AtsssControl {
    pub fn to_ie(&self) -> Ie {
        let mut ies = Vec::new();
        if self.atsss_ll {
            ies.push(Ie::new(t::ATSSS_LL_CONTROL_INFORMATION, vec![0x01]));
        }
        if let Some(p) = &self.pmf {
            let pqpm = !p.qfis.is_empty();
            let mut o = vec![0x01 | u8::from(p.no_rtt) << 1 | u8::from(pqpm) << 2];
            if pqpm {
                o.push(p.qfis.len() as u8);
                o.extend(p.qfis.iter().map(|q| q & 0x3f));
            }
            ies.push(Ie::new(t::PMF_CONTROL_INFORMATION, o));
        }
        Ie::grouped(t::PROVIDE_ATSSS_CONTROL_INFORMATION, ies)
    }

    pub fn from_ie(ie: &Ie) -> Result<Self, Error> {
        let flag = |ty| -> Result<Option<u8>, Error> { ie.child(ty).map(read_octet).transpose() };
        let pmf = match ie.child(t::PMF_CONTROL_INFORMATION) {
            None => None,
            Some(p) => {
                let o = p.octets().ok_or(Error::Invalid("grouped PMF Control Information"))?;
                let flags = *o.first().ok_or(Error::Invalid("empty PMF Control Information"))?;
                if flags & 0x01 == 0 {
                    None
                } else {
                    let qfis = if flags & 0x04 != 0 {
                        let n = usize::from(*o.get(1).ok_or(Error::Invalid("PMF Control Information QFIs"))?);
                        o.get(2..2 + n)
                            .ok_or(Error::Invalid("PMF Control Information QFIs"))?
                            .iter()
                            .map(|q| q & 0x3f)
                            .collect()
                    } else {
                        Vec::new()
                    };
                    Some(PmfControl {
                        no_rtt: flags & 0x02 != 0,
                        qfis,
                    })
                }
            }
        };
        Ok(AtsssControl {
            atsss_ll: flag(t::ATSSS_LL_CONTROL_INFORMATION)?.is_some_and(|f| f & 0x01 != 0),
            mptcp: ie.child(t::MPTCP_CONTROL_INFORMATION).is_some(),
            mpquic: ie.child(t::MPQUIC_CONTROL_INFORMATION).is_some(),
            pmf,
        })
    }
}

/// PMF Address Information (§8.2.159), for an IP PDU session: the PMF's
/// address and its UDP port per access.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PmfAddress {
    pub ipv4: Option<Ipv4Addr>,
    pub ipv6: Option<Ipv6Addr>,
    pub port_3gpp: u16,
    pub port_non_3gpp: u16,
}

impl PmfAddress {
    pub fn to_ie(&self) -> Ie {
        let mut o = vec![u8::from(self.ipv4.is_some()) | u8::from(self.ipv6.is_some()) << 1];
        if let Some(a) = self.ipv4 {
            o.extend_from_slice(&a.octets());
        }
        if let Some(a) = self.ipv6 {
            o.extend_from_slice(&a.octets());
        }
        o.extend_from_slice(&self.port_3gpp.to_be_bytes());
        o.extend_from_slice(&self.port_non_3gpp.to_be_bytes());
        Ie::new(t::PMF_ADDRESS_INFORMATION, o)
    }

    pub fn from_ie(ie: &Ie) -> Result<Self, Error> {
        let o = ie.octets().ok_or(Error::Invalid("grouped PMF Address Information"))?;
        let short = || Error::Invalid("PMF Address Information length");
        let flags = *o.first().ok_or_else(short)?;
        let mut at = 1;
        let ipv4 = if flags & 0x01 != 0 {
            let a = o.get(at..at + 4).ok_or_else(short)?;
            at += 4;
            Some(Ipv4Addr::new(a[0], a[1], a[2], a[3]))
        } else {
            None
        };
        let ipv6 = if flags & 0x02 != 0 {
            let a: [u8; 16] = o.get(at..at + 16).ok_or_else(short)?.try_into().expect("16 octets");
            at += 16;
            Some(Ipv6Addr::from(a))
        } else {
            None
        };
        let p = o.get(at..at + 4).ok_or_else(short)?;
        Ok(PmfAddress {
            ipv4,
            ipv6,
            port_3gpp: u16::from_be_bytes([p[0], p[1]]),
            port_non_3gpp: u16::from_be_bytes([p[2], p[3]]),
        })
    }
}

/// ATSSS Control Parameters (Table 7.5.3.7-1), as far as ATSSS-LL and
/// the PMF go: the PMF's addresses, for the session (`None`) and per QoS
/// flow.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AtsssParameters {
    pub atsss_ll: bool,
    pub pmf: Vec<(Option<u8>, PmfAddress)>,
}

impl AtsssParameters {
    pub fn to_ie(&self) -> Ie {
        let mut ies = Vec::new();
        if self.atsss_ll {
            ies.push(Ie::grouped(
                t::ATSSS_LL_PARAMETERS,
                vec![Ie::new(t::ATSSS_LL_INFORMATION, vec![0x01])],
            ));
        }
        for (qfi, address) in &self.pmf {
            let mut children = vec![address.to_ie()];
            children.extend(qfi.map(crate::ies::qfi));
            ies.push(Ie::grouped(t::PMF_PARAMETERS, children));
        }
        Ie::grouped(t::ATSSS_CONTROL_PARAMETERS, ies)
    }

    pub fn from_ie(ie: &Ie) -> Result<Self, Error> {
        let atsss_ll = ie
            .child(t::ATSSS_LL_PARAMETERS)
            .and_then(|p| p.child(t::ATSSS_LL_INFORMATION))
            .map(read_octet)
            .transpose()?
            .is_some_and(|f| f & 0x01 != 0);
        let pmf = ie
            .all(t::PMF_PARAMETERS)
            .map(|p| {
                let address = PmfAddress::from_ie(
                    p.child(t::PMF_ADDRESS_INFORMATION)
                        .ok_or(Error::Invalid("no PMF Address Information"))?,
                )?;
                let qfi = p.child(t::QFI).map(read_octet).transpose()?.map(|q| q & 0x3f);
                Ok((qfi, address))
            })
            .collect::<Result<_, Error>>()?;
        Ok(AtsssParameters { atsss_ll, pmf })
    }
}

/// Access Availability Information (§8.2.153).
pub fn access_availability(access: Access, available: bool) -> Ie {
    Ie::new(
        t::ACCESS_AVAILABILITY_INFORMATION,
        vec![access.value() | u8::from(available) << 2],
    )
}

pub fn read_access_availability(ie: &Ie) -> Result<(Access, bool), Error> {
    let o = read_octet(ie)?;
    let access = Access::from_value(o & 0x03).ok_or(Error::Invalid("Access Type"))?;
    let available = match (o >> 2) & 0x03 {
        0 => false,
        1 => true,
        _ => return Err(Error::Invalid("Availability Status")),
    };
    Ok((access, available))
}

/// Access Availability Report (Table 7.5.8.6-2), in a Session Report.
pub fn access_availability_report(access: Access, available: bool) -> Ie {
    Ie::grouped(
        t::ACCESS_AVAILABILITY_REPORT,
        vec![access_availability(access, available)],
    )
}

/// Access Availability Control Information (Table 7.5.2.9-2) with RRCA:
/// report changes of access availability.
pub fn access_availability_control() -> Ie {
    Ie::grouped(
        t::ACCESS_AVAILABILITY_CONTROL_INFORMATION,
        vec![Ie::new(t::REQUESTED_ACCESS_AVAILABILITY_INFORMATION, vec![0x01])],
    )
}

/// Whether an SRR's Access Availability Control Information asks for
/// reports (RRCA).
pub fn reports_access_availability(ie: &Ie) -> bool {
    ie.child(t::REQUESTED_ACCESS_AVAILABILITY_INFORMATION)
        .and_then(|r| r.octets())
        .and_then(|o| o.first())
        .is_some_and(|o| o & 0x01 != 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mar() {
        let mar = Mar {
            id: 1,
            functionality: functionality::ATSSS_LL,
            mode: mode::LOAD_BALANCING,
            three_gpp: Some(AccessForwarding {
                far_id: 2,
                weight: Some(70),
                urr_ids: vec![5, 6],
                ..Default::default()
            }),
            non_three_gpp: Some(AccessForwarding {
                far_id: 3,
                weight: Some(30),
                ..Default::default()
            }),
            thresholds: Some(Thresholds {
                rtt_ms: Some(50),
                plr: Some(2),
            }),
            indicator: 0,
        };
        let ie = mar.to_ie();
        let decoded = Ie::decode_list(&encode(&ie)).unwrap();
        assert_eq!(Mar::from_ie(&decoded[0]).unwrap(), mar);

        // Update: the non-3GPP access leaves; 3GPP gets a new weight and
        // loses its URRs' list to one URR.
        let mut updated = mar.clone();
        updated
            .update(&update_mar(
                1,
                vec![
                    remove_access(Access::NonThreeGpp),
                    Ie::grouped(
                        t::UPDATE_3GPP_ACCESS_FORWARDING_ACTION_INFORMATION,
                        vec![Ie::new(t::WEIGHT, vec![100]), urr_id(5)],
                    ),
                    Ie::new(t::STEERING_MODE, vec![mode::ACTIVE_STANDBY]),
                ],
            ))
            .unwrap();
        assert_eq!(updated.mode, mode::ACTIVE_STANDBY);
        assert_eq!(updated.non_three_gpp, None);
        let three = updated.three_gpp.unwrap();
        assert_eq!((three.far_id, three.weight, three.urr_ids), (2, Some(100), vec![5]));
        // A weight above 100 is 0.
        let mut a = AccessForwarding::default();
        a.apply(&Ie::grouped(166, vec![Ie::new(t::WEIGHT, vec![150])])).unwrap();
        assert_eq!(a.weight, Some(0));
    }

    #[test]
    fn control_and_parameters() {
        let control = AtsssControl {
            atsss_ll: true,
            pmf: Some(PmfControl {
                no_rtt: true,
                qfis: vec![5, 9],
            }),
            ..Default::default()
        };
        assert_eq!(AtsssControl::from_ie(&control.to_ie()).unwrap(), control);
        let params = AtsssParameters {
            atsss_ll: true,
            pmf: vec![
                (
                    None,
                    PmfAddress {
                        ipv4: Some(Ipv4Addr::new(10, 45, 255, 254)),
                        ipv6: Some("fd00::1".parse().unwrap()),
                        port_3gpp: 40000,
                        port_non_3gpp: 40001,
                    },
                ),
                (
                    Some(5),
                    PmfAddress {
                        ipv4: Some(Ipv4Addr::new(10, 45, 255, 254)),
                        ipv6: None,
                        port_3gpp: 40002,
                        port_non_3gpp: 40003,
                    },
                ),
            ],
        };
        let decoded = Ie::decode_list(&encode(&params.to_ie())).unwrap();
        assert_eq!(AtsssParameters::from_ie(&decoded[0]).unwrap(), params);
    }

    #[test]
    fn access_availability_ies() {
        let ie = access_availability(Access::NonThreeGpp, true);
        assert_eq!(ie.octets(), Some(&[0x05][..]));
        assert_eq!(read_access_availability(&ie).unwrap(), (Access::NonThreeGpp, true));
        assert_eq!(
            read_access_availability(&access_availability(Access::ThreeGpp, false)).unwrap(),
            (Access::ThreeGpp, false)
        );
        assert!(reports_access_availability(&access_availability_control()));
        let th = Thresholds {
            rtt_ms: None,
            plr: Some(3),
        };
        assert_eq!(Thresholds::from_ie(&th.to_ie()).unwrap(), th);
    }

    fn encode(ie: &Ie) -> Vec<u8> {
        let m = crate::Message::new(1, Some(1), 1, vec![ie.clone()]);
        let bytes = m.encode().unwrap();
        // The header (16 octets with a SEID) before the IEs.
        bytes[16..].to_vec()
    }
}
