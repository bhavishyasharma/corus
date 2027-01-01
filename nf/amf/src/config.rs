//! AMF configuration, read from a TOML file.

use std::net::SocketAddr;

use corus_nas::types::{PlmnId, SNssai};
use corus_sbi::nrf::NrfConfig;
use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Config {
    /// The AMF name sent to gNBs in NG Setup.
    pub amf_name: String,
    pub guami: GuamiConfig,
    /// Tracking area codes this AMF serves, in the GUAMI's PLMN.
    pub tacs: Vec<u32>,
    /// The registration area a UE is given (its TAI list): every TAC this
    /// AMF serves, or only the UE's current one, so that it makes a
    /// mobility registration update in each new tracking area.
    pub registration_area: RegistrationArea,
    /// Network slices this AMF serves.
    pub slices: Vec<SliceConfig>,
    /// Local area data networks: each DNN's LADN service area (TS 23.501
    /// §5.6.5), as TACs in the GUAMI's PLMN.
    pub ladns: Vec<LadnConfig>,
    pub n2: N2Config,
    pub sbi: SbiConfig,
    pub nrf: Option<NrfConfig>,
    pub ausf: AusfConfig,
    pub smf: SmfConfig,
    pub udm: UdmConfig,
    pub pcf: PcfConfig,
    pub nssf: NssfConfig,
    pub nssaaf: NssaafConfig,
    pub lmf: LmfConfig,
    pub smsf: SmsfConfig,
    pub eir: EirConfig,
    pub udsf: UdsfConfig,
    pub security: SecurityConfig,
    pub timers: TimerConfig,
    /// The ARP priority levels (1 to this) whose downlink pages the UE with
    /// Paging Priority (TS 23.502 §4.2.3.3, TS 38.413 §9.3.1.78): level `n`
    /// as priolevel `n` (8 at most). 0, the default, sends none.
    pub paging_priority_arp: u8,
    /// IMS voice over PS sessions over 3GPP access is supported (5GS
    /// network feature support, TS 24.501 §9.11.3.5): set only where the
    /// IMS is reachable from the UE's sessions. Default off.
    pub ims_voice_over_ps: bool,
    /// The local time zone of the area this AMF serves, as a TS 29.571
    /// `TimeZone` (`+05:30`, or `-08:00+1` with an hour of daylight saving
    /// time): the SMFs hear it as the UE's (`ueTimeZone`, TS 29.502).
    pub time_zone: Option<String>,
    /// Emergency services, and the Emergency Configuration Data (TS 23.501
    /// §5.16.4).
    pub emergency: EmergencyConfig,
    /// Overload control (TS 23.501 §5.19.5).
    pub overload: OverloadConfig,
}

/// Emergency services (TS 23.501 §5.16.4): whether the AMF supports them
/// (EMC in the 5GS network feature support, emergency registration), and
/// its Emergency Configuration Data: the S-NSSAI and DNN of emergency PDU
/// sessions, and an SMF for them instead of one found through the NRF.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct EmergencyConfig {
    pub supported: bool,
    /// The emergency S-NSSAI; without, the AMF's first slice.
    pub slice: Option<SliceConfig>,
    /// The emergency DNN, to find the SMF that serves it; the SMF uses its
    /// own emergency DNN in any case.
    pub dnn: Option<String>,
    /// The emergency SMF's API root.
    pub smf: Option<String>,
    /// Emergency services for UEs that are not authenticated (TS 33.501
    /// §10.2.2), where local regulation allows: a UE known by its IMEI, or
    /// one whose authentication fails, is registered for emergency
    /// services with the null algorithms NEA0 and NIA0.
    pub unauthenticated: bool,
}

/// Overload control (TS 23.501 §5.19.5): when the AMF serves this many
/// registered UEs, it is overloaded. It tells its gNBs (OVERLOAD START,
/// TS 38.413 §8.7.6) and rejects new registrations and UE-initiated
/// service requests with #22 and a back-off timer (T3346, TS 24.501
/// §5.3.9), but for emergency services and answers to paging; below the
/// stop level, it tells the gNBs it no longer is (OVERLOAD STOP).
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct OverloadConfig {
    /// Registered UEs at which the AMF is overloaded; none: never.
    pub ue_limit: Option<usize>,
    /// Below this percentage of the limit, overload ends.
    pub stop_percent: u8,
    /// What the gNBs are to do (TS 38.413 §9.3.1.105): reject non-emergency
    /// mobile originated data transfer (0), reject RRC connection
    /// signalling (1), permit emergency sessions and mobile terminated
    /// services only (2), or high priority sessions and mobile terminated
    /// services only (3).
    pub action: u8,
    /// The percentage of signalling the gNBs are to cut (1 to 99,
    /// TS 38.413 §9.3.1.106); none: as the action says.
    pub traffic_load_reduction: Option<u8>,
    /// The NAS back-off timer T3346, in seconds.
    pub t3346: u64,
}

impl Default for OverloadConfig {
    fn default() -> Self {
        OverloadConfig {
            ue_limit: None,
            stop_percent: 90,
            action: 0,
            traffic_load_reduction: None,
            // TS 24.501 §10.2: 15 to 30 minutes is typical.
            t3346: 15 * 60,
        }
    }
}

impl Default for Config {
    fn default() -> Self {
        Config {
            amf_name: "corus-amf".into(),
            guami: GuamiConfig::default(),
            tacs: vec![1],
            registration_area: RegistrationArea::All,
            slices: vec![SliceConfig { sst: 1, sd: None }],
            ladns: Vec::new(),
            n2: N2Config::default(),
            sbi: SbiConfig::default(),
            nrf: None,
            ausf: AusfConfig::default(),
            smf: SmfConfig::default(),
            udm: UdmConfig::default(),
            pcf: PcfConfig::default(),
            nssf: NssfConfig::default(),
            nssaaf: NssaafConfig::default(),
            lmf: LmfConfig::default(),
            smsf: SmsfConfig::default(),
            eir: EirConfig::default(),
            udsf: UdsfConfig::default(),
            security: SecurityConfig::default(),
            timers: TimerConfig::default(),
            paging_priority_arp: 0,
            ims_voice_over_ps: false,
            time_zone: None,
            emergency: EmergencyConfig::default(),
            overload: OverloadConfig::default(),
        }
    }
}

/// A local area data network and its service area.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct LadnConfig {
    pub dnn: String,
    pub tacs: Vec<u32>,
}

impl LadnConfig {
    /// The UE's presence in the service area, as a TS 29.571
    /// `PresenceState`, by its TAC.
    pub fn presence(&self, tac: Option<u32>) -> &'static str {
        match tac {
            Some(tac) if self.tacs.contains(&tac) => "IN_AREA",
            Some(_) => "OUT_OF_AREA",
            None => "UNKNOWN",
        }
    }
}

/// This AMF's GUAMI (TS 23.003 §2.10.1).
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct GuamiConfig {
    pub mcc: String,
    pub mnc: String,
    /// The NID, if the AMF is an SNPN's, which the PLMN ID and it identify
    /// (ADR 0027).
    pub nid: Option<String>,
    pub region_id: u8,
    /// 10 bits.
    pub set_id: u16,
    /// 6 bits.
    pub pointer: u8,
}

impl Default for GuamiConfig {
    fn default() -> Self {
        GuamiConfig {
            mcc: "001".into(),
            mnc: "01".into(),
            nid: None,
            region_id: 1,
            set_id: 1,
            pointer: 0,
        }
    }
}

impl GuamiConfig {
    pub fn plmn(&self) -> PlmnId {
        PlmnId::new(&self.mcc, &self.mnc)
    }

    /// The NID, in lower case, as it is compared.
    pub fn nid(&self) -> Option<String> {
        self.nid.as_deref().map(str::to_ascii_lowercase)
    }

    /// The AMF's network as a `PlmnIdNid` (TS 29.571): a PLMN ID, with the
    /// NID if it is an SNPN's.
    pub fn network(&self) -> serde_json::Value {
        let mut id = serde_json::json!({ "mcc": self.mcc, "mnc": self.mnc });
        if let Some(nid) = self.nid() {
            id["nid"] = nid.into();
        }
        id
    }

    /// A `Tai` (TS 29.571) of the AMF's network.
    pub fn tai(&self, tac: u32) -> serde_json::Value {
        crate::ue::tai_json(&self.plmn(), tac, self.nid().as_deref())
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct SliceConfig {
    pub sst: u8,
    /// Slice differentiator, 6 hex digits.
    pub sd: Option<String>,
}

impl SliceConfig {
    pub fn s_nssai(&self) -> anyhow::Result<SNssai> {
        let sd = match &self.sd {
            Some(sd) => Some(
                hex::decode(sd)
                    .ok()
                    .and_then(|v| <[u8; 3]>::try_from(v).ok())
                    .ok_or_else(|| anyhow::anyhow!("slice differentiator {sd:?} is not 6 hex digits"))?,
            ),
            None => None,
        };
        Ok(SNssai::new(self.sst, sd))
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct N2Config {
    /// SCTP address gNBs connect to (Linux only).
    pub bind: SocketAddr,
}

impl Default for N2Config {
    fn default() -> Self {
        N2Config {
            bind: SocketAddr::from(([127, 0, 0, 1], 38412)),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct SbiConfig {
    pub bind: SocketAddr,
}

impl Default for SbiConfig {
    fn default() -> Self {
        SbiConfig {
            bind: SocketAddr::from(([127, 0, 0, 1], 7781)),
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct AusfConfig {
    /// A fixed AUSF apiRoot. If unset, the AUSF is discovered through the NRF.
    pub api_root: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct UdmConfig {
    /// A fixed UDM apiRoot, for subscription data. If unset, the UDM is
    /// discovered through the NRF.
    pub api_root: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct PcfConfig {
    /// A fixed PCF apiRoot, for AM policy. If unset, the PCF is discovered
    /// through the NRF; without either, the subscription applies as is.
    pub api_root: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct SmsfConfig {
    /// A fixed SMSF apiRoot. If unset, the SMSF is discovered through the
    /// NRF; without either, SMS over NAS is not offered.
    pub api_root: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct EirConfig {
    /// A fixed 5G-EIR apiRoot. If unset, the 5G-EIR is discovered through
    /// the NRF; without either, the UE's equipment is not checked.
    pub api_root: Option<String>,
    /// Whether to refuse equipment the 5G-EIR does not know (it answers
    /// ERROR_EQUIPMENT_UNKNOWN). Blacklisted equipment is always refused.
    pub reject_unknown: bool,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct UdsfConfig {
    /// A fixed UDSF apiRoot, where the AMF keeps its UE contexts (TS 23.501
    /// §5.21.2). If unset, the UDSF is discovered through the NRF; without
    /// either, UE contexts live only as long as the AMF process that has them.
    pub api_root: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct NssfConfig {
    /// A fixed NSSF apiRoot. If unset, the NSSF is discovered through the
    /// NRF; without either, the AMF selects slices itself.
    pub api_root: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct NssaafConfig {
    /// A fixed NSSAAF apiRoot. If unset, the NSSAAF is discovered through
    /// the NRF; without either, network slice-specific authentication and
    /// authorization fails, and the S-NSSAIs subject to it are rejected.
    pub api_root: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct LmfConfig {
    /// A fixed LMF apiRoot (Nlmf_Location, TS 29.572). If unset, an LMF is
    /// discovered through the NRF; without either, positioning fails.
    pub api_root: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct SmfConfig {
    /// A fixed SMF apiRoot. If unset, an SMF is discovered through the NRF.
    pub api_root: Option<String>,
    /// Home SMFs, per home PLMN, for home-routed sessions (ADR 0019): a
    /// UE of one of these PLMNs has its sessions anchored at that PLMN's
    /// SMF, except for DNNs its subscription allows local breakout for.
    /// This stands in for discovery through the home network's NRF.
    pub home: Vec<HomeSmfConfig>,
}

/// An H-SMF for the UEs of one home PLMN.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct HomeSmfConfig {
    pub mcc: String,
    pub mnc: String,
    /// The H-SMF's apiRoot.
    pub api_root: String,
    /// The H-SMF's NF Instance ID, sent as `hSmfId`.
    #[serde(default)]
    pub nf_instance_id: Option<String>,
}

impl SmfConfig {
    /// The H-SMF for `supi`'s home PLMN, if it has one: the configured PLMN
    /// whose MCC and MNC begin its IMSI.
    pub fn home_smf(&self, supi: &str) -> Option<&HomeSmfConfig> {
        let imsi = supi.strip_prefix("imsi-")?;
        self.home
            .iter()
            .find(|h| imsi.strip_prefix(&h.mcc).is_some_and(|rest| rest.starts_with(&h.mnc)))
    }
}

/// NAS security algorithms the AMF may select, most preferred first
/// (TS 33.501 §5.11.1). Names are `NIA0`–`NIA3` and `NEA0`–`NEA3`; only
/// NIA2/NEA2 and the null algorithms are implemented.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct SecurityConfig {
    pub integrity: Vec<String>,
    pub ciphering: Vec<String>,
}

impl Default for SecurityConfig {
    fn default() -> Self {
        SecurityConfig {
            integrity: vec!["NIA2".into()],
            ciphering: vec!["NEA2".into(), "NEA0".into()],
        }
    }
}

/// The TAI list given to UEs (TS 23.501 §5.3.2.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RegistrationArea {
    /// Every tracking area this AMF serves.
    All,
    /// The UE's current tracking area only.
    Current,
}

/// Timer values, in seconds.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct TimerConfig {
    /// Periodic registration update timer (TS 24.501 §10.2), default 54 min.
    pub t3512: u64,
    /// Retransmission of REGISTRATION ACCEPT (TS 24.501 §10.2), default 6 s.
    pub t3550: u64,
    /// Retransmission of AUTHENTICATION REQUEST and SECURITY MODE COMMAND,
    /// default 6 s.
    pub t3560: u64,
    /// Paging again (TS 24.501 §10.2), default 4 s.
    pub t3513: u64,
    /// Retransmission of CONFIGURATION UPDATE COMMAND (TS 24.501 §10.2),
    /// default 6 s.
    pub t3555: u64,
    /// Retransmission of DEREGISTRATION REQUEST to the UE (TS 24.501
    /// §10.2), default 6 s.
    pub t3522: u64,
    /// What the UE waits after its registration attempts fail (TS 24.501
    /// §10.2), given in REGISTRATION ACCEPT, default 12 min.
    pub t3502: u64,
}

impl Default for TimerConfig {
    fn default() -> Self {
        TimerConfig {
            t3512: 3240,
            t3550: 6,
            t3560: 6,
            t3513: 4,
            t3555: 6,
            t3522: 6,
            t3502: 720,
        }
    }
}

impl Config {
    pub fn from_toml(text: &str) -> Result<Self, toml::de::Error> {
        toml::from_str(text)
    }

    /// Check what serde cannot.
    pub fn validate(&self) -> anyhow::Result<()> {
        self.guami
            .plmn()
            .encode()
            .map_err(|e| anyhow::anyhow!("GUAMI PLMN: {e}"))?;
        if let Some(nid) = &self.guami.nid {
            anyhow::ensure!(
                corus_sbi::interconnect::is_nid(nid),
                "GUAMI NID {nid:?}: expected 11 hexadecimal digits"
            );
            // TS 23.501 §5.30.2.9.3: a UE in an SNPN does not roam, so its
            // sessions are the SNPN's.
            anyhow::ensure!(self.smf.home.is_empty(), "an SNPN's AMF has no home SMFs");
        }
        anyhow::ensure!(self.guami.set_id < 1024, "AMF set ID must fit 10 bits");
        anyhow::ensure!(self.guami.pointer < 64, "AMF pointer must fit 6 bits");
        anyhow::ensure!(!self.tacs.is_empty(), "configure at least one TAC");
        anyhow::ensure!(self.tacs.iter().all(|t| *t < 1 << 24), "TACs must fit 24 bits");
        anyhow::ensure!(!self.slices.is_empty(), "configure at least one slice");
        for s in &self.slices {
            s.s_nssai()?;
        }
        if let Some(s) = &self.emergency.slice {
            s.s_nssai()?;
        }
        anyhow::ensure!(
            self.overload.ue_limit != Some(0),
            "the overload UE limit must be positive"
        );
        anyhow::ensure!(
            (1..=100).contains(&self.overload.stop_percent),
            "the overload stop percentage must be 1 to 100"
        );
        anyhow::ensure!(self.overload.action <= 3, "the overload action must be 0 to 3");
        anyhow::ensure!(
            self.overload
                .traffic_load_reduction
                .is_none_or(|p| (1..=99).contains(&p)),
            "the traffic load reduction must be 1 to 99 percent"
        );
        crate::ue::security::algorithms(&self.security)?;
        if let Some(zone) = &self.time_zone {
            anyhow::ensure!(
                valid_time_zone(zone),
                "time zone {zone:?}: expected an offset such as +05:30, with +1 or +2 for daylight saving time"
            );
        }
        Ok(())
    }
}

/// A TS 29.571 `TimeZone`: `±hh:mm`, then `+1` or `+2` for daylight saving
/// time.
fn valid_time_zone(zone: &str) -> bool {
    let (offset, dst) = zone.split_at(zone.len().min(6));
    let b = offset.as_bytes();
    b.len() == 6
        && matches!(b[0], b'+' | b'-')
        && b[1..3].iter().all(u8::is_ascii_digit)
        && b[3] == b':'
        && b[4..6].iter().all(u8::is_ascii_digit)
        && offset[1..3].parse::<u8>().is_ok_and(|h| h <= 14)
        && offset[4..6].parse::<u8>().is_ok_and(|m| m < 60)
        && matches!(dst, "" | "+1" | "+2")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn time_zones() {
        for good in ["+05:30", "-08:00+1", "+00:00", "+14:00+2"] {
            assert!(valid_time_zone(good), "{good}");
        }
        for bad in ["05:30", "+5:30", "+05:60", "+15:00", "-08:00+3", "+05:30 ", "UTC"] {
            assert!(!valid_time_zone(bad), "{bad}");
        }
    }

    #[test]
    fn home_smf_by_imsi() {
        let home = |mcc: &str, mnc: &str| HomeSmfConfig {
            mcc: mcc.into(),
            mnc: mnc.into(),
            api_root: format!("http://smf.{mcc}{mnc}"),
            nf_instance_id: None,
        };
        let smf = SmfConfig {
            api_root: None,
            home: vec![home("001", "01"), home("310", "410")],
        };
        let of = |supi| smf.home_smf(supi).map(|h| h.api_root.as_str());
        assert_eq!(of("imsi-001010000000001"), Some("http://smf.00101"));
        assert_eq!(of("imsi-310410123456789"), Some("http://smf.310410"));
        assert_eq!(of("imsi-310260123456789"), None);
        assert_eq!(of("nai-someone@example.com"), None);
    }
}
