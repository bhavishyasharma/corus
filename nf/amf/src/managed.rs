//! The AMF run from its managed objects (ADR 0006): an `AmfFunction`
//! (TS 28.541) under its `ManagedElement`.
//!
//! - AMF name: `managedNFProfile.nfInstanceName`.
//! - GUAMI: the PLMN of `pLMNInfoList` with `amfIdentifier`, and the NID of an
//!   SNPN in vendor data (`nid`).
//! - Slices: the S-NSSAIs of `pLMNInfoList`.
//! - Tracking areas: `amfInfo.taiList`.
//! - N2: `EP_N2`'s `localAddress`.
//! - SBI: the `sAP` of its `ManagedNFService`s.
//! - In a pod, it listens on all addresses at those ports and advertises
//!   the managed addresses ([`corus_mns::host::Listen`]).
//! - The NRF: found from the PLMN (TS 23.003 §28.3.2.3).
//! - Everything else, from vendor data `corus-amf`: the registration-area
//!   policy, security algorithms, timers, peers' addresses, a serving SCP.

use corus_mns::host::{self, BoxFuture, Context, Function};
use corus_mns::{MnsError, attributes, vsdata};
use serde::Deserialize;
use serde_json::Value;

use crate::config::*;

/// `vsData` of the `corus-amf` container.
#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct VsData {
    pub registration_area: RegistrationArea,
    /// Local area data networks and their service areas.
    pub ladns: Vec<LadnConfig>,
    pub security: SecurityConfig,
    pub timers: TimerConfig,
    /// ARP levels that page with Paging Priority ([`Config`]).
    pub paging_priority_arp: u8,
    /// IMS voice over PS supported ([`Config`]).
    pub ims_voice_over_ps: bool,
    /// The local time zone ([`Config`]).
    pub time_zone: Option<String>,
    /// Emergency services ([`Config`]).
    pub emergency: EmergencyConfig,
    /// Overload control ([`Config`]).
    pub overload: OverloadConfig,
    /// The serving SCP's API root (TS 23.501 §6.3.16).
    pub scp: Option<String>,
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
}

impl Default for VsData {
    fn default() -> Self {
        let c = Config::default();
        VsData {
            registration_area: c.registration_area,
            ladns: c.ladns,
            security: c.security,
            timers: c.timers,
            paging_priority_arp: c.paging_priority_arp,
            ims_voice_over_ps: c.ims_voice_over_ps,
            time_zone: c.time_zone,
            emergency: c.emergency,
            overload: c.overload,
            scp: None,
            ausf: c.ausf,
            smf: c.smf,
            udm: c.udm,
            pcf: c.pcf,
            nssf: c.nssf,
            nssaaf: c.nssaaf,
            lmf: c.lmf,
            smsf: c.smsf,
            eir: c.eir,
            udsf: c.udsf,
        }
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct Amf;

fn bad(attribute: &str, why: impl std::fmt::Display) -> MnsError {
    MnsError::validation(format!("{attribute}: {why}")).with_bad("badAttributes", vec![attribute.to_string()])
}

impl Function for Amf {
    type Config = Config;
    const CLASS: &'static str = "AmfFunction";
    const NF: &'static str = "amf";

    fn derive(&self, ctx: &Context) -> Result<Config, MnsError> {
        let vs: VsData = vsdata::read(ctx.function, Self::NF)?;
        let attrs = attributes(ctx.function);
        let plmns = attrs
            .get("pLMNInfoList")
            .and_then(Value::as_array)
            .filter(|l| !l.is_empty())
            .ok_or_else(|| bad("pLMNInfoList", "is needed"))?;
        let plmn = &plmns[0]["plmnId"];
        let id = attrs
            .get("amfIdentifier")
            .ok_or_else(|| bad("amfIdentifier", "is needed"))?;
        let guami = GuamiConfig {
            mcc: plmn["mcc"]
                .as_str()
                .ok_or_else(|| bad("pLMNInfoList", "plmnId.mcc"))?
                .into(),
            mnc: plmn["mnc"]
                .as_str()
                .ok_or_else(|| bad("pLMNInfoList", "plmnId.mnc"))?
                .into(),
            nid: vsdata::nid(ctx.function).map(str::to_string),
            region_id: id["aMFRegionId"]
                .as_u64()
                .and_then(|v| u8::try_from(v).ok())
                .ok_or_else(|| bad("amfIdentifier", "aMFRegionId"))?,
            set_id: id["aMFSetId"]
                .as_str()
                .and_then(|v| v.parse().ok())
                .ok_or_else(|| bad("amfIdentifier", "aMFSetId"))?,
            pointer: id["amfPointer"]
                .as_u64()
                .and_then(|v| u8::try_from(v).ok())
                .ok_or_else(|| bad("amfIdentifier", "amfPointer"))?,
        };
        let mut slices: Vec<SliceConfig> = Vec::new();
        for p in plmns {
            let Some(s) = p.get("snssai") else { continue };
            let slice = SliceConfig {
                sst: s["sst"]
                    .as_u64()
                    .and_then(|v| u8::try_from(v).ok())
                    .ok_or_else(|| bad("pLMNInfoList", "snssai.sst"))?,
                sd: s["sd"].as_str().map(str::to_lowercase),
            };
            if !slices.iter().any(|x| x.sst == slice.sst && x.sd == slice.sd) {
                slices.push(slice);
            }
        }
        let tacs = attrs
            .get("amfInfo")
            .and_then(|i| i["taiList"].as_array())
            .ok_or_else(|| bad("amfInfo", "taiList is needed"))?
            .iter()
            .map(|t| {
                t["tac"]
                    .as_str()
                    .and_then(|s| u32::from_str_radix(s, 16).ok())
                    .ok_or_else(|| bad("amfInfo", "taiList[].tac must be hex"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let n2 = host::endpoint(ctx.function, "EP_N2")?.ok_or_else(|| MnsError::validation("an EP_N2 is needed"))?;
        let sap = host::sbi_sap(ctx.function)?;
        let config = Config {
            amf_name: attrs
                .get("managedNFProfile")
                .and_then(|p| p["nfInstanceName"].as_str())
                .unwrap_or("corus-amf")
                .to_string(),
            guami,
            tacs,
            registration_area: vs.registration_area,
            slices,
            ladns: vs.ladns,
            n2: N2Config {
                bind: ctx.listen("n2", "EP_N2", n2)?,
            },
            sbi: SbiConfig {
                bind: ctx.listen("sbi", "ManagedNFService", sap)?,
            },
            nrf: host::nrf_config(ctx, sap.ip(), vs.scp)?,
            ausf: vs.ausf,
            smf: vs.smf,
            udm: vs.udm,
            pcf: vs.pcf,
            nssf: vs.nssf,
            nssaaf: vs.nssaaf,
            lmf: vs.lmf,
            smsf: vs.smsf,
            eir: vs.eir,
            udsf: vs.udsf,
            security: vs.security,
            timers: vs.timers,
            paging_priority_arp: vs.paging_priority_arp,
            ims_voice_over_ps: vs.ims_voice_over_ps,
            time_zone: vs.time_zone,
            emergency: vs.emergency,
            overload: vs.overload,
        };
        config.validate().map_err(|e| MnsError::validation(e.to_string()))?;
        Ok(config)
    }

    fn run(&self, config: Config, stop: BoxFuture<()>) -> BoxFuture<anyhow::Result<()>> {
        Box::pin(crate::run(config, stop))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The test seed (deploy/test/nrm/amf.json) is valid NRM and runs this NF.
    #[test]
    fn test_seed() {
        let me: serde_json::Value = serde_json::from_str(include_str!("../../../deploy/test/nrm/amf.json")).unwrap();
        let deployment: toml::Table = toml::from_str(r#""#).unwrap();
        let config = corus_mns::host::derive_seed(Amf, &me, &deployment).unwrap();
        println!("{config:?}");
    }

    /// In its VNF's pod, the AMF listens on all addresses at the ports the
    /// VNFD declares, advertising the managed SBI address to the NRF; a
    /// managed port the VNFD doesn't declare is refused.
    #[test]
    fn in_a_pod() {
        use corus_mns::host::{Listen, Settings, derive_seed_with};
        let me: serde_json::Value = serde_json::from_str(include_str!("../../../deploy/test/nrm/amf.json")).unwrap();
        let function = &me["AmfFunction"][0];
        let sap = corus_mns::host::sbi_sap(function.as_object().unwrap()).unwrap();
        let n2 = corus_mns::host::endpoint(function.as_object().unwrap(), "EP_N2")
            .unwrap()
            .unwrap();
        let settings = |sbi: u16| Settings {
            listen: Listen {
                any: true,
                ports: [("sbi".to_string(), sbi), ("n2".to_string(), n2.port())].into(),
            },
            ..Settings::default()
        };
        let config = derive_seed_with(Amf, &me, settings(sap.port())).unwrap();
        assert!(config.sbi.bind.ip().is_unspecified());
        assert_eq!(config.sbi.bind.port(), sap.port());
        assert!(config.n2.bind.ip().is_unspecified());
        assert_eq!(config.n2.bind.port(), n2.port());
        assert_eq!(config.nrf.unwrap().advertise, Some(sap.ip()));

        let refused = derive_seed_with(Amf, &me, settings(sap.port() + 1)).unwrap_err();
        assert!(refused.to_string().contains("ManagedNFService"), "{refused}");
    }

    /// The AMF of an SNPN: the NID in vendor data goes with its PLMN ID, and
    /// names its NRF. There are no home SMFs.
    #[test]
    fn of_an_snpn() {
        use serde_json::json;
        let derive = |vs_data: Value| {
            let mut me: Value = serde_json::from_str(include_str!("../../../deploy/test/nrm/amf.json")).unwrap();
            me["AmfFunction"][0]["VsDataContainer"] = json!([{ "id": "1", "attributes": {
                "vsDataType": "corus-amf", "vsDataFormatVersion": "corus-amf/1", "vsData": vs_data,
            } }]);
            corus_mns::host::derive_seed(Amf, &me, &toml::Table::new())
        };
        let config = derive(json!({ "nid": "000007ED9D5" })).unwrap();
        let network = json!({ "mcc": "001", "mnc": "01", "nid": "000007ed9d5" });
        assert_eq!(config.guami.network(), network);
        let nrf = config.nrf.unwrap();
        assert!(
            nrf.api_root
                .ends_with("nrf.5gc.nid000007ed9d5.mnc001.mcc001.3gppnetwork.org"),
            "{}",
            nrf.api_root
        );
        assert_eq!(nrf.plmns[0].to_string(), "001-01-000007ED9D5");

        assert!(derive(json!({ "nid": "7ED9D5" })).is_err(), "no NID");
        let home = json!({ "home": [{ "mcc": "999", "mnc": "70", "api-root": "http://h-smf" }] });
        assert!(derive(json!({ "smf": home.clone() })).is_ok());
        assert!(derive(json!({ "smf": home, "nid": "000007ed9d5" })).is_err());
    }

    /// The benchmark's seed (bench/corus/nrm/amf.json) runs this NF.
    #[test]
    fn bench_seed() {
        let me: serde_json::Value = serde_json::from_str(include_str!("../../../bench/corus/nrm/amf.json")).unwrap();
        let deployment: toml::Table = toml::from_str(r#""#).unwrap();
        corus_mns::host::derive_seed(Amf, &me, &deployment).unwrap();
    }
}
