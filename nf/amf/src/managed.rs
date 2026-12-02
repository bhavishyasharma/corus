//! The AMF run from its managed objects (ADR 0006): an `AmfFunction`
//! (TS 28.541) under its `ManagedElement`.
//!
//! - AMF name: `managedNFProfile.nfInstanceName`.
//! - GUAMI: the PLMN of `pLMNInfoList` with `amfIdentifier`.
//! - Slices: the S-NSSAIs of `pLMNInfoList`.
//! - Tracking areas: `amfInfo.taiList`.
//! - N2: `EP_N2`'s `localAddress`.
//! - SBI: the `sAP` of its `ManagedNFService`s.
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
    pub security: SecurityConfig,
    pub timers: TimerConfig,
    /// The serving SCP's API root (TS 23.501 §6.3.16).
    pub scp: Option<String>,
    pub ausf: AusfConfig,
    pub smf: SmfConfig,
    pub udm: UdmConfig,
    pub pcf: PcfConfig,
    pub nssf: NssfConfig,
    pub smsf: SmsfConfig,
    pub eir: EirConfig,
}

impl Default for VsData {
    fn default() -> Self {
        let c = Config::default();
        VsData {
            registration_area: c.registration_area,
            security: c.security,
            timers: c.timers,
            scp: None,
            ausf: c.ausf,
            smf: c.smf,
            udm: c.udm,
            pcf: c.pcf,
            nssf: c.nssf,
            smsf: c.smsf,
            eir: c.eir,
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
            n2: N2Config { bind: n2 },
            sbi: SbiConfig { bind: sap },
            nrf: host::nrf_config(ctx, sap.ip(), vs.scp),
            ausf: vs.ausf,
            smf: vs.smf,
            udm: vs.udm,
            pcf: vs.pcf,
            nssf: vs.nssf,
            smsf: vs.smsf,
            eir: vs.eir,
            security: vs.security,
            timers: vs.timers,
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

    /// The lab's seed (lab/nrm/amf.json) is valid NRM and runs this NF.
    #[test]
    fn lab_seed() {
        let me: serde_json::Value = serde_json::from_str(include_str!("../../../lab/nrm/amf.json")).unwrap();
        let deployment: toml::Table = toml::from_str(r#""#).unwrap();
        let config = corus_mns::host::derive_seed(Amf, &me, &deployment).unwrap();
        println!("{config:?}");
    }

    /// The benchmark's seed (lab/bench/corus/nrm/amf.json) runs this NF.
    #[test]
    fn bench_seed() {
        let me: serde_json::Value =
            serde_json::from_str(include_str!("../../../lab/bench/corus/nrm/amf.json")).unwrap();
        let deployment: toml::Table = toml::from_str(r#""#).unwrap();
        corus_mns::host::derive_seed(Amf, &me, &deployment).unwrap();
    }
}
