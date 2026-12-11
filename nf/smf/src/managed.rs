//! The SMF run from its managed objects (ADR 0006): an `SmfFunction`
//! (TS 28.541) under its `ManagedElement`.
//!
//! - DNNs and their slices: `SmfInfo` (`sNssaiSmfInfoList`).
//! - N4: `EP_N4`, its `localAddress` and, for the UPF, its
//!   `remoteAddress` (PFCP's port, TS 29.244).
//! - SBI: the `sAP` of its `ManagedNFService`s.
//! - The NRF: found from `pLMNInfoList` (TS 23.003 §28.3.2.3).
//! - Vendor data `corus-smf`: a serving SCP; per DNN the UE address pools
//!   (`pool` for IPv4, `ipv6-pool` for IPv6 /64s, either or both: ADR 0007),
//!   DNS servers, Session-AMBR and whether it takes Ethernet or
//!   Unstructured sessions (ADR 0010) (the NRM has no attributes for them);
//!   peers' addresses; the usage report period; the 5QIs whose sessions
//!   get redundant transmission on N3 (ADR 0013); MA PDU sessions
//!   (`atsss`, `atsss-steering-mode`, `atsss-pmf`: ADR 0014).

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr};

use corus_mns::host::{self, BoxFuture, Context, Function};
use corus_mns::{MnsError, attributes, vsdata};
use serde::Deserialize;
use serde_json::Value;

use crate::config::{Config, DnnConfig, N4Config, SbiConfig, UpfConfig};

/// Settings of one DNN, in `vsData`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct DnnSettings {
    /// UE IPv4 addresses; none for an IPv6-only DNN.
    #[serde(default)]
    pub pool: String,
    #[serde(default)]
    pub dns: Vec<Ipv4Addr>,
    /// UE IPv6 /64 prefixes (ADR 0007).
    #[serde(default)]
    pub ipv6_pool: Option<String>,
    #[serde(default)]
    pub dns6: Vec<std::net::Ipv6Addr>,
    /// Ethernet and Unstructured PDU sessions (ADR 0010).
    #[serde(default)]
    pub ethernet: bool,
    #[serde(default)]
    pub unstructured: bool,
    /// The server for Unstructured sessions, `[address]:port`.
    #[serde(default)]
    pub unstructured_server: Option<std::net::SocketAddrV6>,
    /// Proxying for Ethernet sessions' UEs.
    #[serde(default)]
    pub proxying: bool,
    /// The Ethernet Inactivity Timer, seconds (0: none).
    #[serde(default)]
    pub ethernet_inactivity: u32,
    /// A TSC DNN: Ethernet sessions get a port of the UPF's TSN bridge.
    #[serde(default)]
    pub tsc: bool,
    pub ambr_uplink_kbps: u32,
    pub ambr_downlink_kbps: u32,
}

/// `vsData` of the `corus-smf` container.
#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct VsData {
    /// The serving SCP's API root (TS 23.501 §6.3.16).
    pub scp: Option<String>,
    /// Per DNN of `SmfInfo`.
    pub dnns: BTreeMap<String, DnnSettings>,
    pub amf_api_root: Option<String>,
    pub udm_api_root: Option<String>,
    pub pcf_api_root: Option<String>,
    pub chf_api_root: Option<String>,
    pub usage_report_period: u32,
    pub redundant_5qis: Vec<u8>,
    pub atsss: bool,
    pub atsss_steering_mode: crate::config::SteeringMode,
    pub atsss_pmf: bool,
}

impl Default for VsData {
    fn default() -> Self {
        VsData {
            scp: None,
            dnns: BTreeMap::new(),
            amf_api_root: None,
            udm_api_root: None,
            pcf_api_root: None,
            chf_api_root: None,
            usage_report_period: Config::default().usage_report_period,
            redundant_5qis: Vec::new(),
            atsss: false,
            atsss_steering_mode: Default::default(),
            atsss_pmf: true,
        }
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct Smf;

fn bad(attribute: &str, why: impl std::fmt::Display) -> MnsError {
    MnsError::validation(format!("{attribute}: {why}")).with_bad("badAttributes", vec![attribute.to_string()])
}

impl Function for Smf {
    type Config = Config;
    const CLASS: &'static str = "SmfFunction";
    const NF: &'static str = "smf";

    fn derive(&self, ctx: &Context) -> Result<Config, MnsError> {
        let vs: VsData = vsdata::read(ctx.function, Self::NF)?;
        let sap = host::sbi_sap(ctx.function)?;
        let n4 = host::endpoint(ctx.function, "EP_N4")?.ok_or_else(|| MnsError::validation("an EP_N4 is needed"))?;
        let upf =
            host::remote(ctx.function, "EP_N4")?.ok_or_else(|| bad("EP_N4", "remoteAddress (the UPF) is needed"))?;
        let mut dnns = Vec::new();
        let infos = attributes(ctx.function)
            .get("SmfInfo")
            .and_then(Value::as_array)
            .ok_or_else(|| bad("SmfInfo", "is needed"))?;
        for item in infos
            .iter()
            .flat_map(|i| i["sNssaiSmfInfoList"].as_array().into_iter().flatten())
        {
            let sst = item["sNSSAI"]["sst"]
                .as_u64()
                .and_then(|v| u8::try_from(v).ok())
                .ok_or_else(|| bad("SmfInfo", "sNSSAI.sst"))?;
            let sd = item["sNSSAI"]["sd"].as_str().map(str::to_lowercase);
            for d in item["dnnSmfInfoList"].as_array().into_iter().flatten() {
                let dnn = d["dnn"]
                    .as_str()
                    .ok_or_else(|| bad("SmfInfo", "dnnSmfInfoList[].dnn"))?;
                let s = vs.dnns.get(dnn).ok_or_else(|| {
                    MnsError::validation(format!("vendor data corus-smf has no settings for DNN {dnn:?}"))
                        .with_bad("badAttributes", vec!["vsData".into()])
                })?;
                dnns.push(DnnConfig {
                    dnn: dnn.to_string(),
                    sst,
                    sd: sd.clone(),
                    pool: s.pool.clone(),
                    dns: s.dns.clone(),
                    ipv6_pool: s.ipv6_pool.clone(),
                    dns6: s.dns6.clone(),
                    ethernet: s.ethernet,
                    unstructured: s.unstructured,
                    unstructured_server: s.unstructured_server,
                    proxying: s.proxying,
                    ethernet_inactivity: s.ethernet_inactivity,
                    tsc: s.tsc,
                    ambr_uplink_kbps: s.ambr_uplink_kbps,
                    ambr_downlink_kbps: s.ambr_downlink_kbps,
                });
            }
        }
        if dnns.is_empty() {
            return Err(bad("SmfInfo", "names no DNN"));
        }
        Ok(Config {
            sbi: SbiConfig {
                bind: ctx.listen("sbi", "ManagedNFService", sap)?,
            },
            nrf: host::nrf_config(ctx, sap.ip(), vs.scp)?,
            n4: N4Config {
                bind: ctx.listen(
                    "n4",
                    "EP_N4",
                    if n4.port() == 0 {
                        SocketAddr::new(n4.ip(), corus_pfcp::PORT)
                    } else {
                        n4
                    },
                )?,
                // Bound to any address in a VNF: the managed one is how
                // the UPF reaches it.
                address: match n4.ip() {
                    std::net::IpAddr::V4(a) if !a.is_unspecified() => Some(a),
                    _ => None,
                },

                gtpu_port: corus_gtpu::PORT,
            },
            upf: UpfConfig {
                n4: SocketAddr::new(upf, corus_pfcp::PORT),
            },
            dnns,
            amf_api_root: vs.amf_api_root,
            udm_api_root: vs.udm_api_root,
            pcf_api_root: vs.pcf_api_root,
            chf_api_root: vs.chf_api_root,
            usage_report_period: vs.usage_report_period,
            redundant_5qis: vs.redundant_5qis,
            atsss: vs.atsss,
            atsss_steering_mode: vs.atsss_steering_mode,
            atsss_pmf: vs.atsss_pmf,
        })
    }

    fn run(&self, config: Config, stop: BoxFuture<()>) -> BoxFuture<anyhow::Result<()>> {
        Box::pin(crate::run(config, stop))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The lab's seed (lab/nrm/smf.json) is valid NRM and runs this NF.
    #[test]
    fn lab_seed() {
        let me: serde_json::Value = serde_json::from_str(include_str!("../../../lab/nrm/smf.json")).unwrap();
        let deployment: toml::Table = toml::from_str(r#""#).unwrap();
        let config = corus_mns::host::derive_seed(Smf, &me, &deployment).unwrap();
        println!("{config:?}");
    }

    /// The benchmark's seed (lab/bench/corus/nrm/smf.json) runs this NF.
    #[test]
    fn bench_seed() {
        let me: serde_json::Value =
            serde_json::from_str(include_str!("../../../lab/bench/corus/nrm/smf.json")).unwrap();
        let deployment: toml::Table = toml::from_str(r#""#).unwrap();
        corus_mns::host::derive_seed(Smf, &me, &deployment).unwrap();
    }
}
