//! The SMF run from its managed objects (ADR 0006): an `SmfFunction`
//! (TS 28.541) under its `ManagedElement`.
//!
//! - DNNs and their slices: `SmfInfo` (`sNssaiSmfInfoList`).
//! - N4: `EP_N4`, its `localAddress` and, for the UPF, its
//!   `remoteAddress` (PFCP's port, TS 29.244); an `EP_N4` per UPF for
//!   several, the first's `localAddress` the SMF's.
//! - SBI: the `sAP` of its `ManagedNFService`s.
//! - The NRF: found from `pLMNInfoList` (TS 23.003 §28.3.2.3).
//! - Vendor data `corus-smf`: a serving SCP; per DNN the UE address pools
//!   (`pool` for IPv4, `ipv6-pool` for IPv6 /64s, either or both: ADR 0007;
//!   `ipv6-delegation-pool` and `ipv6-delegated-length` for DHCPv6 prefix
//!   delegation),
//!   DNS servers, Session-AMBR and whether it takes Ethernet or
//!   Unstructured sessions (ADR 0010) (the NRM has no attributes for them);
//!   peers' addresses; the usage report period; the SSC mode 3 address
//!   lifetime (`ssc-mode-3-lifetime`, ADR 0018); the UPFs' N3 address (only
//!   for UPFs that do not allocate F-TEIDs); the 5QIs whose sessions get
//!   redundant transmission on N3 (ADR 0013); MA PDU sessions (`atsss`,
//!   `atsss-steering-mode`, `atsss-pmf`: ADR 0014).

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
    #[serde(default)]
    pub p_cscf: Vec<Ipv4Addr>,
    #[serde(default)]
    pub p_cscf6: Vec<std::net::Ipv6Addr>,
    /// Find the DNN's P-CSCFs through the NRF (TS 29.510 `PcscfInfo`).
    #[serde(default)]
    pub p_cscf_discovery: bool,
    /// The IPv4 link MTU for UEs that ask (default 1400).
    pub mtu: Option<u16>,
    /// UE IPv6 /64 prefixes (ADR 0007).
    #[serde(default)]
    pub ipv6_pool: Option<String>,
    #[serde(default)]
    pub dns6: Vec<std::net::Ipv6Addr>,
    /// Prefixes to delegate over DHCPv6, and their length (default 56).
    #[serde(default)]
    pub ipv6_delegation_pool: Option<String>,
    pub ipv6_delegated_length: Option<u8>,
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
    /// The settings stand in for the subscription when no UDM can be asked.
    #[serde(default)]
    pub local_subscription: bool,
    /// Whether the DNN is a local area data network.
    #[serde(default)]
    pub ladn: bool,
    /// Whether the DNN is the emergency DNN.
    #[serde(default)]
    pub emergency: bool,
    /// The DN-AAA for secondary authentication.
    #[serde(default)]
    pub dn_aaa: Option<crate::config::DnAaaConfig>,
    /// User plane security when the subscription does not say.
    pub up_integrity: Option<crate::security::Protection>,
    pub up_confidentiality: Option<crate::security::Protection>,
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
    /// Where SM contexts are kept (else the UDSF the NRF finds).
    pub udsf_api_root: Option<String>,
    pub usage_report_period: u32,
    /// The SSC mode 3 address lifetime, seconds (ADR 0018).
    pub ssc_mode_3_lifetime: u16,
    /// The UPFs' N3 address, for UPFs that do not allocate F-TEIDs.
    pub upf_n3: Option<Ipv4Addr>,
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
            udsf_api_root: None,
            usage_report_period: Config::default().usage_report_period,
            ssc_mode_3_lifetime: Config::default().ssc_mode_3_lifetime,
            upf_n3: None,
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
        let mut upfs = Vec::new();
        for ep in corus_mns::children(ctx.function, "EP_N4") {
            let upf = attributes(ep)
                .get("remoteAddress")
                .and_then(Value::as_str)
                .ok_or_else(|| bad("EP_N4", "remoteAddress (the UPF) is needed"))?
                .parse::<std::net::IpAddr>()
                .map_err(|e| bad("EP_N4", format!("remoteAddress: {e}")))?;
            upfs.push(UpfConfig {
                n4: SocketAddr::new(upf, corus_pfcp::PORT),
                n3: vs.upf_n3,
                ..UpfConfig::default()
            });
        }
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
                    p_cscf: s.p_cscf.clone(),
                    p_cscf6: s.p_cscf6.clone(),
                    p_cscf_discovery: s.p_cscf_discovery,
                    mtu: s.mtu.or(DnnConfig::default().mtu),
                    ipv6_pool: s.ipv6_pool.clone(),
                    dns6: s.dns6.clone(),
                    ipv6_delegation_pool: s.ipv6_delegation_pool.clone(),
                    ipv6_delegated_length: s
                        .ipv6_delegated_length
                        .unwrap_or(DnnConfig::default().ipv6_delegated_length),
                    ethernet: s.ethernet,
                    unstructured: s.unstructured,
                    unstructured_server: s.unstructured_server,
                    proxying: s.proxying,
                    ethernet_inactivity: s.ethernet_inactivity,
                    tsc: s.tsc,
                    ambr_uplink_kbps: s.ambr_uplink_kbps,
                    ambr_downlink_kbps: s.ambr_downlink_kbps,
                    local_subscription: s.local_subscription,
                    ladn: s.ladn,
                    emergency: s.emergency,
                    dn_aaa: s.dn_aaa.clone(),
                    up_integrity: s.up_integrity.unwrap_or(DnnConfig::default().up_integrity),
                    up_confidentiality: s.up_confidentiality.unwrap_or(DnnConfig::default().up_confidentiality),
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
                ..N4Config::default()
            },
            upfs,
            dnns,
            amf_api_root: vs.amf_api_root,
            udm_api_root: vs.udm_api_root,
            pcf_api_root: vs.pcf_api_root,
            chf_api_root: vs.chf_api_root,
            udsf_api_root: vs.udsf_api_root,
            usage_report_period: vs.usage_report_period,
            ssc_mode_3_lifetime: vs.ssc_mode_3_lifetime,
            redundant_5qis: vs.redundant_5qis,
            atsss: vs.atsss,
            atsss_steering_mode: vs.atsss_steering_mode,
            atsss_pmf: vs.atsss_pmf,
            ..Config::default()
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
        let ims = config.dnns.iter().find(|d| d.dnn == "ims").expect("an IMS DNN");
        assert!(ims.p_cscf_discovery, "its P-CSCFs from the NRF");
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
