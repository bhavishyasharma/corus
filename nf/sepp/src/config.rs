//! SEPP configuration: its names and PLMN, where it serves the SBI and
//! N32, whom it trusts for which PLMN, and the partners' SEPPs.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};

use anyhow::{Context, bail, ensure};
pub use corus_sbi::interconnect::Plmn;
use corus_sbi::interconnect::{PlmnAnchors, PlmnDomain, SNPN_INTERCONNECT, is_under};
use corus_sbi::nrf::NrfConfig;
use corus_sbi::tls::TlsConfig;
use corus_sbi::token::PublicKey;
use serde::Deserialize;

use crate::hiding::Hiding;
use crate::modify::{Modifiable, Rules};
use crate::placement::Policy;

/// The purposes assumed when none are given (TS 29.573 §5.2.2, TS 29.500
/// §6.14.3).
pub const DEFAULT_PURPOSES: [&str; 2] = ["ROAMING", "INTER_PLMN_MOBILITY"];

/// The services partners' NFs may use unless configured: those roaming and
/// inter-PLMN mobility use (TS 23.501 §4.2.4, §4.3.3). `oauth2` is the
/// NRF's access token service, whose path has no service name.
pub const DEFAULT_SERVICES: [&str; 9] = [
    "nnrf-disc",
    "oauth2",
    "nausf-auth",
    "nudm-sdm",
    "nudm-uecm",
    "nsmf-pdusession",
    "namf-comm",
    "nnssf-nsselection",
    "npcf-ue-policy-control",
];

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Config {
    /// The SEPP's FQDN, on N32 and on the SBI: under its PLMN's domain.
    pub fqdn: String,
    /// The PLMN IDs of the SEPP's one PLMN, the first the one it gives as a
    /// request's origin; or, each with a NID, the IDs of its one SNPN (ADR
    /// 0027). So also a partner's.
    pub plmns: Vec<Plmn>,
    pub sbi: SbiConfig,
    pub n32: N32Config,
    /// Whose certificates are trusted for which PLMNs (TS 33.501 §13.1.2).
    pub trust_anchors: Vec<TrustAnchor>,
    /// The partners' SEPPs.
    pub peers: Vec<Peer>,
    /// The roaming intermediaries that this PLMN has a contract with.
    pub intermediaries: Vec<Intermediary>,
    /// The services partners' NFs may use here; [`DEFAULT_SERVICES`]
    /// without.
    pub services: Option<Vec<String>>,
    /// Whether NFs may have partners' NFs by telescopic FQDNs, which needs
    /// a certificate on the SBI for `*.<fqdn>`.
    pub telescopic: Option<Telescopic>,
    /// Whether this PLMN's NFs are hidden from partners.
    pub topology_hiding: Option<TopologyHiding>,
    /// The NRF to register with.
    pub nrf: Option<NrfConfig>,
}

/// The domains of `plmns`; an error names one that is no PLMN ID.
pub fn domains(plmns: &[Plmn]) -> anyhow::Result<Vec<PlmnDomain>> {
    plmns
        .iter()
        .map(|p| {
            p.domain()
                .with_context(|| format!("{p} is not a PLMN's or an SNPN's ID"))
        })
        .collect()
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct SbiConfig {
    /// Address to listen on, for the PLMN's own NFs and SCP.
    pub bind: SocketAddr,
}

impl Default for SbiConfig {
    fn default() -> Self {
        SbiConfig {
            bind: SocketAddr::from(([127, 0, 0, 1], 7799)),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct N32Config {
    /// Address to listen on, for the partners' SEPPs.
    pub bind: SocketAddr,
    /// The port partners are asked to use for N32-f (`senderN32fPort`), if
    /// it is not the one they use for N32-c.
    pub port: Option<u16>,
    /// The certificate on N32. N32 is always TLS (TS 33.501 §13.1.2).
    pub tls: Option<TlsConfig>,
}

impl Default for N32Config {
    fn default() -> Self {
        N32Config {
            bind: SocketAddr::from(([127, 0, 0, 1], 7800)),
            port: None,
            tls: None,
        }
    }
}

/// Telescopic FQDNs (TS 29.500 §6.1.4.3.2).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Telescopic {
    /// The NFs, by FQDN or the domain they are under, that get them in
    /// partners' requests, such as in callback URIs. In the answers to its
    /// own requests an NF gets them if it uses them.
    pub nfs: Vec<String>,
}

/// Topology hiding (TS 33.501 §5.9.3.2; [`crate::hiding`]).
#[derive(Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct TopologyHiding {
    /// The key names are hidden with: 64 hexadecimal digits, the same in
    /// all of the PLMN's SEPPs.
    pub key: String,
    /// The NFs, by FQDN or the domain they are under, that partners see and
    /// reach by their own names, besides the NRF, the NSSF and the SEPP:
    /// those they are configured with or make the names of, such as an AMF
    /// (TS 23.003 §28.3.2.5).
    pub visible: Vec<String>,
}

impl std::fmt::Debug for TopologyHiding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TopologyHiding")
            .field("visible", &self.visible)
            .finish_non_exhaustive()
    }
}

/// The root certificates (PEM) that certificates of these PLMNs' SEPPs
/// chain to. A PLMN is in at most one.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct TrustAnchor {
    pub plmns: Vec<Plmn>,
    pub certificates: String,
}

/// A roaming intermediary (an IPX provider, a roaming hub), by the node of
/// its that N32 goes through (TS 29.573 §5.5; ADR 0026).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Intermediary {
    /// The node's FQDN, which its certificate names.
    pub fqdn: String,
    #[serde(default = "https")]
    pub port: u16,
    /// Its address, if not from DNS.
    #[serde(default)]
    pub address: Option<IpAddr>,
    /// Its operator's domain; without, the one that the node's FQDN is
    /// directly under.
    #[serde(default)]
    pub domain: Option<String>,
    /// The root certificates (PEM) that its nodes' chain to.
    pub trust_anchors: String,
    /// The nodes that sign what they change in messages.
    pub nodes: Vec<Node>,
}

/// A node of an intermediary's, and the keys it signs with: P-256 ones, in
/// certificates or by themselves (PEM).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Node {
    pub fqdn: String,
    #[serde(default)]
    pub certificates: Vec<String>,
    #[serde(default)]
    pub public_keys: Vec<String>,
}

impl Intermediary {
    pub fn domain(&self) -> &str {
        let parent = || self.fqdn.split_once('.').map_or("", |(_, domain)| domain);
        self.domain.as_deref().unwrap_or_else(parent)
    }

    fn check(&self) -> anyhow::Result<()> {
        let (name, domain) = (&self.fqdn, self.domain());
        ensure!(
            crate::ri::is_domain(domain),
            "{name}: {domain:?} is no roaming intermediary's domain"
        );
        ensure!(!self.nodes.is_empty(), "{name}: no node that signs");
        for fqdn in self.nodes.iter().map(|n| &n.fqdn).chain([name]) {
            ensure!(
                corus_sbi::nrf::is_fqdn(fqdn) && is_under(fqdn, domain),
                "{fqdn:?} is not an FQDN under {domain}"
            );
        }
        for node in &self.nodes {
            let keys = node.certificates.iter().chain(&node.public_keys);
            ensure!(keys.clone().next().is_some(), "{}: the node has no key", node.fqdn);
            for key in keys {
                PublicKey::from_pem(key).map_err(|why| anyhow::anyhow!("{}: a key: {why}", node.fqdn))?;
            }
        }
        Ok(())
    }
}

/// A partner's SEPP.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Peer {
    /// Its FQDN, which its certificate names.
    pub fqdn: String,
    /// Its N32-c port.
    #[serde(default = "https")]
    pub port: u16,
    /// Its address, if not from DNS.
    #[serde(default)]
    pub address: Option<IpAddr>,
    /// The PLMN IDs of its PLMN.
    pub plmns: Vec<Plmn>,
    /// What the connection may be used for (TS 29.573 `N32Purpose`).
    /// Without any, [`DEFAULT_PURPOSES`], or if either is an SNPN,
    /// `SNPN_INTERCONNECT`: [`Config::with_defaults`].
    #[serde(default)]
    pub purposes: Vec<String>,
    /// Whether this SEPP starts the handshake; if not it only answers.
    #[serde(default = "yes")]
    pub initiate: bool,
    /// Whether N32-f is protected with PRINS, not TLS (ADR 0026): if there
    /// are roaming intermediaries between.
    #[serde(default)]
    pub prins: bool,
    /// The intermediary, by its node's FQDN, that this SEPP reaches the
    /// partner through; without, it reaches it directly.
    #[serde(default)]
    pub intermediary: Option<String>,
    /// What that intermediary may change in messages, whichever way they
    /// go.
    #[serde(default)]
    pub modifiable: Vec<Modifiable>,
    /// What the partner's own may change, as agreed with the partner.
    /// Without, what the partner's SEPP says is taken.
    #[serde(default)]
    pub partner_modifiable: Option<Vec<Modifiable>>,
    /// Whether PRINS encrypts SUPIs, GPSIs and the like, besides what it
    /// always does (TS 33.501 §5.9.3.3).
    #[serde(default = "yes")]
    pub encrypt_identities: bool,
    /// What to do if its encryption policy is not this one, or its messages
    /// are not encrypted as this one says; or if its modification policy is
    /// not `partner-modifiable`, which then goes on to hold.
    #[serde(default)]
    pub policy_mismatch: Mismatch,
    /// How many requests a second it may send; no limit without.
    #[serde(default)]
    pub max_requests_per_second: Option<u32>,
}

/// What a SEPP does about policies that differ, "according to operator
/// policy" (TS 33.501 §13.2.3.6).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Mismatch {
    #[default]
    Refuse,
    /// Log a warning.
    Warn,
}

impl Peer {
    /// What PRINS encrypts for it.
    pub fn policy(&self) -> Policy {
        Policy {
            identities: self.encrypt_identities,
        }
    }
}

fn https() -> u16 {
    443
}

fn yes() -> bool {
    true
}

/// That `plmns`, `name`'s, are all a PLMN's or all an SNPN's, and that this
/// can be reached from another network: the self-assigned NIDs (the mode 1,
/// TS 23.003 §12.7.1) are not unique (TS 23.501 §5.30.2.1, NOTE 3).
fn check_networks(name: &str, plmns: &[PlmnDomain]) -> anyhow::Result<()> {
    let snpns = plmns.iter().filter(|p| p.nid().is_some()).count();
    ensure!(
        snpns == 0 || snpns == plmns.len(),
        "{name}: a SEPP is of a PLMN or of an SNPN, not both"
    );
    if let Some(p) = plmns.iter().find(|p| p.nid().is_some_and(|n| n.starts_with('1'))) {
        bail!("{name}: {p} has a self-assigned NID, which may not be unique, and so no N32");
    }
    Ok(())
}

impl Config {
    pub fn from_toml(text: &str) -> anyhow::Result<Self> {
        Ok(toml::from_str::<Self>(text)?.with_defaults())
    }

    /// With the purposes of partners that have none.
    pub fn with_defaults(mut self) -> Self {
        let is_snpn = |plmns: &[Plmn]| plmns.iter().any(|p| p.nid.is_some());
        let own = is_snpn(&self.plmns);
        for peer in self.peers.iter_mut().filter(|p| p.purposes.is_empty()) {
            peer.purposes = if own || is_snpn(&peer.plmns) {
                vec![SNPN_INTERCONNECT.into()]
            } else {
                DEFAULT_PURPOSES.map(str::to_string).to_vec()
            };
        }
        self
    }

    /// Whether partners' NFs may use `service`.
    pub fn allows(&self, service: &str) -> bool {
        match &self.services {
            Some(services) => services.iter().any(|s| s == service),
            None => DEFAULT_SERVICES.contains(&service),
        }
    }

    pub(crate) fn intermediary(&self, fqdn: &str) -> Option<usize> {
        let mut all = self.intermediaries.iter();
        all.position(|r| r.fqdn.eq_ignore_ascii_case(fqdn))
    }

    /// The partners' and the intermediaries' trust anchors.
    pub fn anchors(&self) -> anyhow::Result<PlmnAnchors> {
        let anchors: Vec<(Vec<PlmnDomain>, &str)> = self
            .trust_anchors
            .iter()
            .map(|a| Ok((domains(&a.plmns)?, a.certificates.as_str())))
            .collect::<anyhow::Result<_>>()?;
        let mut others: BTreeMap<String, String> = BTreeMap::new();
        for ri in &self.intermediaries {
            let roots = others.entry(ri.domain().to_ascii_lowercase()).or_default();
            roots.push_str(&ri.trust_anchors);
            roots.push('\n');
        }
        let others: Vec<(&str, &str)> = others.iter().map(|(d, c)| (&**d, &**c)).collect();
        PlmnAnchors::new(&anchors)
            .context("the partners' trust anchors")?
            .with_intermediaries(&others)
            .context("the roaming intermediaries' trust anchors")
    }

    /// What hides this PLMN's NFs, if configured.
    pub fn hiding(&self) -> anyhow::Result<Option<Hiding>> {
        self.topology_hiding
            .as_ref()
            .map(|t| Hiding::new(&t.key, &self.fqdn, domains(&self.plmns)?, &t.visible).map_err(anyhow::Error::msg))
            .transpose()
    }

    /// Check what the types do not say, but the trust anchors'
    /// certificates ([`Config::anchors`]).
    pub fn check(&self) -> anyhow::Result<()> {
        let own = domains(&self.plmns)?;
        ensure!(!own.is_empty(), "the SEPP's PLMN is needed");
        if !self.peers.is_empty() {
            check_networks(&self.fqdn, &own)?;
        }
        let of = |fqdn: &str| {
            corus_sbi::nrf::is_fqdn(fqdn)
                .then(|| PlmnDomain::of_fqdn(fqdn))
                .flatten()
        };
        match of(&self.fqdn) {
            Some(plmn) if own.contains(&plmn) => {}
            _ => bail!(
                "the SEPP's FQDN {:?} is not under its PLMN's domain, {}",
                self.fqdn,
                own[0]
            ),
        }
        self.hiding()?;
        let visible = self.topology_hiding.iter().flat_map(|t| &t.visible);
        for name in self.telescopic.iter().flat_map(|t| &t.nfs).chain(visible) {
            ensure!(
                of(name).is_some_and(|plmn| own.contains(&plmn)),
                "{name:?} is not an FQDN under the domain of the SEPP's PLMN"
            );
        }
        for (i, ri) in self.intermediaries.iter().enumerate() {
            ri.check()?;
            ensure!(
                !self.intermediaries[..i]
                    .iter()
                    .any(|r| r.fqdn.eq_ignore_ascii_case(&ri.fqdn)),
                "{} is configured twice",
                ri.fqdn
            );
        }
        let mut anchored: Vec<PlmnDomain> = Vec::new();
        for anchor in &self.trust_anchors {
            anchored.extend(domains(&anchor.plmns)?);
        }
        for (i, peer) in self.peers.iter().enumerate() {
            let name = &peer.fqdn;
            let plmns = domains(&peer.plmns)?;
            ensure!(!plmns.is_empty(), "{name}: the peer's PLMN is needed");
            check_networks(name, &plmns)?;
            // TS 33.501 §I.8.1, NOTE.
            ensure!(
                !peer.prins || own[0].nid().is_none() && plmns[0].nid().is_none(),
                "{name}: PRINS is for roaming intermediaries, which are not between an SNPN and others"
            );
            match of(name) {
                Some(plmn) if plmns.contains(&plmn) => {}
                _ => bail!(
                    "{name:?} is not an FQDN under the domain of the peer's PLMN, {}",
                    plmns[0]
                ),
            }
            for plmn in &plmns {
                ensure!(!own.contains(plmn), "{name}: {plmn} is this SEPP's own PLMN");
                ensure!(anchored.contains(plmn), "{name}: {plmn} has no trust anchor");
            }
            let policies = [Some(&peer.modifiable), peer.partner_modifiable.as_ref()];
            for policy in policies.into_iter().flatten() {
                Rules::configured(policy).map_err(|why| anyhow::anyhow!("{name}: {why}"))?;
            }
            match &peer.intermediary {
                Some(ri) => {
                    ensure!(peer.prins, "{name}: with an intermediary, PRINS is needed");
                    ensure!(
                        self.intermediary(ri).is_some(),
                        "{name}: {ri} is no intermediary that is configured"
                    );
                }
                None => ensure!(
                    peer.modifiable.is_empty(),
                    "{name}: there is no intermediary to change messages"
                ),
            }
            ensure!(
                !self.peers[..i].iter().any(|p| p.fqdn.eq_ignore_ascii_case(name)),
                "{name} is configured twice"
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD: &str = r#"
        fqdn = "sepp.5gc.mnc001.mcc001.3gppnetwork.org"
        plmns = [{ mcc = "001", mnc = "01" }]
        [[trust-anchors]]
        plmns = [{ mcc = "999", mnc = "70" }]
        certificates = "PEM"
        [[peers]]
        fqdn = "sepp.5gc.mnc070.mcc999.3gppnetwork.org"
        plmns = [{ mcc = "999", mnc = "70" }]
    "#;

    #[test]
    fn a_configuration_is_checked() {
        let config = Config::from_toml(GOOD).unwrap();
        config.check().unwrap();
        assert_eq!(config.peers[0].port, 443);
        assert!(config.peers[0].initiate);
        assert_eq!(config.peers[0].purposes, DEFAULT_PURPOSES);
        assert!(config.allows("nausf-auth") && !config.allows("nudr-dr"));
        for (from, to) in [
            ("fqdn = \"sepp.5gc.mnc001", "fqdn = \"sepp.5gc.mnc002"),
            ("plmns = [{ mcc = \"001\", mnc = \"01\" }]", "plmns = []"),
            ("sepp.5gc.mnc070", "sepp.5gc.mnc071"),
            ("mcc = \"999\"", "mcc = \"99\""),
        ] {
            let bad = GOOD.replace(from, to);
            assert_ne!(bad, GOOD);
            assert!(Config::from_toml(&bad).unwrap().check().is_err(), "{to}");
        }
        // An SNPN's partner, by default for that; and what an SNPN may not.
        let nid = |nid: &str| {
            GOOD.replacen("mnc001", &format!("nid{nid}.mnc001"), 1).replacen(
                "mnc = \"01\"",
                &format!("mnc = \"01\", nid = \"{nid}\""),
                1,
            )
        };
        let snpn = Config::from_toml(&nid("000007ed9d5")).unwrap();
        snpn.check().unwrap();
        assert_eq!(snpn.peers[0].purposes, [SNPN_INTERCONNECT]);
        for bad in [
            nid("100007ed9d5"),
            nid("000007ed9d"),
            nid("000007ed9d5").replacen(
                "nid = \"000007ed9d5\" }",
                "nid = \"000007ed9d5\" }, { mcc = \"001\", mnc = \"01\" }",
                1,
            ),
            format!("{}\nprins = true", nid("000007ed9d5")),
            GOOD.replacen("mnc = \"01\"", "mnc = \"01\", nid = \"000007ed9d5\"", 1),
        ] {
            assert!(Config::from_toml(&bad).unwrap().check().is_err(), "{bad}");
        }
        let unanchored = GOOD.replacen("mnc = \"70\"", "mnc = \"71\"", 1);
        assert!(Config::from_toml(&unanchored).unwrap().check().is_err());
    }
}
