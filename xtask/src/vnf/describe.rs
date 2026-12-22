//! One NF's VNF, described once in `deploy/vnf/<nf>/package.toml`, and the
//! two views of it that must agree: the VNFD (ETSI GS NFV-SOL 001) and the
//! values of the shared Helm chart (`deploy/chart`).
//!
//! Every NF's VNF has the same shape (ADR 0006 §2, §6):
//! - VDU `<nf>`: the NF's stateless workers, a Deployment `corus-<nf>`,
//!   with the NF's volumes if it has any;
//! - VDU `store`: a PostgreSQL StatefulSet `corus-<nf>-store` with the
//!   VNF's volume, holding the managed objects;
//! - a VirtualCp (Service `corus-<nf>-<name>`) per interface, and `mns`
//!   for the provisioning MnS;
//! - a VduCp per secondary network (the UPF's N3 and N6, the P-CSCF's
//!   Gm): an interface of the worker's pod on a secondary container
//!   cluster external network (IFA 011 §7.1.6.4 NOTE 7), attached through
//!   the NetworkAttachmentDefinition the VNFM names (SOL 018 table
//!   6.2.2.1-3).

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{Context, bail, ensure};
use serde::Deserialize;

/// The provisioning MnS's port, the same for every NF.
pub const MNS_PORT: u16 = 8080;

/// `deploy/vnf/<nf>/package.toml`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Spec {
    /// e.g. "corus AMF".
    pub product_name: String,
    /// What the NF is, e.g. "Access and Mobility Management Function".
    pub description: String,
    /// The NRM class the EM creates, e.g. `AmfFunction` (TS 28.541).
    pub class: String,
    pub worker: Resources,
    #[serde(default)]
    pub store: Store,
    /// The NF's external interfaces besides the MnS.
    #[serde(default)]
    pub interface: Vec<Interface>,
    /// Volumes of the worker VDU, for data the NF keeps itself.
    #[serde(default)]
    pub volume: Vec<Volume>,
    /// The worker's interfaces on secondary networks, named as in the pod.
    #[serde(default)]
    pub network: Vec<Network>,
    /// What the worker needs of the node beyond an unprivileged pod.
    #[serde(default)]
    pub privileges: Privileges,
    /// The bootstrap's `[deployment]` settings (TOML); `@STORE_URL@` is the
    /// store's PostgreSQL URL, `@<setting>@` a [`Setting`]'s value.
    #[serde(default)]
    pub deployment: String,
    /// Deployment settings the chart's values may change.
    #[serde(default)]
    pub setting: Vec<Setting>,
    /// A client of other NFs' SBIs that serves none (the I-CSCF): it still
    /// has the SBI certificate, its identity as a client.
    #[serde(default)]
    pub sbi_client: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Network {
    /// The interface's name in the pod, e.g. `n3`.
    pub name: String,
    pub description: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Privileges {
    /// Linux capabilities, e.g. `BPF`: the worker then runs as root.
    pub capabilities: Vec<String>,
    /// Namespaced sysctls Kubernetes counts as unsafe, which the cluster
    /// must allow (kubelet `--allowed-unsafe-sysctls`).
    pub sysctls: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Setting {
    /// The chart value `settings.<name>`, e.g. `xdpSkbMode`.
    pub name: String,
    pub default: String,
    pub description: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Resources {
    /// Requested and limit, in milli-CPU.
    pub cpu: [u32; 2],
    /// Requested and limit, in MiB.
    pub memory_mib: [u32; 2],
    /// How many workers may serve at once (ADR 0006 §6): above 1 only for
    /// an NF that keeps no runtime state its workers would have to share.
    /// The VNFD then has the scaling aspect `workers`, one worker a step.
    #[serde(default = "one")]
    pub max_instances: u32,
}

fn one() -> u32 {
    1
}

fn one_or_more<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OneOrMore {
        One(String),
        More(Vec<String>),
    }
    Ok(match OneOrMore::deserialize(d)? {
        OneOrMore::One(p) => vec![p],
        OneOrMore::More(ps) => ps,
    })
}

/// The name of an interface's port for its `n`th protocol: the
/// interface's for the first, `<name>-<protocol>` for the others (the
/// chart's container and Service ports, the VNFD's portData).
pub fn port_name(name: &str, protocols: &[String], n: usize) -> String {
    if n == 0 {
        name.to_string()
    } else {
        format!("{name}-{}", protocols[n])
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Store {
    pub storage_gib: u32,
    pub cpu: [u32; 2],
    pub memory_mib: [u32; 2],
}

impl Default for Store {
    fn default() -> Self {
        Store {
            storage_gib: 1,
            cpu: [50, 1000],
            memory_mib: [64, 512],
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Interface {
    /// Also the name the NF's mapping gives it, e.g. `sbi`, `n2`.
    pub name: String,
    /// `tcp`, `udp` or `sctp`, or several, such as `["udp", "tcp"]` for
    /// SIP (RFC 3261 §18): one port, a Service port for each.
    #[serde(deserialize_with = "one_or_more")]
    pub protocol: Vec<String>,
    pub port: u16,
    pub description: String,
    /// What the interface's own certificate is for, if it has one other
    /// than the SBI's and the MnS's: a Certificate node of the VNFD and a
    /// Secret in the chart, named after the interface, from the CA its
    /// clients trust (the MMTel AS's Ut: UEs).
    #[serde(default)]
    pub certificate: Option<String>,
}

/// One of the VNF's certificates: a Certificate node of the VNFD and a
/// Secret in the chart.
struct Certificate {
    /// Also the chart's `certificates` key and the NF's `[tls.<name>]`
    /// (the MnS's is `oam`).
    name: String,
    ty: &'static str,
    subject: String,
    sans: String,
    description: String,
    issuer: &'static str,
    subject_id: &'static str,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Volume {
    pub name: String,
    pub path: String,
    pub gib: u32,
    pub description: String,
}

/// An image the VNFD's containers use: its `sw_image` artifact, ready to
/// be indented under `artifacts:`.
pub struct SwImage {
    pub artifact: String,
}

fn q(s: &str) -> String {
    serde_json::to_string(s).expect("a string")
}

fn is_name(s: &str) -> bool {
    !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

impl Spec {
    pub fn load(dir: &Path) -> anyhow::Result<Spec> {
        let path = dir.join("package.toml");
        let spec: Spec =
            toml::from_str(&std::fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?)
                .with_context(|| format!("{}", path.display()))?;
        for i in &spec.interface {
            ensure!(is_name(&i.name) && i.name != "mns", "interface name {:?}", i.name);
            ensure!(
                !i.protocol.is_empty()
                    && i.protocol.iter().all(|p| ["tcp", "udp", "sctp"].contains(&p.as_str()))
                    && (1..i.protocol.len()).all(|n| !i.protocol[..n].contains(&i.protocol[n])),
                "{}: protocol {:?}",
                i.name,
                i.protocol
            );
            // Kubernetes' port names (IANA_SVC_NAME): at most 15 characters.
            ensure!(
                (0..i.protocol.len()).all(|n| port_name(&i.name, &i.protocol, n).len() <= 15),
                "{}: too long a name for its ports",
                i.name
            );
            ensure!(i.port != MNS_PORT, "{}: port {MNS_PORT} is the MnS's", i.name);
            ensure!(
                spec.interface.iter().filter(|j| j.name == i.name).count() == 1,
                "interface {:?} twice",
                i.name
            );
        }
        for v in &spec.volume {
            ensure!(is_name(&v.name) && v.path.starts_with('/'), "volume {:?}", v.name);
        }
        ensure!(
            spec.worker.max_instances >= 1,
            "worker.max-instances must be at least 1"
        );
        // A volume per worker would be one per instance; none of the NFs
        // that scale has one.
        ensure!(
            spec.worker.max_instances == 1 || spec.volume.is_empty(),
            "a worker with volumes has one instance"
        );
        for n in &spec.network {
            ensure!(
                is_name(&n.name) && n.name != "mns" && !spec.interface.iter().any(|i| i.name == n.name),
                "network name {:?}",
                n.name
            );
        }
        for c in &spec.privileges.capabilities {
            ensure!(
                c.chars().all(|c| c.is_ascii_uppercase() || c == '_'),
                "capability {c:?}"
            );
        }
        for v in &spec.setting {
            ensure!(
                v.name.chars().all(|c| c.is_ascii_alphanumeric()),
                "setting {:?}",
                v.name
            );
        }
        Ok(spec)
    }

    /// The VNF's certificates (ADR 0006 §5, §7), by the names of the VNFD's
    /// Certificate nodes and of the chart's `certificates`: the VNFCI
    /// certificate on the SBI, if the NF has one, and the VNF OAM
    /// certificate on the MnS, and those of interfaces with their own.
    fn certificates(&self, nf: &str) -> Vec<Certificate> {
        let mut out = Vec::new();
        let serves = self.interface.iter().any(|i| i.name == "sbi");
        if serves || self.sbi_client {
            let workers = if self.scales() {
                format!("; DNS *.corus-{nf}-workers.<namespace>.svc, each worker's name")
            } else {
                String::new()
            };
            out.push(Certificate {
                name: "sbi".into(),
                ty: "VNFCI_CERT",
                subject: format!("corus-{nf}-sbi"),
                sans: if serves {
                    format!(
                        "URI urn:uuid:<the NF Instance ID>; DNS <the NF's sBIFqdn>; the IP address \
                         and FQDNs of the sbi Service (TS 33.310 §6.1.3c){workers}"
                    )
                } else {
                    "URI urn:uuid:<the NF Instance ID>; DNS <the NF's sBIFqdn> (TS 33.310 §6.1.3c)".to_string()
                },
                description: if serves {
                    "The NF's certificate on the SBI (TS 33.501 §13.1.0), for TLS as \
                     server and client; it gives the NF its NF Instance ID, and its nfTypes \
                     extension (RFC 9310) the NF's type (TS 33.310 §6.1.3c.3)"
                } else {
                    "The NF's certificate on the SBI (TS 33.501 §13.1.0), for TLS as a \
                     client; it gives the NF its NF Instance ID, and its nfTypes extension \
                     (RFC 9310) the NF's type (TS 33.310 §6.1.3c.3)"
                }
                .into(),
                issuer: "The operator's CA for the SBA (TS 33.310 §6.1.3c)",
                subject_id: "The NF Instance ID",
            });
        }
        out.push(Certificate {
            name: "oam".into(),
            ty: "VNFOAM_CERT",
            subject: format!("corus-{nf}-mns"),
            sans: "the IP address and FQDN of the mns Service".into(),
            description: "The VNF's certificate on its provisioning MnS, for TLS with the EM; \
                          its trust anchors are the EM's CA"
                .into(),
            issuer: "The operator's CA for OAM",
            subject_id: "None: the subject alternative names identify the VNF",
        });
        for i in &self.interface {
            if let Some(description) = &i.certificate {
                out.push(Certificate {
                    name: i.name.clone(),
                    ty: "VNFCI_CERT",
                    subject: format!("corus-{nf}-{}", i.name),
                    sans: format!(
                        "the FQDN its clients use, and the IP address and FQDNs of the {} Service",
                        i.name
                    ),
                    description: description.clone(),
                    issuer: "The operator's CA that the interface's clients trust",
                    subject_id: "None: the subject alternative names identify the interface",
                });
            }
        }
        out
    }

    fn scales(&self) -> bool {
        self.worker.max_instances > 1
    }

    fn flavour(&self, nf: &str) -> String {
        match self.worker.max_instances {
            1 => format!("One {nf} worker and its store"),
            n => format!("One to {n} {nf} workers and their store"),
        }
    }

    /// The interfaces with the MnS last.
    fn cps(&self) -> Vec<(String, Vec<String>, u16, String)> {
        self.interface
            .iter()
            .map(|i| (i.name.clone(), i.protocol.clone(), i.port, i.description.clone()))
            .chain([(
                "mns".to_string(),
                vec!["tcp".to_string()],
                MNS_PORT,
                "The provisioning MnS (TS 28.532) for the EM".to_string(),
            )])
            .collect()
    }

    /// The chart's values.yaml, with the images' references.
    pub fn values(&self, nf: &str, image: &str, store_image: &str) -> String {
        let mut out = format!(
            "# Run-time inputs of corus-{nf}'s MCIOP (ETSI GS NFV-SOL 018 §6.2.1.3).\n\
             # Written by `cargo xtask` from deploy/vnf/{nf}/package.toml, as the\n\
             # package's VNFD is: `nf` describes the VNF and is not to be changed.\n\n\
             nf:\n  nf: {nf}\n  name: corus-{nf}\n  class: {class}\n  interfaces:\n",
            class = self.class
        );
        for i in &self.interface {
            out.push_str(&format!(
                "    - {{ name: {}, protocols: [ {} ], port: {} }}\n",
                i.name,
                i.protocol.join(", "),
                i.port
            ));
        }
        if self.interface.is_empty() {
            out.push_str("    []\n");
        }
        out.push_str("  volumes:");
        if self.volume.is_empty() {
            out.push_str(" []\n");
        } else {
            out.push('\n');
            for v in &self.volume {
                out.push_str(&format!(
                    "    - {{ name: {}, path: {}, size: {}Gi }}\n",
                    v.name,
                    q(&v.path),
                    v.gib
                ));
            }
        }
        if self.deployment.trim().is_empty() {
            out.push_str("  deployment: \"\"\n");
        } else {
            out.push_str("  deployment: |\n");
            for l in self.deployment.trim().lines() {
                out.push_str(&format!("    {l}\n"));
            }
        }
        let list = |items: Vec<String>| {
            if items.is_empty() {
                "[]".to_string()
            } else {
                format!("[ {} ]", items.join(", "))
            }
        };
        out.push_str(&format!("  maxWorkers: {}\n", self.worker.max_instances));
        out.push_str(&format!(
            "  networks: {}\n  capabilities: {}\n  sysctls:",
            list(self.network.iter().map(|n| n.name.clone()).collect()),
            list(self.privileges.capabilities.clone()),
        ));
        if self.privileges.sysctls.is_empty() {
            out.push_str(" {}\n");
        } else {
            out.push('\n');
            for (k, v) in &self.privileges.sysctls {
                out.push_str(&format!("    {k}: {}\n", q(v)));
            }
        }
        out.push_str(&format!(
            "\n# The worker VDU's number of instances, which the VNFM sets from the\n\
             # scale level of the VNFD's aspect \"workers\" (1 + the level), up to {max}.\n\
             workers: 1\n\n\
             # The NF's image: its full reference, pinned by digest in a package.\n\
             image: {image}\nlogLevel: info\n# As the VNFD's Vdu.OsContainer requests.\nresources:\n  \
             requests: {{ cpu: {}m, memory: {}Mi }}\n  limits: {{ cpu: {}m, memory: {}Mi }}\n\n\
             store:\n  image: {store_image}\n  # As the VNFD's Vdu.VirtualBlockStorage.\n  storage: {}Gi\n  \
             # The cluster's default storage class if empty.\n  storageClassName: \"\"\n  resources:\n    \
             requests: {{ cpu: {}m, memory: {}Mi }}\n    limits: {{ cpu: {}m, memory: {}Mi }}\n\n\
             # The Services of the VNF's connection points: their type and annotations.\nservice:\n",
            self.worker.cpu[0],
            self.worker.memory_mib[0],
            self.worker.cpu[1],
            self.worker.memory_mib[1],
            self.store.storage_gib,
            self.store.cpu[0],
            self.store.memory_mib[0],
            self.store.cpu[1],
            self.store.memory_mib[1],
            image = q(image),
            store_image = q(store_image),
            max = self.worker.max_instances,
        ));
        for (name, ..) in self.cps() {
            out.push_str(&format!("  {name}:\n    type: ClusterIP\n    annotations: {{}}\n"));
        }
        if !self.network.is_empty() {
            out.push_str(
                "\n# The worker's secondary networks (VduCps): the NetworkAttachmentDefinition\n\
                 # each is attached through (SOL 018 table 6.2.2.1-3), set by the VNFM, and\n\
                 # optionally its namespace and the interface's static addresses.\nnetworks:\n",
            );
            for n in &self.network {
                out.push_str(&format!(
                    "  # {}\n  {}:\n    name: \"\"\n    namespace: \"\"\n    ips: []\n",
                    n.description, n.name
                ));
            }
        }
        if !self.setting.is_empty() {
            out.push_str("\n# Deployment settings.\nsettings:\n");
            for v in &self.setting {
                out.push_str(&format!("  # {}\n  {}: {}\n", v.description, v.name, q(&v.default)));
            }
        }
        out.push_str(
            "\n# The VNF's certificates, which the VNFM obtains from the operator's CA for\n\
             # the VNFD's Certificate nodes (delegation mode): Secrets of type\n\
             # kubernetes.io/tls, with the CA's certificates as ca.crt. Renewed in\n\
             # place, they take effect without a restart.\ncertificates:\n",
        );
        for c in self.certificates(nf) {
            out.push_str(&format!(
                "  # {}; subjectAltName: {}.\n  {name}:\n    secretName: corus-{nf}-{name}-certificate\n",
                c.ty,
                c.sans,
                name = c.name
            ));
            if c.name == "sbi" {
                out.push_str(
                    "    # More CAs whose clients the SBI accepts, and whose servers it reaches:\n    \
                     # a Secret with them as ca.crt. The NEF's AFs' (TS 33.501 §12.2).\n    \
                     clientTrustAnchorsSecret: \"\"\n    \
                     # Whether a client may come without a certificate: the NEF's AFs with\n    \
                     # CAPIF access tokens (TS 33.122 §6.5.2.3).\n    \
                     optionalClientCertificate: false\n",
                );
            }
        }
        out.push_str("\nimagePullSecrets: []\n");
        out
    }

    /// The VNFD's main service template.
    pub fn vnfd(&self, nf: &str, ids: &VnfdIds, images: &BTreeMap<&str, SwImage>) -> anyhow::Result<String> {
        let node_type = format!("corus.{}", nf.to_uppercase());
        let image = |name: &str| {
            images
                .get(name)
                .map(|i| i.artifact.clone())
                .with_context(|| format!("no image {name}"))
        };
        let mut out = format!(
            "# The VNFD of {product} (ETSI GS NFV-SOL 001 V5.4.1, TOSCA; ADR 0006 §2):\n\
             # a containerised VNF of two VNFCs, deployed by one MCIOP (the Helm chart).\n\
             # Generated by `cargo xtask package {nf}` from deploy/vnf/{nf}/package.toml.\n\
             tosca_definitions_version: tosca_simple_yaml_1_3\n\
             description: {desc}\n\
             metadata:\n  template_name: corus_{nf}\n  template_author: corus\n  template_version: {version}\n\n\
             imports:\n  - etsi_nfv_sol001_common_types.yaml\n  - etsi_nfv_sol001_vnfd_types.yaml\n\n\
             node_types:\n  {node_type}:\n    derived_from: tosca.nodes.nfv.VNF\n    properties:\n",
            product = self.product_name,
            desc = q(&format!("{} - {}", self.product_name, self.description)),
            version = q(&ids.version),
        );
        for (prop, value) in [
            ("descriptor_id", q(&ids.descriptor_id)),
            ("descriptor_version", q(&ids.version)),
            ("provider", q(&ids.provider)),
            ("product_name", q(&self.product_name)),
            ("software_version", q(&ids.version)),
        ] {
            out.push_str(&format!(
                "      {prop}:\n        type: string\n        constraints: [ equal: {value} ]\n        default: {value}\n"
            ));
        }
        let vnfm = format!(
            "[ {} ]",
            ids.vnfm_info.iter().map(|v| q(v)).collect::<Vec<_>>().join(", ")
        );
        out.push_str(&format!(
            "      vnfm_info:\n        type: list\n        entry_schema:\n          type: string\n        \
             constraints: [ equal: {vnfm} ]\n        default: {vnfm}\n      flavour_id:\n        type: string\n        \
             constraints: [ valid_values: [ default ] ]\n        default: default\n      flavour_description:\n        \
             type: string\n        default: {flavour}\n    requirements:\n      \
             # The VNF's external connection points (VirtualCps, i.e. Kubernetes\n      \
             # Services), connected to NS virtual links by the NSD.\n",
            flavour = q(&self.flavour(nf)),
        ));
        let cps = self.cps();
        let external: Vec<&str> = cps
            .iter()
            .map(|(n, ..)| n.as_str())
            .chain(self.network.iter().map(|n| n.name.as_str()))
            .collect();
        for name in &external {
            out.push_str(&format!(
                "      - {name}:\n          capability: tosca.capabilities.nfv.VirtualLinkable\n          \
                 relationship: tosca.relationships.nfv.VirtualLinksTo\n          occurrences: [ 0, 1 ]\n"
            ));
        }
        out.push_str(&format!(
            "\ntopology_template:\n  substitution_mappings:\n    node_type: {node_type}\n    requirements:\n"
        ));
        for name in &external {
            out.push_str(&format!("      {name}: [ {name}, virtual_link ]\n"));
        }
        out.push_str(&format!(
            "\n  node_templates:\n    VNF:\n      type: {node_type}\n      properties:\n        \
             product_info_name: {product}\n        product_info_description: {info}\n        \
             flavour_description: {flavour}\n\n    \
             # The MCIOP: one Helm chart deploying both VNFCs (SOL 018 §7).\n    \
             mciop:\n      type: tosca.nodes.nfv.Mciop\n      requirements:\n        - associatedVdu: {nf}\n        \
             - associatedVdu: store\n      artifacts:\n        helm_chart:\n          \
             description: Helm chart of the {nf} workers and the store\n          type: tosca.artifacts.nfv.HelmChart\n          \
             file: {chart}\n\n    \
             # The {nf} workers: stateless (ADR 0006 §6). {workers}\n    \
             {nf}:\n      type: tosca.nodes.nfv.Vdu.OsContainerDeployableUnit\n      properties:\n        name: {nf}\n        \
             description: {wdesc}\n        vdu_profile:\n          min_number_of_instances: 1\n          \
             max_number_of_instances: {max}\n        mcio_identification_data:\n          name: corus-{nf}\n          \
             type: Deployment\n      requirements:\n        - container: {nf}_container\n",
            product = q(&self.product_name),
            info = q(&format!(
                "{} ({}). Configured by the EM through its provisioning MnS (TS 28.532) after \
                 instantiation; needs no configuration from NFV-MANO.",
                self.description, self.class
            )),
            chart = q(&ids.chart_file),
            wdesc = q(&format!("{} worker", self.product_name)),
            flavour = q(&self.flavour(nf)),
            max = self.worker.max_instances,
            workers = if self.scales() {
                "They share the store; scaled by the\n    # aspect \"workers\"."
            } else {
                "One instance: the NF keeps runtime state\n    # in its worker."
            },
        ));
        for v in &self.volume {
            out.push_str(&format!(
                "        - virtual_storage: {nf}_{}\n",
                v.name.replace('-', "_")
            ));
        }
        for c in self.certificates(nf) {
            out.push_str(&format!("        - installable_certificate: {}_certificate\n", c.name));
        }
        out.push_str(&format!(
            "\n    {nf}_container:\n      type: tosca.nodes.nfv.Vdu.OsContainer\n      properties:\n        \
             name: {nf}\n        description: corus-{nf}\n        requested_cpu_resources: {}   # milli-CPU\n        \
             cpu_resource_limit: {}\n        requested_memory_resources: {} MiB\n        memory_resource_limit: {} MiB\n      \
             artifacts:\n{}\n",
            self.worker.cpu[0],
            self.worker.cpu[1],
            self.worker.memory_mib[0],
            self.worker.memory_mib[1],
            image(&format!("corus-{nf}"))?,
        ));
        for v in &self.volume {
            out.push_str(&format!(
                "    # {desc}\n    {nf}_{id}:\n      type: tosca.nodes.nfv.Vdu.VirtualBlockStorage\n      properties:\n        \
                 virtual_block_storage_data:\n          size_of_storage: {gib} GiB\n          rdma_enabled: false\n        \
                 per_vnfc_instance: true\n\n",
                desc = v.description,
                id = v.name.replace('-', "_"),
                gib = v.gib,
            ));
        }
        out.push_str(
            "    # The VNF's certificates, in delegation mode: the VNFM obtains them\n    \
             # from the operator's CA and installs them as the chart's Secrets\n    \
             # (`certificates`), renewing them in place.\n",
        );
        for c in self.certificates(nf) {
            out.push_str(&format!(
                "    {name}_certificate:\n      type: tosca.nodes.nfv.Certificate\n      description: {desc}\n      \
                 properties:\n        name: {name}\n        certificate_type: {ty}\n        \
                 certificate_base_profile:\n          id: {name}\n          \
                 issuer: {issuer}\n          issuer_unique_identifier: {issuer_id}\n          \
                 subject:\n            common_name: {subject}\n          \
                 subject_unique_identifier: {subject_id}\n          basic_constraints: \"CA:FALSE\"\n          \
                 subject_alt_name: {sans}\n\n",
                name = c.name,
                ty = c.ty,
                subject = c.subject,
                desc = q(&c.description),
                issuer = q(c.issuer),
                issuer_id = q("The operator's: any, if its certificate is among the trust anchors"),
                subject_id = q(c.subject_id),
                sans = q(&c.sans),
            ));
        }
        out.push_str(&format!(
            "    # The store: the VNF's only stateful VNFC, holding the NF's managed\n    \
             # objects (ADR 0006 §6). Internal to the VNF.\n    \
             store:\n      type: tosca.nodes.nfv.Vdu.OsContainerDeployableUnit\n      properties:\n        name: store\n        \
             description: Store of the managed objects (PostgreSQL)\n        vdu_profile:\n          \
             min_number_of_instances: 1\n          max_number_of_instances: 1\n        mcio_identification_data:\n          \
             name: corus-{nf}-store\n          type: StatefulSet\n      requirements:\n        - container: store_container\n        \
             - virtual_storage: store_volume\n\n    \
             store_container:\n      type: tosca.nodes.nfv.Vdu.OsContainer\n      properties:\n        name: store\n        \
             description: PostgreSQL\n        requested_cpu_resources: {}\n        cpu_resource_limit: {}\n        \
             requested_memory_resources: {} MiB\n        memory_resource_limit: {} MiB\n      artifacts:\n{}\n\
             \n    store_volume:\n      type: tosca.nodes.nfv.Vdu.VirtualBlockStorage\n      properties:\n        \
             virtual_block_storage_data:\n          size_of_storage: {} GiB\n          rdma_enabled: false\n        \
             per_vnfc_instance: true\n\n    \
             # External connection points: the Services of the chart. Their ports\n    \
             # are fixed; the EM's managed objects must use them.\n",
            self.store.cpu[0],
            self.store.cpu[1],
            self.store.memory_mib[0],
            self.store.memory_mib[1],
            image("postgres")?,
            self.store.storage_gib,
        ));
        for (name, protocols, port, desc) in &cps {
            let ports: String = protocols
                .iter()
                .enumerate()
                .map(|(n, protocol)| {
                    format!(
                        "              - name: {}\n                protocol: {protocol}\n                port: {port}\n                \
                         portConfigurable: false\n",
                        port_name(name, protocols, n)
                    )
                })
                .collect();
            out.push_str(&format!(
                "    {name}:\n      type: tosca.nodes.nfv.VirtualCp\n      description: {desc}\n      properties:\n        \
                 layer_protocols: [ ipv4 ]\n        additionalServiceData:\n          - portData:\n{ports}      \
                 requirements:\n        - target: {nf}\n\n",
                desc = q(desc),
            ));
        }
        if !self.network.is_empty() {
            out.push_str(
                "    # The worker's interfaces on secondary container cluster external\n    \
                 # networks (IFA 011 §7.1.6.4 NOTE 7): the managed EP_ addresses are theirs.\n",
            );
        }
        for (i, n) in self.network.iter().enumerate() {
            out.push_str(&format!(
                "    {name}:\n      type: tosca.nodes.nfv.VduCp\n      description: {desc}\n      properties:\n        \
                 layer_protocols: [ ipv4 ]\n        order: {order}\n      requirements:\n        - virtual_binding: {nf}\n\n",
                name = n.name,
                desc = q(&n.description),
                order = i + 1,
            ));
        }
        out.push_str("  policies:\n");
        if self.scales() {
            out.push_str(&format!(
                "    # Horizontal scaling (IFA 011 §7.1.10): a step is one more {nf} worker.\n    \
                 - scaling_aspects:\n        type: tosca.policies.nfv.ScalingAspects\n        properties:\n          \
                 aspects:\n            workers:\n              name: workers\n              \
                 description: {nf} workers, sharing the store\n              max_scale_level: {levels}\n              \
                 step_deltas: [ one_worker ]\n\n    \
                 - {nf}_initial_delta:\n        type: tosca.policies.nfv.VduInitialDelta\n        properties:\n          \
                 initial_delta:\n            number_of_instances: 1\n        targets: [ {nf} ]\n\n    \
                 - {nf}_scaling_aspect_deltas:\n        type: tosca.policies.nfv.VduScalingAspectDeltas\n        \
                 properties:\n          aspect: workers\n          deltas:\n            one_worker:\n              \
                 number_of_instances: 1\n        targets: [ {nf} ]\n\n",
                levels = self.worker.max_instances - 1,
            ));
        }
        out.push_str(&format!(
            "    - instantiation_levels:\n        type: tosca.policies.nfv.InstantiationLevels\n        \
             properties:\n          levels:\n            default:\n              description: One {nf} worker and its store\n{scale}          \
             default_level: default\n\n",
            scale = if self.scales() {
                "              scale_info:\n                workers:\n                  scale_level: 0\n"
            } else {
                ""
            },
        ));
        for vdu in [nf, "store"] {
            out.push_str(&format!(
                "    - {vdu}_instantiation_levels:\n        type: tosca.policies.nfv.VduInstantiationLevels\n        \
                 properties:\n          levels:\n            default:\n              number_of_instances: 1\n        \
                 targets: [ {vdu} ]\n\n"
            ));
        }
        let text = out.trim_end().to_string() + "\n";
        if text.contains("{{") {
            bail!("an unfilled field in the VNFD");
        }
        Ok(text)
    }

    /// Files/Tests/README.txt: how to accept the VNF (SOL 004 §4.3.4).
    pub fn tests_readme(&self, nf: &str) -> String {
        let mut out = format!(
            "{product} VNF package - testing information (ETSI GS NFV-SOL 004 §4.3.4)\n\n\
             After instantiation, the VNF serves only its provisioning MnS (TS 28.532,\n\
             RESTful solution set) at the \"mns\" connection point, port {MNS_PORT}, root\n\
             /ProvMnS/v19. Until the EM creates its managed objects, GET on the root\n\
             returns no ManagedElement.\n\n\
             Acceptance:\n\
             1. All pods are ready: Deployment corus-{nf} and StatefulSet corus-{nf}-store.\n\
             2. The EM creates a ManagedElement with one {class} (TS 28.541), whose\n   \
             managed addresses are the connection points' addresses, at their ports:\n",
            product = self.product_name,
            class = self.class,
        );
        for i in &self.interface {
            out.push_str(&format!(
                "   - {}: {}/{} ({})\n",
                i.name,
                i.port,
                i.protocol.join("+"),
                i.description
            ));
        }
        for n in &self.network {
            out.push_str(&format!(
                "   - {}: the address of the pod's interface {} on its secondary network ({})\n",
                n.name, n.name, n.description
            ));
        }
        out.push_str(&format!(
            "   The {nf} reports managedNFProfile.nfInstanceID where its NRM has it.\n\
             3. After the corus-{nf} pod is deleted, its replacement serves with the same\n   \
             managed objects, without the EM doing anything.\n"
        ));
        if self.scales() {
            out.push_str(&format!(
                "4. Scaled out (aspect \"workers\", up to {max} workers), every worker serves\n   \
                 the same managed objects and nfInstanceID; a change made through one\n   \
                 reaches the others. Scaled in, the NF stays registered with the NRF.\n",
                max = self.worker.max_instances,
            ));
        }
        out
    }
}

/// The identity of a VNFD.
pub struct VnfdIds {
    pub descriptor_id: String,
    pub version: String,
    pub provider: String,
    pub vnfm_info: Vec<String>,
    /// The chart artifact, relative to the VNFD.
    pub chart_file: String,
}

/// The shared chart for `nf`: its files by path, with the name,
/// description and versions set and `values` as values.yaml.
pub fn chart(
    root: &Path,
    nf: &str,
    spec: &Spec,
    version: &str,
    values: String,
) -> anyhow::Result<BTreeMap<String, Vec<u8>>> {
    let dir = root.join("deploy/chart");
    let mut files = BTreeMap::new();
    super::read_dir(&dir, &dir, &mut files)?;
    let chart_yaml = String::from_utf8(files.remove("Chart.yaml").context("deploy/chart has no Chart.yaml")?)?;
    let chart_yaml: String = chart_yaml
        .lines()
        .filter(|l| !l.starts_with('#'))
        .map(|l| match l.split_once(':').map(|(k, _)| k) {
            Some("name") => format!("name: corus-{nf}\n"),
            Some("description") => format!(
                "description: {}\n",
                q(&format!("{} - {}", spec.product_name, spec.description))
            ),
            Some("version") => format!("version: {version}\n"),
            Some("appVersion") => format!("appVersion: {}\n", q(version)),
            _ => format!("{l}\n"),
        })
        .collect();
    files.insert("Chart.yaml".into(), chart_yaml.into_bytes());
    files.insert("values.yaml".into(), values.into_bytes());
    Ok(files)
}
