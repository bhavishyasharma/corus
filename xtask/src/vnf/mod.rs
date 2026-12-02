//! VNF packages (ADR 0006 §2; deploy/README.md): `cargo xtask package`
//! builds an NF's signed CSAR (ETSI GS NFV-SOL 004), and `cargo xtask
//! check-package` checks one as an NFVO does when it onboards it.
//!
//! The package's software images are referenced at `--registry` (by
//! default corus's own) and pinned by digest. With `--embed-images` they
//! are in the package as well, for an NFVO to push to its own registry
//! (IFA 040 §5.2.5): a customer's release then names that registry.

mod check;
mod csar;
mod oci;
mod sign;
mod tosca;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, ensure};
use serde::Deserialize;

pub use check::check_package;
use csar::{Entry, Manifest, Stamp};
use sign::Signer;

/// corus's own registry: where the default package's images are.
pub const DEFAULT_REGISTRY: &str = "ghcr.io/bhavishyasharma";
/// "Any ETSI NFV compliant VNFM" supporting at least this SOL 002 version
/// (SOL 001 §6.8.1.2): the version the package was built against.
pub const DEFAULT_VNFM_INFO: &str = "etsivnfm:v5.4.1";
/// The SOL 004 versions the package complies with.
pub const SOL004_VERSIONS: &str = "5.1.1";
/// The namespace of descriptor IDs (UUID v5).
const DESCRIPTOR_NAMESPACE: uuid::Uuid = uuid::uuid!("3c1f0a4e-6b2d-4f7a-9d85-0e1c2b3a4f50");

/// `deploy/vnf/<nf>/package.toml`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct Spec {
    vnfd: String,
    chart: String,
    provider: String,
    product_name: String,
    image: Vec<ImageSpec>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ImageSpec {
    name: String,
    values: String,
}

/// `cargo xtask package` options.
#[derive(Debug)]
pub struct Options {
    pub nf: String,
    pub version: String,
    pub registry: String,
    pub embed_images: bool,
    pub vnfm_info: String,
    pub images: BTreeMap<String, PathBuf>,
    pub signer: Signer,
    pub out: Option<PathBuf>,
    /// The release date; by default now, or `SOURCE_DATE_EPOCH`.
    pub released: chrono::DateTime<chrono::Utc>,
}

const USAGE: &str = "usage:
  cargo xtask package <nf> --image <name>=<oci.tar>… --key <key.pem> --cert <cert.pem>
      [--chain <chain.pem>] [--version <v>] [--registry <host/path>] [--embed-images]
      [--vnfm-info <etsivnfm:vX.Y.Z,…>] [--out <file.csar>]
  cargo xtask check-package <file.csar> --trust <root.pem>";

pub fn usage() -> anyhow::Error {
    anyhow::anyhow!(USAGE)
}

impl Options {
    pub fn parse(args: &[String]) -> anyhow::Result<Options> {
        let mut it = args.iter();
        let nf = it.next().ok_or_else(usage)?.clone();
        let (mut key, mut cert, mut chain, mut out) = (None, None, None, None);
        let mut version = env!("CARGO_PKG_VERSION").to_string();
        let mut registry = DEFAULT_REGISTRY.to_string();
        let mut vnfm_info = DEFAULT_VNFM_INFO.to_string();
        let mut embed_images = false;
        let mut images = BTreeMap::new();
        while let Some(a) = it.next() {
            let mut val = || it.next().cloned().ok_or_else(usage);
            match a.as_str() {
                "--image" => {
                    let v = val()?;
                    let (name, path) = v.split_once('=').ok_or_else(usage)?;
                    images.insert(name.to_string(), PathBuf::from(path));
                }
                "--key" => key = Some(PathBuf::from(val()?)),
                "--cert" => cert = Some(PathBuf::from(val()?)),
                "--chain" => chain = Some(PathBuf::from(val()?)),
                "--version" => version = val()?,
                "--registry" => registry = val()?.trim_end_matches('/').to_string(),
                "--vnfm-info" => vnfm_info = val()?,
                "--out" => out = Some(PathBuf::from(val()?)),
                "--embed-images" => embed_images = true,
                _ => return Err(usage()),
            }
        }
        let released = match std::env::var("SOURCE_DATE_EPOCH") {
            Ok(s) => chrono::DateTime::from_timestamp(s.parse().context("SOURCE_DATE_EPOCH")?, 0)
                .context("SOURCE_DATE_EPOCH")?,
            Err(_) => chrono::DateTime::from_timestamp(chrono::Utc::now().timestamp(), 0).expect("now"),
        };
        Ok(Options {
            nf,
            version,
            registry,
            embed_images,
            vnfm_info,
            images,
            signer: Signer {
                key: key.ok_or_else(usage)?,
                cert: cert.ok_or_else(usage)?,
                chain,
            },
            out,
            released,
        })
    }
}

/// An image as the package references it.
struct PackagedImage {
    spec: ImageSpec,
    image: oci::Image,
    /// `<registry>/<name>:<tag>@sha256:<digest>`.
    reference: String,
    /// The SwImage artifact's file: in the package, or the image's manifest
    /// in the registry (OCI Distribution Specification).
    file: String,
}

fn manifest_uri(registry: &str, name: &str, digest: &str) -> String {
    let (host, path) = registry.split_once('/').unwrap_or((registry, ""));
    let repo = if path.is_empty() {
        name.to_string()
    } else {
        format!("{path}/{name}")
    };
    format!("https://{host}/v2/{repo}/manifests/sha256:{digest}")
}

fn yaml_str(s: &str) -> String {
    serde_json::to_string(s).expect("a string")
}

/// The `sw_image` artifact of an OsContainer (SOL 001 §6.3.1), indented
/// under its node's `artifacts:`.
fn sw_image(p: &PackagedImage, embedded: bool) -> String {
    let (hash, size) = if embedded {
        (p.image.file_sha256.clone(), p.image.file_size)
    } else {
        (p.image.digest.clone(), p.image.size)
    };
    format!(
        "        sw_image:
          type: tosca.artifacts.nfv.SwImage
          file: {file}
          properties:
            name: {name}
            version: {version}
            checksum:
              algorithm: sha-256
              hash: {hash}
            container_format: docker
            size: {size} B
",
        // Relative to the VNFD, in Definitions/.
        file = yaml_str(&if embedded {
            format!("../{}", p.file)
        } else {
            p.file.clone()
        }),
        name = yaml_str(&p.spec.name),
        version = yaml_str(&p.image.tag),
    )
}

/// Fill in the VNFD template's `{{…}}` fields.
fn render_vnfd(template: &str, fields: &BTreeMap<&str, String>) -> anyhow::Result<String> {
    let mut out = String::new();
    for line in template.lines() {
        let t = line.trim();
        if let Some(name) = t.strip_prefix("{{image:").and_then(|r| r.strip_suffix("}}")) {
            out.push_str(
                fields
                    .get(format!("image:{name}").as_str())
                    .with_context(|| format!("the VNFD names image {name}, which package.toml doesn't"))?,
            );
            continue;
        }
        let mut l = line.to_string();
        for (k, v) in fields {
            l = l.replace(&format!("{{{{{k}}}}}"), v);
        }
        ensure!(!l.contains("{{"), "the VNFD has an unknown field in: {line}");
        out.push_str(&l);
        out.push('\n');
    }
    Ok(out)
}

fn read_dir(root: &Path, dir: &Path, out: &mut BTreeMap<String, Vec<u8>>) -> anyhow::Result<()> {
    for e in std::fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))? {
        let path = e?.path();
        if path.is_dir() {
            read_dir(root, &path, out)?;
        } else {
            let rel = path.strip_prefix(root)?.to_string_lossy().replace('\\', "/");
            out.insert(rel, std::fs::read(&path)?);
        }
    }
    Ok(())
}

/// A new scratch directory for openssl's files.
fn work_dir(what: &str) -> anyhow::Result<PathBuf> {
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("corus-{what}-{}-{n}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

/// Build the package; returns its path.
pub fn package(root: &Path, o: &Options) -> anyhow::Result<PathBuf> {
    let dir = root.join("deploy/vnf").join(&o.nf);
    let spec: Spec = toml::from_str(
        &std::fs::read_to_string(dir.join("package.toml"))
            .with_context(|| format!("{}: no VNF package for {}", dir.display(), o.nf))?,
    )
    .context("package.toml")?;
    for name in o.images.keys() {
        ensure!(
            spec.image.iter().any(|i| &i.name == name),
            "--image {name}: package.toml has no such image"
        );
    }
    let work = work_dir("package")?;
    let result = build(root, &dir, spec, o, &work);
    let _ = std::fs::remove_dir_all(&work);
    result
}

fn build(root: &Path, dir: &Path, spec: Spec, o: &Options, work: &Path) -> anyhow::Result<PathBuf> {
    let stamp = Stamp(o.released);
    let stem = spec.vnfd.trim_end_matches(".yaml").to_string();
    let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut external: Vec<Entry> = Vec::new();

    // The images.
    let mut images = Vec::new();
    for s in spec.image {
        let path = o
            .images
            .get(&s.name)
            .with_context(|| format!("--image {}=<oci.tar> is needed", s.name))?;
        let image = oci::read(path)?;
        let reference = format!("{}/{}:{}@sha256:{}", o.registry, s.name, image.tag, image.digest);
        let file = if o.embed_images {
            format!("Artifacts/Images/{}.tar", s.name)
        } else {
            manifest_uri(&o.registry, &s.name, &image.digest)
        };
        images.push(PackagedImage {
            spec: s,
            image,
            reference,
            file,
        });
    }

    // The chart, with this version and these images.
    let chart_dir = root.join(&spec.chart);
    let chart_name = chart_dir
        .file_name()
        .context("the chart's directory")?
        .to_string_lossy()
        .to_string();
    let mut chart = BTreeMap::new();
    read_dir(&chart_dir, &chart_dir, &mut chart)?;
    let chart_yaml = String::from_utf8(chart.remove("Chart.yaml").context("the chart has no Chart.yaml")?)?;
    let chart_yaml: String = chart_yaml
        .lines()
        .map(|l| {
            if l.starts_with("version:") {
                format!("version: {}\n", o.version)
            } else if l.starts_with("appVersion:") {
                format!("appVersion: {}\n", yaml_str(&o.version))
            } else {
                format!("{l}\n")
            }
        })
        .collect();
    chart.insert("Chart.yaml".into(), chart_yaml.into_bytes());
    let mut values = String::from_utf8(chart.remove("values.yaml").context("the chart has no values.yaml")?)?;
    for p in &images {
        values = csar::set_value(&values, &p.spec.values, &p.reference)?;
    }
    chart.insert("values.yaml".into(), values.into_bytes());
    let chart_file = format!("Artifacts/Charts/{chart_name}-{}.tgz", o.version);
    files.insert(chart_file.clone(), csar::chart_tgz(&chart_name, &chart, stamp)?);

    // The VNFD.
    let descriptor_id = uuid::Uuid::new_v5(
        &DESCRIPTOR_NAMESPACE,
        format!("{}|{}|{}|{}", spec.product_name, o.version, o.registry, o.embed_images).as_bytes(),
    )
    .to_string();
    let vnfm_info: Vec<&str> = o.vnfm_info.split(',').map(str::trim).collect();
    let mut fields: BTreeMap<&str, String> = BTreeMap::new();
    fields.insert("descriptor_id", descriptor_id.clone());
    fields.insert("descriptor_version", o.version.clone());
    fields.insert("software_version", o.version.clone());
    fields.insert("provider", spec.provider.clone());
    fields.insert("product_name", spec.product_name.clone());
    fields.insert(
        "vnfm_info",
        format!(
            "[ {} ]",
            vnfm_info.iter().map(|v| yaml_str(v)).collect::<Vec<_>>().join(", ")
        ),
    );
    fields.insert("chart_file", yaml_str(&format!("../{chart_file}")));
    let image_keys: Vec<String> = images.iter().map(|p| format!("image:{}", p.spec.name)).collect();
    for (p, key) in images.iter().zip(&image_keys) {
        fields.insert(key.as_str(), sw_image(p, o.embed_images));
    }
    let template = std::fs::read_to_string(dir.join(&spec.vnfd))?;
    let vnfd = render_vnfd(&template, &fields)?;
    files.insert(format!("Definitions/{}", spec.vnfd), vnfd.into_bytes());
    for f in ["etsi_nfv_sol001_common_types.yaml", "etsi_nfv_sol001_vnfd_types.yaml"] {
        files.insert(
            format!("Definitions/{f}"),
            std::fs::read(root.join("specs/etsi/sol001").join(f))?,
        );
    }

    // Change history, tests, licences, the certificate.
    files.insert("Files/ChangeLog.txt".into(), std::fs::read(dir.join("ChangeLog.txt"))?);
    let mut tests = BTreeMap::new();
    read_dir(&dir.join("Tests"), &dir.join("Tests"), &mut tests)?;
    for (k, v) in tests {
        files.insert(format!("Files/Tests/{k}"), v);
    }
    files.insert("Files/Licenses/LICENSE".into(), std::fs::read(root.join("LICENSE"))?);
    files.insert(
        "Files/Licenses/etsi-nfv-sol001-types.txt".into(),
        std::fs::read(root.join("specs/etsi/sol001/LICENSE"))?,
    );
    files.insert(
        "Files/Licenses/README.txt".into(),
        licences_readme(&images).into_bytes(),
    );
    let cert_file = format!("Files/{stem}.cert");
    files.insert(cert_file.clone(), o.signer.certificates()?);

    // The images, and every artifact's signature (SOL 004 §5.4).
    let mut artifacts = vec![chart_file.clone()];
    for p in &images {
        if o.embed_images {
            files.insert(p.file.clone(), std::fs::read(&p.image.path)?);
            artifacts.push(p.file.clone());
        } else {
            let sig = format!("Artifacts/Images/{}.sig.cms", p.spec.name);
            files.insert(sig.clone(), o.signer.sign(work, &p.image.top, false)?);
            external.push(Entry {
                source: p.file.clone(),
                algorithm: "sha-256".into(),
                hash: p.image.digest.clone(),
                signature: Some(sig),
            });
        }
    }
    for a in artifacts {
        let sig = o.signer.sign(work, &files[&a], false)?;
        files.insert(format!("{a}.sig.cms"), sig);
    }

    let manifest_file = format!("{stem}.mf");
    files.insert(
        "TOSCA-Metadata/TOSCA.meta".into(),
        format!(
            "TOSCA-Meta-File-Version: 1.0\nCSAR-Version: 1.1\nCreated-By: {}\nEntry-Definitions: Definitions/{}\n\
             ETSI-Entry-Manifest: {manifest_file}\nETSI-Entry-Change-Log: Files/ChangeLog.txt\n\
             ETSI-Entry-Tests: Files/Tests\nETSI-Entry-Licenses: Files/Licenses\nETSI-Entry-Certificate: {cert_file}\n",
            spec.provider, spec.vnfd
        )
        .into_bytes(),
    );

    // The manifest: metadata, a digest of every file, then its signature.
    let manifest = Manifest {
        metadata: vec![
            ("vnfd_id".into(), descriptor_id),
            ("vnf_provider_id".into(), spec.provider.clone()),
            ("vnf_product_name".into(), spec.product_name.clone()),
            (
                "vnf_release_date_time".into(),
                o.released.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            ),
            ("vnf_software_version".into(), o.version.clone()),
            ("vnf_package_version".into(), o.version.clone()),
            ("compatible_specification_versions".into(), SOL004_VERSIONS.into()),
            ("vnfm_info".into(), vnfm_info.join(",")),
        ],
        entries: files
            .iter()
            .map(|(path, data)| Entry {
                source: path.clone(),
                algorithm: "sha-256".into(),
                hash: oci::sha256_hex(data),
                signature: None,
            })
            .chain(external)
            .collect(),
    };
    let body = manifest.render();
    let mut signed = body.clone().into_bytes();
    signed.extend(o.signer.sign(work, body.as_bytes(), true)?);
    files.insert(manifest_file, signed);

    let csar = csar::write_zip(&files, stamp)?;
    let out = o
        .out
        .clone()
        .unwrap_or_else(|| root.join("target/vnf").join(format!("{chart_name}-{}.csar", o.version)));
    if let Some(parent) = out.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(&out, csar)?;
    Ok(out)
}

fn licences_readme(images: &[PackagedImage]) -> String {
    let mut out = String::from(
        "Licences of this VNF package's constituents (ETSI GS NFV-SOL 004 §4.3.5)\n\n\
         - corus software, the VNFD and the Helm chart: GNU Affero General Public\n  \
         License v3.0 only (LICENSE).\n\
         - Definitions/etsi_nfv_sol001_*.yaml: ETSI, BSD 3-Clause\n  \
         (etsi-nfv-sol001-types.txt).\n",
    );
    for p in images {
        if p.spec.name == "postgres" {
            out.push_str(
                "- The postgres image: PostgreSQL, under the PostgreSQL License, on Alpine\n  \
                 Linux; its packages carry their own licences.\n",
            );
        }
    }
    out
}

/// `cargo xtask package …`
pub fn run_package(root: &Path, args: &[String]) -> anyhow::Result<()> {
    let options = Options::parse(args)?;
    let out = package(root, &options)?;
    println!("{}", out.display());
    Ok(())
}

/// `cargo xtask check-package <csar> --trust <root.pem>`
pub fn run_check(args: &[String]) -> anyhow::Result<()> {
    let [csar, flag, trust] = args else { return Err(usage()) };
    if flag != "--trust" {
        return Err(usage());
    }
    let summary = check_package(Path::new(csar), Path::new(trust))?;
    println!("{summary}");
    Ok(())
}

#[cfg(test)]
mod tests;
