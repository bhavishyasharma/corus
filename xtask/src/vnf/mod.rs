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
mod describe;
mod oci;
mod sign;
mod tosca;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, ensure};

pub use check::check_package;
use csar::{Entry, Manifest, Stamp};
use describe::{Spec, SwImage, VnfdIds};
use sign::Signer;

/// The provider of corus's packages.
pub const PROVIDER: &str = "corus";
/// The image of the store VNFC, for the NFs that have one.
const STORE_IMAGE: &str = "postgres";
/// corus's own registry: where the default package's images are.
pub const DEFAULT_REGISTRY: &str = "ghcr.io/bhavishyasharma";
/// "Any ETSI NFV compliant VNFM" supporting at least this SOL 002 version
/// (SOL 001 §6.8.1.2): the version the package was built against.
pub const DEFAULT_VNFM_INFO: &str = "etsivnfm:v5.4.1";
/// The SOL 004 versions the package complies with.
pub const SOL004_VERSIONS: &str = "5.1.1";
/// The namespace of descriptor IDs (UUID v5).
const DESCRIPTOR_NAMESPACE: uuid::Uuid = uuid::uuid!("3c1f0a4e-6b2d-4f7a-9d85-0e1c2b3a4f50");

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
  cargo xtask check-package <file.csar> --trust <root.pem>
  cargo xtask chart <nf> [--out <dir>]";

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
    /// The image's repository name: `corus-<nf>`, or the store's.
    name: String,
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
        name = yaml_str(&p.name),
        version = yaml_str(&p.image.tag),
    )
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
    let spec = Spec::load(&dir).with_context(|| format!("no VNF package for {}", o.nf))?;
    for name in o.images.keys() {
        ensure!(
            *name == format!("corus-{}", o.nf) || (name == STORE_IMAGE && spec.store.is_some()),
            "--image {name}: the package's images are corus-{}{}",
            o.nf,
            if spec.store.is_some() { " and postgres" } else { "" },
        );
    }
    let work = work_dir("package")?;
    let result = build(root, &dir, spec, o, &work);
    let _ = std::fs::remove_dir_all(&work);
    result
}

fn build(root: &Path, dir: &Path, spec: Spec, o: &Options, work: &Path) -> anyhow::Result<PathBuf> {
    let nf = o.nf.as_str();
    let stamp = Stamp(o.released);
    let stem = format!("corus_{nf}");
    let chart_name = format!("corus-{nf}");
    let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut external: Vec<Entry> = Vec::new();

    // The images.
    let mut images = Vec::new();
    let names = if spec.store.is_some() {
        vec![chart_name.clone(), STORE_IMAGE.to_string()]
    } else {
        vec![chart_name.clone()]
    };
    for name in names {
        let path = o
            .images
            .get(&name)
            .with_context(|| format!("--image {name}=<oci.tar> is needed"))?;
        let image = oci::read(path)?;
        let reference = format!("{}/{name}:{}@sha256:{}", o.registry, image.tag, image.digest);
        let file = if o.embed_images {
            format!("Artifacts/Images/{name}.tar")
        } else {
            manifest_uri(&o.registry, &name, &image.digest)
        };
        images.push(PackagedImage {
            name,
            image,
            reference,
            file,
        });
    }

    // The chart, with this version and these images.
    let values = spec.values(nf, &images[0].reference, images.get(1).map(|p| p.reference.as_str()));
    let chart = describe::chart(root, nf, &spec, &o.version, values)?;
    let chart_file = format!("Artifacts/Charts/{chart_name}-{}.tgz", o.version);
    files.insert(chart_file.clone(), csar::chart_tgz(&chart_name, &chart, stamp)?);

    // The VNFD.
    let descriptor_id = uuid::Uuid::new_v5(
        &DESCRIPTOR_NAMESPACE,
        format!("{}|{}|{}|{}", spec.product_name, o.version, o.registry, o.embed_images).as_bytes(),
    )
    .to_string();
    let ids = VnfdIds {
        descriptor_id: descriptor_id.clone(),
        version: o.version.clone(),
        provider: PROVIDER.into(),
        vnfm_info: o.vnfm_info.split(',').map(|v| v.trim().to_string()).collect(),
        chart_file: format!("../{chart_file}"),
    };
    let sw_images: BTreeMap<&str, SwImage> = images
        .iter()
        .map(|p| {
            (
                p.name.as_str(),
                SwImage {
                    artifact: sw_image(p, o.embed_images),
                },
            )
        })
        .collect();
    files.insert(
        format!("Definitions/{stem}.yaml"),
        spec.vnfd(nf, &ids, &sw_images)?.into_bytes(),
    );
    for f in ["etsi_nfv_sol001_common_types.yaml", "etsi_nfv_sol001_vnfd_types.yaml"] {
        files.insert(
            format!("Definitions/{f}"),
            std::fs::read(root.join("specs/etsi/sol001").join(f))?,
        );
    }
    files.insert("Files/Tests/README.txt".into(), spec.tests_readme(nf).into_bytes());

    // Change history, tests, licences, the certificate.
    files.insert("Files/ChangeLog.txt".into(), std::fs::read(dir.join("ChangeLog.txt"))?);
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
            let sig = format!("Artifacts/Images/{}.sig.cms", p.name);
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
            "TOSCA-Meta-File-Version: 1.0\nCSAR-Version: 1.1\nCreated-By: {PROVIDER}\nEntry-Definitions: Definitions/{stem}.yaml\n\
             ETSI-Entry-Manifest: {manifest_file}\nETSI-Entry-Change-Log: Files/ChangeLog.txt\n\
             ETSI-Entry-Tests: Files/Tests\nETSI-Entry-Licenses: Files/Licenses\nETSI-Entry-Certificate: {cert_file}\n"
        )
        .into_bytes(),
    );

    // The manifest: metadata, a digest of every file, then its signature.
    let manifest = Manifest {
        metadata: vec![
            ("vnfd_id".into(), descriptor_id),
            ("vnf_provider_id".into(), PROVIDER.into()),
            ("vnf_product_name".into(), spec.product_name.clone()),
            (
                "vnf_release_date_time".into(),
                o.released.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            ),
            ("vnf_software_version".into(), o.version.clone()),
            ("vnf_package_version".into(), o.version.clone()),
            ("compatible_specification_versions".into(), SOL004_VERSIONS.into()),
            ("vnfm_info".into(), ids.vnfm_info.join(",")),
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
        if p.name == STORE_IMAGE {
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

/// `cargo xtask chart <nf> [--out <dir>]`: the NF's chart as a directory,
/// with development images, for `helm lint` and `helm template`.
pub fn run_chart(root: &Path, args: &[String]) -> anyhow::Result<()> {
    let (nf, out) = match args {
        [nf] => (nf, root.join("target/charts").join(format!("corus-{nf}"))),
        [nf, flag, out] if flag == "--out" => (nf, PathBuf::from(out)),
        _ => return Err(usage()),
    };
    let spec = Spec::load(&root.join("deploy/vnf").join(nf))?;
    let values = spec.values(nf, &format!("corus-{nf}:dev"), Some("postgres:17-alpine"));
    let files = describe::chart(root, nf, &spec, env!("CARGO_PKG_VERSION"), values)?;
    let _ = std::fs::remove_dir_all(&out);
    for (path, data) in files {
        let path = out.join(path);
        std::fs::create_dir_all(path.parent().expect("a file in the chart"))?;
        std::fs::write(path, data)?;
    }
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
