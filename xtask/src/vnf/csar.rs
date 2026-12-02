//! The CSAR of a VNF package (ETSI GS NFV-SOL 004 V5.1.1): its
//! `TOSCA.meta` (§4.1.2), manifest (§4.3.2, §5.3) and zip file, and the Helm
//! chart archive it carries.

use std::collections::BTreeMap;
use std::io::{Read, Write};

use anyhow::{Context, bail};

/// The begin marker of the manifest's signature (SOL 004 §5.3).
pub const CMS_BEGIN: &str = "-----BEGIN CMS-----";

/// `TOSCA.meta` (SOL 004 §4.1.2): `Key: value` lines.
pub fn parse_meta(text: &str) -> BTreeMap<String, String> {
    text.lines()
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .collect()
}

/// One block of the manifest: a file of the package or an external
/// artifact, with its digest (SOL 004 §5.3) and, for an external artifact,
/// its signature file (§5.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub source: String,
    pub algorithm: String,
    pub hash: String,
    pub signature: Option<String>,
}

/// The manifest without its signature.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Manifest {
    /// The VNF package metadata (SOL 004 table 4.3.2-1), in order.
    pub metadata: Vec<(String, String)>,
    pub entries: Vec<Entry>,
}

impl Manifest {
    /// The manifest's text, which is what its signature signs.
    pub fn render(&self) -> String {
        let mut out = String::from("metadata:\n");
        for (k, v) in &self.metadata {
            out.push_str(&format!("{k}: {v}\n"));
        }
        for e in &self.entries {
            out.push_str(&format!(
                "\nSource: {}\nAlgorithm: {}\nHash: {}\n",
                e.source, e.algorithm, e.hash
            ));
            if let Some(sig) = &e.signature {
                out.push_str(&format!("Signature: {sig}\n"));
            }
        }
        out.push('\n');
        out
    }

    /// Split a manifest file into its signed text and the signature.
    pub fn split(file: &str) -> anyhow::Result<(&str, &str)> {
        let at = file.find(CMS_BEGIN).context("the manifest is not signed")?;
        Ok(file.split_at(at))
    }

    pub fn parse(text: &str) -> anyhow::Result<Manifest> {
        let mut m = Manifest::default();
        let mut in_metadata = false;
        let mut current: Option<Entry> = None;
        for (n, line) in text.lines().enumerate() {
            let line = line.trim_end();
            if line.is_empty() {
                continue;
            }
            if line == "metadata:" {
                in_metadata = true;
                continue;
            }
            if line == "non_mano_artifact_sets:" {
                bail!("line {}: non-MANO artifact sets are not supported", n + 1);
            }
            let (k, v) = line
                .split_once(':')
                .with_context(|| format!("line {}: not a name-value pair", n + 1))?;
            let (k, v) = (k.trim(), v.trim().to_string());
            match k {
                "Source" => {
                    in_metadata = false;
                    if let Some(e) = current.take() {
                        m.entries.push(e);
                    }
                    current = Some(Entry {
                        source: v,
                        algorithm: String::new(),
                        hash: String::new(),
                        signature: None,
                    });
                }
                "Algorithm" | "Hash" | "Signature" | "Certificate" => {
                    let e = current
                        .as_mut()
                        .with_context(|| format!("line {}: {k} outside a Source block", n + 1))?;
                    match k {
                        "Algorithm" => e.algorithm = v,
                        "Hash" => e.hash = v,
                        "Signature" => e.signature = Some(v),
                        _ => bail!("line {}: per-artifact certificates are not supported", n + 1),
                    }
                }
                _ if in_metadata => {
                    if m.metadata.iter().any(|(name, _)| name == k) {
                        bail!("line {}: {k} is included more than once", n + 1);
                    }
                    m.metadata.push((k.to_string(), v));
                }
                _ => bail!("line {}: unexpected {k}", n + 1),
            }
        }
        m.entries.extend(current);
        Ok(m)
    }

    pub fn get(&self, name: &str) -> Option<&str> {
        self.metadata.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
    }
}

/// The date of the package's files in its archives.
#[derive(Debug, Clone, Copy)]
pub struct Stamp(pub chrono::DateTime<chrono::Utc>);

impl Stamp {
    fn zip(self) -> zip::DateTime {
        use chrono::{Datelike, Timelike};
        let t = self.0;
        zip::DateTime::from_date_and_time(
            t.year().clamp(1980, 2107) as u16,
            t.month() as u8,
            t.day() as u8,
            t.hour() as u8,
            t.minute() as u8,
            t.second() as u8,
        )
        .unwrap_or_default()
    }
}

/// Write the CSAR: `TOSCA-Metadata/TOSCA.meta` first, then every other file
/// in path order. Archives inside are stored as they are; the rest is
/// deflated.
pub fn write_zip(files: &BTreeMap<String, Vec<u8>>, stamp: Stamp) -> anyhow::Result<Vec<u8>> {
    use zip::write::SimpleFileOptions;
    let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let meta = "TOSCA-Metadata/TOSCA.meta";
    let order = files
        .keys()
        .filter(|k| k.as_str() == meta)
        .chain(files.keys().filter(|k| k.as_str() != meta));
    for path in order {
        let stored = [".tgz", ".tar", ".gz"].iter().any(|x| path.ends_with(x));
        let options = SimpleFileOptions::default()
            .last_modified_time(stamp.zip())
            .unix_permissions(0o644)
            .compression_method(if stored {
                zip::CompressionMethod::Stored
            } else {
                zip::CompressionMethod::Deflated
            })
            .large_file(files[path].len() as u64 >= u32::MAX as u64);
        zip.start_file(path, options)?;
        zip.write_all(&files[path])?;
    }
    Ok(zip.finish()?.into_inner())
}

/// Every file of a CSAR, by path.
pub fn read_zip(bytes: &[u8]) -> anyhow::Result<BTreeMap<String, Vec<u8>>> {
    let mut zip = zip::ZipArchive::new(std::io::Cursor::new(bytes)).context("not a zip file")?;
    let mut out = BTreeMap::new();
    for i in 0..zip.len() {
        let mut f = zip.by_index(i)?;
        if f.is_dir() {
            continue;
        }
        let name = f
            .enclosed_name()
            .with_context(|| format!("unsafe path {:?} in the archive", f.name()))?
            .to_string_lossy()
            .replace('\\', "/");
        let mut data = Vec::new();
        f.read_to_end(&mut data)?;
        if out.insert(name.clone(), data).is_some() {
            bail!("{name} is in the archive twice");
        }
    }
    Ok(out)
}

/// A Helm chart archive (`helm package` layout): the files under
/// `<name>/`, as a gzipped tar with fixed owners, modes and dates.
pub fn chart_tgz(name: &str, files: &BTreeMap<String, Vec<u8>>, stamp: Stamp) -> anyhow::Result<Vec<u8>> {
    let gz = flate2::GzBuilder::new()
        .mtime(stamp.0.timestamp().max(0) as u32)
        .write(Vec::new(), flate2::Compression::best());
    let mut tar = tar::Builder::new(gz);
    for (path, data) in files {
        let mut h = tar::Header::new_ustar();
        h.set_size(data.len() as u64);
        h.set_mode(0o644);
        h.set_uid(0);
        h.set_gid(0);
        h.set_mtime(stamp.0.timestamp().max(0) as u64);
        h.set_entry_type(tar::EntryType::Regular);
        tar.append_data(&mut h, format!("{name}/{path}"), data.as_slice())?;
    }
    Ok(tar.into_inner()?.finish()?)
}

/// The files of a chart archive, by path inside `<name>/`.
pub fn read_chart(tgz: &[u8]) -> anyhow::Result<BTreeMap<String, Vec<u8>>> {
    let mut tar = tar::Archive::new(flate2::read::GzDecoder::new(tgz));
    let mut out = BTreeMap::new();
    for e in tar.entries()? {
        let mut e = e?;
        let path = e.path()?.to_string_lossy().to_string();
        let inner = path.split_once('/').map(|(_, p)| p.to_string()).unwrap_or(path);
        let mut data = Vec::new();
        e.read_to_end(&mut data)?;
        out.insert(inner, data);
    }
    Ok(out)
}

/// Set `key` (dotted, two levels: `amf.image`) in a values.yaml, keeping
/// its comments and layout: the value of the indented `image:` line in the
/// top-level `amf:` block.
pub fn set_value(values: &str, key: &str, value: &str) -> anyhow::Result<String> {
    let (top, leaf) = key
        .split_once('.')
        .with_context(|| format!("{key}: not <block>.<key>"))?;
    let mut out = String::new();
    let mut in_block = false;
    let mut done = false;
    for line in values.lines() {
        let indent = line.len() - line.trim_start().len();
        if indent == 0 && !line.trim().is_empty() && !line.starts_with('#') {
            in_block = line.trim_end() == format!("{top}:");
        }
        if in_block && indent > 0 && !done && line.trim_start().starts_with(&format!("{leaf}:")) {
            out.push_str(&format!(
                "{}{leaf}: {}\n",
                &line[..indent],
                serde_json::to_string(value)?
            ));
            done = true;
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    if !done {
        bail!("values.yaml has no {key}");
    }
    Ok(out)
}

/// The value of `key` (as for [`set_value`]) in a values.yaml.
#[cfg(test)]
pub fn get_value(values: &str, key: &str) -> Option<String> {
    let v: serde_norway::Value = serde_norway::from_str(values).ok()?;
    let mut at = &v;
    for part in key.split('.') {
        at = at.get(part)?;
    }
    at.as_str().map(str::to_string)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_round_trip() {
        let m = Manifest {
            metadata: vec![
                ("vnfd_id".into(), "x".into()),
                ("vnfm_info".into(), "etsivnfm:v5.4.1".into()),
            ],
            entries: vec![
                Entry {
                    source: "Definitions/a.yaml".into(),
                    algorithm: "sha-256".into(),
                    hash: "00".into(),
                    signature: None,
                },
                Entry {
                    source: "https://example.org/v2/a/manifests/sha256:00".into(),
                    algorithm: "sha-256".into(),
                    hash: "00".into(),
                    signature: Some("Artifacts/Images/a.sig.cms".into()),
                },
            ],
        };
        let text = m.render();
        assert_eq!(Manifest::parse(&text).unwrap(), m);
        let signed = format!("{text}{CMS_BEGIN}\nAAAA\n-----END CMS-----\n");
        let (body, sig) = Manifest::split(&signed).unwrap();
        assert_eq!(body, text);
        assert!(sig.starts_with(CMS_BEGIN));
        assert!(Manifest::parse("metadata:\nvnfd_id: a\nvnfd_id: b\n").is_err());
    }

    #[test]
    fn sets_a_value_keeping_comments() {
        let values =
            "# top\namf:\n  # the image\n  image: corus-amf:dev\n  logLevel: info\nstore:\n  image: postgres\n";
        let out = set_value(values, "store.image", "r/postgres:17@sha256:ab").unwrap();
        assert!(out.contains("  image: corus-amf:dev\n"));
        assert!(out.contains("  image: \"r/postgres:17@sha256:ab\"\n"));
        assert!(out.contains("# the image"));
        assert_eq!(get_value(&out, "store.image").unwrap(), "r/postgres:17@sha256:ab");
        assert!(set_value(values, "nope.image", "x").is_err());
    }

    #[test]
    fn chart_archive_round_trip() {
        let files: BTreeMap<String, Vec<u8>> = [("Chart.yaml".to_string(), b"name: c\n".to_vec())].into();
        let stamp = Stamp(chrono::DateTime::from_timestamp(1_700_000_000, 0).unwrap());
        let tgz = chart_tgz("c", &files, stamp).unwrap();
        assert_eq!(tgz, chart_tgz("c", &files, stamp).unwrap(), "reproducible");
        assert_eq!(read_chart(&tgz).unwrap(), files);
    }
}
