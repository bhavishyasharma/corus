//! Container images as OCI image-layout archives (OCI Image Format
//! Specification v1.0.1, which ETSI GS NFV-SOL 018 §5.5 maps to the OS
//! container image), as `container image save` or `docker save` write them.

use std::io::Read;
use std::path::{Path, PathBuf};

use anyhow::{Context, bail, ensure};
use serde_json::Value;
use sha2::{Digest, Sha256};

/// One image, saved as an OCI archive.
#[derive(Debug, Clone)]
pub struct Image {
    pub path: PathBuf,
    /// The archive's one image: the digest (hex, SHA-256) of its index or
    /// manifest, which is the image's digest in any registry it is pushed
    /// to unchanged.
    pub digest: String,
    /// That index or manifest, as stored.
    pub top: Vec<u8>,
    /// The tag it was saved under, e.g. `17-alpine`.
    pub tag: String,
    /// The size of the image: all its blobs.
    pub size: u64,
    /// SHA-256 (hex) and size of the archive file itself.
    pub file_sha256: String,
    pub file_size: u64,
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn entry<R: Read>(archive: &mut tar::Archive<R>, want: &str) -> anyhow::Result<Option<Vec<u8>>> {
    for e in archive.entries()? {
        let mut e = e?;
        let path = e.path()?.to_string_lossy().trim_start_matches("./").to_string();
        if path == want {
            let mut bytes = Vec::new();
            e.read_to_end(&mut bytes)?;
            return Ok(Some(bytes));
        }
    }
    Ok(None)
}

/// Read an OCI archive holding exactly one image.
pub fn read(path: &Path) -> anyhow::Result<Image> {
    let bytes = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    from_bytes(path, &bytes)
}

/// [`read`] on the archive's bytes; `path` names it.
pub fn from_bytes(path: &Path, bytes: &[u8]) -> anyhow::Result<Image> {
    let index = entry(&mut tar::Archive::new(bytes), "index.json")?
        .with_context(|| format!("{}: no index.json: not an OCI image layout", path.display()))?;
    let index: Value = serde_json::from_slice(&index).context("index.json")?;
    let manifests = index["manifests"].as_array().map(Vec::as_slice).unwrap_or_default();
    let [top] = manifests else {
        bail!(
            "{}: the archive must hold one image, not {}",
            path.display(),
            manifests.len()
        );
    };
    let digest = top["digest"]
        .as_str()
        .and_then(|d| d.strip_prefix("sha256:"))
        .context("index.json: the image's digest is not SHA-256")?
        .to_string();
    let name = top["annotations"]["org.opencontainers.image.ref.name"]
        .as_str()
        .context("index.json: the image has no org.opencontainers.image.ref.name")?;
    let tag = name
        .rsplit_once('/')
        .map_or(name, |(_, last)| last)
        .rsplit_once(':')
        .map(|(_, tag)| tag.to_string())
        .unwrap_or_else(|| name.to_string());
    let blob = entry(&mut tar::Archive::new(bytes), &format!("blobs/sha256/{digest}"))?
        .with_context(|| format!("{}: the image's blob is missing", path.display()))?;
    ensure!(
        sha256_hex(&blob) == digest,
        "{}: the image's blob does not match its digest",
        path.display()
    );
    let mut size = 0;
    for e in tar::Archive::new(bytes).entries()? {
        let e = e?;
        if e.path()?
            .to_string_lossy()
            .trim_start_matches("./")
            .starts_with("blobs/")
        {
            size += e.size();
        }
    }
    Ok(Image {
        path: path.to_path_buf(),
        size,
        digest,
        top: blob,
        tag,
        file_sha256: sha256_hex(bytes),
        file_size: bytes.len() as u64,
    })
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// An OCI archive of one (empty) image, tagged `name:tag`.
    pub fn archive(name: &str, tag: &str) -> Vec<u8> {
        let manifest = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": { "mediaType": "application/vnd.oci.image.config.v1+json", "digest": "sha256:00", "size": 0 },
            "layers": [],
            "annotations": { "name": name }
        }))
        .unwrap();
        let digest = sha256_hex(&manifest);
        let index = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "manifests": [{
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": format!("sha256:{digest}"),
                "size": manifest.len(),
                "annotations": { "org.opencontainers.image.ref.name": format!("example.org/{name}:{tag}") }
            }]
        }))
        .unwrap();
        let mut out = tar::Builder::new(Vec::new());
        for (path, data) in [
            ("oci-layout", br#"{"imageLayoutVersion":"1.0.0"}"#.to_vec()),
            ("index.json", index),
            (&format!("blobs/sha256/{digest}") as &str, manifest),
        ] {
            let mut h = tar::Header::new_gnu();
            h.set_size(data.len() as u64);
            h.set_mode(0o644);
            h.set_cksum();
            out.append_data(&mut h, path, data.as_slice()).unwrap();
        }
        out.into_inner().unwrap()
    }

    #[test]
    fn reads_the_image() {
        let dir = std::env::temp_dir().join(format!("corus-oci-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("img.tar");
        std::fs::write(&path, archive("corus-amf", "1.2.3")).unwrap();
        let image = read(&path).unwrap();
        assert_eq!(image.tag, "1.2.3");
        assert_eq!(sha256_hex(&image.top), image.digest);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
