//! CMS signatures (RFC 5652) in their PEM form (RFC 7468), as ETSI GS
//! NFV-SOL 004 §5.3–5.4 has them for the manifest and each artifact. Made
//! and checked with the `openssl` command.

use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, bail};

/// The VNF provider's signing key and certificate (with its chain, signing
/// certificate first: SOL 004 §5.2).
#[derive(Debug, Clone)]
pub struct Signer {
    pub key: PathBuf,
    pub cert: PathBuf,
    pub chain: Option<PathBuf>,
}

fn openssl(args: &[&std::ffi::OsStr]) -> anyhow::Result<Vec<u8>> {
    let out = Command::new("openssl")
        .args(args)
        .output()
        .context("running openssl (needed to sign and verify packages)")?;
    if !out.status.success() {
        bail!(
            "openssl {}: {}",
            args[0].to_string_lossy(),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(out.stdout)
}

/// A scratch file for openssl's input.
fn scratch(work: &Path, name: &str, data: &[u8]) -> anyhow::Result<PathBuf> {
    let path = work.join(name);
    std::fs::write(&path, data)?;
    Ok(path)
}

impl Signer {
    /// The certificate file of the package: signing certificate, then its
    /// chain.
    pub fn certificates(&self) -> anyhow::Result<Vec<u8>> {
        let mut pem = std::fs::read(&self.cert).with_context(|| format!("reading {}", self.cert.display()))?;
        if let Some(chain) = &self.chain {
            if !pem.ends_with(b"\n") {
                pem.push(b'\n');
            }
            pem.extend(std::fs::read(chain).with_context(|| format!("reading {}", chain.display()))?);
        }
        Ok(pem)
    }

    /// A detached CMS signature of `data` in PEM ("-----BEGIN CMS-----").
    /// Artifact signatures carry no signed attributes, so the raw signature
    /// can be extracted (SOL 004 §5.4, NOTE 1).
    pub fn sign(&self, work: &Path, data: &[u8], signed_attributes: bool) -> anyhow::Result<Vec<u8>> {
        let input = scratch(work, "to-sign", data)?;
        let mut args: Vec<&std::ffi::OsStr> = vec![
            "cms".as_ref(),
            "-sign".as_ref(),
            "-binary".as_ref(),
            "-md".as_ref(),
            "sha256".as_ref(),
            "-in".as_ref(),
            input.as_os_str(),
            "-signer".as_ref(),
            self.cert.as_os_str(),
            "-inkey".as_ref(),
            self.key.as_os_str(),
            "-outform".as_ref(),
            "PEM".as_ref(),
        ];
        if let Some(chain) = &self.chain {
            args.extend(["-certfile".as_ref(), chain.as_os_str()]);
        }
        if !signed_attributes {
            args.push("-noattr".as_ref());
        }
        let sig = openssl(&args)?;
        std::fs::remove_file(input)?;
        Ok(sig)
    }
}

/// Check a detached PEM CMS signature of `data` against the trust anchor
/// `trust` (SOL 004 §5.1: only a root pre-installed in the NFVO is used for
/// validation, never one carried in the package).
pub fn verify(work: &Path, data: &[u8], signature: &[u8], certs: &[u8], trust: &Path) -> anyhow::Result<()> {
    let content = scratch(work, "content", data)?;
    let sig = scratch(work, "signature.pem", signature)?;
    let certfile = scratch(work, "certs.pem", certs)?;
    let mut args: Vec<&std::ffi::OsStr> = vec![
        "cms".as_ref(),
        "-verify".as_ref(),
        "-binary".as_ref(),
        "-inform".as_ref(),
        "PEM".as_ref(),
        "-in".as_ref(),
        sig.as_os_str(),
        "-content".as_ref(),
        content.as_os_str(),
        "-CAfile".as_ref(),
        trust.as_os_str(),
        "-purpose".as_ref(),
        "any".as_ref(),
        "-out".as_ref(),
        if cfg!(windows) { "NUL" } else { "/dev/null" }.as_ref(),
    ];
    // The package's certificate file, if any: else the signature carries
    // the certificates.
    if !certs.is_empty() {
        args.extend(["-certfile".as_ref(), certfile.as_os_str()]);
    }
    let result = openssl(&args);
    for f in [content, sig, certfile] {
        let _ = std::fs::remove_file(f);
    }
    result.map(|_| ())
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// A test CA and a signing certificate it issued, in `dir`: returns the
    /// signer and the CA's certificate (the trust anchor).
    pub fn test_pki(dir: &Path) -> (Signer, PathBuf) {
        let run = |args: &[&str]| {
            let out = Command::new("openssl").args(args).current_dir(dir).output().unwrap();
            assert!(
                out.status.success(),
                "openssl {args:?}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        };
        run(&[
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-keyout",
            "ca.key",
            "-out",
            "ca.pem",
            "-days",
            "2",
            "-subj",
            "/CN=corus test CA",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign",
        ]);
        run(&[
            "req",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-keyout",
            "signer.key",
            "-out",
            "signer.csr",
            "-subj",
            "/CN=corus test package signer",
        ]);
        std::fs::write(
            dir.join("signer.ext"),
            "basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=codeSigning\n",
        )
        .unwrap();
        run(&[
            "x509",
            "-req",
            "-in",
            "signer.csr",
            "-CA",
            "ca.pem",
            "-CAkey",
            "ca.key",
            "-CAcreateserial",
            "-out",
            "signer.pem",
            "-days",
            "2",
            "-extfile",
            "signer.ext",
        ]);
        (
            Signer {
                key: dir.join("signer.key"),
                cert: dir.join("signer.pem"),
                chain: None,
            },
            dir.join("ca.pem"),
        )
    }

    #[test]
    fn signs_and_verifies() {
        let dir = std::env::temp_dir().join(format!("corus-sign-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (signer, trust) = test_pki(&dir);
        let sig = signer.sign(&dir, b"manifest", true).unwrap();
        assert!(sig.starts_with(b"-----BEGIN CMS-----"));
        let certs = signer.certificates().unwrap();
        verify(&dir, b"manifest", &sig, &certs, &trust).unwrap();
        assert!(verify(&dir, b"tampered", &sig, &certs, &trust).is_err());
        let other = dir.join("other");
        std::fs::create_dir_all(&other).unwrap();
        let (_, other_trust) = test_pki(&other);
        assert!(verify(&dir, b"manifest", &sig, &certs, &other_trust).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
