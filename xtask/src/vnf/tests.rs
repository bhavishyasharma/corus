//! The AMF's package, built from test images and a test PKI, checked as an
//! NFVO checks it.

use std::path::{Path, PathBuf};

use super::*;

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn scratch(name: &str) -> Scratch {
    let dir = std::env::temp_dir().join(format!("corus-vnf-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    Scratch(dir)
}

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().to_path_buf()
}

/// Build the AMF's package; returns it and the trust anchor.
fn amf(dir: &Path, registry: &str, embed_images: bool) -> (PathBuf, PathBuf) {
    build_nf("amf", dir, registry, embed_images)
}

/// Build an NF's package; returns it and the trust anchor.
fn build_nf(nf: &str, dir: &Path, registry: &str, embed_images: bool) -> (PathBuf, PathBuf) {
    let (signer, trust) = sign::tests::test_pki(dir);
    let mut images = BTreeMap::new();
    let store = Spec::load(&root().join("deploy/vnf").join(nf)).unwrap().store.is_some();
    let nf_image = format!("corus-{nf}");
    let names: &[(&str, &str)] = if store {
        &[(&nf_image, "0.1.0"), ("postgres", "17-alpine")]
    } else {
        &[(&nf_image, "0.1.0")]
    };
    for &(name, tag) in names {
        let path = dir.join(format!("{name}.tar"));
        std::fs::write(&path, oci::tests::archive(name, tag)).unwrap();
        images.insert(name.to_string(), path);
    }
    let options = Options {
        nf: nf.into(),
        version: "0.1.0".into(),
        registry: registry.into(),
        embed_images,
        vnfm_info: DEFAULT_VNFM_INFO.into(),
        images,
        signer,
        out: Some(dir.join(format!("corus-{nf}.csar"))),
        released: chrono::DateTime::from_timestamp(1_790_000_000, 0).unwrap(),
    };
    (package(&root(), &options).unwrap(), trust)
}

/// Every NF with a package description builds a valid package.
#[test]
fn every_nf_package_is_valid() {
    let mut nfs: Vec<String> = std::fs::read_dir(root().join("deploy/vnf"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
        .collect();
    nfs.sort();
    assert!(nfs.len() >= 15, "{nfs:?}");
    for nf in nfs {
        let dir = scratch(&format!("nf-{nf}"));
        let (csar, trust) = build_nf(&nf, &dir.0, DEFAULT_REGISTRY, false);
        let summary = check_package(&csar, &trust).unwrap_or_else(|e| panic!("{nf}: {e}"));
        let images = if ["udr", "udsf"].contains(&nf.as_str()) { 2 } else { 1 };
        assert!(
            summary.contains(&format!("{images} images referenced")),
            "{nf}: {summary}"
        );
    }
}

/// One worker per NF instance and no scaling aspect (ADR 0006 §6). The
/// managed objects are in the NF's ConfigMap; the UDR and the UDSF keep
/// their services' data in their store, a second VDU.
#[test]
fn one_worker_a_config_map_and_a_store_for_data() {
    for (nf, store) in [("amf", false), ("scp", false), ("udr", true), ("udsf", true)] {
        let dir = scratch(&format!("vdus-{nf}"));
        let (csar, _) = build_nf(nf, &dir.0, DEFAULT_REGISTRY, false);
        let files = csar::read_zip(&std::fs::read(&csar).unwrap()).unwrap();
        let vnfd = String::from_utf8(files[&format!("Definitions/corus_{nf}.yaml")].clone()).unwrap();
        assert!(!vnfd.contains("max_number_of_instances: 4"), "{vnfd}");
        assert!(!vnfd.contains("tosca.policies.nfv.ScalingAspects"), "{nf}");
        assert_eq!(
            vnfd.contains("    store:\n      type: tosca.nodes.nfv.Vdu.OsContainerDeployableUnit\n"),
            store,
            "{nf}"
        );
        assert!(vnfd.contains(&format!("ConfigMap corus-{nf}-nrm")), "{vnfd}");
        let chart = csar::read_chart(&files[&format!("Artifacts/Charts/corus-{nf}-0.1.0.tgz")]).unwrap();
        let values = String::from_utf8(chart["values.yaml"].clone()).unwrap();
        assert!(
            !values.contains("maxWorkers") && !values.contains("\nworkers:"),
            "{values}"
        );
        assert_eq!(csar::get_value(&values, "store.image").is_some(), store, "{values}");
    }
}

/// The P-CSCF's SIP is one interface over UDP and TCP: a port of each in
/// the VNFD and the chart; Gm is a VduCp on a secondary network, and the
/// worker has NET_ADMIN for IPsec.
#[test]
fn the_pcscf_serves_sip_over_udp_and_tcp_and_gm_on_its_own_network() {
    let dir = scratch("pcscf");
    let (csar, _) = build_nf("pcscf", &dir.0, DEFAULT_REGISTRY, false);
    let files = csar::read_zip(&std::fs::read(&csar).unwrap()).unwrap();
    let vnfd = String::from_utf8(files["Definitions/corus_pcscf.yaml"].clone()).unwrap();
    for (name, protocol) in [("sip", "udp"), ("sip-tcp", "tcp")] {
        assert!(
            vnfd.contains(&format!(
                "              - name: {name}\n                protocol: {protocol}\n                port: 5060\n"
            )),
            "{vnfd}"
        );
    }
    assert!(vnfd.contains("    gm:\n      type: tosca.nodes.nfv.VduCp\n"), "{vnfd}");
    let chart = csar::read_chart(&files["Artifacts/Charts/corus-pcscf-0.1.0.tgz"]).unwrap();
    let values = String::from_utf8(chart["values.yaml"].clone()).unwrap();
    assert!(
        values.contains("    - { name: sip, protocols: [ udp, tcp ], port: 5060 }\n"),
        "{values}"
    );
    assert!(
        values.contains("  networks: [ gm ]\n  capabilities: [ BPF, NET_ADMIN, PERFMON ]\n"),
        "{values}"
    );
}

/// The I-CSCF serves no SBI but is a client of others': it has the SBI
/// certificate all the same, with no Service to name.
#[test]
fn an_sbi_client_has_the_sbi_certificate() {
    let dir = scratch("icscf");
    let (csar, _) = build_nf("icscf", &dir.0, DEFAULT_REGISTRY, false);
    let files = csar::read_zip(&std::fs::read(&csar).unwrap()).unwrap();
    let vnfd = String::from_utf8(files["Definitions/corus_icscf.yaml"].clone()).unwrap();
    assert!(vnfd.contains("    sbi_certificate:\n"), "{vnfd}");
    assert!(
        !vnfd.contains("    sbi:\n      type: tosca.nodes.nfv.VirtualCp"),
        "{vnfd}"
    );
    let chart = csar::read_chart(&files["Artifacts/Charts/corus-icscf-0.1.0.tgz"]).unwrap();
    let values = String::from_utf8(chart["values.yaml"].clone()).unwrap();
    assert!(values.contains("secretName: corus-icscf-sbi-certificate"), "{values}");
}

/// The MMTel AS's Ut has a certificate of its own, from the CA the UEs
/// trust, and the SEPP's N32 one from a CA the partners trust: a
/// Certificate node and a Secret named after the interface.
#[test]
fn an_interface_has_its_own_certificate() {
    for (nf, interface) in [("mmtel-as", "ut"), ("sepp", "n32")] {
        let dir = scratch(&format!("certificate-{nf}"));
        let (csar, _) = build_nf(nf, &dir.0, DEFAULT_REGISTRY, false);
        let files = csar::read_zip(&std::fs::read(&csar).unwrap()).unwrap();
        let vnfd = String::from_utf8(files[&format!("Definitions/corus_{nf}.yaml")].clone()).unwrap();
        assert!(
            vnfd.contains(&format!("        - installable_certificate: {interface}_certificate\n")),
            "{vnfd}"
        );
        assert!(vnfd.contains(&format!("    {interface}_certificate:\n")), "{vnfd}");
        let chart = csar::read_chart(&files[&format!("Artifacts/Charts/corus-{nf}-0.1.0.tgz")]).unwrap();
        let values = String::from_utf8(chart["values.yaml"].clone()).unwrap();
        assert!(
            values.contains(&format!(
                "  {interface}:\n    secretName: corus-{nf}-{interface}-certificate\n"
            )),
            "{values}"
        );
    }
}

/// The UDM's keys are in a Secret the operator makes, which the chart
/// mounts once its values name it; other NFs have none.
#[test]
fn the_udm_takes_its_keys_from_a_secret() {
    for (nf, has) in [("udm", true), ("amf", false)] {
        let dir = scratch(&format!("secret-{nf}"));
        let (csar, _) = build_nf(nf, &dir.0, DEFAULT_REGISTRY, false);
        let files = csar::read_zip(&std::fs::read(&csar).unwrap()).unwrap();
        let chart = csar::read_chart(&files[&format!("Artifacts/Charts/corus-{nf}-0.1.0.tgz")]).unwrap();
        let values = String::from_utf8(chart["values.yaml"].clone()).unwrap();
        assert_eq!(
            values.contains("  secrets:\n    - { name: keys, path: \"/etc/corus-keys\" }\n"),
            has,
            "{values}"
        );
        assert_eq!(values.contains("\nsecrets:\n"), has, "{values}");
        assert_eq!(values.contains("\n  keys:\n    secretName: \"\"\n"), has, "{values}");
    }
}

#[test]
fn the_amf_package_is_valid() {
    let dir = scratch("external");
    let (csar, trust) = amf(&dir.0, DEFAULT_REGISTRY, false);
    let summary = check_package(&csar, &trust).unwrap();
    assert!(summary.contains("1 images referenced"), "{summary}");

    let files = csar::read_zip(&std::fs::read(&csar).unwrap()).unwrap();
    let manifest = String::from_utf8(files["corus_amf.mf"].clone()).unwrap();
    assert!(manifest.starts_with("metadata:\nvnfd_id: "), "{manifest}");
    assert!(manifest.contains("Source: https://ghcr.io/v2/bhavishyasharma/corus-amf/manifests/sha256:"));
    let chart = csar::read_chart(&files["Artifacts/Charts/corus-amf-0.1.0.tgz"]).unwrap();
    let values = String::from_utf8(chart["values.yaml"].clone()).unwrap();
    let image = csar::get_value(&values, "image").unwrap();
    assert!(
        image.starts_with("ghcr.io/bhavishyasharma/corus-amf:0.1.0@sha256:"),
        "{image}"
    );
    assert!(
        String::from_utf8(chart["Chart.yaml"].clone())
            .unwrap()
            .contains("\nversion: 0.1.0\n")
    );
}

#[test]
fn a_customer_release_names_their_registry_and_carries_the_images() {
    // The UDR's: it has the store's image too.
    let dir = scratch("embedded");
    let (csar, trust) = build_nf("udr", &dir.0, "registry.customer.example/5gc", true);
    let summary = check_package(&csar, &trust).unwrap();
    assert!(summary.contains("3 artifacts' signatures verified"), "{summary}");
    let files = csar::read_zip(&std::fs::read(&csar).unwrap()).unwrap();
    assert!(files.contains_key("Artifacts/Images/corus-udr.tar.sig.cms"));
    let chart = csar::read_chart(&files["Artifacts/Charts/corus-udr-0.1.0.tgz"]).unwrap();
    let values = String::from_utf8(chart["values.yaml"].clone()).unwrap();
    assert!(
        csar::get_value(&values, "store.image")
            .unwrap()
            .starts_with("registry.customer.example/5gc/postgres:17-alpine@sha256:")
    );
    // A different package: a different descriptor.
    let default = scratch("default");
    let (other, _) = build_nf("udr", &default.0, DEFAULT_REGISTRY, false);
    let id = |p: &Path| {
        let files = csar::read_zip(&std::fs::read(p).unwrap()).unwrap();
        let m = Manifest::parse(
            Manifest::split(std::str::from_utf8(&files["corus_udr.mf"]).unwrap())
                .unwrap()
                .0,
        )
        .unwrap();
        m.get("vnfd_id").unwrap().to_string()
    };
    assert_ne!(id(&csar), id(&other));
}

#[test]
fn the_package_is_reproducible() {
    let dir = scratch("repro");
    let (a, _) = amf(&dir.0, DEFAULT_REGISTRY, false);
    let a = csar::read_zip(&std::fs::read(a).unwrap()).unwrap();
    let dir2 = scratch("repro2");
    let (b, _) = amf(&dir2.0, DEFAULT_REGISTRY, false);
    let b = csar::read_zip(&std::fs::read(b).unwrap()).unwrap();
    // Everything but the signatures and the certificates (a new PKI).
    let same = |k: &String| !k.ends_with(".cms") && !k.ends_with(".cert") && !k.ends_with(".mf");
    assert_eq!(
        a.iter().filter(|(k, _)| same(k)).collect::<Vec<_>>(),
        b.iter().filter(|(k, _)| same(k)).collect::<Vec<_>>()
    );
}

/// Rewrite one file of a package, keeping the rest.
fn tamper(csar: &Path, path: &str, edit: impl Fn(&mut Vec<u8>)) -> PathBuf {
    let mut files = csar::read_zip(&std::fs::read(csar).unwrap()).unwrap();
    edit(files.get_mut(path).unwrap());
    let out = csar.with_extension("tampered.csar");
    let stamp = csar::Stamp(chrono::DateTime::from_timestamp(0, 0).unwrap());
    std::fs::write(&out, csar::write_zip(&files, stamp).unwrap()).unwrap();
    out
}

#[test]
fn onboarding_refuses_a_tampered_or_untrusted_package() {
    let dir = scratch("tamper");
    let (csar, trust) = amf(&dir.0, DEFAULT_REGISTRY, false);

    let changed_chart = tamper(&csar, "Artifacts/Charts/corus-amf-0.1.0.tgz", |d| d.push(0));
    let err = check_package(&changed_chart, &trust).unwrap_err().to_string();
    assert!(err.contains("its digest does not match the manifest"), "{err}");
    assert!(err.contains("signature"), "{err}");

    let changed_manifest = tamper(&csar, "corus_amf.mf", |d| {
        let text = String::from_utf8(d.clone())
            .unwrap()
            .replace("vnf_provider_id: corus", "vnf_provider_id: evil");
        *d = text.into_bytes();
    });
    let err = check_package(&changed_manifest, &trust).unwrap_err().to_string();
    assert!(err.contains("the manifest's signature"), "{err}");

    let other = scratch("other-ca");
    let (_, other_trust) = sign::tests::test_pki(&other.0);
    let err = check_package(&csar, &other_trust).unwrap_err().to_string();
    assert!(err.contains("the manifest's signature"), "{err}");
}
