#!/bin/bash
# Build the corus binaries and the UPF's eBPF programs for the lab VM (Linux,
# arm64) with Apple container, into lab/out/bin. The builder image (see
# lab/Containerfile) is Debian bookworm, whose glibc (2.36) is older than the
# VM's (Ubuntu 24.04, 2.39), so the binaries run there.
set -euo pipefail
LAB=$(cd "$(dirname "$0")" && pwd)
ROOT=$(dirname "$LAB")
OUT=$LAB/out
IMAGE=corus-builder:1
mkdir -p "$OUT/target" "$OUT/ebpf-target" "$OUT/cargo" "$OUT/bin"
container image inspect "$IMAGE" >/dev/null 2>&1 || container build -t "$IMAGE" -f "$LAB/Containerfile" "$LAB"
run() {
  container run --rm -c 4 -m 12G -e CARGO_BUILD_JOBS=3 \
    -v "$ROOT:/src" -v "$OUT/target:/target" -v "$OUT/ebpf-target:/ebpf-target" \
    -v "$OUT/cargo:/usr/local/cargo/registry" "$IMAGE" sh -c "$1"
}
# The workspace with the image's own stable toolchain, by its installed
# name (such as 1.99.1): rust-toolchain.toml says "stable", and even "1.99"
# makes rustup sync the channel over the network on every run.
run 'cd /src && RUSTUP_TOOLCHAIN="$(rustup default | cut -d" " -f1)" CARGO_TARGET_DIR=/target cargo build --release \
       -p corus-nrf -p corus-udr -p corus-udm -p corus-ausf -p corus-pcf -p corus-nssf -p corus-chf -p corus-smsf -p corus-eir -p corus-bsf -p corus-udsf -p corus-scp -p corus-capif -p corus-nef -p corus-amf -p corus-smf -p corus-upf -p corus-mns \
       -p corus-hss -p corus-icscf -p corus-scscf -p corus-pcscf -p corus-mmtel-as -p corus-aanf -p corus-bgcf -p corus-ibcf -p corus-ims-test \
       --bins --example pfcp-session --example gtp-load \
  && cd /src/nf/upf/ebpf && CARGO_TARGET_DIR=/ebpf-target cargo build --release'
for nf in nrf udr udm ausf pcf nssf chf smsf eir bsf udsf scp capif nef amf smf upf aanf hss mmtel-as icscf scscf pcscf bgcf ibcf test-em test-ims-ue test-sip-peer; do cp "$OUT/target/release/corus-$nf" "$OUT/bin/"; done
cp "$OUT/target/release/examples/pfcp-session" "$OUT/target/release/examples/gtp-load" "$OUT/bin/"
cp "$OUT/ebpf-target/bpfel-unknown-none/release/corus-upf-ebpf" "$OUT/bin/"
echo "built into $OUT/bin"
