#!/bin/bash
# Build the corus binaries for the lab VM (Linux, arm64) with Apple
# container, into lab/out/bin. Debian bookworm's glibc (2.36) is older than
# the VM's (Ubuntu 24.04, 2.39), so the binaries run there.
set -euo pipefail
LAB=$(cd "$(dirname "$0")" && pwd)
ROOT=$(dirname "$LAB")
OUT=$LAB/out
mkdir -p "$OUT/target" "$OUT/cargo" "$OUT/bin"
container run --rm -c 4 -m 12G -e CARGO_BUILD_JOBS=3 \
  -v "$ROOT:/src" -v "$OUT/target:/target" -v "$OUT/cargo:/usr/local/cargo/registry" \
  -w /src -e CARGO_TARGET_DIR=/target \
  docker.io/library/rust:1.99-slim-bookworm \
  cargo build --release -p corus-nrf -p corus-udr -p corus-udm -p corus-ausf -p corus-amf
for nf in nrf udr udm ausf amf; do cp "$OUT/target/release/corus-$nf" "$OUT/bin/"; done
echo "built into $OUT/bin"
