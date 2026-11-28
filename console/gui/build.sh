#!/usr/bin/env bash
# Build the console's web GUI into console/gui/dist, for corus-console's
# `gui-dir`. Needs the nightly in rust-toolchain.toml (rustup fetches it)
# and installs the matching wasm-bindgen CLI under target/tools.
#
#   console/gui/build.sh            release build
#   console/gui/build.sh --debug    faster, larger
set -euo pipefail
cd "$(dirname "$0")"

profile=release
args=(--release)
if [[ "${1:-}" == "--debug" ]]; then profile=debug; args=(); fi

cargo build "${args[@]}"

version=$(awk '/^name = "wasm-bindgen"$/ { getline; gsub(/version = |"/, ""); print; exit }' Cargo.lock)
bindgen=target/tools/bin/wasm-bindgen
if [[ ! -x $bindgen ]] || [[ "$($bindgen --version)" != "wasm-bindgen $version" ]]; then
  cargo +stable install --quiet --locked wasm-bindgen-cli --version "$version" --root target/tools
fi

rm -rf dist
mkdir -p dist/wasm
"$bindgen" "target/wasm32-unknown-unknown/$profile/corus_console_gui.wasm" \
  --out-dir dist/wasm --target web --no-typescript
cp www/index.html www/main.js dist/
# corus-console sends the .gz to browsers that accept gzip.
gzip -9 -k dist/wasm/*.wasm dist/wasm/*.js
echo "built $(du -sh dist/wasm/corus_console_gui_bg.wasm | cut -f1) of wasm into $(pwd)/dist"
