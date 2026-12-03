#!/bin/bash
# Build the container image of one corus NF (deploy/Containerfile) with
# Apple container, and save it as an OCI archive for `cargo xtask package`:
#   deploy/build-image.sh <nf> <tag> <out.tar> [arch…]
# e.g. deploy/build-image.sh amf 0.1.0 out/corus-amf.tar arm64 amd64
# The builder gets $BUILD_CPUS CPUs and $BUILD_MEMORY of memory (6, 12g):
# the default 2 GB is too little to compile corus-sbi-models.
# The build context is the repository's tracked and new files only (without console/gui, its own workspace), staged
# in a temporary directory: never target/ or lab/out/.
set -euo pipefail
NF=${1:?nf}; TAG=${2:?tag}; OUT=${3:?out.tar}; shift 3
ARCHS=("${@:-$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')}")
ROOT=$(cd "$(dirname "$0")/.." && pwd)
CTX=$(mktemp -d)
trap 'rm -rf "$CTX"' EXIT
(cd "$ROOT" && git ls-files -co --exclude-standard -z | grep -zv '^console/gui/' | xargs -0 tar -cf - --) | tar -xf - -C "$CTX"
args=()
for a in "${ARCHS[@]}"; do args+=(--arch "$a"); done
target=nf; [ "$NF" = upf ] && target=upf
container build -c "${BUILD_CPUS:-6}" -m "${BUILD_MEMORY:-12g}" --target "$target" "${args[@]}" --build-arg NF="$NF" -t "corus-$NF:$TAG" -f "$CTX/deploy/Containerfile" "$CTX"
mkdir -p "$(dirname "$OUT")"
container image save -o "$OUT" "corus-$NF:$TAG"
echo "saved corus-$NF:$TAG to $OUT"
