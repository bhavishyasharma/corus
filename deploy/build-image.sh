#!/bin/bash
# Build the container image of one corus NF (deploy/Containerfile) and save
# it as an OCI archive for `cargo xtask package`:
#   deploy/build-image.sh <nf> <tag> <out.tar> [arch…]
# e.g. deploy/build-image.sh amf 0.1.0 out/corus-amf.tar arm64 amd64
# `ueransim` builds the Kubernetes test's gNB and UE instead
# (deploy/test/k8s/ueransim), as corus-test-ueransim; `ims-ue` its IMS
# client, as corus-test-ims-ue.
#
# With Apple container where it is installed (macOS); otherwise (Linux, CI)
# with docker buildx, one architecture, saved with skopeo. The Apple
# builder gets $BUILD_CPUS CPUs and $BUILD_MEMORY of memory (6, 12g): the
# default 2 GB is too little to compile corus-sbi-models.
# The build context is the repository's tracked and new files only (without console/gui, its own workspace), staged
# in a temporary directory: never target/.
# With CORUS_PREBUILT, a folder of static musl binaries of the NFs (and of
# the test's IMS clients) for the image's architecture, the image takes
# them instead of building them (deploy/Containerfile's BINARIES).
set -euo pipefail
NF=${1:?nf}; TAG=${2:?tag}; OUT=${3:?out.tar}; shift 3
ARCHS=("${@:-$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')}")
ROOT=$(cd "$(dirname "$0")/.." && pwd)
CTX=$(mktemp -d)
trap 'rm -rf "$CTX"' EXIT
(cd "$ROOT" && git ls-files -co --exclude-standard -z | grep -zv '^console/gui/' | xargs -0 tar -cf - --) | tar -xf - -C "$CTX"
case "$NF" in
  ueransim) NAME=corus-test-ueransim; FILE=deploy/test/k8s/ueransim/Containerfile; target=() ;;
  upf|pcscf) NAME=corus-$NF; FILE=deploy/Containerfile; target=(--target "$NF") ;;
  ims-ue) NAME=corus-test-ims-ue; FILE=deploy/Containerfile; target=(--target ims-ue) ;;
  *) NAME=corus-$NF; FILE=deploy/Containerfile; target=(--target nf) ;;
esac
binaries=()
if [ -n "${CORUS_PREBUILT:-}" ] && [ "$NF" != ueransim ]; then
  mkdir -p "$CTX/prebuilt"
  find "$CORUS_PREBUILT" -maxdepth 1 -type f -name 'corus-*' -perm -u+x -exec cp {} "$CTX/prebuilt/" \;
  binaries=(--build-arg BINARIES=prebuilt)
fi
mkdir -p "$(dirname "$OUT")"
if command -v container >/dev/null; then
  args=()
  for a in "${ARCHS[@]}"; do args+=(--arch "$a"); done
  container build -c "${BUILD_CPUS:-6}" -m "${BUILD_MEMORY:-12g}" ${target[@]+"${target[@]}"} "${args[@]}" ${binaries[@]+"${binaries[@]}"} \
    --build-arg NF="$NF" -t "$NAME:$TAG" -f "$CTX/$FILE" "$CTX"
  container image save -o "$OUT" "$NAME:$TAG"
else
  [ "${#ARCHS[@]}" = 1 ] || { echo "docker builds one architecture at a time" >&2; exit 1; }
  docker buildx build --load --provenance=false --platform "linux/${ARCHS[0]}" ${target[@]+"${target[@]}"} ${binaries[@]+"${binaries[@]}"} \
    --build-arg NF="$NF" -t "$NAME:$TAG" -f "$CTX/$FILE" "$CTX"
  rm -f "$OUT"
  skopeo copy -q "docker-daemon:$NAME:$TAG" "oci-archive:$OUT:$TAG"
fi
echo "saved $NAME:$TAG to $OUT"
