#!/bin/bash
# Everything the Kubernetes test (run.sh) needs, into <out>:
#   images/  each NF's image (deploy/build-image.sh), PostgreSQL's (the UDR's
#            and the UDSF's store) and the test's UERANSIM and IMS client,
#            as OCI archives
#   pki/     a throwaway CA (ca.pem, which the test's NFVO trusts) and the
#            package signer it issues
#   pkgs/    each NF's VNF package, signed by it
#
#   deploy/test/k8s/build.sh <out> [arch] [nf…]
#
# arch defaults to this machine's; nf to every NF with a package. Images
# already in <out>/images are kept: delete them to rebuild.
set -euo pipefail
OUT=${1:?out dir}; ARCH=${2:-$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')}; shift $(( $# < 2 ? $# : 2 ))
ROOT=$(cd "$(dirname "$0")/../../.." && pwd)
VERSION=0.1.0
NFS=("${@:-}")
[ -n "${NFS[0]}" ] || NFS=($(ls "$ROOT/deploy/vnf"))
mkdir -p "$OUT/images" "$OUT/pki" "$OUT/pkgs"
OUT=$(cd "$OUT" && pwd)

for nf in "${NFS[@]}" ueransim ims-ue; do
  name=corus-$nf; case "$nf" in ueransim|ims-ue) name=corus-test-$nf ;; esac
  tag=$VERSION; [ "$nf" = ueransim ] && tag=v3.2.7
  [ -s "$OUT/images/$name.tar" ] || "$ROOT/deploy/build-image.sh" "$nf" "$tag" "$OUT/images/$name.tar" "$ARCH"
done
if [ ! -s "$OUT/images/postgres.tar" ]; then
  if command -v container >/dev/null; then
    container image pull --arch "$ARCH" docker.io/library/postgres:17-alpine
    container image save --arch "$ARCH" -o "$OUT/images/postgres.tar" docker.io/library/postgres:17-alpine
  else
    skopeo copy -q --override-arch "$ARCH" docker://docker.io/library/postgres:17-alpine \
      "oci-archive:$OUT/images/postgres.tar:17-alpine"
  fi
fi

if [ ! -s "$OUT/pki/ca.pem" ]; then
  (cd "$OUT/pki"
   openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout ca.key -out ca.pem -days 7 \
     -subj "/CN=corus test package CA" -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign 2>/dev/null
   openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout signer.key -out signer.csr \
     -subj "/CN=corus test package signer" 2>/dev/null
   printf 'basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=codeSigning\n' > signer.ext
   openssl x509 -req -in signer.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 7 -extfile signer.ext -out signer.pem 2>/dev/null)
fi

(cd "$ROOT" && cargo build -q --release -p xtask)
# Cargo's build folder: ./target unless a Cargo config or CARGO_TARGET_DIR
# moves it.
TARGET=$(cd "$ROOT" && cargo metadata -q --format-version 1 --no-deps | sed -n 's/.*"target_directory":"\([^"]*\)".*/\1/p')
for nf in "${NFS[@]}"; do
  # PostgreSQL's image only in the packages with a store VNFC (the UDR's, the UDSF's).
  store=(); grep -q '^\[store\]' "$ROOT/deploy/vnf/$nf/package.toml" && store=(--image "postgres=$OUT/images/postgres.tar")
  "$TARGET/release/xtask" package "$nf" --version "$VERSION" \
    --image "corus-$nf=$OUT/images/corus-$nf.tar" ${store[@]+"${store[@]}"} \
    --key "$OUT/pki/signer.key" --cert "$OUT/pki/signer.pem" --out "$OUT/pkgs/corus-$nf-$VERSION.csar" >/dev/null
  echo "packaged corus-$nf-$VERSION.csar"
done
