#!/bin/bash
# End-to-end test of corus's VNF packages on Kubernetes (ADR 0006 §10),
# with test stand-ins for the customer's side:
#   - NFVO: onboards each package (cargo xtask check-package). The images
#     are loaded into the node under the names the packages reference, as
#     if pulled from the registry (no push: images are published only for a
#     release).
#   - VNFM: installs each package's Helm chart (SOL 018 §7), one namespace
#     per VNF instance (vnf-<nf>).
#   - EM: creates each NF's managed objects through its provisioning MnS,
#     with the addresses of its Services, as extCpInfo reports them: the
#     lab's seeds (lab/nrm), rewritten to those addresses.
# Then every NF reports its NF Instance ID, and each but the NRF registers
# with the NRF (found at its TS 23.003 FQDN) at its SBI Service's address.
# The AMF's pod and then its store's are deleted: it comes back with the
# same managed objects and NF Instance ID, without the EM.
#
#   deploy/test/k8s/run.sh <k3s lima vm> <packages dir> <trust.pem> <images dir>
#
# <packages dir> holds corus-<nf>-<version>.csar for each NF to test, as
# `cargo xtask package <nf>` builds them; <images dir> holds the OCI
# archives they were built from (corus-<nf>.tar, postgres.tar). Needs
# limactl, kubectl, helm (or $HELM), jq and unzip.
set -euo pipefail
VM=${1:?lima vm}; PKGS=${2:?packages dir}; TRUST=${3:?trust.pem}; IMAGES=${4:?images dir}
HELM=${HELM:-helm}
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../../.." && pwd)
WORK=$(mktemp -d)
PIDS=()
cleanup() {
  local rc=$?
  for p in ${PIDS[@]+"${PIDS[@]}"}; do kill "$p" 2>/dev/null || true; done
  rm -rf "$WORK"
  exit "$rc"
}
trap cleanup EXIT
vm() { limactl shell "$VM" -- "$@"; }
step() { printf '\n== %s\n' "$*"; }
fail() { echo "FAIL: $*" >&2; exit 1; }
export KUBECONFIG="$WORK/kubeconfig"
vm sudo cat /etc/rancher/k3s/k3s.yaml > "$KUBECONFIG"
chmod 600 "$KUBECONFIG"
k() { kubectl "$@"; }
# The NFs in the order the EM configures them: the NRF first, the SCP that
# the others' requests go through, then the rest (as lab/run.sh does).
ORDER="nrf scp udr udm ausf bsf udsf pcf nssf chf smsf eir nef smf amf"
NFS=""
for nf in $ORDER; do ls "$PKGS"/corus-"$nf"-*.csar >/dev/null 2>&1 && NFS="$NFS $nf"; done
[ -n "$NFS" ] || fail "no packages in $PKGS"
echo "NFs:$NFS"
vm sudo modprobe sctp

step "NFVO: onboard the packages; load their images"
(cd "$ROOT" && cargo build -q --release -p xtask)
for nf in $NFS; do
  csar=$(ls "$PKGS"/corus-"$nf"-*.csar)
  "$ROOT/target/release/xtask" check-package "$csar" --trust "$TRUST" | sed 's#^.*/##'
  mkdir -p "$WORK/$nf" && unzip -q "$csar" -d "$WORK/$nf"
done
# Every image a chart references, by name: load its archive under that name.
loaded=" "
for nf in $NFS; do
  for ref in $(tar -xzOf "$WORK/$nf"/Artifacts/Charts/*.tgz '*/values.yaml' | sed -n 's/^ *image: "\(.*\)"$/\1/p'); do
    name=${ref%@*}; repo=${name%:*}; base=${repo##*/}
    case "$loaded" in *" $name "*) continue ;; esac
    limactl copy "$IMAGES/$base.tar" "$VM:/tmp/image.tar"
    vm sudo k3s ctr -n k8s.io images import --all-platforms /tmp/image.tar >/dev/null
    # ctr names the import after the archive's ref.name, normalized.
    src=$(tar -xOf "$IMAGES/$base.tar" index.json | jq -r '.manifests[0].annotations["org.opencontainers.image.ref.name"]')
    case "$src" in */*) ;; *) src=docker.io/library/$src ;; esac
    case "${src%%/*}" in *.*|*:*|localhost) ;; *) src=docker.io/$src ;; esac
    # The tag, and the digest reference the CRI resolves a pinned image by.
    vm sudo k3s ctr -n k8s.io images tag --force "$src" "$name" >/dev/null
    vm sudo k3s ctr -n k8s.io images tag --force "$src" "$repo@${ref#*@}" >/dev/null
    vm sudo k3s ctr -n k8s.io images ls -q | grep -qxF "$repo@${ref#*@}" || fail "tagging $repo@${ref#*@}"
    loaded="$loaded$name "
    echo "loaded $name"
  done
done

step "VNFM: instantiate every package (helm install)"
for nf in $NFS; do
  k delete namespace "vnf-$nf" --ignore-not-found --wait >/dev/null
  "$HELM" install "$nf" "$WORK/$nf"/Artifacts/Charts/*.tgz -n "vnf-$nf" --create-namespace >/dev/null
done
for nf in $NFS; do
  k -n "vnf-$nf" rollout status "deploy/corus-$nf" --timeout 5m >/dev/null || fail "corus-$nf did not start"
  k -n "vnf-$nf" rollout status "statefulset/corus-$nf-store" --timeout 5m >/dev/null || fail "corus-$nf-store did not start"
done
k get pods -A -l app.kubernetes.io/part-of=corus
svc_ip() { k -n "vnf-$1" get svc "corus-$1-$2" -o jsonpath='{.spec.clusterIP}'; }

step "DNS: the NRF of PLMN 001/01 at its TS 23.003 FQDN"
k -n kube-system create configmap coredns-custom --dry-run=client -o yaml \
  --from-literal=3gppnetwork.server="nrf.5gc.mnc001.mcc001.3gppnetwork.org:53 {
    hosts { $(svc_ip nrf sbi) nrf.5gc.mnc001.mcc001.3gppnetwork.org }
}" | k apply -f - >/dev/null
k -n kube-system rollout restart deploy/coredns >/dev/null
k -n kube-system rollout status deploy/coredns --timeout 2m >/dev/null

forward() { # <namespace> <service> <local port> <port>: (re)start a port-forward
  pkill -f "port-forward svc/$2 $3:" 2>/dev/null || true
  k -n "$1" port-forward "svc/$2" "$3:$4" >/dev/null 2>&1 &
  PIDS+=($!)
  for _ in $(seq 50); do curl -s -o /dev/null "http://127.0.0.1:$3/" && return; sleep 0.2; done
  fail "port-forward to $2"
}
port() { # a local port per NF
  local i=0
  for n in $ORDER; do [ "$n" = "$1" ] && echo $((18100 + i)) && return; i=$((i + 1)); done
}
mns() { echo "http://127.0.0.1:$(port "$1")/ProvMnS/v19"; }

step "EM: configure every NF through its provisioning MnS"
(cd "$ROOT" && cargo build -q -p corus-mns --bin corus-test-em)
EM="$ROOT/target/debug/corus-test-em"
scp_url="http://$(svc_ip scp sbi)"
for nf in $NFS; do
  sbi=$(svc_ip "$nf" sbi)
  n2=$( [ "$nf" = amf ] && svc_ip amf n2 || true)
  n4=$( [ "$nf" = smf ] && svc_ip smf n4 || true)
  # The lab's seed at this VNF's addresses: SBI at its Service, port 80; the
  # AMF's N2 and the SMF's N4 at theirs; the others' requests through the
  # SCP. No UPF in this test: the SMF's N4 peer is a documentation address.
  # No CAPIF: the NEF runs without it.
  jq --arg sbi "$sbi" --arg n2 "$n2" --arg n4 "$n4" --arg scp "$scp_url" '
    (.. | objects | select(has("sAP")) | .sAP) |= {host: $sbi, port: 80}
    | (.. | objects | select(has("EP_N2")) | .EP_N2[].attributes.localAddress.addressWithVlan.iPAddress) |= $n2
    | (.. | objects | select(has("EP_N4")) | .EP_N4[].attributes) |= (.localAddress.addressWithVlan.iPAddress = $n4 | .remoteAddress = "192.0.2.1")
    | (.. | objects | select(has("vsData")) | .vsData) |= ((if has("scp") then .scp = $scp else . end) | del(.capif) | del(.["nrf-api-root"]))
    | (.. | objects | select(has("isCAPIFSup")) | .isCAPIFSup) |= false
  ' "$ROOT/lab/nrm/$nf.json" > "$WORK/$nf.json"
  # The SCP has no PLMN to find the NRF from: provision it (TS 23.003 §28.3.2.3.1).
  if [ "$nf" = scp ]; then
    jq '(.. | objects | select(has("vsDataType")) | .vsData) |= . + {"nrf-api-root": "http://nrf.5gc.mnc001.mcc001.3gppnetwork.org"}' \
      "$WORK/scp.json" > "$WORK/scp2.json" && mv "$WORK/scp2.json" "$WORK/scp.json"
  fi
  forward "vnf-$nf" "corus-$nf-mns" "$(port "$nf")" 8080
  "$EM" "$(mns "$nf")" "$WORK/$nf.json" | sed "s/^/$nf: /"
done

forward vnf-nrf corus-nrf-sbi 18099 80
instance_id() { # <nf>
  local me; me=$(jq -r .id "$WORK/$1.json")
  curl -sf "$(mns "$1")/ManagedElement=$me?scopeType=BASE_ALL" | jq -r '[.. | .nfInstanceID? // empty][0] // empty'
}
registered() { # <nf> <id>: the NRF has its profile, at its SBI Service's address
  curl -sf --http2-prior-knowledge "http://127.0.0.1:18099/nnrf-nfm/v1/nf-instances/$2" \
    | jq -e --arg ip "$(svc_ip "$1" sbi)" '(.ipv4Addresses // []) + [.nfServices[]?.ipEndPoints[]?.ipv4Address] | index($ip)' >/dev/null
}
wait_for() { # <what> <command…>
  local what=$1; shift
  for _ in $(seq 90); do "$@" && return; sleep 1; done
  fail "$what"
}

step "Every NF reports its NF Instance ID and registers with the NRF"
for nf in $NFS; do
  wait_for "$nf reports its NF Instance ID" test -n "$(instance_id "$nf")"
  id=$(instance_id "$nf")
  if [ "$nf" != nrf ]; then
    wait_for "$nf registered with the NRF at $(svc_ip "$nf" sbi)" registered "$nf" "$id"
    echo "$nf: $id, registered at $(svc_ip "$nf" sbi):80"
  else
    echo "$nf: $id"
  fi
done

case " $NFS " in *" amf "*) ;; *) printf '\nPASS\n'; exit 0 ;; esac
id=$(instance_id amf)

step "Heal the AMF worker: delete its pod"
k -n vnf-amf delete pod -l app.kubernetes.io/component=amf --wait >/dev/null
k -n vnf-amf rollout status deploy/corus-amf --timeout 3m >/dev/null
forward vnf-amf corus-amf-mns "$(port amf)" 8080
wait_for "the new pod serves the same managed objects" test "$(instance_id amf)" = "$id"
wait_for "the new pod registered with the NRF" registered amf "$id"
echo "the new AMF pod serves with nfInstanceID $id, without the EM"

step "Heal the store: delete its pod"
k -n vnf-amf delete pod corus-amf-store-0 --wait >/dev/null
k -n vnf-amf rollout status statefulset/corus-amf-store --timeout 3m >/dev/null
wait_for "a change commits to the restarted store" \
  curl -sf -X PATCH -H 'Content-Type: application/merge-patch+json' \
    -d '{"attributes":{"userLabel":"after the store restarted"}}' "$(mns amf)/ManagedElement=amf-0" -o /dev/null
k -n vnf-amf delete pod -l app.kubernetes.io/component=amf --wait >/dev/null
k -n vnf-amf rollout status deploy/corus-amf --timeout 3m >/dev/null
forward vnf-amf corus-amf-mns "$(port amf)" 8080
wait_for "the change survived" sh -c "curl -sf '$(mns amf)/ManagedElement=amf-0?scopeType=BASE_ONLY' | grep -q 'after the store restarted'"
test "$(instance_id amf)" = "$id" || fail "the NF Instance ID changed"
echo "the store kept the managed objects across its restart"

printf '\nPASS\n'
