#!/bin/bash
# End-to-end test of the AMF's VNF package on Kubernetes (ADR 0006 §10),
# with test stand-ins for the customer's side:
#   - NFVO: onboards the package (cargo xtask check-package) and pushes its
#     images to the CIR, a registry on the node (cir.test:5000);
#   - VNFM: installs the package's Helm chart (SOL 018 §7), one namespace
#     per VNF instance;
#   - the rest of the core: a corus NRF, at the NRF FQDN of PLMN 001/01;
#   - EM: creates the AMF's managed objects through its provisioning MnS,
#     with the addresses of the VNF's Services as extCpInfo reports them.
# Then: the AMF registers with the NRF; after its pod and then the store's
# are deleted, it serves again with the same managed objects and NF
# Instance ID, without the EM.
#
#   deploy/test/k8s/run.sh <lima-vm> <customer.csar> <trust.pem> <corus-nrf.tar>
#
# The package must be a customer release for registry cir.test:5000/corus
# with embedded images (cargo xtask package amf --registry
# cir.test:5000/corus --embed-images …). Needs limactl, kubectl, helm (or
# $HELM), jq, unzip, and a k3s Lima VM (limactl start --name <vm> template:k3s).
set -euo pipefail
VM=${1:?lima vm}; CSAR=${2:?csar}; TRUST=${3:?trust.pem}; NRF_IMAGE=${4:?corus-nrf.tar}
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
k() { kubectl "$@"; }

step "CIR: a registry on the node at cir.test:5000"
vm sudo sh -c 'grep -q " cir.test$" /etc/hosts || echo "127.0.0.1 cir.test" >> /etc/hosts'
if ! vm sudo test -f /etc/rancher/k3s/registries.yaml; then
  vm sudo sh -c 'printf "mirrors:\n  \"cir.test:5000\":\n    endpoint: [\"http://127.0.0.1:5000\"]\n" > /etc/rancher/k3s/registries.yaml && systemctl restart k3s'
  until k get nodes >/dev/null 2>&1; do sleep 2; done
fi
if ! vm sudo k3s ctr -n cir tasks ls 2>/dev/null | grep -q '^cir '; then
  vm sudo k3s ctr -n cir images pull docker.io/library/registry:2 >/dev/null
  vm sudo k3s ctr -n cir run -d --net-host docker.io/library/registry:2 cir >/dev/null
fi
# SCTP for the AMF's N2.
vm sudo modprobe sctp || vm sh -c 'sudo apt-get install -y -q "linux-modules-extra-$(uname -r)" >/dev/null && sudo modprobe sctp'

# Push an OCI archive to the CIR unchanged, so its digest is kept.
push() { # <archive> <repository>
  local tar=$1 repo=$2 ref tag src
  ref=$(tar -xOf "$tar" index.json | jq -r '.manifests[0].annotations["org.opencontainers.image.ref.name"]')
  tag=${ref##*:}
  case "$ref" in */*) src=$ref ;; *) src=docker.io/library/$ref ;; esac
  case "${src%%/*}" in *.*|*:*|localhost) ;; *) src=docker.io/$src ;; esac
  limactl copy "$tar" "$VM:/tmp/push.tar"
  vm sudo k3s ctr -n cir images import --all-platforms /tmp/push.tar >/dev/null
  vm sudo k3s ctr -n cir images tag --force "$src" "cir.test:5000/corus/$repo:$tag" >/dev/null
  vm sudo k3s ctr -n cir images push --plain-http "cir.test:5000/corus/$repo:$tag" >/dev/null
  echo "pushed cir.test:5000/corus/$repo:$tag"
}

step "NFVO: onboard the package"
(cd "$ROOT" && cargo xtask check-package "$CSAR" --trust "$TRUST")
unzip -q "$CSAR" -d "$WORK/csar"
for img in "$WORK"/csar/Artifacts/Images/*.tar; do push "$img" "$(basename "$img" .tar)"; done

step "VNFM: instantiate (helm install)"
k delete namespace vnf-amf --ignore-not-found --wait >/dev/null
chart=$(ls "$WORK"/csar/Artifacts/Charts/*.tgz)
"$HELM" install amf "$chart" -n vnf-amf --create-namespace --wait --timeout 5m
k -n vnf-amf get pods,svc

step "The rest of the core: the NRF"
push "$NRF_IMAGE" corus-nrf
nrf_ref=$(tar -xOf "$NRF_IMAGE" index.json | jq -r '.manifests[0] | (.annotations["org.opencontainers.image.ref.name"] | split(":") | last) + "@" + .digest')
sed "s#__NRF_IMAGE__#cir.test:5000/corus/corus-nrf:$nrf_ref#" "$HERE/core.yaml" | k apply -f - >/dev/null
k -n core rollout status deploy/nrf --timeout 3m
nrf_ip=$(k -n core get svc nrf -o jsonpath='{.spec.clusterIP}')
k -n kube-system create configmap coredns-custom --dry-run=client -o yaml \
  --from-literal=3gppnetwork.server="nrf.5gc.mnc001.mcc001.3gppnetwork.org:53 {
    hosts { $nrf_ip nrf.5gc.mnc001.mcc001.3gppnetwork.org }
}" | k apply -f - >/dev/null
k -n kube-system rollout restart deploy/coredns >/dev/null && k -n kube-system rollout status deploy/coredns --timeout 2m

forward() { # <namespace> <service> <local port> <port>: (re)start a port-forward
  pkill -f "port-forward svc/$2 $3:" 2>/dev/null || true
  k -n "$1" port-forward "svc/$2" "$3:$4" >/dev/null 2>&1 &
  PIDS+=($!)
  for _ in $(seq 50); do curl -s -o /dev/null "http://127.0.0.1:$3/" && return; sleep 0.2; done
}
(cd "$ROOT" && cargo build -q -p corus-mns --bin corus-test-em)
EM="$ROOT/target/debug/corus-test-em"
forward core nrf 17900 7900
"$EM" http://127.0.0.1:17900/ProvMnS/v19 "$HERE/nrm/nrf.json"

step "EM: configure the AMF through its provisioning MnS"
sbi_ip=$(k -n vnf-amf get svc corus-amf-sbi -o jsonpath='{.spec.clusterIP}')
n2_ip=$(k -n vnf-amf get svc corus-amf-n2 -o jsonpath='{.spec.clusterIP}')
sed "s/__SBI_IP__/$sbi_ip/; s/__N2_IP__/$n2_ip/" "$HERE/nrm/amf.json" > "$WORK/amf.json"
forward vnf-amf corus-amf-mns 18080 8080
"$EM" http://127.0.0.1:18080/ProvMnS/v19 "$WORK/amf.json"
MOI=http://127.0.0.1:18080/ProvMnS/v19/ManagedElement=amf-0/AmfFunction=1
forward core nrf 17777 80

instance_id() { curl -sf "$MOI?scopeType=BASE_ONLY" | jq -r '.. | .nfInstanceID? // empty' | head -1; }
registered() { # <nf instance id>: the NRF returns this AMF at the SBI Service's address
  curl -sf --http2-prior-knowledge "http://127.0.0.1:17777/nnrf-disc/v1/nf-instances?target-nf-type=AMF&requester-nf-type=SMF" \
    | jq -e --arg id "$1" --arg ip "$sbi_ip" '.nfInstances[] | select(.nfInstanceId == $id and (.ipv4Addresses | index($ip)))' >/dev/null
}
wait_for() { # <what> <command…>
  local what=$1; shift
  for _ in $(seq 60); do "$@" && return; sleep 1; done
  fail "$what"
}

step "The AMF reports its NF Instance ID and registers with the NRF"
wait_for "nfInstanceID reported" test -n "$(instance_id)"
id=$(instance_id); echo "nfInstanceID $id"
wait_for "the AMF registered with the NRF at $sbi_ip" registered "$id"
echo "registered with the NRF at $sbi_ip:8000"

step "Heal the AMF worker: delete its pod"
k -n vnf-amf delete pod -l app.kubernetes.io/component=amf --wait >/dev/null
k -n vnf-amf rollout status deploy/corus-amf --timeout 3m
forward vnf-amf corus-amf-mns 18080 8080
wait_for "the new pod serves the same managed objects" test "$(instance_id)" = "$id"
wait_for "the new pod registered with the NRF" registered "$id"
echo "the new AMF pod serves with nfInstanceID $id, without the EM"

step "Heal the store: delete its pod"
k -n vnf-amf delete pod corus-amf-store-0 --wait >/dev/null
k -n vnf-amf rollout status statefulset/corus-amf-store --timeout 3m
wait_for "a change commits to the restarted store" \
  curl -sf -X PATCH -H 'Content-Type: application/merge-patch+json' \
    -d '{"attributes":{"userLabel":"after the store restarted"}}' "http://127.0.0.1:18080/ProvMnS/v19/ManagedElement=amf-0" -o /dev/null
k -n vnf-amf delete pod -l app.kubernetes.io/component=amf --wait >/dev/null
k -n vnf-amf rollout status deploy/corus-amf --timeout 3m
forward vnf-amf corus-amf-mns 18080 8080
wait_for "the change survived" sh -c "curl -sf 'http://127.0.0.1:18080/ProvMnS/v19/ManagedElement=amf-0?scopeType=BASE_ONLY' | grep -q 'after the store restarted'"
test "$(instance_id)" = "$id" || fail "the NF Instance ID changed"
echo "the store kept the managed objects across its restart"

printf '\nPASS\n'
