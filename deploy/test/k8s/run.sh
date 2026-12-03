#!/bin/bash
# End-to-end test of corus's VNF packages on Kubernetes (ADR 0006 §10),
# with test stand-ins for the customer's side:
#   - NFVO: onboards each package (cargo xtask check-package). The images
#     are loaded into the node under the names the packages reference, as
#     if pulled from the registry (no push: images are published only for a
#     release).
#   - VNFM: installs each package's Helm chart (SOL 018 §7), one namespace
#     per VNF instance (vnf-<nf>).
#   - the cluster (for the UPF): Multus, the sysctl the UPF needs allowed,
#     and two bridge networks standing for N3 and N6, with
#     NetworkAttachmentDefinitions the VNFM names in the UPF's chart values;
#   - EM: creates each NF's managed objects through its provisioning MnS,
#     with the addresses of its Services, as extCpInfo reports them: the
#     lab's seeds (lab/nrm), rewritten to those addresses.
# Then every NF reports its NF Instance ID, and each but the NRF and the UPF
# registers with the NRF (found at its TS 23.003 FQDN) at its SBI Service's
# address. The UPF attaches its XDP programs to its N3 and N6 interfaces,
# routes uplink to N6's gateway, and sets up a PFCP association with the SMF.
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
ORDER="upf nrf scp udr udm ausf bsf udsf pcf nssf chf smsf eir nef smf amf"
# The UPF's addresses on the test's N3 and N6 networks.
UPF_N3=10.210.3.10; UPF_N6=10.210.6.10; DN_GATEWAY=10.210.6.1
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

has() { case " $NFS " in *" $1 "*) return 0 ;; *) return 1 ;; esac; }

if has upf; then
  step "The cluster's side for the UPF: Multus, the forwarding sysctl, N3 and N6 networks"
  if ! vm sudo test -f /etc/rancher/k3s/config.yaml.d/corus-upf.yaml; then
    vm sudo sh -c 'mkdir -p /etc/rancher/k3s/config.yaml.d \
      && printf "kubelet-arg:\n  - allowed-unsafe-sysctls=net.ipv4.ip_forward\n" > /etc/rancher/k3s/config.yaml.d/corus-upf.yaml \
      && systemctl restart k3s'
    until k get nodes >/dev/null 2>&1; do sleep 2; done
  fi
  # The NetworkAttachmentDefinition CRD (the Network Plumbing Working
  # Group's), which the Multus chart leaves to the cluster.
  k apply -f - >/dev/null <<'CRD'
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata:
  name: network-attachment-definitions.k8s.cni.cncf.io
spec:
  group: k8s.cni.cncf.io
  scope: Namespaced
  names:
    plural: network-attachment-definitions
    singular: network-attachment-definition
    kind: NetworkAttachmentDefinition
    shortNames: [net-attach-def]
  versions:
    - name: v1
      served: true
      storage: true
      schema:
        openAPIV3Schema:
          type: object
          properties:
            apiVersion: { type: string }
            kind: { type: string }
            metadata: { type: object }
            spec:
              type: object
              properties:
                config: { type: string }
CRD
  k wait --for condition=established crd/network-attachment-definitions.k8s.cni.cncf.io --timeout 1m >/dev/null
  "$HELM" upgrade --install multus rke2-multus --repo https://rke2-charts.rancher.io --version 4.3.208 \
    -n kube-system --wait --timeout 5m \
    --set config.fullnameOverride=multus \
    --set config.cni_conf.confDir=/var/lib/rancher/k3s/agent/etc/cni/net.d \
    --set config.cni_conf.multusAutoconfigDir=/var/lib/rancher/k3s/agent/etc/cni/net.d \
    --set config.cni_conf.binDir=/var/lib/rancher/k3s/data/cni/ \
    --set config.cni_conf.kubeconfig=/var/lib/rancher/k3s/agent/etc/cni/net.d/multus.d/multus.kubeconfig >/dev/null
  # Pods get secondary networks once Multus is the node's CNI.
  for _ in $(seq 60); do
    vm sudo test -f /var/lib/rancher/k3s/agent/etc/cni/net.d/00-multus.conflist && break
    sleep 2
  done
  vm sudo test -f /var/lib/rancher/k3s/agent/etc/cni/net.d/00-multus.conflist || fail "Multus did not take over the node's CNI"
fi

step "VNFM: instantiate every package (helm install)"
for nf in $NFS; do
  k delete namespace "vnf-$nf" --ignore-not-found --wait >/dev/null
  values=()
  if [ "$nf" = upf ]; then
    k create namespace vnf-upf >/dev/null
    for net in n3 n6; do
      subnet=10.210.${net#n}
      k apply -f - >/dev/null <<NAD
apiVersion: k8s.cni.cncf.io/v1
kind: NetworkAttachmentDefinition
metadata: { name: $net, namespace: vnf-upf }
spec:
  config: '{"cniVersion": "0.3.1", "name": "corus-$net", "type": "bridge", "bridge": "corus-$net", "isGateway": true,
    "capabilities": {"ips": true}, "ipam": {"type": "host-local", "ranges": [[{"subnet": "$subnet.0/24", "gateway": "$subnet.1"}]]}}'
NAD
    done
    # The chart values a VNFM sets for the UPF's external virtual links.
    values=(--set networks.n3.name=n3 --set "networks.n3.ips={$UPF_N3/24}"
            --set networks.n6.name=n6 --set "networks.n6.ips={$UPF_N6/24}")
  fi
  "$HELM" install "$nf" "$WORK/$nf"/Artifacts/Charts/*.tgz -n "vnf-$nf" --create-namespace ${values[@]+"${values[@]}"} >/dev/null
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
upf_n4=$(has upf && svc_ip upf n4 || echo 192.0.2.1)
for nf in $NFS; do
  sbi=$( [ "$nf" != upf ] && svc_ip "$nf" sbi || true)
  n2=$( [ "$nf" = amf ] && svc_ip amf n2 || true)
  n4=""; if [ "$nf" = smf ] || [ "$nf" = upf ]; then n4=$(svc_ip "$nf" n4); fi
  # The lab's seed at this VNF's addresses: SBI at its Service, port 80; the
  # AMF's N2 and the SMF's N4 at theirs; the others' requests through the
  # SCP. The SMF's N4 peer is the UPF's N4 Service (a documentation
  # address without a UPF); the UPF's N3 and N6 are its addresses on the
  # test's networks. No CAPIF: the NEF runs without it.
  jq --arg sbi "$sbi" --arg n2 "$n2" --arg n4 "$n4" --arg scp "$scp_url" --arg upf_n4 "$upf_n4" \
     --arg n3 "$UPF_N3" --arg n6 "$UPF_N6" --arg gw "$DN_GATEWAY" '
    (.. | objects | select(has("sAP")) | .sAP) |= {host: $sbi, port: 80}
    | (.. | objects | select(has("EP_N2")) | .EP_N2[].attributes.localAddress.addressWithVlan.iPAddress) |= $n2
    | (.. | objects | select(has("SmfFunction")) | .SmfFunction[].EP_N4[].attributes.remoteAddress) |= $upf_n4
    | (.. | objects | select(has("EP_N4")) | .EP_N4[].attributes.localAddress.addressWithVlan.iPAddress) |= $n4
    | (.. | objects | select(has("EP_N3")) | .EP_N3[].attributes.localAddress.addressWithVlan.iPAddress) |= $n3
    | (.. | objects | select(has("EP_N6")) | .EP_N6[].attributes) |= (.localAddress.addressWithVlan.iPAddress = $n6 | .remoteAddress = $gw)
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
  if [ "$nf" != nrf ] && [ "$nf" != upf ]; then
    wait_for "$nf registered with the NRF at $(svc_ip "$nf" sbi)" registered "$nf" "$id"
    echo "$nf: $id, registered at $(svc_ip "$nf" sbi):80"
  else
    echo "$nf: $id"
  fi
done

logged() { # <nf> <text>: the NF's worker logged it
  k -n "vnf-$1" logs "deploy/corus-$1" 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | grep -q "$2"
}
if has upf; then
  step "The UPF: XDP on N3 and N6, uplink to N6's gateway, the PFCP association"
  wait_for "the UPF attached XDP to n3" logged upf 'XDP program attached.*interface="n3"'
  wait_for "the UPF attached XDP to n6" logged upf 'XDP program attached.*interface="n6"'
  wait_for "the UPF routed uplink to $DN_GATEWAY" logged upf "uplink routed to the data network.*gateway=$DN_GATEWAY"
  echo "XDP on n3 and n6; uplink via $DN_GATEWAY on n6"
  if has smf; then
    wait_for "the SMF set up a PFCP association with the UPF" logged smf "PFCP association set up"
    echo "the SMF and the UPF are associated over N4"
  fi
fi

has amf || { printf '\nPASS\n'; exit 0; }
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
