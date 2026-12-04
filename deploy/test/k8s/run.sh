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
# address. An NF whose VNFD lets its workers scale (the SCP, the 5G-EIR,
# the AMF) is scaled out by one step: both workers serve the same managed
# objects and NF Instance ID, and a change made through one reaches the
# other. The
# UPF attaches its XDP programs to its N3 and N6 interfaces,
# routes uplink to N6's gateway, and sets up a PFCP association with the SMF.
# With every NF, a UE attaches through UERANSIM's gNB, which is on the N3
# network and reaches the AMF's N2 Service; the AMF worker it sets up with
# names the other, and the gNB connects to it too (a TNL association per
# worker, with the lab's UERANSIM patch). The UE registers, opens a PDU
# session and pings the data network (the node, as N6's gateway), which
# pings it back through the UPF, its requests to other NFs going through
# the two SCP workers. Scaled in again, those NFs stay registered.
# The AMF's pod and then its store's are deleted: it comes back with the
# same managed objects and NF Instance ID, without the EM.
#
#   deploy/test/k8s/run.sh <node> <out>
#
# <node> is a k3s Lima VM, or "local" for k3s on this Linux machine (CI).
# <out> is what build.sh made: pkgs/corus-<nf>-<version>.csar for each NF
# to test, pki/ca.pem that signed them, and images/ the OCI archives they
# and UERANSIM were built from. Needs kubectl, helm (or $HELM), jq, unzip,
# and limactl for a VM.
set -euo pipefail
VM=${1:?node: a lima vm or local}; OUT=$(cd "${2:?out dir}" && pwd)
PKGS=$OUT/pkgs; TRUST=$OUT/pki/ca.pem; IMAGES=$OUT/images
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
if [ "$VM" = local ]; then
  vm() { "$@"; }
  to_node() { sudo cp "$1" "$2"; }
else
  vm() { limactl shell "$VM" -- "$@"; }
  to_node() { limactl copy "$1" "$VM:$2"; }
fi
step() { printf '\n== %s\n' "$*"; }
# In GitHub Actions, failures are also annotations, readable without the log.
annotate() { [ -z "${GITHUB_ACTIONS:-}" ] || echo "::error title=Kubernetes test::$*"; }
fail() { echo "FAIL: $*" >&2; annotate "$*"; exit 1; }
set -E
trap 'annotate "line $LINENO failed: $BASH_COMMAND"' ERR
export KUBECONFIG="$WORK/kubeconfig"
vm sudo cat /etc/rancher/k3s/k3s.yaml > "$KUBECONFIG"
chmod 600 "$KUBECONFIG"
k() { kubectl "$@"; }
# The NFs in the order the EM configures them: the NRF first, the SCP that
# the others' requests go through, then the rest (as lab/run.sh does).
ORDER="upf nrf scp udr udm ausf bsf udsf pcf nssf chf smsf eir nef smf amf"
# The UPF's addresses on the test's N3 and N6 networks.
UPF_N3=10.210.3.10; UPF_N6=10.210.6.10; DN_GATEWAY=10.210.6.1
# The test gNB's address on N3.
GNB_N3=10.210.3.20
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
load() { # <archive> <name:tag> [repo@digest]: import an OCI archive into the node under these names
  local digest refname src base=()
  digest=$(tar -xOf "$1" index.json | jq -r '.manifests[0].digest')
  refname=$(tar -xOf "$1" index.json | jq -r '.manifests[0].annotations["org.opencontainers.image.ref.name"] // ""')
  # A bare tag as the ref.name (skopeo's) would name the import a reference
  # the CRI cannot resolve, and a pod of it fails to start: name it fully.
  case "$refname" in */*) ;; *) base=(--base-name "docker.io/library/corus-import-$(basename "$1" .tar)") ;; esac
  to_node "$1" /tmp/image.tar
  vm sudo k3s ctr -n k8s.io images import --all-platforms ${base[@]+"${base[@]}"} /tmp/image.tar >/dev/null
  # (The listing is read whole: a reader that stops early would fail it.)
  src=$(vm sudo k3s ctr -n k8s.io images ls | awk -v d="$digest" '$3 == d && !n++ { print $1 }')
  [ -n "$src" ] || fail "importing $1"
  for name in "${@:2}"; do
    vm sudo k3s ctr -n k8s.io images tag --force "$src" "$name" >/dev/null
    vm sudo k3s ctr -n k8s.io images ls -q | grep -xF "$name" >/dev/null || fail "tagging $name"
  done
  echo "loaded $2"
}
# Every image a chart references, by name: load its archive under that name,
# and the digest reference the CRI resolves a pinned image by.
loaded=" "
for nf in $NFS; do
  # The chart's values.yaml, by its exact name (GNU tar takes no pattern by default).
  tgz=$(ls "$WORK/$nf"/Artifacts/Charts/*.tgz)
  vfile=$(tar -tzf "$tgz" | awk '/^[^\/]*\/values\.yaml$/ && !n++')
  refs=$(tar -xzOf "$tgz" "$vfile" | sed -n 's/^ *image: "\(.*\)"$/\1/p')
  [ -n "$refs" ] || fail "no images in $nf's chart"
  for ref in $refs; do
    name=${ref%@*}; repo=${name%:*}; base=${repo##*/}
    case "$loaded" in *" $name "*) continue ;; esac
    load "$IMAGES/$base.tar" "$name" "$repo@${ref#*@}"
    loaded="$loaded$name "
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
  # Traffic bridged on N3 and N6 passes the node's iptables FORWARD chain,
  # which a node with Docker (CI's) drops by default.
  for br in corus-n3 corus-n6; do
    vm sudo iptables -C FORWARD -i "$br" -o "$br" -j ACCEPT 2>/dev/null \
      || vm sudo iptables -I FORWARD -i "$br" -o "$br" -j ACCEPT
  done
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
  PIDS+=($!); disown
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

# NFs whose workers scale: their chart's nf.maxWorkers is above 1.
SCALED=""
for nf in $NFS; do
  tgz=$(ls "$WORK/$nf"/Artifacts/Charts/*.tgz)
  vfile=$(tar -tzf "$tgz" | awk '/^[^\/]*\/values\.yaml$/ && !n++')
  max=$(tar -xzOf "$tgz" "$vfile" | sed -n 's/^  maxWorkers: //p')
  if [ "${max:-1}" -gt 1 ]; then SCALED="$SCALED $nf"; fi
done
scale() { # <nf> <workers>: the VNFM's ScaleVnf, to this many workers
  "$HELM" upgrade "$1" "$WORK/$1"/Artifacts/Charts/*.tgz -n "vnf-$1" --reuse-values --set workers="$2" >/dev/null
  k -n "vnf-$1" rollout status "deploy/corus-$1" --timeout 3m >/dev/null || fail "corus-$1 did not scale to $2"
  # Scaling restarts no worker; the MnS's port-forward may have been to one
  # that scale-in stopped.
  forward "vnf-$1" "corus-$1-mns" "$(port "$1")" 8080
}
workers() { k -n "vnf-$1" get pods -l "app.kubernetes.io/component=$1" -o name; }
worker_me() { # <nf> <pod> <query>: GET the ManagedElement from one worker's MnS, through the API server
  k get --raw "/api/v1/namespaces/vnf-$1/pods/${2#pod/}:8080/proxy/ProvMnS/v19/ManagedElement=$(jq -r .id "$WORK/$1.json")?$3" 2>/dev/null
}
workers_report() { # <nf> <id> <n>: n workers, each reporting this NF Instance ID
  local n=0 p
  for p in $(workers "$1"); do
    [ "$(worker_me "$1" "$p" scopeType=BASE_ALL | jq -r '[.. | .nfInstanceID? // empty][0] // empty')" = "$2" ] && n=$((n + 1))
  done
  [ "$n" = "$3" ] && [ "$(workers "$1" | wc -l | tr -d ' ')" = "$3" ]
}
workers_show() { # <nf> <text> <n>: n workers have it in their ManagedElement
  local n=0 p
  for p in $(workers "$1"); do
    worker_me "$1" "$p" scopeType=BASE_ONLY | grep -F "$2" >/dev/null && n=$((n + 1))
  done
  [ "$n" = "$3" ]
}
if [ -n "$SCALED" ]; then
  step "VNFM: scale out by one step of the aspect \"workers\":$SCALED"
  for nf in $SCALED; do
    id=$(instance_id "$nf")
    first=$(workers "$nf")
    scale "$nf" 2
    workers "$nf" | grep -xF "$first" >/dev/null || fail "scaling $nf out restarted its worker"
    wait_for "both $nf workers serve nfInstanceID $id" workers_report "$nf" "$id" 2
    curl -sf -X PATCH -H 'Content-Type: application/merge-patch+json' \
      -d '{"attributes":{"userLabel":"scaled out"}}' "$(mns "$nf")/ManagedElement=$(jq -r .id "$WORK/$nf.json")" -o /dev/null \
      || fail "changing $nf's ManagedElement"
    wait_for "a change reaches both $nf workers" workers_show "$nf" "scaled out" 2
    echo "$nf: 2 workers serving $id; a change made through one reached both"
  done
fi

logged() { # <nf> <text>: the NF's worker logged it
  k -n "vnf-$1" logs "deploy/corus-$1" 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | grep "$2" >/dev/null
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

if has amf && has upf && has smf && has udr; then
  step "A UE attaches through a gNB, opens a PDU session and pings the data network"
  # The UE's credentials (UERANSIM's sample key and OPc), as the lab
  # provisions them, with the UDR's own command in its pod.
  k -n vnf-udr exec deploy/corus-udr -- /usr/local/bin/corus-nf --config /etc/corus/bootstrap.toml \
    subscriber add --supi imsi-001010000000001 \
    --k 465B5CE8B199B49FAA5F0A2EE238A6BC --opc E8ED289DEBA952E4283B54E88E6183CA \
    --session-ambr "1 Gbps" --msisdn 15551230001 >/dev/null 2>&1 || fail "provisioning the subscriber"
  # The data network is the node: N6's gateway. It reaches the UE pool
  # (lab/nrm/smf.json) through the UPF's N6 address.
  vm sudo ip route replace 10.45.0.0/16 via "$UPF_N6"
  load "$IMAGES/corus-test-ueransim.tar" docker.io/library/corus-test-ueransim:v3.2.7
  k delete namespace ran --ignore-not-found --wait >/dev/null
  k create namespace ran >/dev/null
  k apply -f - >/dev/null <<NAD
apiVersion: k8s.cni.cncf.io/v1
kind: NetworkAttachmentDefinition
metadata: { name: n3, namespace: ran }
spec:
  config: '{"cniVersion": "0.3.1", "name": "corus-n3", "type": "bridge", "bridge": "corus-n3",
    "capabilities": {"ips": true}, "ipam": {"type": "host-local", "ranges": [[{"subnet": "10.210.3.0/24"}]]}}'
NAD
  k -n ran create configmap ueransim --from-file="$HERE/ueransim/gnb.yaml" --from-file="$HERE/ueransim/ue.yaml" >/dev/null
  # The gNB and the UE in one pod (the UE finds the gNB at 127.0.0.1); the
  # gNB's N3 on the N3 network, its N2 from the pod's address.
  k apply -f - >/dev/null <<POD
apiVersion: v1
kind: Pod
metadata:
  name: ueransim
  namespace: ran
  annotations:
    k8s.v1.cni.cncf.io/networks: '[{"name": "n3", "interface": "n3", "ips": ["$GNB_N3/24"]}]'
spec:
  containers:
    - name: gnb
      image: docker.io/library/corus-test-ueransim:v3.2.7
      imagePullPolicy: Never
      env:
        - { name: POD_IP, valueFrom: { fieldRef: { fieldPath: status.podIP } } }
      command: [sh, -c, 'sed -e "s/@POD_IP@/\$POD_IP/; s/@AMF_N2@/$(svc_ip amf n2)/; s/@GNB_N3@/$GNB_N3/" /config/gnb.yaml > /tmp/gnb.yaml && exec nr-gnb -c /tmp/gnb.yaml']
      volumeMounts: [{ name: config, mountPath: /config }]
    - name: ue
      image: docker.io/library/corus-test-ueransim:v3.2.7
      imagePullPolicy: Never
      securityContext: { privileged: true }
      command: [nr-ue, -c, /config/ue.yaml]
      volumeMounts: [{ name: config, mountPath: /config }]
  volumes:
    - { name: config, configMap: { name: ueransim } }
POD
  k -n ran wait --for condition=Ready pod/ueransim --timeout 3m >/dev/null || fail "the UERANSIM pod did not start"
  ran_logged() { k -n ran logs ueransim -c "$1" 2>/dev/null | grep "$2" >/dev/null; }
  wait_for "the gNB set up NG with the AMF" ran_logged gnb "NG Setup procedure is successful"
  echo "the gNB is connected to the AMF over N2"
  if [[ " $SCALED " == *" amf "* ]]; then
    amf_n2_up() { # every AMF worker has an N2 association with the gNB
      local n=0 p
      for p in $(workers amf); do
        k -n vnf-amf logs "$p" 2>/dev/null | grep "N2 association up" >/dev/null && n=$((n + 1))
      done
      [ "$n" = "$(workers amf | wc -l | tr -d ' ')" ]
    }
    wait_for "the gNB connected to the AMF worker it was told of" ran_logged gnb "TNL association with AMF\\[[0-9]*\\] at .* is up"
    wait_for "each AMF worker has an N2 association with the gNB" amf_n2_up
    echo "the gNB has a TNL association with each AMF worker"
  fi
  wait_for "the UE registered and has a PDU session" ran_logged ue "TUN interface\[uesimtun0"
  ue_ip=$(k -n ran exec ueransim -c ue -- ip -4 -o addr show uesimtun0 | awk '{ print $4 }' | cut -d/ -f1)
  echo "the UE registered and has $ue_ip"
  k -n ran exec ueransim -c ue -- ping -I uesimtun0 -c 3 -W 2 "$DN_GATEWAY" | tail -2
  k -n ran exec ueransim -c ue -- ping -I uesimtun0 -c 3 -W 2 "$DN_GATEWAY" >/dev/null || fail "the UE could not ping the data network"
  vm ping -c 3 -W 2 "$ue_ip" | tail -2
  vm ping -c 3 -W 2 "$ue_ip" >/dev/null || fail "the data network could not ping the UE"
  echo "the UE and the data network ping each other through the UPF"
  ATTACHED=1
fi

if [ -n "$SCALED" ]; then
  step "VNFM: scale in to one worker:$SCALED"
  for nf in $SCALED; do
    id=$(instance_id "$nf")
    scale "$nf" 1
    wait_for "one $nf worker left, serving $id" workers_report "$nf" "$id" 1
    # The stopped worker left the NRF registration to the one still serving.
    registered "$nf" "$id" || fail "$nf deregistered when a worker stopped"
    echo "$nf: one worker, still registered as $id"
  done
fi

has amf || { printf '\nPASS\n'; exit 0; }
id=$(instance_id amf)

amf_reports() { test "$(instance_id amf)" = "$1"; }
# The AMF keeps the UE's context in the UDSF (its AMF Set's realm, from
# lab/nrm/amf.json: region 1, set 1), for the next worker.
UE_CONTEXTS=/nudsf-dr/v1/amf-set-01-001/ue-contexts/records/imsi-001010000000001
ue_kept() {
  curl -sf --http2-prior-knowledge "http://127.0.0.1:18098$UE_CONTEXTS" -o /dev/null
}
KEPT=""
if [ -n "${ATTACHED:-}" ] && has udsf; then
  forward vnf-udsf corus-udsf-sbi 18098 80
  wait_for "the AMF kept the UE's context in the UDSF" ue_kept
  KEPT=1
fi

step "Heal the AMF worker: delete its pod"
k -n vnf-amf delete pod -l app.kubernetes.io/component=amf --wait >/dev/null
k -n vnf-amf rollout status deploy/corus-amf --timeout 3m >/dev/null
forward vnf-amf corus-amf-mns "$(port amf)" 8080
wait_for "the new pod serves the same managed objects" amf_reports "$id"
wait_for "the new pod registered with the NRF" registered amf "$id"
echo "the new AMF pod serves with nfInstanceID $id, without the EM"
if [ -n "$KEPT" ]; then
  ue_kept || fail "the UE's context was lost with the AMF pod"
  echo "the UE's context outlived the AMF pod, in the UDSF"
fi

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
