#!/bin/bash
# End-to-end test of corus's VNF packages on Kubernetes (ADR 0006 §10),
# with test stand-ins for the customer's side:
#   - NFVO: onboards each package (cargo xtask check-package). The images
#     are loaded into the node under the names the packages reference, as
#     if pulled from the registry (no push: images are published only for a
#     release).
#   - VNFM: installs each package's Helm chart (SOL 018 §7), one namespace
#     per VNF instance (vnf-<nf>), and installs the VNF's certificates (the
#     VNFD's Certificate nodes, delegation mode) as its Secrets, once its
#     Services have their addresses;
#   - the operator's CAs: one for the SBA, which issues each NF's SBI
#     certificate with its NF Instance ID (TS 33.310 §6.1.3c), and one for
#     OAM, which issues the VNFs' OAM certificates and the EM's, and one the
#     UEs trust, which issues the MMTel AS's Ut certificate;
#   - the cluster (for the UPF): Multus, the sysctl the UPF needs allowed,
#     and two bridge networks standing for N3 and N6, with
#     NetworkAttachmentDefinitions the VNFM names in the UPF's chart values;
#   - EM: creates each NF's managed objects through its provisioning MnS,
#     with the addresses of its Services, as extCpInfo reports them: the
#     lab's seeds (lab/nrm), rewritten to those addresses.
# Then every NF reports its certificate's NF Instance ID, and each but the
# NRF and the UPF registers with the NRF (found at its TS 23.003 FQDN, over
# https) at its SBI Service's address. Every SBI and MnS exchange is over
# mutually authenticated TLS. The UPF attaches its XDP programs to its N3
# and N6 interfaces, routes uplink to N6's gateway, and sets up a PFCP
# association with the SMF. With every NF, a UE attaches through UERANSIM's
# gNB, which is on the N3 network and reaches the AMF's N2 Service. The UE
# registers, opens a PDU session and pings the data network (the node, as
# N6's gateway), which pings it back through the UPF, its requests to other
# NFs going through the SCP.
# With the IMS NFs (the HSS, the S-CSCF, the I-CSCF and the P-CSCF), whose
# Gm is a bridge network beside N6, a second UE attaches, both open their
# "ims" sessions, register with the IMS through the P-CSCF and one calls
# the other, with the call's QoS from the PCF (as lab/run.sh does), the IMS
# client running in their pod. With the MMTel AS, the S-CSCF's iFCs route
# the registrations and the call through it; with the AAnF, the UEs are
# AKMA subscribers and the AUSF registers their AKMA keys with it. With
# the BGCF and the IBCF, another network (corus-test-sip-peer, a pod of its
# own) borders on the IBCF: the first UE calls a number of it, through
# the BGCF and the IBCF, and it calls the second UE through the IBCF,
# which hides the IMS's topology from it (as lab/run.sh does).
# The NRF's certificate is renewed: it serves the new one without a
# restart. Each NF but the UDR and the UDSF keeps its managed objects in
# its ConfigMap, which only its own service account may use (ADR 0006 §6).
# The AMF's pod is deleted: it comes back with the same managed objects
# and NF Instance ID, without the EM, and registers with the renewed NRF
# with a later recoveryTime (TS 23.527 §6.2.3). The UDR's store's pod is
# deleted: the UDR's managed objects survive it. Uninstalling the AMF
# removes its ConfigMap.
#
#   deploy/test/k8s/run.sh <node> <out>
#
# <node> is a k3s Lima VM, or "local" for k3s on this Linux machine (CI).
# <out> is what build.sh made: pkgs/corus-<nf>-<version>.csar for each NF
# to test, pki/ca.pem that signed them, and images/ the OCI archives they
# and UERANSIM were built from. Needs kubectl, helm (or $HELM), jq, unzip,
# openssl, and limactl for a VM.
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
# The operator's CAs, for this run only.
PKI=$WORK/pki; mkdir -p "$PKI"
new_ca() { # <name>
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
    -keyout "$PKI/$1-ca.key" -out "$PKI/$1-ca.pem" -subj "/CN=corus test $1 CA" \
    -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign 2>/dev/null
}
issue() { # <ca> <dir> <common name> <subjectAltName> [NF types, comma-separated]: a certificate,
  # as a TLS Secret's files; with NF types, in an nfTypes extension (RFC 9310; TS 33.310 §6.1.3c.3)
  mkdir -p "$2"
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$2/tls.key" -out "$2/tls.csr" \
    -subj "/CN=$3" 2>/dev/null
  printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth,clientAuth\nsubjectAltName=%s\n' \
    "$4" > "$2/ext"
  if [ -n "${5:-}" ]; then
    printf '1.3.6.1.5.5.7.1.34=ASN1:SEQUENCE:nf_types\n[nf_types]\n' >> "$2/ext"
    local i=0 t
    for t in $(echo "$5" | tr , ' '); do printf 't%s=IA5STRING:%s\n' "$i" "$t" >> "$2/ext"; i=$((i + 1)); done
  fi
  openssl x509 -req -in "$2/tls.csr" -CA "$PKI/$1-ca.pem" -CAkey "$PKI/$1-ca.key" -CAcreateserial -days 2 \
    -extfile "$2/ext" -out "$2/tls.crt" 2>/dev/null
  cp "$PKI/$1-ca.pem" "$2/ca.crt"
}
# The third, for Ut, is the CA the UEs trust.
new_ca sba; new_ca oam; new_ca ut
# The EM's certificate, and that of an operator's tool reading NFs' SBIs.
# The tool reads the UDSF's records as an AMF does, and so is a consumer
# of the AMF type with an NF Instance ID of its own (not registered): the
# NRF then issues it access tokens (TS 33.501 §13.4.1). It may also stand
# in for a UDM, to show NFs notified of UDMs' status, and for an NWDAF, to
# subscribe to the SCP's statistics.
issue oam "$PKI/em" "corus test EM" "DNS:em.test"
OPS_ID=$(uuidgen | tr 'A-Z' 'a-z')
issue sba "$PKI/ops" "corus test operator" "DNS:ops.test,URI:urn:uuid:$OPS_ID" AMF,UDM,NWDAF
ut_curl() { curl --http2 --cacert "$PKI/ut-ca.pem" "$@"; }
em_curl() { curl --cert "$PKI/em/tls.crt" --key "$PKI/em/tls.key" --cacert "$PKI/em/ca.crt" "$@"; }
# A LibreSSL curl (macOS's) refuses the URN an SBI certificate's
# subjectAltName has (TS 33.310 §6.1.3c.3) as "invalid name syntax": it
# then reads the SBIs without checking them. (The NFs do check them.)
OPS_VERIFY=(--cacert "$PKI/ops/ca.crt")
curl --version | grep -q LibreSSL && OPS_VERIFY=(--insecure)
ops_curl() { curl --http2 --cert "$PKI/ops/tls.crt" --key "$PKI/ops/tls.key" "${OPS_VERIFY[@]}" "$@"; }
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
ORDER="upf nrf scp udr udm ausf aanf bsf udsf pcf nssf chf smsf eir nef hss mmtel-as scscf icscf pcscf bgcf ibcf smf amf"
# The UPF's addresses on the test's N3 and N6 networks.
UPF_N3=10.210.3.10; UPF_N6=10.210.6.10; DN_GATEWAY=10.210.6.1
# The test gNB's address on N3.
GNB_N3=10.210.3.20
# The P-CSCF's Gm address: on the N6 bridge, which UEs in the IMS DNN reach
# through the UPF (as the data network).
PCSCF_GM=10.210.6.30
# The HSS's Ud password, which the UDR admits (both VNFs' deployment
# settings), for this run.
UD_PASSWORD=$(openssl rand -hex 16)
# The IBCF's topology hiding key (its VNF's deployment setting), for this run.
THIG_KEY=$(openssl rand -hex 32)
IMS_DOMAIN=ims.mnc001.mcc001.3gppnetwork.org
UT_FQDN=xcap.$IMS_DOMAIN
NFS=""
for nf in $ORDER; do ls "$PKGS"/corus-"$nf"-*.csar >/dev/null 2>&1 && NFS="$NFS $nf"; done
[ -n "$NFS" ] || fail "no packages in $PKGS"
echo "NFs:$NFS"
vm sudo modprobe sctp

step "NFVO: onboard the packages; load their images"
(cd "$ROOT" && cargo build -q --release -p xtask)
# Cargo's build folder: ./target unless a Cargo config or CARGO_TARGET_DIR
# moves it.
TARGET=$(cd "$ROOT" && cargo metadata -q --format-version 1 --no-deps | sed -n 's/.*"target_directory":"\([^"]*\)".*/\1/p')
for nf in $NFS; do
  csar=$(ls "$PKGS"/corus-"$nf"-*.csar)
  "$TARGET/release/xtask" check-package "$csar" --trust "$TRUST" | sed 's#^.*/##'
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
# The NFs with no SBI and no NF type in TS 29.510: no SBI certificate, no NF
# Instance ID, not at the NRF.
sbi_less() { case $1 in upf|bgcf|ibcf) return 0 ;; *) return 1 ;; esac; }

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
  if [ "$nf" = pcscf ]; then
    # Gm on the N6 bridge, with the UEs' pool behind the UPF's N6 address.
    k create namespace vnf-pcscf >/dev/null
    k apply -f - >/dev/null <<NAD
apiVersion: k8s.cni.cncf.io/v1
kind: NetworkAttachmentDefinition
metadata: { name: gm, namespace: vnf-pcscf }
spec:
  config: '{"cniVersion": "0.3.1", "name": "corus-n6", "type": "bridge", "bridge": "corus-n6",
    "capabilities": {"ips": true}, "ipam": {"type": "host-local", "ranges": [[{"subnet": "10.210.6.0/24"}]],
    "routes": [{"dst": "10.45.0.0/16", "gw": "$UPF_N6"}]}}'
NAD
    values=(--set networks.gm.name=gm --set "networks.gm.ips={$PCSCF_GM/24}")
  fi
  # The Ud credentials: the operator's, set alike in both VNFs.
  if [ "$nf" = udr ]; then
    printf 'settings:\n  udFrontEnds: %s\n' "'[{ name = \"cn=hss-1\", password = \"$UD_PASSWORD\" }]'" > "$WORK/udr-values.yaml"
    values=(-f "$WORK/udr-values.yaml")
  fi
  if [ "$nf" = hss ]; then values=(--set "settings.udPassword=$UD_PASSWORD"); fi
  if [ "$nf" = ibcf ]; then values=(--set "settings.thigKey=$THIG_KEY"); fi
  # The test's node is one small machine (a CI runner's 4 CPUs) for every
  # VNF, whose CPU requests together exceed it: the VNFM requests less
  # than the VNFDs do, leaving the limits as they are.
  values+=(--set resources.requests.cpu=20m)
  # Only the UDR and the UDSF have a store: a store value would give any
  # other NF's chart one.
  case $nf in udr|udsf) values+=(--set store.resources.requests.cpu=20m) ;; esac
  "$HELM" install "$nf" "$WORK/$nf"/Artifacts/Charts/*.tgz -n "vnf-$nf" --create-namespace ${values[@]+"${values[@]}"} >/dev/null
done
svc_ip() { k -n "vnf-$1" get svc "corus-$1-$2" -o jsonpath='{.spec.clusterIP}'; }
svc_dns() { echo "corus-$1-$2.vnf-$1.svc"; }
has_svc() { k -n "vnf-$1" get svc "corus-$1-$2" >/dev/null 2>&1; }
# The NFs' FQDNs in the PLMN's domain (TS 23.003 §28.3.2): the EM
# provisions them (sBIFqdn), the operator's DNS (the cluster's, here) names
# them, and their certificates do. The NRF's is TS 23.003's.
DOMAIN=5gc.mnc001.mcc001.3gppnetwork.org
fqdn() { echo "$1.$DOMAIN"; }
NRF_FQDN=$(fqdn nrf)
secret() { # <nf> <use> <dir>: the VNF's certificate Secret, created or renewed
  k -n "vnf-$1" create secret generic "corus-$1-$2-certificate" --type kubernetes.io/tls \
    --from-file="$3/tls.crt" --from-file="$3/tls.key" --from-file="$3/ca.crt" --dry-run=client -o yaml | k apply -f - >/dev/null
}
sbi_certificate() { # <nf> <dir>: from the SBA CA, with the NF's Instance ID, type and FQDN and
  # its SBI Service's addresses
  local san="URI:urn:uuid:$(cat "$WORK/$1.id"),DNS:$(fqdn "$1")"
  # An NF serving no SBI (the I-CSCF) has no Service to name.
  if has_svc "$1" sbi; then san="$san,IP:$(svc_ip "$1" sbi),DNS:$(svc_dns "$1" sbi)"; fi
  local nf_type; nf_type=$(echo "$1" | tr a-z A-Z); [ "$1" = eir ] && nf_type=5G_EIR
  [ "$1" = mmtel-as ] && nf_type=IMS_AS
  issue sba "$2" "corus-$1-sbi" "$san" "$nf_type"
}
step "VNFM: the VNFs' certificates from the operator's CAs"
for nf in $NFS; do
  uuidgen | tr 'A-Z' 'a-z' > "$WORK/$nf.id"
  if sbi_less "$nf"; then
    issue oam "$PKI/$nf-oam" "corus-$nf-mns" "IP:$(svc_ip "$nf" mns),DNS:$(svc_dns "$nf" mns)"
    secret "$nf" oam "$PKI/$nf-oam"
    echo "$nf: OAM certificate"
    continue
  fi
  sbi_certificate "$nf" "$PKI/$nf-sbi"
  secret "$nf" sbi "$PKI/$nf-sbi"
  issue oam "$PKI/$nf-oam" "corus-$nf-mns" "IP:$(svc_ip "$nf" mns),DNS:$(svc_dns "$nf" mns)"
  secret "$nf" oam "$PKI/$nf-oam"
  echo "$nf: SBI certificate for NF Instance ID $(cat "$WORK/$nf.id"), OAM certificate"
done
if has mmtel-as; then
  # The MMTel AS's Ut certificate, by the FQDN UEs use and its ut Service.
  issue ut "$PKI/mmtel-as-ut" corus-mmtel-as-ut "DNS:$UT_FQDN,IP:$(svc_ip mmtel-as ut),DNS:$(svc_dns mmtel-as ut)"
  secret mmtel-as ut "$PKI/mmtel-as-ut"
  echo "mmtel-as: Ut certificate for $UT_FQDN"
fi
for nf in $NFS; do
  k -n "vnf-$nf" rollout status "deploy/corus-$nf" --timeout 5m >/dev/null || fail "corus-$nf did not start"
  # The UDR's and the UDSF's store.
  if k -n "vnf-$nf" get statefulset "corus-$nf-store" >/dev/null 2>&1; then
    k -n "vnf-$nf" rollout status "statefulset/corus-$nf-store" --timeout 5m >/dev/null || fail "corus-$nf-store did not start"
  fi
done
k get pods -A -l app.kubernetes.io/part-of=corus

step "DNS: the NFs of PLMN 001/01 at their FQDNs, the NRF at TS 23.003's"
hosts=""
for nf in $NFS; do
  has_svc "$nf" sbi || continue
  hosts="$hosts
      $(svc_ip "$nf" sbi) $(fqdn "$nf")"
done
k -n kube-system create configmap coredns-custom --dry-run=client -o yaml \
  --from-literal=3gppnetwork.server="$DOMAIN:53 {
    hosts {$hosts
    }
}" | k apply -f - >/dev/null
k -n kube-system rollout restart deploy/coredns >/dev/null
k -n kube-system rollout status deploy/coredns --timeout 2m >/dev/null

try_forward() { # <namespace> <svc/… or pod/…> <local port> <port> <host> <em|ops>: (re)start a
  # port-forward, reached over TLS as <host>, which the certificate names
  pkill -f "port-forward [^ ]* $3:" 2>/dev/null || true
  # kubectl itself, not the function k: its PID is the one to stop.
  kubectl -n "$1" port-forward "$2" "$3:$4" >/dev/null 2>&1 &
  PIDS+=($!); disown
  for _ in $(seq 50); do
    "$6_curl" -s -o /dev/null --resolve "$5:$3:127.0.0.1" "https://$5:$3/" && return
    sleep 0.2
  done
  return 1
}
forward() { try_forward "$@" || fail "port-forward to $2 as $5"; }
forward_mns() { forward "vnf-$1" "svc/corus-$1-mns" "$(port "$1")" 8080 "$(svc_dns "$1" mns)" em; }
port() { # a local port per NF
  local i=0
  for n in $ORDER; do [ "$n" = "$1" ] && echo $((18100 + i)) && return; i=$((i + 1)); done
}
mns() { echo "https://$(svc_dns "$1" mns):$(port "$1")/ProvMnS/v19"; }
em() { # <nf> <curl args…>: the EM's request to the NF's MnS, through its port-forward
  local nf=$1; shift
  em_curl --resolve "$(svc_dns "$nf" mns):$(port "$nf"):127.0.0.1" "$@"
}

# The CSCFs' and the MMTel AS's names, at their sip Services.
ims_hosts() {
  local out="{}" nf host
  for nf in icscf scscf pcscf mmtel-as bgcf ibcf; do
    has "$nf" || continue
    host=$nf; [ "$nf" = mmtel-as ] && host=mmtel
    out=$(echo "$out" | jq --arg h "$host.$IMS_DOMAIN" --arg ip "$(svc_ip "$nf" sip)" '. + {($h): [$ip]}')
  done
  echo "$out"
}
# The cluster's pods, where the CSCFs' requests come from.
POD_CIDR=$(k get nodes -o jsonpath='{.items[0].spec.podCIDR}')
# The other network at the IBCF: a pod of its own, whose address the
# IBCF's managed objects name as the peer's.
PEER_IP=""
if has ibcf; then
  step "The other network at the IBCF: its pod"
  load "$IMAGES/corus-test-ims-ue.tar" docker.io/library/corus-test-ims-ue:0.1.0
  IMS_UE_LOADED=1
  k delete namespace peer --ignore-not-found --wait >/dev/null
  k create namespace peer >/dev/null
  k apply -f - >/dev/null <<POD
apiVersion: v1
kind: Pod
metadata: { name: peer, namespace: peer }
spec:
  containers:
    - name: peer
      image: docker.io/library/corus-test-ims-ue:0.1.0
      imagePullPolicy: Never
POD
  k -n peer wait --for condition=Ready pod/peer --timeout 3m >/dev/null || fail "the other network's pod did not start"
  PEER_IP=$(k -n peer get pod peer -o jsonpath='{.status.podIP}')
  echo "the other network at $PEER_IP"
fi
step "EM: configure every NF through its provisioning MnS"
(cd "$ROOT" && cargo build -q -p corus-mns --bin corus-test-em)
EM="$TARGET/debug/corus-test-em"
scp_url="https://$(fqdn scp)"
upf_n4=$(has upf && svc_ip upf n4 || echo 192.0.2.1)
for nf in $NFS; do
  sbi=$(has_svc "$nf" sbi && svc_ip "$nf" sbi || true)
  n2=$( [ "$nf" = amf ] && svc_ip amf n2 || true)
  n4=""; if [ "$nf" = smf ] || [ "$nf" = upf ]; then n4=$(svc_ip "$nf" n4); fi
  # The lab's seed at this VNF's addresses: SBI at its Service, port 443; the
  # AMF's N2 and the SMF's N4 at theirs; the others' requests through the
  # SCP. The SMF's N4 peer is the UPF's N4 Service (a documentation
  # address without a UPF); the UPF's N3 and N6 are its addresses on the
  # test's networks. No CAPIF: the NEF runs without it. Each NF's FQDN is
  # its sBIFqdn, the SCP's its address (TS 28.541). The AUSF's, the UDM's
  # authentication, the AMF's communication, the UDSF's and the NRF's own
  # services require OAuth 2.0 access tokens from the NRF (oauth2Required,
  # TS 33.501 §13.4.1); the first three allow each consumer's NF type only
  # the operations it uses (allowedOperationsPerNfType, TS 29.510): the
  # UDM's authentication the AUSF's, and the HSS's IMS AKA vectors. The
  # AAnF's AKMA service too (TS 33.535): the AUSF registers anchor keys,
  # the MMTel AS (an AF, for Ut) gets application keys.
  n1n2='["namf-comm:n1-n2-messages"]'
  case "$nf" in
    ausf) oauth='{"nausf-auth": {"AMF": ["nausf-auth:ue-authentications"]}}' ;;
    udm) oauth='{"nudm-ueau": {"AUSF": ["nudm-ueau:security-information:generate-auth-data:invoke", "nudm-ueau:auth-events:create"],
                               "HSS": ["nudm-ueau:hss-security-information:generate-av:invoke"]}}' ;;
    amf) oauth="{\"namf-comm\": {\"SMF\": $n1n2, \"PCF\": $n1n2, \"SMSF\": $n1n2}}" ;;
    nrf) oauth='{"nnrf-nfm": null, "nnrf-disc": null}' ;;
    udsf) oauth='{"nudsf-dr": null}' ;;
    aanf) oauth='{"naanf-akma": {"AUSF": ["naanf-akma:anchorkey"], "IMS_AS": ["naanf-akma:applicationkeyget"]}}' ;;
    *) oauth='{}' ;;
  esac
  jq --arg sbi "$sbi" --arg n2 "$n2" --arg n4 "$n4" --arg scp "$scp_url" --arg upf_n4 "$upf_n4" \
     --arg n3 "$UPF_N3" --arg n6 "$UPF_N6" --arg gw "$DN_GATEWAY" --arg fqdn "$(fqdn "$nf")" --argjson oauth "$oauth" '
    with_entries(if (.key | test("Function$")) and ([.key] | inside(["UpfFunction", "BGCFFunction", "IBCFFunction"]) | not) then
        .key as $class | .value |= map(.attributes += (if $class == "ScpFunction" then {address: $fqdn} else {sBIFqdn: $fqdn} end)
          | reduce ($oauth | to_entries[]) as $s (.; .attributes.managedNFProfile.nfServiceList[$s.key] =
              ({serviceInstanceId: $s.key, serviceName: $s.key, oauth2Required: true}
               + if $s.value then {allowedOperationsPerNfType: ($s.value | tojson)} else {} end)))
      else . end)
    | (.. | objects | select(has("sAP")) | .sAP) |= {host: $sbi, port: 443}
    | (.. | objects | select(has("EP_N2")) | .EP_N2[].attributes.localAddress.addressWithVlan.iPAddress) |= $n2
    | (.. | objects | select(has("SmfFunction")) | .SmfFunction[].EP_N4[].attributes.remoteAddress) |= $upf_n4
    | (.. | objects | select(has("EP_N4")) | .EP_N4[].attributes.localAddress.addressWithVlan.iPAddress) |= $n4
    | (.. | objects | select(has("EP_N3")) | .EP_N3[].attributes.localAddress.addressWithVlan.iPAddress) |= $n3
    | (.. | objects | select(has("EP_N6")) | .EP_N6[].attributes) |= (.localAddress.addressWithVlan.iPAddress = $n6 | .remoteAddress = $gw)
    | (.. | objects | select(has("vsData")) | .vsData) |= ((if has("scp") then .scp = $scp else . end) | del(.capif) | del(.["nrf-api-root"]))
    | (.. | objects | select(has("isCAPIFSup")) | .isCAPIFSup) |= false
  ' "$ROOT/lab/nrm/$nf.json" > "$WORK/$nf.json"
  # The IMS NFs: SIP on 5060 at each CSCF's sip Service (the P-CSCF's at
  # its Gm address), the CSCFs named by those Services, the S-CSCF's and the
  # P-CSCF's trust domain the cluster's pods; the HSS's Ud at the UDR's ud
  # Service; the P-CSCF's N5 notifications at its SBI; the MMTel AS's Ut at
  # its ut Service, on 8443.
  case "$nf" in hss|scscf|icscf|pcscf|mmtel-as|bgcf|ibcf)
    case "$nf" in pcscf) bind="$PCSCF_GM:5060" ;; icscf|scscf|mmtel-as|bgcf|ibcf) bind="$(svc_ip "$nf" sip):5060" ;; *) bind="" ;; esac
    ud=""; has udr && ud="$(svc_ip udr ud):389"
    n5=""; has pcscf && n5="$(svc_ip pcscf sbi):443"
    ut=""; [ "$nf" = mmtel-as ] && ut="$(svc_ip mmtel-as ut):8443"
    sed 's/:4060/:5060/g; s/:6060/:5060/g; s/:7060/:5060/g; s/:8060/:5060/g; s/:9060/:5060/g' "$WORK/$nf.json" \
      | jq --argjson hosts "$(ims_hosts)" --arg bind "$bind" --arg pods "$POD_CIDR" --arg ud "$ud" --arg n5 "$n5" --arg ut "$ut" '
        (.. | objects | select(has("vsData")) | .vsData) |= (
          (if has("sip") then .sip.hosts = $hosts | .sip.bind = $bind else . end)
          | (if .sip.trusted then .sip.trusted = [$pods] else . end)
          | (if has("ud") then .ud.addr = $ud else . end)
          | (if has("n5") then .n5.bind = $n5 else . end)
          | (if has("ut") then .ut.bind = $ut else . end))' > "$WORK/$nf.ims.json"
    mv "$WORK/$nf.ims.json" "$WORK/$nf.json"
  esac
  # The IBCF: the home network is the cluster's pods, the IMS NFs' sip
  # Services and the P-CSCF's Gm address (their Vias); the other network is
  # its pod, inside the pods' prefix but told apart by its longer one.
  if [ "$nf" = ibcf ]; then
    home=$(ims_hosts | jq --arg pods "$POD_CIDR" --arg gm "$PCSCF_GM/32" '[$pods, $gm] + [.[][] | . + "/32"] | unique')
    jq --argjson home "$home" --arg peer "$PEER_IP" '(.. | objects | select(has("vsData")) | .vsData) |= (
        .home = $home | .peers[0].uri = "sip:\($peer):5060" | .peers[0].addresses = ["\($peer)/32"])' \
      "$WORK/ibcf.json" > "$WORK/ibcf.peer.json"
    mv "$WORK/ibcf.peer.json" "$WORK/ibcf.json"
  fi
  # The SCP has no PLMN to find the NRF from: provision it (TS 23.003 §28.3.2.3.1).
  # Its event exposure reports every 5 s, for the test.
  if [ "$nf" = scp ]; then
    jq --arg nrf "https://$NRF_FQDN" '(.. | objects | select(has("vsDataType")) | .vsData) |= . + {"nrf-api-root": $nrf, "event-report-period": 5}' \
      "$WORK/scp.json" > "$WORK/scp2.json" && mv "$WORK/scp2.json" "$WORK/scp.json"
  fi
  forward_mns "$nf"
  "$EM" --tls "$PKI/em" --resolve "$(svc_dns "$nf" mns)=127.0.0.1" "$(mns "$nf")" "$WORK/$nf.json" | sed "s/^/$nf: /"
done

forward vnf-nrf svc/corus-nrf-sbi 18099 443 "$NRF_FQDN" ops
ops_token() { # <service> <producer NF type>: the tool's access token, from the NRF (kept 30 min)
  local kept="$WORK/token-$1" form
  if [ -z "$(find "$kept" -mmin -30 2>/dev/null)" ]; then
    form="grant_type=client_credentials&nfInstanceId=$OPS_ID&nfType=AMF&targetNfType=$2&scope=$1"
    ops_curl -sf --resolve "$NRF_FQDN:18099:127.0.0.1" -d "$form" "https://$NRF_FQDN:18099/oauth2/token" \
      | jq -er .access_token > "$kept.new" && mv "$kept.new" "$kept" || { rm -f "$kept.new"; return 1; }
  fi
  cat "$kept"
}
with_token() { # <service> <producer NF type> <curl args…>: the tool's request with its token, and
  # once more with a new one if refused (a token from before the NRF's certificate was renewed)
  local service=$1 type=$2 token; shift 2
  token=$(ops_token "$service" "$type") && ops_curl -H "Authorization: Bearer $token" "$@" && return
  rm -f "$WORK/token-$service"
  token=$(ops_token "$service" "$type") || return 1
  ops_curl -H "Authorization: Bearer $token" "$@"
}
nrf() { # <path> <curl args…>: an operator's tool's request to the NRF, at its FQDN
  local path=$1; shift
  with_token "$(echo "$path" | cut -d/ -f2)" NRF --resolve "$NRF_FQDN:18099:127.0.0.1" "$@" "https://$NRF_FQDN:18099$path"
}
instance_id() { # <nf>
  local me; me=$(jq -r .id "$WORK/$1.json")
  em "$1" -sf "$(mns "$1")/ManagedElement=$me?scopeType=BASE_ALL" | jq -r '[.. | .nfInstanceID? // empty][0] // empty'
}
registered() { # <nf> <id>: the NRF has its profile, at its SBI Service's address and by its FQDN
  # (by its FQDN alone for an NF serving no SBI, the I-CSCF)
  local ip=""
  if has_svc "$1" sbi; then ip=$(svc_ip "$1" sbi); fi
  nrf "/nnrf-nfm/v1/nf-instances/$2" -sf \
    | jq -e --arg ip "$ip" --arg fqdn "$(fqdn "$1")" \
      '($ip == "" or ((.ipv4Addresses // []) + [.nfServices[]?.ipEndPoints[]?.ipv4Address] | index($ip))) and .fqdn == $fqdn' >/dev/null
}
wait_for() { # <what> <command…>
  local what=$1; shift
  wait_for_quietly "$@" || fail "$what"
}
wait_for_quietly() { # <command…>: whether it held within 90 s
  for _ in $(seq 90); do "$@" && return 0; sleep 1; done
  return 1
}

step "Every NF reports its certificate's NF Instance ID and registers with the NRF"
for nf in $NFS; do
  case $nf in bgcf|ibcf) echo "$nf: no NF type in TS 29.510, so not at the NRF"; continue ;; esac
  wait_for "$nf reports its NF Instance ID" test -n "$(instance_id "$nf")"
  id=$(instance_id "$nf")
  if [ "$nf" != upf ]; then
    [ "$id" = "$(cat "$WORK/$nf.id")" ] || fail "$nf reports $id, not its certificate's $(cat "$WORK/$nf.id")"
  fi
  if [ "$nf" != nrf ] && [ "$nf" != upf ]; then
    wait_for "$nf registered with the NRF" registered "$nf" "$id"
    echo "$nf: $id, registered as https://$(fqdn "$nf")$(has_svc "$nf" sbi && echo " at $(svc_ip "$nf" sbi):443")"
    case "$nf" in ausf) svc=nausf-auth ;; udm) svc=nudm-ueau ;; amf) svc=namf-comm ;; *) svc="" ;; esac
    if [ -n "$svc" ]; then
      oauth_required() { nrf "/nnrf-nfm/v1/nf-instances/$2" -sf | jq -e --arg s "$3" '[.nfServices[] | select(.serviceName == $s) | .oauth2Required and (.allowedOperationsPerNfType | length > 0)] == [true]' >/dev/null; }
      wait_for "$nf's $svc requires access tokens and restricts its operations" oauth_required "$nf" "$id" "$svc"
      echo "$nf: $svc requires OAuth 2.0 access tokens, with the operations each NF type may use"
    fi
  else
    echo "$nf: $id"
  fi
done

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
  # With the IMS NFs, the subscription has the "ims" DNN too.
  IMS=""
  if has hss && has scscf && has icscf && has pcscf; then IMS=1; fi
  dnns=(--dnn internet); [ -z "$IMS" ] || dnns+=(--dnn ims)
  # With the AAnF, AKMA subscribers (TS 33.535); with the MMTel AS, IMS
  # subscriptions with the S-CSCF's iFC set 1 (lab/nrm/scscf.json).
  ! has aanf || dnns+=(--akma)
  ifc=(); ! has mmtel-as || ifc=(--ifc-set 1)
  udr_cli() { k -n vnf-udr exec deploy/corus-udr -- /usr/local/bin/corus-nf --config /etc/corus/bootstrap.toml "$@" >/dev/null 2>&1; }
  udr_cli subscriber add --supi imsi-001010000000001 \
    --k 465B5CE8B199B49FAA5F0A2EE238A6BC --opc E8ED289DEBA952E4283B54E88E6183CA \
    --session-ambr "1 Gbps" --msisdn 15551230001 "${dnns[@]}" || fail "provisioning the subscriber"
  if [ -n "$IMS" ]; then
    # The second UE, with the same key and OPc; both with an IMS
    # subscription (their IMPI, IMPUs and S-CSCF capabilities).
    udr_cli subscriber add --supi imsi-001010000000002 \
      --k 465B5CE8B199B49FAA5F0A2EE238A6BC --opc E8ED289DEBA952E4283B54E88E6183CA \
      --session-ambr "1 Gbps" --msisdn 15551230002 "${dnns[@]}" || fail "provisioning the second subscriber"
    for supi in imsi-001010000000001 imsi-001010000000002; do
      udr_cli subscriber ims --supi "$supi" --mnc 01 ${ifc[@]+"${ifc[@]}"} || fail "provisioning $supi's IMS subscription"
    done
  fi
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
  if [ -n "$IMS" ]; then
    awk -v ims="  - type: 'IPv4'\n    apn: 'ims'\n    slice:\n      sst: 1" \
      '/^sessions:/ { s = 1; print; next } s && /^[^ -]/ { print ims; s = 0 } { print } END { if (s) print ims }' \
      "$HERE/ueransim/ue.yaml" > "$WORK/ue.yaml"
    sed 's/imsi-001010000000001/imsi-001010000000002/' "$WORK/ue.yaml" > "$WORK/ue2.yaml"
    [ -n "${IMS_UE_LOADED:-}" ] || load "$IMAGES/corus-test-ims-ue.tar" docker.io/library/corus-test-ims-ue:0.1.0
  else
    cp "$HERE/ueransim/ue.yaml" "$WORK/ue.yaml"; cp "$WORK/ue.yaml" "$WORK/ue2.yaml"
  fi
  k -n ran create configmap ueransim --from-file="$HERE/ueransim/gnb.yaml" --from-file="$WORK/ue.yaml" \
    --from-file="$WORK/ue2.yaml" >/dev/null
  # With the IMS: the second UE, in the first's container, which starts
  # when told (after the first has its sessions, uesimtun0 and 1). They
  # share its /etc/iproute2/rt_tables, where UERANSIM numbers the routing
  # tables of their interfaces. And the IMS client, which shares the UEs'
  # interfaces in the pod.
  ue_command="[nr-ue, -c, /config/ue.yaml]"
  ims_containers=""
  [ -z "$IMS" ] || ue_command="[sh, -c, 'nr-ue -c /config/ue.yaml & until [ -e /tmp/second ]; do sleep 1; done; nr-ue -c /config/ue2.yaml & wait']"
  [ -z "$IMS" ] || ims_containers="
    - name: ims
      image: docker.io/library/corus-test-ims-ue:0.1.0
      imagePullPolicy: Never"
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
      command: $ue_command
      volumeMounts: [{ name: config, mountPath: /config }]$ims_containers
  volumes:
    - { name: config, configMap: { name: ueransim } }
POD
  k -n ran wait --for condition=Ready pod/ueransim --timeout 3m >/dev/null || fail "the UERANSIM pod did not start"
  ran_logged() { k -n ran logs ueransim -c "$1" 2>/dev/null | grep "$2" >/dev/null; }
  wait_for "the gNB set up NG with the AMF" ran_logged gnb "NG Setup procedure is successful"
  echo "the gNB is connected to the AMF over N2"
  wait_for "the UE registered and has a PDU session" ran_logged ue "TUN interface\[uesimtun0"
  ue_ip=$(k -n ran exec ueransim -c ue -- ip -4 -o addr show uesimtun0 | awk '{ print $4 }' | cut -d/ -f1)
  echo "the UE registered and has $ue_ip"
  k -n ran exec ueransim -c ue -- ping -I uesimtun0 -c 3 -W 2 "$DN_GATEWAY" | tail -2
  k -n ran exec ueransim -c ue -- ping -I uesimtun0 -c 3 -W 2 "$DN_GATEWAY" >/dev/null || fail "the UE could not ping the data network"
  vm ping -c 3 -W 2 "$ue_ip" | tail -2
  vm ping -c 3 -W 2 "$ue_ip" >/dev/null || fail "the data network could not ping the UE"
  echo "the UE and the data network ping each other through the UPF"
  if [ -n "$IMS" ]; then
    step "IMS: two UEs register through the P-CSCF's Gm and one calls the other"
    # The P-CSCF's Gm is a veth here, which leaves the TCP/UDP checksum of
    # what it sends to be filled in later (checksum offload): the XDP UPF
    # would tunnel its packets unfilled, and the UEs drop them (pings pass:
    # ICMP's checksum is filled in). Fill it in when sent, as a real NIC's
    # would be, as the lab does (lab/netns.sh).
    cid=$(k -n vnf-pcscf get pod -l app.kubernetes.io/component=pcscf \
      -o jsonpath='{.items[0].status.containerStatuses[0].containerID}' | sed 's#.*://##')
    pid=$(vm sudo k3s crictl inspect --output go-template --template '{{.info.pid}}' "$cid")
    vm sudo nsenter -t "$pid" -n ethtool -K gm tx off >/dev/null || fail "turning off the checksum offload of the P-CSCF's gm"
    echo "the P-CSCF's gm fills in its checksums"
    # The P-CSCF, at its Gm address, as the SMF finds it (TS 29.510 PcscfInfo).
    pcscf_gm() { nrf "/nnrf-disc/v1/nf-instances?target-nf-type=PCSCF&requester-nf-type=AMF" -sf \
      | jq -e --arg gm "$PCSCF_GM" '[.nfInstances[].pcscfInfoList[]?.gmIpv4Addresses[]?] | index($gm)' >/dev/null; }
    wait_for "the NRF publishes the P-CSCF's Gm address $PCSCF_GM" pcscf_gm
    ims_addr() { # [address]: an "ims" session's address, from the IMS DNN's pool (10.45.128.0/17), but this one
      k -n ran logs ueransim -c ue 2>/dev/null | sed -n 's/.*TUN interface\[[a-z0-9]*, \(10\.45\.[0-9.]*\)\].*/\1/p' \
        | awk -F. '$3 >= 128' | grep -vxF "${1:-none}" | head -1
    }
    has_ims_addr() { test -n "$(ims_addr "$@")"; }
    ims_session() { # <what> [address]: a UE's ims session, or why not (the UEs' log)
      wait_for_quietly has_ims_addr "${@:2}" && return
      k -n ran logs ueransim -c ue 2>/dev/null | grep -iE "PDU session|reject|error" | tail -8 | sed "s/^/  ue: /"
      fail "$1 has no ims session"
    }
    ims_fail() { # <what>: what the IMS clients said, the IMS NFs' last log lines and the Gm path, then fail
      local f nf
      trap - ERR; set +e
      for f in "$WORK"/ims-ue*.log "$WORK"/peer-*.log; do [ -s "$f" ] && sed "s/^/  $(basename "$f" .log): /" "$f"; done
      for nf in pcscf icscf scscf mmtel-as bgcf ibcf hss udm pcf ausf aanf; do
        k -n "vnf-$nf" logs "deploy/corus-$nf" --tail=400 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' \
          | grep -v "store cannot be reached" | tail -12 | cut -c1-300 | sed "s/^/  $nf: /"
      done
      echo "  the P-CSCF's addresses and routes:"
      k -n vnf-pcscf exec deploy/corus-pcscf -- ip -4 -o addr 2>&1 | sed 's/^/    /'
      k -n vnf-pcscf exec deploy/corus-pcscf -- ip -4 route 2>&1 | sed 's/^/    /'
      echo "  the UE ($IMS2) to the Gm address: $(k -n ran exec ueransim -c ue -- ping -c 2 -W 2 -I "$IMS2" "$PCSCF_GM" 2>&1 | grep -E 'packets|bind|error' | head -1)"
      echo "  the node to the Gm address: $(vm ping -c 2 -W 2 "$PCSCF_GM" 2>&1 | grep packets)"
      echo "  the node to the UE's ims address: $(vm ping -c 2 -W 2 "$IMS2" 2>&1 | grep packets)"
      fail "$1"
    }
    ims_session "the UE"
    IMS1=$(ims_addr)
    k -n ran exec ueransim -c ue -- touch /tmp/second
    ims_session "the second UE" "$IMS1"
    IMS2=$(ims_addr "$IMS1")
    echo "the UEs' ims sessions: $IMS1 and $IMS2"
    ims_ue() { # <supi> <msisdn> <address> <mode…>: the IMS client, in the UEs' pod
      k -n ran exec ueransim -c ims -- corus-test-ims-ue --imsi "${1#imsi-}" --msisdn "$2" \
        --k 465B5CE8B199B49FAA5F0A2EE238A6BC --opc E8ED289DEBA952E4283B54E88E6183CA \
        --local "$3" --pcscf "$PCSCF_GM:5060" --wait 60 "${@:4}"
    }
    # With the BGCF and the IBCF, the first UE calls the other network too,
    # and the other network calls the second UE: what it gets may name
    # none of the IMS's hosts but the IBCF, by name or address.
    PEER=""; has bgcf && has ibcf && PEER=1
    peer() { # <log> <corus-test-sip-peer args…>: the other network, in its pod
      local hidden=() nf host
      for nf in pcscf icscf scscf bgcf mmtel-as; do
        has "$nf" || continue
        host=$nf; [ "$nf" = mmtel-as ] && host=mmtel
        hidden+=(--hidden "$host.$IMS_DOMAIN" --hidden "$(svc_ip "$nf" sip)"
                 --hidden "$(k -n "vnf-$nf" get pod -l "app.kubernetes.io/component=$nf" -o jsonpath='{.items[0].status.podIP}')")
      done
      k -n peer exec peer -- corus-test-sip-peer --ibcf "$(svc_ip ibcf sip):5060" --hidden "$PCSCF_GM" \
        ${hidden[@]+"${hidden[@]}"} --wait 60 "${@:2}" > "$WORK/$1.log" 2>&1
    }
    calls=(--to tel:+15551230002); answers=1
    [ -z "$PEER" ] || { calls+=(--to tel:+447700900001); answers=2; }
    ims_ue imsi-001010000000002 15551230002 "$IMS2" answer --calls "$answers" > "$WORK/ims-ue2.log" 2>&1 &
    answering=$!
    PIDS+=("$answering")
    if [ -n "$PEER" ]; then
      peer peer-answer --local "$PEER_IP:5060" answer &
      peer_answering=$!
      PIDS+=("$peer_answering")
    fi
    registered_or_gave_up() { grep -qE "^(registered|failed)|panicked" "$WORK/ims-ue2.log"; }
    wait_for_quietly registered_or_gave_up
    grep -q "^registered" "$WORK/ims-ue2.log" || ims_fail "the second UE registered with the IMS"
    called=0
    ims_ue imsi-001010000000001 15551230001 "$IMS1" call "${calls[@]}" > "$WORK/ims-ue1.log" 2>&1 || called=$?
    peer_answered=0; peer_called=0
    if [ -n "$PEER" ]; then
      wait "$peer_answering" || peer_answered=$?
      peer peer-call --local "$PEER_IP:5062" call --from +447700900001 --to tel:+15551230002 || peer_called=$?
    fi
    answered=0
    wait "$answering" || answered=$?
    echo "caller:"; sed 's/^/  /' "$WORK/ims-ue1.log"
    echo "callee:"; sed 's/^/  /' "$WORK/ims-ue2.log"
    if [ -n "$PEER" ]; then
      echo "the other network, answering:"; sed 's/^/  /' "$WORK/peer-answer.log"
      echo "the other network, calling:"; sed 's/^/  /' "$WORK/peer-call.log"
    fi
    [ "$called" = 0 ] || ims_fail "the IMS call failed: $(grep failed "$WORK/ims-ue1.log" | head -1)"
    [ "$answered" = 0 ] || ims_fail "the IMS callee failed: $(grep failed "$WORK/ims-ue2.log" | head -1)"
    [ "$(grep -c "call ended by the caller" "$WORK/ims-ue2.log")" = "$answers" ] || ims_fail "the callee did not see each call end"
    if [ -n "$PEER" ]; then
      [ "$peer_answered" = 0 ] || ims_fail "the other network's answer failed: $(grep failed "$WORK/peer-answer.log" | head -1)"
      [ "$peer_called" = 0 ] || ims_fail "the other network's call failed: $(grep failed "$WORK/peer-call.log" | head -1)"
      grep -Eq "^ringing: .* [1-9][0-9]* tokens" "$WORK/peer-answer.log" || ims_fail "the call out reached the other network without tokens"
      grep -Eq "^call answered, [1-9][0-9]* tokens" "$WORK/peer-call.log" || ims_fail "the call in was answered without tokens"
      logged bgcf "BGCF routed" || ims_fail "the BGCF routed nothing"
      echo "the first UE called the other network through the BGCF and the IBCF, and the other network called the second UE through the IBCF, with the IMS's topology hidden from it"
    fi
    registrations() { k -n vnf-pcscf logs deploy/corus-pcscf 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | grep -c "UE registered"; }
    [ "$(registrations)" -ge 2 ] || ims_fail "the P-CSCF registered $(registrations) UEs, not 2"
    wait_for "the P-CSCF had the call's media authorised over N5" logged pcscf "media authorised"
    wait_for "the PCF authorised the call's application session" logged pcf "application session authorised"
    echo "two UEs registered with the IMS through the P-CSCF's Gm, and one called the other, with the call's QoS from the PCF"
    if has mmtel-as; then
      sessions() { k -n vnf-mmtel-as logs deploy/corus-mmtel-as 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | grep -c "serving a session"; }
      [ "$(sessions)" -ge 2 ] || ims_fail "the MMTel AS served $(sessions) sides of the call, not 2"
      echo "the S-CSCF's iFCs routed both sides of the call through the MMTel AS"
      # Ut, over HTTPS with the AS's certificate: a request without
      # credentials is challenged for AKMA digest (TS 33.535 Annex B.1.2).
      forward vnf-mmtel-as svc/corus-mmtel-as-ut 18098 8443 "$UT_FQDN" ut
      ut_doc="https://$UT_FQDN:18098/simservs.ngn.etsi.org/users/sip:001010000000001@$IMS_DOMAIN/simservs.xml"
      challenge=$(ut_curl -s -o /dev/null -D - --resolve "$UT_FQDN:18098:127.0.0.1" "$ut_doc" | tr -d '\r')
      echo "$challenge" | grep -qE "^HTTP/[0-9.]+ 401" || fail "Ut did not challenge: $(echo "$challenge" | head -1)"
      echo "$challenge" | grep -qi "realm=\"3GPP-bootstrapping-akma@$UT_FQDN\"" || fail "Ut's challenge is not for AKMA digest"
      echo "Ut, over HTTPS as $UT_FQDN, challenges for AKMA digest"
    fi
  fi
  if has aanf; then
    wait_for "the AUSF registered the UE's AKMA keys with the AAnF" logged ausf "AKMA keys registered with the AAnF"
    wait_for "the AAnF stored the AKMA anchor key" logged aanf "AKMA anchor key registered"
    wait_for "the NRF issued a token: AUSF.*scope=naanf-akma" logged nrf "access token issued.*consumer_type=AUSF scope=naanf-akma"
    echo "the AUSF registered the UE's AKMA anchor key with the AAnF, with an access token for it"
  fi
  # The services that require tokens were reached with the NRF's, for the
  # operations allowed: the AMF's to the AUSF, the AUSF's to the UDM, the
  # SMF's to the AMF; and the NRF's own, for discovery.
  for grant in "AMF.*scope=nausf-auth nausf-auth:ue-authentications" \
      "AUSF.*scope=nudm-ueau nudm-ueau:auth-events:create nudm-ueau:security-information:generate-auth-data:invoke" \
      "SMF.*scope=namf-comm namf-comm:n1-n2-messages" ".*scope=nnrf-disc" "SMF.*scope=nnrf-nfm"; do
    wait_for "the NRF issued a token: $grant" logged nrf "access token issued.*consumer_type=$grant"
  done
  echo "the AMF, the AUSF and the SMF used OAuth 2.0 access tokens from the NRF, for the operations they are allowed"
  echo "NFs registered and discovered with access tokens for the NRF's own services"
  ATTACHED=1
fi

has amf || { printf '\nPASS\n'; exit 0; }
id=$(instance_id amf)

amf_reports() { test "$(instance_id amf)" = "$1"; }
# The AMF keeps the UE's context in the UDSF (its AMF Set's realm, from
# lab/nrm/amf.json: region 1, set 1), for the AMF pod that replaces it.
UE_CONTEXTS=/nudsf-dr/v1/amf-set-01-001/ue-contexts/records/imsi-001010000000001
ue_kept() {
  with_token nudsf-dr UDSF -sf --resolve "$(svc_dns udsf sbi):18098:127.0.0.1" \
    "https://$(svc_dns udsf sbi):18098$UE_CONTEXTS" -o /dev/null
}
KEPT=""
if [ -n "${ATTACHED:-}" ] && has udsf; then
  forward vnf-udsf svc/corus-udsf-sbi 18098 443 "$(svc_dns udsf sbi)" ops
  wait_for "the AMF kept the UE's context in the UDSF" ue_kept
  wait_for "the AMF used an access token for the UDSF" \
    logged nrf "access token issued consumer=$(cat "$WORK/amf.id") consumer_type=AMF scope=nudsf-dr"
  echo "the AMF and the test's tool reach the UDSF's records with access tokens"
  KEPT=1
fi

if has scp; then
  step "The SCP's delegated discovery: complete profiles, kept current by NF status notifications"
  # The test's tool asks the SCP for an AMF (Model D); the SCP discovers the
  # complete profiles, checks the tool's authorization itself and subscribes
  # to AMFs' status at the NRF (TS 29.510 §5.3.2.1, §5.2.2.5). Then the tool
  # registers as an AMF and deregisters: the NRF tells the SCP each time.
  forward vnf-scp svc/corus-scp-sbi 18097 443 "$(fqdn scp)" ops
  delegated() {
    ops_curl -s -o /dev/null -D - --resolve "$(fqdn scp):18097:127.0.0.1" \
      -H "3gpp-Sbi-Discovery-target-nf-type: AMF" -H "3gpp-Sbi-Discovery-requester-nf-type: AMF" \
      -H "3gpp-Sbi-Discovery-service-names: namf-comm" \
      "https://$(fqdn scp):18097/namf-comm/v1/ue-contexts/imsi-001010000000001" | grep -qi '^3gpp-sbi-producer-id'
  }
  wait_for "the SCP forwarded a delegated discovery request to an AMF" delegated
  wait_for "the SCP subscribed to AMFs' status" logged scp "subscribed to the status of NFs nf_type=AMF"
  wait_for "the NRF issued the SCP a token for complete profiles" \
    logged nrf "access token issued.*consumer_type=SCP scope=nnrf-disc nnrf-disc:nf-instances:read-complete-profile"
  echo "the SCP discovered complete profiles and subscribed to AMFs' status"
  fake_amf="{\"nfInstanceId\": \"$OPS_ID\", \"nfType\": \"AMF\", \"nfStatus\": \"REGISTERED\"}"
  nrf "/nnrf-nfm/v1/nf-instances/$OPS_ID" -sf -o /dev/null -X PUT -H "Content-Type: application/json" -d "$fake_amf" \
    || fail "the test's tool could not register as an AMF"
  wait_for "the SCP was notified of the registration" logged scp "NF status notified event=.NF_REGISTERED. nf_instance_id=$OPS_ID"
  nrf "/nnrf-nfm/v1/nf-instances/$OPS_ID" -sf -o /dev/null -X DELETE || fail "the test's tool could not deregister"
  wait_for "the SCP was notified of the deregistration" logged scp "NF status notified event=.NF_DEREGISTERED. nf_instance_id=$OPS_ID"
  echo "the NRF notified the SCP of an AMF registering and deregistering"

  step "The SCP's event exposure: an NWDAF subscribes to its signalling statistics"
  # The test's tool, as an NWDAF, subscribes to the SCP's statistics of
  # AMFs (TS 29.570), sends a request through the SCP, and sees a report
  # made (to a callback it cannot serve: the SCP's log tells); then renews
  # and removes the subscription.
  scp_ee() { # <method> <path> <curl args…>: the tool's request to the SCP's nscp-ee
    local method=$1 path=$2; shift 2
    ops_curl -s --resolve "$(fqdn scp):18097:127.0.0.1" -X "$method" "$@" "https://$(fqdn scp):18097$path"
  }
  subscription='{"eventList": [{"eventType": "SERVICE_SIGNALLING_CHARACTERISTICS", "filterConfigs": [{"nfType": "AMF"}]}],
    "eventNotifyUri": "https://nwdaf.invalid/nscp-ee-notify", "notifyCorrelationId": "corus-test"}'
  created=$(scp_ee POST /nscp-ee/v1/subscriptions -D - -o /dev/null -H "Content-Type: application/json" -d "$subscription")
  echo "$created" | grep -q '^HTTP/2 201' || fail "the SCP did not create the subscription: $created"
  location=$(echo "$created" | tr -d '\r' | sed -n 's/^location: //Ip')
  ee_id=${location##*/}
  [ -n "$ee_id" ] || fail "the SCP's 201 had no Location"
  wait_for "the SCP forwarded a request to an AMF" delegated
  wait_for "the SCP made a report for the subscription" \
    logged scp "SCP event report not delivered subscription=$ee_id"
  later=$(date -u -v+30M +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -d '+30 min' +%Y-%m-%dT%H:%M:%SZ)
  status=$(scp_ee PATCH "/nscp-ee/v1/subscriptions/$ee_id" -o /dev/null -w '%{http_code}' \
    -H "Content-Type: application/json-patch+json" -d "[{\"op\": \"replace\", \"path\": \"/expiry\", \"value\": \"$later\"}]")
  [ "$status" = 204 ] || fail "renewing the subscription: $status"
  status=$(scp_ee DELETE "/nscp-ee/v1/subscriptions/$ee_id" -o /dev/null -w '%{http_code}')
  [ "$status" = 204 ] || fail "removing the subscription: $status"
  status=$(scp_ee DELETE "/nscp-ee/v1/subscriptions/$ee_id" -o /dev/null -w '%{http_code}')
  [ "$status" = 404 ] || fail "the removed subscription is still there: $status"
  echo "the SCP reported its statistics of AMFs to the subscribed NWDAF; renewed and removed"
fi

if [ -n "${ATTACHED:-}" ]; then
  step "NFs follow the NFs they discover: NF status notifications"
  # The AUSF discovered UDMs (for the UE's authentication), and subscribed
  # to their status. The test's tool registers as a UDM (without services,
  # which no NF would use) and deregisters: the NRF tells the AUSF each time.
  wait_for "the AUSF subscribed to UDMs' status" logged ausf "subscribed to the status of NFs nf_type=UDM"
  fake_udm="{\"nfInstanceId\": \"$OPS_ID\", \"nfType\": \"UDM\", \"nfStatus\": \"REGISTERED\"}"
  nrf "/nnrf-nfm/v1/nf-instances/$OPS_ID" -sf -o /dev/null -X PUT -H "Content-Type: application/json" -d "$fake_udm" \
    || fail "the test's tool could not register as a UDM"
  wait_for "the AUSF was notified of the UDM's registration" \
    logged ausf "NF status notified event=.NF_REGISTERED. nf_instance_id=$OPS_ID"
  nrf "/nnrf-nfm/v1/nf-instances/$OPS_ID" -sf -o /dev/null -X DELETE || fail "the test's tool could not deregister"
  wait_for "the AUSF was notified of the UDM's deregistration" \
    logged ausf "NF status notified event=.NF_DEREGISTERED. nf_instance_id=$OPS_ID"
  wait_for "the NRF notified the AUSF at its own apiRoot" \
    logged nrf "NF status notified subscription=[^ ]* callback=https://$(fqdn ausf)[^ ]* event=.NF_DEREGISTERED"
  echo "the NRF notified the AUSF of a UDM registering and deregistering"
fi

step "The operator's CA renews the NRF's certificate"
served_serial() { # the serial number of the certificate the NRF serves
  openssl s_client -connect 127.0.0.1:18099 -servername "$NRF_FQDN" -cert "$PKI/ops/tls.crt" -key "$PKI/ops/tls.key" \
    </dev/null 2>/dev/null | openssl x509 -noout -serial 2>/dev/null
}
old=$(served_serial)
[ "$old" = "$(openssl x509 -noout -serial -in "$PKI/nrf-sbi/tls.crt")" ] || fail "the NRF serves another certificate than its Secret's"
sbi_certificate nrf "$PKI/nrf-renewed"
secret nrf sbi "$PKI/nrf-renewed"
new=$(openssl x509 -noout -serial -in "$PKI/nrf-renewed/tls.crt")
# The kubelet updates the mounted Secret within a minute or so; the NRF
# reads it within 10 s.
for _ in $(seq 180); do [ "$(served_serial)" = "$new" ] && break; sleep 1; done
[ "$(served_serial)" = "$new" ] || fail "the NRF still serves its old certificate ($old)"
k -n vnf-nrf get pods -l app.kubernetes.io/component=nrf -o jsonpath='{.items[*].status.containerStatuses[*].restartCount}' \
  | grep -qx 0 || fail "the NRF restarted"
echo "the NRF serves its renewed certificate ($new), without a restart"

step "The NFs' managed objects in their ConfigMaps, each its own NF's alone"
for nf in $NFS; do
  case $nf in udr|udsf) continue ;; esac
  # Written by the NF, with the version of its last commit.
  version=$(k -n "vnf-$nf" get configmap "corus-$nf-nrm" -o jsonpath='{.data.version}')
  [ -n "$version" ] && [ "$version" -ge 1 ] || fail "$nf: no managed objects in its ConfigMap"
  k -n "vnf-$nf" get configmap "corus-$nf-nrm" -o jsonpath='{.data.nrm\.json}' | jq -e .ManagedElement >/dev/null \
    || fail "$nf: its ConfigMap holds no ManagedElement"
  as=system:serviceaccount:vnf-$nf:corus-$nf
  [ "$(k auth can-i patch "configmap/corus-$nf-nrm" -n "vnf-$nf" --as "$as")" = yes ] || fail "$nf may not write its ConfigMap"
  # Nothing else: not another ConfigMap, not the list, not another NF's.
  for denied in "get configmap/other -n vnf-$nf" "list configmaps -n vnf-$nf" "get secrets -n vnf-$nf" \
    "get configmap/corus-amf-nrm -n vnf-amf"; do
    [ "$nf" = amf ] && [ "$denied" = "get configmap/corus-amf-nrm -n vnf-amf" ] && continue
    # shellcheck disable=SC2086
    [ "$(k auth can-i $denied --as "$as" 2>/dev/null)" = no ] || fail "$nf may $denied"
  done
  echo "$nf: version $version in corus-$nf-nrm, which only it may use"
done
for nf in udr udsf; do
  has "$nf" || continue
  k -n "vnf-$nf" get configmap "corus-$nf-nrm" >/dev/null 2>&1 && fail "$nf has a ConfigMap: its store holds its managed objects"
  [ "$(k -n "vnf-$nf" get deploy "corus-$nf" -o jsonpath='{.spec.template.spec.automountServiceAccountToken}')" = false ] \
    || fail "$nf's worker gets a service account token"
done

recovery_time() { # <nf> <id>: its profile's recoveryTime at the NRF
  nrf "/nnrf-nfm/v1/nf-instances/$2" -sf | jq -r '.recoveryTime // empty'
}
recovered_after() { # <nf> <id> <time>: its recoveryTime is later than this
  local now; now=$(recovery_time "$1" "$2")
  [ -n "$now" ] && [[ "$now" > "$3" ]]
}
before=$(recovery_time amf "$id")
[ -n "$before" ] || fail "the AMF registered with no recoveryTime"

step "Heal the AMF worker: delete its pod"
k -n vnf-amf delete pod -l app.kubernetes.io/component=amf --wait >/dev/null
k -n vnf-amf rollout status deploy/corus-amf --timeout 3m >/dev/null
forward_mns amf
wait_for "the new pod serves the same managed objects" amf_reports "$id"
wait_for "the new pod registered with the NRF, over its renewed certificate" registered amf "$id"
wait_for "the new pod announced it lost its contexts: a later recoveryTime" recovered_after amf "$id" "$before"
echo "the new AMF pod serves with nfInstanceID $id, without the EM, recovered at $(recovery_time amf "$id")"
if [ -n "$KEPT" ]; then
  ue_kept || fail "the UE's context was lost with the AMF pod"
  echo "the UE's context outlived the AMF pod, in the UDSF"
fi

if has udr; then
  step "Heal the UDR's store: delete its pod"
  udr_me=$(jq -r .id "$WORK/udr.json")
  k -n vnf-udr delete pod corus-udr-store-0 --wait >/dev/null
  k -n vnf-udr rollout status statefulset/corus-udr-store --timeout 3m >/dev/null
  wait_for "a change commits to the restarted store" \
    em udr -sf -X PATCH -H 'Content-Type: application/merge-patch+json' \
      -d '{"attributes":{"userLabel":"after the store restarted"}}' "$(mns udr)/ManagedElement=$udr_me" -o /dev/null
  k -n vnf-udr delete pod -l app.kubernetes.io/component=udr --wait >/dev/null
  k -n vnf-udr rollout status deploy/corus-udr --timeout 3m >/dev/null
  forward_mns udr
  udr_changed() { em udr -sf "$(mns udr)/ManagedElement=$udr_me?scopeType=BASE_ONLY" | grep -q 'after the store restarted'; }
  wait_for "the change survived" udr_changed
  echo "the UDR's store kept its managed objects across its restart"
fi

step "VNFM: terminate the AMF's VNF instance"
"$HELM" uninstall amf -n vnf-amf --wait >/dev/null
k -n vnf-amf get configmap corus-amf-nrm >/dev/null 2>&1 && fail "the AMF's ConfigMap outlived its VNF instance"
echo "uninstalling the AMF removed its ConfigMap, and its managed objects with it"

printf '\nPASS\n'
