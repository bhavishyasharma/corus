#!/bin/bash
# In the lab VM, as root: the corus NFs, UERANSIM gNBs and a UE in the ran
# namespace, a data network host in the dn namespace (lab/netns.sh). The UE
# registers, opens a PDU session, pings the data network host through the
# UPF, goes to CM-IDLE when the gNB releases it, comes back with a Service
# Request for the next ping, goes idle again and is paged when the data
# network host pings it, goes idle once more and makes a periodic
# registration update when T3512 (20 s in lab/nrm/amf.json) expires, pings
# again with its context kept. Last, a second gNB in TA 2 comes up and the
# first goes away: the UE reselects the second in CM-IDLE, makes a mobility
# registration update into the new TA, is pinged through it, and deregisters.
# Meanwhile an AF, admitted through CAPIF, asks the NEF where the UE is, before and after the move,
# is told each time the UE becomes reachable and when it deregisters, and
# gets QoS for its flow to the UE until the session ends.
# The IMS runs beside the core: the HSS (its data in the UDR, over Ud), the
# I-CSCF, S-CSCF and P-CSCF register with the NRF, the SMF finds the
# P-CSCF there for the "ims" DNN, and the UE opens a second PDU session to
# it, which it pings the data network host through. A second UE comes up
# with its own "ims" session; each registers with IMS AKA through the
# P-CSCF (corus-test-ims-ue, from its session's address), the first calls
# the second, the P-CSCF asks the PCF for the call's QoS over N5, and the
# caller hangs up. The second UE then switches off. The call passes through
# the MMTel AS on both sides (the S-CSCF's iFCs), which also learns of the
# registrations; the UEs are AKMA subscribers, so the AUSF registers their
# AKMA keys with the AAnF, and the AS's Ut challenges for AKMA digest.
# Another network (corus-test-sip-peer, at 127.0.0.5) borders on the IMS's
# IBCF: the first UE calls a number of it (+44), which the HSS doesn't
# know, so the I-CSCF sends the call to the BGCF and the BGCF to the IBCF;
# the other network calls the second UE through the IBCF. What the other
# network gets shows none of the IMS's hosts: the IBCF hides them (TS
# 24.229 §5.10.4), and opens what it hid when the network's requests
# come back.
#
# Each NF starts with only its bootstrap (lab/conf/<nf>.toml) and is then
# configured as an operator's EM would: corus-test-em creates its managed
# objects (lab/nrm/<nf>.json) through its provisioning MnS (ADR 0006). The
# NFs find the NRF by its TS 23.003 FQDN, which /etc/hosts points here.
#   limactl shell corus -- sudo "$PWD/lab/run.sh"
# UERANSIM is looked for in ~/UERANSIM of the first home directory, or at
# $UERANSIM (CI's lab job).
set -u
LAB=$(cd "$(dirname "$0")" && pwd)
B=${CORUS_BIN:-$LAB/out/bin}; C=$LAB/conf; LOG=$LAB/out/logs; U=${UERANSIM:-/home/$(ls /home | head -1)/UERANSIM}
SUPI=imsi-001010000000001
[ -x "$U/build/nr-ue" ] || U=$(ls -d /home/*/UERANSIM | head -1)
RUN=$(mktemp -d)
mkdir -p "$LOG"; rm -f "$LOG"/*.log

# Every NF keeps its managed objects in PostgreSQL here, and holds
# connections for them, more under load; with too few, NFs stall on the
# store and the UDR's CLI can't connect (vm.sh and CI's lab job raise the
# default 100).
PG_MAX=$(psql postgres://corus:corus@127.0.0.1/corus -tAc "SHOW max_connections" 2>/dev/null)
if [ "${PG_MAX:-0}" -lt 300 ]; then
  echo "PostgreSQL's max_connections is ${PG_MAX:-unknown}; the lab needs 300 (lab/vm.sh sets it)"
  exit 1
fi

stop() {
  pkill -INT -f nr-ue 2>/dev/null; sleep 1; pkill -INT -f nr-gnb 2>/dev/null
  pkill -TERM -f "corus-(amf|smf|pcf|nssf|chf|smsf|eir|bsf|udsf|scp|capif|nef|ausf|aanf|udm|udr|hss|mmtel-as|icscf|scscf|pcscf|bgcf|ibcf) --config" 2>/dev/null; sleep 1
  pkill -f "$RUN/af.py" 2>/dev/null; pkill -f corus-test-ims-ue 2>/dev/null; pkill -f corus-test-sip-peer 2>/dev/null
  pkill -INT -f "corus-upf --config" 2>/dev/null; pkill -TERM -f "corus-nrf --config" 2>/dev/null; sleep 0.5
  cp "$RUN"/*.log "$RUN"/*.json "$LOG/" 2>/dev/null
  cp /tmp/corus-lab-cdrs.jsonl "$LOG/cdrs.jsonl" 2>/dev/null
  "$LAB/netns.sh" down
}
trap stop EXIT
"$LAB/netns.sh" down; "$LAB/netns.sh" up

# UERANSIM's Open5GS sample configuration, for PLMN 001/01, in the ran namespace.
sed -e "s/mcc: '999'/mcc: '001'/; s/mnc: '70'/mnc: '01'/; s/address: 127.0.0.5/address: 10.200.0.1/" \
    -e "s/ngapIp: 127.0.0.1/ngapIp: 10.200.0.2/; s/gtpIp: 127.0.0.1/gtpIp: 10.200.0.2/" \
  "$U/config/open5gs-gnb.yaml" > "$RUN/gnb.yaml"
# The second gNB: another cell, TA 2, its own addresses.
sed -e "s/nci: '0x000000010'/nci: '0x000000020'/; s/tac: 1/tac: 2/; s/linkIp: 127.0.0.1/linkIp: 127.0.0.2/" \
    -e "s/ngapIp: 10.200.0.2/ngapIp: 10.200.0.3/; s/gtpIp: 10.200.0.2/gtpIp: 10.200.0.3/" \
  "$RUN/gnb.yaml" > "$RUN/gnb2.yaml"
sed -e "s/imsi-999700000000001/$SUPI/; s/mcc: '999'/mcc: '001'/; s/mnc: '70'/mnc: '01'/" \
    -e "s/^  - 127.0.0.1$/  - 127.0.0.1\n  - 127.0.0.2/" \
  "$U/config/open5gs-ue.yaml" \
  | awk -v ims="  - type: 'IPv4'\n    apn: 'ims'\n    slice:\n      sst: 1" \
        '/^sessions:/ { s = 1; print; next } s && /^[^ -]/ { print ims; s = 0 } { print } END { if (s) print ims }' \
  > "$RUN/ue.yaml"

# The NRF's PLMN-level FQDN (TS 23.003 §28.3.2.3), which the NFs construct
# from their PLMN; the lab NRF serves on 127.0.0.1:80.
NRF_FQDN=nrf.5gc.mnc001.mcc001.3gppnetwork.org
grep -q " $NRF_FQDN\$" /etc/hosts || echo "127.0.0.1 $NRF_FQDN" >> /etc/hosts
# Each run starts from fresh managed objects: forget the stored ones.
PGPASSWORD=corus psql -qh 127.0.0.1 -U corus corus -c "DELETE FROM mns_nrm WHERE key LIKE 'lab-%'" 2>/dev/null

# The UE's credentials: UERANSIM's sample key and OPc. Its DNNs: "internet"
# (the default) and "ims", for which the UE (ue.yaml) opens a second session.
(cd "$C" && "$B/corus-udr" --config udr.toml subscriber add --supi $SUPI \
  --k 465B5CE8B199B49FAA5F0A2EE238A6BC --opc E8ED289DEBA952E4283B54E88E6183CA \
  --session-ambr "${LAB_SESSION_AMBR:-1 Gbps}" --subscriber-category gold --msisdn 15551230001 \
  --dnn internet --dnn ims --akma) 2>>"$RUN/udr-cli.log"
# Its IMS subscription (ADR 0020): the IMPI and IMPUs from its IMSI and
# MSISDN, and the S-CSCF's iFC set 1 (lab/nrm/scscf.json: the MMTel AS).
(cd "$C" && "$B/corus-udr" --config udr.toml subscriber ims --supi $SUPI --mnc 01 --ifc-set 1) 2>>"$RUN/udr-cli.log"
# The second UE, which the first calls over the IMS: the same keys.
SUPI2=imsi-001010000000002
(cd "$C" && "$B/corus-udr" --config udr.toml subscriber add --supi $SUPI2 \
  --k 465B5CE8B199B49FAA5F0A2EE238A6BC --opc E8ED289DEBA952E4283B54E88E6183CA \
  --msisdn 15551230002 --dnn internet --dnn ims --akma \
  && "$B/corus-udr" --config udr.toml subscriber ims --supi $SUPI2 --mnc 01 --ifc-set 1) 2>>"$RUN/udr-cli.log"

export RUST_LOG=${RUST_LOG:-info}
strip() { sed -E 's/\x1b\[[0-9;]*m//g' "$@" 2>/dev/null; }
start() { (cd "$C" && exec "$B/corus-$1" --config "$1.toml") > "$RUN/$1.log" 2>&1 & }
wait_for() { for _ in $(seq 100); do grep -q "$2" "$RUN/$1.log" 2>/dev/null && return; sleep 0.1; done; echo "no '$2' in $1.log"; }
# The EM: create an NF's managed objects through its provisioning MnS.
mns() { sed -nE 's/^bind = "(.*)"$/\1/p' "$C/$1.toml" | head -1; }
em() { "$B/corus-test-em" "http://$(mns "$1")/ProvMnS/v19" "$LAB/nrm/$1.json" >> "$RUN/em.log" 2>&1 || echo "the EM could not configure $1"; }
rm -f /tmp/corus-lab-cdrs.jsonl
for nf in upf nrf scp udr udm ausf aanf bsf udsf pcf nssf chf smsf eir capif nef hss mmtel-as icscf scscf pcscf bgcf ibcf smf amf; do start $nf; done
for nf in upf nrf scp udr udm ausf aanf bsf udsf pcf nssf chf smsf eir nef hss mmtel-as icscf scscf pcscf bgcf ibcf smf amf; do wait_for $nf "provisioning MnS ready"; done
em upf; wait_for upf "UPF serving N4"
for nf in nrf scp udr udm ausf aanf bsf udsf pcf nssf chf smsf eir nef hss mmtel-as icscf scscf pcscf bgcf ibcf smf; do em $nf; sleep 0.4; done
wait_for smf "PFCP association set up"
em amf; wait_for amf "AMF serving N2"; sleep 1
ip netns exec ran "$U/build/nr-gnb" -c "$RUN/gnb.yaml" > "$RUN/gnb.log" 2>&1 &
wait_for gnb "NG Setup procedure is successful"
ip netns exec ran "$U/build/nr-ue" -c "$RUN/ue.yaml" > "$RUN/ue.log" 2>&1 &
for _ in $(seq 100); do ip netns exec ran ip -4 addr show uesimtun0 2>/dev/null | grep -q inet && break; sleep 0.1; done
ip netns exec ran ip -4 addr show uesimtun0 2>/dev/null | grep inet

ip netns exec ran ping -I uesimtun0 -c 3 -W 2 10.201.0.2 > "$RUN/ping.log" 2>&1
PING=$?
cat "$RUN/ping.log"

# The IMS: each IMS NF is discoverable at the NRF by those that use it, and
# the UE's "ims" session (uesimtun1, its address from the DNN's pool)
# reaches the data network host.
NRF=http://127.0.0.1:80/nnrf-disc/v1/nf-instances
found() { curl -s "$NRF?target-nf-type=$1&requester-nf-type=$2" | grep -q "\"nfType\":\"$1\""; }
IMS_FOUND=0
for _ in $(seq 50); do
  found HSS ICSCF && found HSS SCSCF && found PCSCF SMF && found HSS IMS_AS && found AANF AUSF && IMS_FOUND=1 && break
  sleep 0.2
done
echo "IMS: NFs discoverable at the NRF: $IMS_FOUND"
ims_registered() { for nf in hss mmtel-as aanf icscf scscf pcscf; do strip "$RUN/$nf.log" | grep -q "registered with the NRF" || return 1; done; }
for _ in $(seq 100); do ip netns exec ran ip -4 addr show uesimtun1 2>/dev/null | grep -q inet && break; sleep 0.1; done
ip netns exec ran ip -4 addr show uesimtun1 2>/dev/null | grep inet
IMS_ADDR=$(ip netns exec ran ip -4 -o addr show uesimtun1 2>/dev/null | awk '{print $4}' | cut -d/ -f1)
# The "ims" DNN's pool is 10.45.128.0/17 (lab/nrm/smf.json).
IMS_POOL=0; [ "$(echo "$IMS_ADDR" | cut -d. -f1-2)" = 10.45 ] && [ "$(echo "$IMS_ADDR" | cut -d. -f3)" -ge 128 ] && IMS_POOL=1
ip netns exec ran ping -I uesimtun1 -c 3 -W 2 10.201.0.2 > "$RUN/ping-ims.log" 2>&1
PING_IMS=$?
cat "$RUN/ping-ims.log"
# The P-CSCF's Gm address, as the NRF gives it to the SMF.
PCSCF_GM=0; curl -s "$NRF?target-nf-type=PCSCF&requester-nf-type=SMF" | grep -q '10.201.0.1' && PCSCF_GM=1

# IMS registration and a call. The second UE's "ims" session is the other
# address from the DNN's pool.
sed "s/$SUPI/$SUPI2/" "$RUN/ue.yaml" > "$RUN/ue2.yaml"
ip netns exec ran "$U/build/nr-ue" -c "$RUN/ue2.yaml" > "$RUN/ue2.log" 2>&1 &
IMS_ADDR2=
for _ in $(seq 150); do
  IMS_ADDR2=$(ip netns exec ran ip -4 -o addr show 2>/dev/null | awk '{print $4}' | cut -d/ -f1 \
    | grep '^10\.45\.' | awk -F. '$3 >= 128' | grep -vx "$IMS_ADDR" | head -1)
  [ -n "$IMS_ADDR2" ] && break; sleep 0.1
done
echo "IMS: UEs at $IMS_ADDR and ${IMS_ADDR2:-nowhere}"
ims_ue() { ip netns exec ran "$B/corus-test-ims-ue" --imsi "${1#imsi-}" --msisdn "$2" \
  --k 465B5CE8B199B49FAA5F0A2EE238A6BC --opc E8ED289DEBA952E4283B54E88E6183CA \
  --local "$3" --pcscf 10.201.0.1:5060 "${@:4}"; }
# The other network at the IBCF (lab/nrm/ibcf.json): what it gets may name
# none of the IMS's hosts (but the IBCF), by name or by address and port.
IMS_DOMAIN=ims.mnc001.mcc001.3gppnetwork.org
peer() { "$B/corus-test-sip-peer" --ibcf 127.0.0.1:9060 \
  $(for h in pcscf icscf scscf bgcf mmtel; do echo "--hidden $h.$IMS_DOMAIN"; done) \
  --hidden 10.201.0.1 --hidden :4060 --hidden :6060 --hidden :7060 --hidden :8060 "$@"; }
CALL=1; ANSWER=1; PEER_ANSWER=1; PEER_CALL=1
if [ -n "$IMS_ADDR2" ]; then
  # The second UE answers the first UE's call, then the other network's.
  ims_ue $SUPI2 15551230002 "$IMS_ADDR2" answer --calls 2 > "$RUN/ims-ue2.log" 2>&1 &
  ANSWERING=$!
  peer --local 127.0.0.5:5060 answer > "$RUN/peer-answer.log" 2>&1 &
  PEER_ANSWERING=$!
  wait_for ims-ue2 "registered"
  wait_for peer-answer "listening"
  ims_ue $SUPI 15551230001 "$IMS_ADDR" call --to tel:+15551230002 --to tel:+447700900001 > "$RUN/ims-ue1.log" 2>&1
  CALL=$?
  wait $PEER_ANSWERING; PEER_ANSWER=$?
  peer --local 127.0.0.5:5062 call --from +447700900001 --to tel:+15551230002 > "$RUN/peer-call.log" 2>&1
  PEER_CALL=$?
  wait $ANSWERING; ANSWER=$?
fi
echo "IMS caller:"; sed 's/^/  /' "$RUN/ims-ue1.log" 2>/dev/null
echo "IMS callee:"; sed 's/^/  /' "$RUN/ims-ue2.log" 2>/dev/null
echo "The other network, answering:"; sed 's/^/  /' "$RUN/peer-answer.log" 2>/dev/null
echo "The other network, calling:"; sed 's/^/  /' "$RUN/peer-call.log" 2>/dev/null
# Ut at the MMTel AS: a request without credentials is challenged for
# AKMA digest (TS 33.535 Annex B.1.2), naming the AS's FQDN.
UT_DOC="http://127.0.0.1:7798/simservs.ngn.etsi.org/users/sip:${SUPI#imsi-}@ims.mnc001.mcc001.3gppnetwork.org/simservs.xml"
UT=$(curl -s -o /dev/null -D "$RUN/ut-headers.txt" -w '%{http_code}' "$UT_DOC")
echo "Ut: $UT"; grep -i www-authenticate "$RUN/ut-headers.txt" | sed 's/^/  /'
ip netns exec ran "$U/build/nr-cli" $SUPI2 -e "deregister switch-off" >> "$RUN/cli.log" 2>&1
sleep 1; pkill -INT -f "nr-ue -c $RUN/ue2.yaml" 2>/dev/null; sleep 1

# An AF, through the NEF (T8 MonitoringEvent): it asks for the UE's location
# once (TA 1, cell 0x10 of gNB 1), and subscribes to the UE's reachability,
# which is reported each time the UE comes back to CM-CONNECTED. Its
# notifications go to af.log.
cat > "$RUN/af.py" <<'PY'
import http.server, sys
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("content-length", 0)))
        with open(sys.argv[1], "ab") as f: f.write(body + b"\n")
        self.send_response(204); self.end_headers()
    def log_message(self, *a): pass
http.server.HTTPServer(("127.0.0.1", 7799), H).serve_forever()
PY
python3 "$RUN/af.py" "$RUN/af.log" & sleep 0.5
# The AF goes through CAPIF first (lab/conf/capif.toml): it onboards with the
# operator's credential, finds the NEF's exposing function, sets up OAuth
# with it, and gets an access token for both T8 APIs. Without the token the
# NEF answers 401.
CCF=http://127.0.0.1:7792
json() { python3 -c "import json,sys; d=json.load(sys.stdin); print($1)"; }
NO_TOKEN=$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:7791/3gpp-monitoring-event/v1/lab-af/subscriptions)
ONBOARDED=$(curl -s -H 'authorization: Bearer lab-af-onboarding' -H 'content-type: application/json' \
  -d '{"onboardingInformation":{"apiInvokerPublicKey":"lab-af"},"notificationDestination":"http://127.0.0.1:7799/capif","apiInvokerInformation":"lab AF"}' \
  "$CCF/api-invoker-management/v1/onboardedInvokers")
INVOKER=$(echo "$ONBOARDED" | json 'd["apiInvokerId"]')
SECRET=$(echo "$ONBOARDED" | json 'd["onboardingInformation"]["onboardingSecret"]')
AEF=$(curl -s "$CCF/service-apis/v1/allServiceAPIs?api-invoker-id=$INVOKER" | json 'd["serviceAPIDescriptions"][0]["aefProfiles"][0]["aefId"]')
curl -s -o /dev/null -X PUT -H 'content-type: application/json' \
  -d "{\"securityInfo\":[{\"aefId\":\"$AEF\",\"prefSecurityMethods\":[\"OAUTH\"]}],\"notificationDestination\":\"http://127.0.0.1:7799/capif\"}" \
  "$CCF/capif-security/v1/trustedInvokers/$INVOKER"
TOKEN=$(curl -s -H 'content-type: application/x-www-form-urlencoded' \
  --data-urlencode grant_type=client_credentials --data-urlencode "client_id=$INVOKER" \
  --data-urlencode "client_secret=$SECRET" --data-urlencode "scope=3gpp#$AEF:3gpp-monitoring-event,3gpp-as-session-with-qos" \
  "$CCF/capif-security/v1/securities/$INVOKER/token" | json 'd["access_token"]')
echo "AF: onboarded as $INVOKER, AEF $AEF, $NO_TOKEN without a token"
T8=http://127.0.0.1:7791/3gpp-monitoring-event/v1/lab-af/subscriptions
t8() { curl -s -o "$RUN/$1.json" -w '%{http_code}' -H "authorization: Bearer $TOKEN" -H 'content-type: application/json' -d "$2" "$T8"; }
LOCATED=$(t8 location1 '{"msisdn":"15551230001","notificationDestination":"http://127.0.0.1:7799/notify","monitoringType":"LOCATION_REPORTING","locationType":"CURRENT_LOCATION","maximumNumberOfReports":1}')
echo "AF: location $LOCATED $(cat "$RUN/location1.json")"
SUBSCRIBED=$(t8 reachability '{"msisdn":"15551230001","notificationDestination":"http://127.0.0.1:7799/notify","monitoringType":"UE_REACHABILITY","reachabilityType":"DATA","maximumNumberOfReports":20}')
echo "AF: reachability subscription $SUBSCRIBED"
LOSS=$(t8 loss '{"msisdn":"15551230001","notificationDestination":"http://127.0.0.1:7799/notify","monitoringType":"LOSS_OF_CONNECTIVITY","maximumNumberOfReports":1}')
echo "AF: loss of connectivity subscription $LOSS"
# QoS for the AF's UDP from the data network host to the UE (AsSessionWithQoS):
# the NEF finds the session's PCF at the BSF, the PCF adds a PCC rule, and
# the UPF gets a second filtered QoS flow. When the UE deregisters, the AF
# is told the session ended.
UE_ADDR=$(ip netns exec ran ip -4 -o addr show uesimtun0 | awk '{print $4}' | cut -d/ -f1)
QOS=$(curl -s -o "$RUN/qos.json" -w '%{http_code}' -H "authorization: Bearer $TOKEN" -H 'content-type: application/json' \
  -d "{\"notificationDestination\":\"http://127.0.0.1:7799/notify\",\"ueIpv4Addr\":\"$UE_ADDR\",\"qosReference\":\"lab-video\",\"flowInfo\":[{\"flowId\":1,\"flowDescriptions\":[\"permit out 17 from 10.201.0.2 to $UE_ADDR\"]}]}" \
  http://127.0.0.1:7791/3gpp-as-session-with-qos/v1/lab-af/subscriptions)
echo "AF: QoS $QOS"
for _ in $(seq 100); do strip "$RUN/upf.log" | grep -q "QoS flows installed filters=2" && break; sleep 0.1; done

# The operator moves the UE from "gold" to "silver" in the UDR's store. The
# UDR notifies the PCF, which decides again: the AMF gets a new RFSP index
# (to the gNB, UE CONTEXT MODIFICATION), the SMF a new Session-AMBR (to the
# UPF; UERANSIM ignores the PDU session modification that goes with it).
(cd "$C" && "$B/corus-udr" --config udr.toml subscriber policy --supi $SUPI --subscriber-category silver) 2>>"$RUN/udr-cli.log"
wait_for amf "UE context modified"
wait_for smf "SM policy updated"

# AN release: the gNB releases the UE, which goes to CM-IDLE; the next ping
# needs a Service Request.
GNB=$(ip netns exec ran "$U/build/nr-cli" --dump | grep -i gnb | head -1)
ip netns exec ran "$U/build/nr-cli" "$GNB" -e "ue-release 1" > "$RUN/cli.log" 2>&1
wait_for amf "CM-IDLE"
ip netns exec ran ping -I uesimtun0 -c 3 -W 3 10.201.0.2 > "$RUN/ping-idle.log" 2>&1
PING_IDLE=$?
cat "$RUN/ping-idle.log"

# The gNB releases the UE (AN release): it goes to CM-IDLE.
release() {
  UE_ID=$(ip netns exec ran "$U/build/nr-cli" "$GNB" -e ue-list | sed -n 's/.*ue-id: *\([0-9]*\).*/\1/p' | head -1)
  ip netns exec ran "$U/build/nr-cli" "$GNB" -e "ue-release ${UE_ID:-1}" >> "$RUN/cli.log" 2>&1
}
pages() { strip "$RUN/amf.log" | grep -c ": paging "; }

# Network-triggered: idle again, and the data network host pings the UE. The
# UPF reports the downlink data, the AMF pages the UE, and its Service
# Request brings the user plane back. UERANSIM's UE may come back by itself
# (a Service Request for stray uplink traffic) before the ping, so nothing
# is paged: then try again.
UE_IP=$(ip netns exec ran ip -4 -o addr show uesimtun0 | awk '{print $4}' | cut -d/ -f1)
for attempt in 1 2 3; do
  IDLE=$(grep -c "CM-IDLE" "$RUN/amf.log"); PAGES=$(pages)
  release
  for _ in $(seq 100); do [ "$(grep -c "CM-IDLE" "$RUN/amf.log")" -gt "$IDLE" ] && break; sleep 0.1; done
  ip netns exec dn ping -c 5 -W 3 "$UE_IP" > "$RUN/ping-paged.log" 2>&1
  PING_PAGED=$?
  [ "$(pages)" -gt "$PAGES" ] && break
  echo "the UE came back before it was paged (attempt $attempt); again"
done
cat "$RUN/ping-paged.log"

# Optional (LAB_FLOOD=1): a flood of 1400-octet pings from the data network
# host, to see the Session-AMBR (LAB_SESSION_AMBR) at work.
if [ -n "${LAB_FLOOD:-}" ]; then
  ip netns exec dn ping -f -c 1000 -s 1400 -W 1 "$UE_IP" 2>&1 | tail -2
fi

# Periodic registration update: idle again until the UE's T3512 expires.
# The AMF keeps its context, so the next ping needs only a Service Request.
# Stray uplink traffic may bring the UE back meanwhile (UERANSIM's gNB has
# no inactivity timer), so release it again whenever it reconnects.
sleep 1; release; CONNECTED=$(grep -c "CM-CONNECTED" "$RUN/amf.log")
for _ in $(seq 600); do
  grep -q "registration updated" "$RUN/amf.log" && break
  if [ "$(grep -c "CM-CONNECTED" "$RUN/amf.log")" -gt "$CONNECTED" ]; then
    release; CONNECTED=$(grep -c "CM-CONNECTED" "$RUN/amf.log")
  fi
  sleep 0.1
done
ip netns exec ran ping -I uesimtun0 -c 3 -W 3 10.201.0.2 > "$RUN/ping-updated.log" 2>&1
PING_UPDATED=$?
cat "$RUN/ping-updated.log"

# Idle mobility into a new tracking area: gNB 2 (TA 2) comes up, the UE
# goes idle, and gNB 1 goes away. The UE reselects gNB 2; TA 2 is outside
# its registration area, so it makes a mobility registration update.
ip netns exec ran "$U/build/nr-gnb" -c "$RUN/gnb2.yaml" > "$RUN/gnb2.log" 2>&1 &
wait_for gnb2 "NG Setup procedure is successful"
IDLE=$(grep -c "CM-IDLE" "$RUN/amf.log")
release
for _ in $(seq 100); do [ "$(grep -c "CM-IDLE" "$RUN/amf.log")" -gt "$IDLE" ] && break; sleep 0.1; done
pkill -INT -f "nr-gnb -c $RUN/gnb.yaml"
for _ in $(seq 600); do strip "$RUN/amf.log" | grep -q "registration_type=2" && break; sleep 0.1; done
# UERANSIM's UE asks for no user plane after the update, so the data network
# host pings it: the SMF has the AMF set the session up on gNB 2.
ip netns exec dn ping -c 3 -W 3 "$UE_IP" > "$RUN/ping-moved.log" 2>&1
PING_MOVED=$?
cat "$RUN/ping-moved.log"
# The AF asks again: the UE is in TA 2 now, in gNB 2's cell.
MOVED=$(t8 location2 '{"msisdn":"15551230001","notificationDestination":"http://127.0.0.1:7799/notify","monitoringType":"LOCATION_REPORTING","locationType":"CURRENT_LOCATION","maximumNumberOfReports":1}')
echo "AF: location $MOVED $(cat "$RUN/location2.json")"

ip netns exec ran "$U/build/nr-cli" $SUPI -e "deregister normal" >> "$RUN/cli.log" 2>&1
sleep 2

# Each check on its own line; every one that fails is named (CI's lab job
# turns these lines into annotations).
FAILED=0
while IFS= read -r c; do
  eval "$c" || { echo "check failed: $c"; FAILED=1; }
done <<'CHECKS'
[ $PING -eq 0 ]
[ $PING_IMS -eq 0 ]
[ $IMS_FOUND = 1 ]
[ $PING_IDLE -eq 0 ]
[ $PING_PAGED -eq 0 ]
[ $PING_UPDATED -eq 0 ]
[ $PING_MOVED -eq 0 ]
strip "$RUN/amf.log" | grep -q "registration_type=2"
strip "$RUN/amf.log" | grep -q "AM policy from the PCF"
strip "$RUN/smf.log" | grep -q "SM policy from the PCF"
strip "$RUN/pcf.log" | grep "AM policy association created" | grep -q 'categories=\["gold"\]'
strip "$RUN/pcf.log" | grep "SM policy association created" | grep -q 'categories=\["gold"\]'
strip "$RUN/pcf.log" | grep -q "AM policy update notified"
strip "$RUN/pcf.log" | grep -q "SM policy update notified"
strip "$RUN/amf.log" | grep -q "UE context modified"
strip "$RUN/smf.log" | grep -q "SM policy updated"
strip "$RUN/upf.log" | grep -q "QoS flows installed filters=1"
strip "$RUN/upf.log" | grep -q "QoS flows installed filters=0"
strip "$RUN/pcf.log" | grep -q "UE policy sent"
strip "$RUN/amf.log" | grep -q "UE policy sent to the UE"
strip "$RUN/amf.log" | grep -q "NSSAI availability reported to the NSSF"
strip "$RUN/smf.log" | grep -q "charging session opened"
strip "$RUN/smf.log" | grep -q ": from the CHF"
strip "$RUN/smf.log" | grep -q "charging session closed"
grep -q chargingFunctionRecord /tmp/corus-lab-cdrs.jsonl
strip "$RUN/smsf.log" | grep -q "registered with the NRF"
strip "$RUN/amf.log" | grep "equipment checked" | grep -q "check=Whitelisted"
strip "$RUN/udsf.log" | grep -q "registered with the NRF"
strip "$RUN/udsf.log" | grep -q "store=\"postgres\""
[ "$(strip "$RUN/scp.log" | grep -c "first request forwarded")" -ge 5 ]
[ "$NO_TOKEN" = 401 ]
strip "$RUN/capif.log" | grep -q "access token issued"
[ "$LOCATED" = 200 ]
grep -q '"trackingAreaId":"000001"' "$RUN/location1.json"
grep -q '"cellId":"000000010"' "$RUN/location1.json"
[ "$MOVED" = 200 ]
grep -q '"trackingAreaId":"000002"' "$RUN/location2.json"
[ "$SUBSCRIBED" = 201 ]
[ "$(grep -c UE_REACHABILITY "$RUN/af.log" 2>/dev/null)" -ge 2 ]
[ "$QOS" = 201 ]
strip "$RUN/upf.log" | grep -q "QoS flows installed filters=2"
grep -q SESSION_TERMINATION "$RUN/af.log"
[ "$LOSS" = 201 ]
grep -q '"lossOfConnectReason":6' "$RUN/af.log"
strip "$RUN/pcf.log" | grep -q "session bound at the BSF"
strip "$RUN/bsf.log" | grep -q "PCF binding deregistered"
strip "$RUN/pcf.log" | grep -q "policy counters changed"
strip "$RUN/smf.log" | grep -q "ambr_downlink_kbps=10000 "
[ "$(strip "$RUN/nssf.log" | grep -c "slices selected for a registration")" -ge 3 ]
strip "$RUN/amf.log" | grep -q "registration updated"
[ "$(pages)" -ge 1 ]
[ "$(strip "$RUN/amf.log" | grep -c "CM-CONNECTED")" -ge 2 ]
strip "$RUN/ue.log" | grep -q "De-registration is successful"
strip "$RUN/udr.log" | grep -q "UDR serving Ud"
ims_registered
[ "$IMS_POOL" = 1 ]
[ $PCSCF_GM = 1 ]
[ $CALL -eq 0 ]
[ $ANSWER -eq 0 ]
grep -q "call ended by the caller" "$RUN/ims-ue2.log"
[ $PEER_ANSWER -eq 0 ]
[ $PEER_CALL -eq 0 ]
[ "$(grep -c "call ended by the caller" "$RUN/ims-ue2.log")" -eq 2 ]
grep -Eq "^ringing: .* [1-9][0-9]* tokens" "$RUN/peer-answer.log"
grep -Eq "^call answered, [1-9][0-9]* tokens" "$RUN/peer-call.log"
strip "$RUN/icscf.log" | grep -q "not a user here: to the BGCF"
strip "$RUN/bgcf.log" | grep -q "BGCF routed"
strip "$RUN/ibcf.log" | grep -q "IBCF exit"
strip "$RUN/ibcf.log" | grep -q "IBCF entry"
[ "$(strip "$RUN/pcscf.log" | grep -c "UE registered")" -ge 2 ]
strip "$RUN/pcscf.log" | grep -q "media authorised"
strip "$RUN/pcf.log" | grep -q "application session authorised"
[ "$(strip "$RUN/mmtel-as.log" | grep -c "serving a session")" -ge 2 ]
[ "$(strip "$RUN/mmtel-as.log" | grep -c " registered")" -ge 2 ]
strip "$RUN/ausf.log" | grep -q "AKMA keys registered with the AAnF"
strip "$RUN/aanf.log" | grep -q "AKMA anchor key registered"
[ "$UT" = 401 ]
grep -qi '3GPP-bootstrapping-akma@xcap.ims.mnc001.mcc001.3gppnetwork.org' "$RUN/ut-headers.txt"
CHECKS
if [ $FAILED = 0 ]; then
  echo "PASS: the UE registered, pinged the data network through the UPF, had its policy changed by the operator, went idle, came back with a Service Request, pinged again, was paged for downlink data, made a periodic registration update, pinged again, moved in CM-IDLE to a gNB in another TA with a mobility registration update, was pinged through it, and deregistered; an AF, with a CAPIF access token, located it through the NEF in both TAs, was told when it became reachable and when it deregistered, and had QoS for its flow until the session ended; over their \"ims\" sessions two UEs registered with the IMS through the P-CSCF, and one called the other with the call's QoS from the PCF, through the MMTel AS; the first called another network through the BGCF and the IBCF, and the other network called the second through the IBCF, with the IMS's topology hidden from it; the AUSF registered their AKMA keys with the AAnF, and the AS's Ut challenged for AKMA digest (logs in $LOG)"
else
  echo "FAIL: see $LOG"; strip "$RUN/ue.log" | tail -15; exit 1
fi
