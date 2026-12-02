#!/bin/bash
# Compare corus and Open5GS in the lab VM (lab/bench/README.md), as root:
#   limactl shell corus -- sudo "$PWD/lab/bench/run.sh"
# BENCH_UES (default 200) UEs register and open PDU sessions at once against
# each core; then a UE pings and runs iperf3 through it; then each UPF alone
# carries GTP-U traffic from gtp-load (uplink, downlink, round trips). Each
# core's CPU time and memory are sampled idle and under load. Results go to
# lab/out/bench/results.{txt,md}. BENCH_PARTS (default "corus open5gs
# user-plane") runs only some of it.
#
# Needs: lab/build.sh (corus, gtp-load, pfcp-session), PostgreSQL for the
# corus UDR (as for lab/run.sh), and lab/bench/install-open5gs.sh.
set -u
LAB=$(cd "$(dirname "$0")/.." && pwd); BENCH=$LAB/bench
B=${CORUS_BIN:-$LAB/out/bin}; OUT=$LAB/out/bench
U=/home/$(ls /home | head -1)/UERANSIM; [ -x "$U/build/nr-ue" ] || U=$(ls -d /home/*/UERANSIM | head -1)
UES=${BENCH_UES:-200}; SECS=${BENCH_SECONDS:-10}; THREADS=${BENCH_THREADS:-2}
SIZES=${BENCH_SIZES:-"128 512 1400"}; PARTS=" ${BENCH_PARTS:-corus open5gs user-plane} "
K=465B5CE8B199B49FAA5F0A2EE238A6BC; OPC=E8ED289DEBA952E4283B54E88E6183CA
RUN=$(mktemp -d); mkdir -p "$OUT"; RESULTS=$OUT/results.txt; : > "$RESULTS"
export RUST_LOG=${RUST_LOG:-info}

result() { echo "$*" | tee -a "$RESULTS"; }
strip() { sed -E 's/\x1b\[[0-9;]*m//g' "$@"; }
wait_for() { for _ in $(seq 200); do grep -q "$2" "$1" 2>/dev/null && return 0; sleep 0.1; done; echo "no '$2' in $1"; return 1; }

stop_all() {
  pkill -INT -f nr-ue 2>/dev/null; pkill -INT -f nr-gnb 2>/dev/null; sleep 1
  pkill -TERM -f "corus-(amf|smf|pcf|nssf|ausf|udm|udr|nrf) --config" 2>/dev/null
  pkill -INT -f "corus-upf --config" 2>/dev/null
  pkill -TERM -f "open5gs-[a-z]+d -c" 2>/dev/null
  pkill -f pfcp-session 2>/dev/null; pkill -f gtp-load 2>/dev/null; pkill -f iperf3 2>/dev/null
  sleep 1
  ip link set ogstun down 2>/dev/null; ip addr flush dev ogstun 2>/dev/null
}
cleanup() { stop_all; cp "$RUN"/*.log "$OUT/" 2>/dev/null; "$LAB/netns.sh" down; }
trap cleanup EXIT
stop_all; "$LAB/netns.sh" down; "$LAB/netns.sh" up
# Big socket buffers, so receivers drop less than the paths measured.
for ns in "" "ip netns exec ran" "ip netns exec dn"; do
  $ns sysctl -q -w net.core.rmem_default=33554432 net.core.rmem_max=67108864 2>/dev/null || true
done

# UERANSIM: the lab's gNB, and UEs from imsi-001010000000001 up.
sed -e "s/mcc: '999'/mcc: '001'/; s/mnc: '70'/mnc: '01'/; s/address: 127.0.0.5/address: 10.200.0.1/" \
    -e "s/ngapIp: 127.0.0.1/ngapIp: 10.200.0.2/; s/gtpIp: 127.0.0.1/gtpIp: 10.200.0.2/" \
  "$U/config/open5gs-gnb.yaml" > "$RUN/gnb.yaml"
sed -e "s/imsi-999700000000001/imsi-001010000000001/; s/mcc: '999'/mcc: '001'/; s/mnc: '70'/mnc: '01'/" \
  "$U/config/open5gs-ue.yaml" > "$RUN/ue.yaml"

# ---- The cores ----------------------------------------------------------

CORUS_NFS="nrf udr udm ausf pcf nssf smf amf"
O5GS_NFS="nrf udr udm ausf pcf bsf nssf smf amf"

# Both cores' subscribers: 10 Gbit/s UE-AMBR and Session-AMBR, above what
# the paths carry (corus's UPF enforces the Session-AMBR; Open5GS's does not).
corus_subscribers() {
  for i in $(seq "$UES"); do
    (cd "$BENCH/corus" && "$B/corus-udr" --config udr.toml subscriber add --supi "$(printf 'imsi-00101%010d' "$i")" \
      --k $K --opc $OPC --ue-ambr "10 Gbps" --session-ambr "10 Gbps") >/dev/null 2>&1
  done
}

# A corus NF starts with its bootstrap (corus/<nf>.toml); then, as an
# operator's EM would, corus-test-em creates its managed objects
# (corus/nrm/<nf>.json) through its provisioning MnS (ADR 0006).
corus_nf() {
  (cd "$BENCH/corus" && exec "$B/corus-$1" --config "$1.toml") > "$RUN/corus-$1$2.log" 2>&1 &
  wait_for "$RUN/corus-$1$2.log" "provisioning MnS ready" || return 1
  local mns; mns=$(sed -nE 's/^bind = "(.*)"$/\1/p' "$BENCH/corus/$1.toml" | head -1)
  "$B/corus-test-em" "http://$mns/ProvMnS/v19" "$BENCH/corus/nrm/$1.json" >> "$RUN/corus-em.log" 2>&1
}

corus_start() {
  PGPASSWORD=corus psql -qh 127.0.0.1 -U corus corus -c "DELETE FROM mns_nrm WHERE key LIKE 'bench-%'" 2>/dev/null
  corus_nf upf "" && wait_for "$RUN/corus-upf.log" "UPF serving N4"
  for nf in $CORUS_NFS; do
    corus_nf "$nf" ""
    sleep 0.3
  done
  wait_for "$RUN/corus-smf.log" "PFCP association set up" && wait_for "$RUN/corus-amf.log" "AMF serving N2"
}

# Open5GS's packaged configuration for the lab: PLMN 001/01, NFs straight
# to the NRF (no SCP, as corus), the AMF's N2 and the UPF's N3 on the lab's
# addresses, logs here.
o5gs_config() {
  mkdir -p "$RUN/o5gs"
  for nf in $O5GS_NFS upf; do
    sed -e "s|/var/log/open5gs/|$RUN/o5gs-|; s|scp:|nrf:|; s|http://127.0.0.200:7777|http://127.0.0.10:7777|" \
        -e "s/mcc: 999/mcc: 001/; s/mnc: 70/mnc: 01/" "/etc/open5gs/$nf.yaml" > "$RUN/o5gs/$nf.yaml"
  done
  perl -0pi -e 's/(ngap:\n\s+server:\n\s+- address: )127\.0\.0\.5/${1}10.200.0.1/' "$RUN/o5gs/amf.yaml"
  perl -0pi -e 's/(gtpu:\n\s+server:\n\s+- address: )127\.0\.0\.7/${1}10.200.0.1/' "$RUN/o5gs/upf.yaml"
}

o5gs_subscribers() {
  mongosh --quiet mongodb://localhost/open5gs --eval "
    db.subscribers.deleteMany({});
    const docs = [];
    const ambr = { downlink: { value: 10, unit: 3 }, uplink: { value: 10, unit: 3 } };
    for (let i = 1; i <= $UES; i++) {
      docs.push({ schema_version: 1, imsi: '00101' + String(i).padStart(10, '0'),
        msisdn: [], imeisv: [], mme_host: [], mm_realm: [], purge_flag: [],
        security: { k: '$K', op: null, opc: '$OPC', amf: '8000', sqn: NumberLong(0) },
        ambr, slice: [{ sst: 1, default_indicator: true, session: [{ name: 'internet', type: 1,
          qos: { index: 9, arp: { priority_level: 8, pre_emption_capability: 1, pre_emption_vulnerability: 1 } },
          ambr }] }],
        access_restriction_data: 32, network_access_mode: 0, subscriber_status: 0,
        operator_determined_barring: 0, subscribed_rau_tau_timer: 12, __v: 0 });
    }
    db.subscribers.insertMany(docs);" >/dev/null
}

o5gs_upf_start() {
  ip addr replace 10.45.0.1/16 dev ogstun; ip link set ogstun up
  open5gs-upfd -c "$RUN/o5gs/upf.yaml" > "$RUN/o5gs-upf.out" 2>&1 &
  sleep 1
}

o5gs_start() {
  o5gs_upf_start
  for nf in $O5GS_NFS; do
    "open5gs-${nf}d" -c "$RUN/o5gs/$nf.yaml" > "$RUN/o5gs-$nf.out" 2>&1 &
    sleep 0.3
  done
  wait_for "$RUN/o5gs-amf.log" "ngap_server" || true
  sleep 2
}

# The processes of a core (and its database, separately): pids.
core_pids() {
  case $1 in
    corus) pgrep -f "corus-(nrf|udr|udm|ausf|pcf|nssf|smf|amf|upf) --config" ;;
    open5gs) pgrep -f "open5gs-[a-z]+d -c" ;;
  esac
}
db_pids() { case $1 in corus) pgrep -x postgres ;; open5gs) pgrep -x mongod ;; esac; }

# CPU time (ms) and RSS (MiB) of pids, summed.
usage() {
  local ticks=0 rss=0
  for p in "$@"; do
    [ -r "/proc/$p/stat" ] || continue
    ticks=$((ticks + $(awk '{print $14 + $15}' "/proc/$p/stat")))
    rss=$((rss + $(awk '/VmRSS/ {print $2}' "/proc/$p/status" 2>/dev/null || echo 0)))
  done
  echo "$((ticks * 1000 / $(getconf CLK_TCK))) $((rss / 1024))"
}

# ---- Control plane: UES UEs at once -------------------------------------

control_plane() {
  local core=$1
  sleep 3
  read -r cpu0 rss0 <<<"$(usage $(core_pids "$core"))"
  read -r _ dbrss <<<"$(usage $(db_pids "$core"))"
  result "$core idle_rss_mib=$rss0 db_rss_mib=$dbrss"
  ip netns exec ran "$U/build/nr-gnb" -c "$RUN/gnb.yaml" > "$RUN/$core-gnb.log" 2>&1 &
  wait_for "$RUN/$core-gnb.log" "NG Setup procedure is successful" || return
  # Let the cell come up: a UE that finds no system information yet waits
  # some seconds before it tries again.
  sleep 1
  local start; start=$(date +%s.%N)
  ip netns exec ran "$U/build/nr-ue" -c "$RUN/ue.yaml" -n "$UES" > "$RUN/$core-ue.log" 2>&1 &
  for _ in $(seq 600); do
    [ "$(grep -c 'PDU Session establishment is successful' "$RUN/$core-ue.log")" -ge "$UES" ] && break
    sleep 0.2
  done
  local done_at; done_at=$(date +%s.%N)
  read -r cpu1 rss1 <<<"$(usage $(core_pids "$core"))"
  read -r _ dbrss1 <<<"$(usage $(db_pids "$core"))"
  # From the UE log: each UE's time from its (last) registration request
  # to its PDU session, split at the registration accept; and the time
  # from the first UE's request to the last UE's session, and the rate.
  python3 - "$RUN/$core-ue.log" "$UES" "$core" <<'PY' | tee -a "$RESULTS"
import re, sys, datetime
log, n, core = sys.argv[1], int(sys.argv[2]), sys.argv[3]
line_re = re.compile(r"\[(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d+)\] \[(\d+)\|")
sent, accepted, done, reg, total, retried = {}, {}, {}, [], [], set()
for line in open(log, errors="replace"):
    m = line_re.match(line)
    if not m:
        continue
    t = datetime.datetime.strptime(m.group(1), "%Y-%m-%d %H:%M:%S.%f").timestamp()
    ue = m.group(2)
    if "Cell selection failure" in line:
        retried.add(ue)
    elif "Sending Initial Registration" in line:
        sent[ue] = t
    elif "Registration accept received" in line and ue in sent:
        accepted[ue] = t
        reg.append(t - sent[ue])
    elif "PDU Session establishment is successful" in line and ue in sent:
        total.append(t - sent[ue])
        done[ue] = t
def pct(v, p):
    v = sorted(v)
    return v[min(len(v) - 1, int(len(v) * p))] * 1000 if v else 0
# The span and rate leave out UEs that found the cell not yet up: UERANSIM
# has them try again seconds later.
prompt = [ue for ue in done if ue not in retried]
span = (max(done[u] for u in prompt) - min(sent[u] for u in prompt)) if prompt else 0
print(f"{core} cp_ues={n} cp_ok={len(total)} cp_cell_retries={len(retried)} cp_total_s={span:.2f} "
      f"cp_reg_p50_ms={pct(reg, 0.5):.0f} cp_reg_p99_ms={pct(reg, 0.99):.0f} "
      f"cp_p50_ms={pct(total, 0.5):.0f} cp_p99_ms={pct(total, 0.99):.0f} "
      f"cp_rate_per_s={len(prompt) / span if span > 0 else 0:.1f}")
PY
  result "$core load_cpu_ms=$((cpu1 - cpu0)) load_rss_mib=$rss1 load_db_rss_mib=$dbrss1"
}

# ---- End to end through UERANSIM: one UE's ping and iperf3 ---------------

end_to_end() {
  local core=$1 ue
  ue=$(ip -n ran -4 -o addr show uesimtun0 2>/dev/null | awk '{print $4}' | cut -d/ -f1)
  [ -n "$ue" ] || { result "$core e2e=no-ue"; return; }
  local rtt
  rtt=$(ip netns exec ran ping -I uesimtun0 -c 20 -i 0.2 -q 10.201.0.2 | awk -F/ '/rtt/ {print $5}')
  ip netns exec dn iperf3 -s -D -1 -p 5201 >/dev/null 2>&1; sleep 0.5
  # Bound to the UE's address, which UERANSIM routes through its tunnel.
  local up; up=$(ip netns exec ran iperf3 -B "$ue" -c 10.201.0.2 -t "$SECS" -J 2>&1 | tee "$RUN/$core-iperf-up.log" \
    | python3 -c 'import json,sys; print(round(json.load(sys.stdin)["end"]["sum_received"]["bits_per_second"]/1e6,1))' 2>/dev/null)
  ip netns exec dn iperf3 -s -D -1 -p 5201 >/dev/null 2>&1; sleep 0.5
  local down; down=$(ip netns exec ran iperf3 -B "$ue" -c 10.201.0.2 -t "$SECS" -R -J 2>&1 | tee "$RUN/$core-iperf-down.log" \
    | python3 -c 'import json,sys; print(round(json.load(sys.stdin)["end"]["sum_received"]["bits_per_second"]/1e6,1))' 2>/dev/null)
  result "$core e2e_ping_avg_ms=${rtt:-?} e2e_iperf_up_mbps=${up:-?} e2e_iperf_down_mbps=${down:-?}"
}

# ---- User plane: each UPF alone, with gtp-load ---------------------------

user_plane() {
  local upf=$1 n4=$2 teid
  # Open5GS's UPF answers port 8805, not the request's: send from it.
  PFCP_SESSION_BIND=127.0.0.1:8805 "$B/pfcp-session" "$n4" 10.45.0.2 10.200.0.2 0x77 > "$RUN/$upf-pfcp.out" 2>&1 &
  for _ in $(seq 100); do [ -s "$RUN/$upf-pfcp.out" ] && break; sleep 0.1; done
  teid=$(head -1 "$RUN/$upf-pfcp.out")
  case $teid in 0x*) ;; *) result "$upf up=no-session ($(head -c 200 "$RUN/$upf-pfcp.out"))"; return ;; esac
  for size in $SIZES; do
    ip netns exec dn "$B/gtp-load" sink-udp 10.201.0.2:9000 $((SECS + 4)) > "$RUN/sink" &
    local sink=$!
    sleep 0.3
    local sent; sent=$(ip netns exec ran "$B/gtp-load" uplink 10.200.0.1 "$teid" 10.45.0.2 10.201.0.2 "$size" "$SECS" "$THREADS")
    wait $sink
    result "$upf ul size=$size $sent $(cat "$RUN/sink")"
    ip netns exec ran "$B/gtp-load" sink-gtp 10.200.0.2:2152 $((SECS + 4)) > "$RUN/sink" &
    sink=$!
    sleep 0.3
    sent=$(ip netns exec dn "$B/gtp-load" downlink 10.45.0.2 "$size" "$SECS" "$THREADS")
    wait $sink
    result "$upf dl size=$size $sent $(cat "$RUN/sink")"
  done
  result "$upf rtt $(ip netns exec ran "$B/gtp-load" rtt 10.200.0.1 "$teid" 10.45.0.2 10.201.0.2 1000)"
  pkill -f pfcp-session 2>/dev/null; sleep 0.5
}

# ---- Run ----------------------------------------------------------------

result "bench ues=$UES seconds=$SECS threads=$THREADS cpus=$(nproc) mem_mib=$(free -m | awk '/Mem/ {print $2}')"

part() { [[ $PARTS == *" $1 "* ]]; }

if part corus; then
  echo "== corus: control plane, end to end"
  corus_subscribers
  corus_start && control_plane corus && end_to_end corus
  stop_all
fi

# The Open5GS configuration is needed by its UPF alone too.
o5gs_config
if part open5gs; then
  echo "== Open5GS: control plane, end to end"
  o5gs_subscribers
  o5gs_start && control_plane open5gs && end_to_end open5gs
  stop_all
fi

if part user-plane; then
  echo "== user plane"
  PGPASSWORD=corus psql -qh 127.0.0.1 -U corus corus -c "DELETE FROM mns_nrm WHERE key LIKE 'bench-%'" 2>/dev/null
  corus_nf upf -alone && wait_for "$RUN/corus-upf-alone.log" "UPF serving N4" && user_plane corus-upf 127.0.0.2:8805
  stop_all
  o5gs_upf_start && user_plane open5gs-upf 127.0.0.7:8805
  stop_all
fi

python3 "$BENCH/report.py" "$RESULTS" > "$OUT/results.md" && cat "$OUT/results.md"
