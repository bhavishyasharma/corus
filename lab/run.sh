#!/bin/bash
# In the lab VM: start the corus NFs, a UERANSIM gNB and UE, let the UE
# register, deregister it, and stop everything. Logs go to lab/out/logs.
#   limactl shell corus -- /path/to/lab/run.sh
set -u
LAB=$(cd "$(dirname "$0")" && pwd)
B=${CORUS_BIN:-$LAB/out/bin}; C=$LAB/conf; LOG=$LAB/out/logs; U=~/UERANSIM
SUPI=imsi-001010000000001
mkdir -p "$LOG"; rm -f "$LOG"/*.log
# UERANSIM's Open5GS sample configuration, for PLMN 001/01 and this AMF.
sed -e "s/mcc: '999'/mcc: '001'/; s/mnc: '70'/mnc: '01'/; s/address: 127.0.0.5/address: 127.0.0.1/" \
  $U/config/open5gs-gnb.yaml > "$LOG/gnb.yaml"
sed -e "s/imsi-999700000000001/$SUPI/; s/mcc: '999'/mcc: '001'/; s/mnc: '70'/mnc: '01'/" \
  $U/config/open5gs-ue.yaml > "$LOG/ue.yaml"
sudo modprobe sctp

# The UE's credentials: UERANSIM's sample key and OPc.
(cd "$C" && "$B/corus-udr" --config udr.toml subscriber add --supi $SUPI \
  --k 465B5CE8B199B49FAA5F0A2EE238A6BC --opc E8ED289DEBA952E4283B54E88E6183CA) 2>/dev/null

export RUST_LOG=${RUST_LOG:-info}
for nf in nrf udr udm ausf; do
  (cd "$C" && exec "$B/corus-$nf" --config $nf.toml) > "$LOG/$nf.log" 2>&1 &
  sleep 0.4
done
sleep 1
(cd "$C" && exec "$B/corus-amf" --config amf.toml) > "$LOG/amf.log" 2>&1 &
sleep 1
$U/build/nr-gnb -c "$LOG/gnb.yaml" > "$LOG/gnb.log" 2>&1 &
sleep 1.5
sudo $U/build/nr-ue -c "$LOG/ue.yaml" > "$LOG/ue.log" 2>&1 &
sleep ${RUN_SECONDS:-4}
sudo $U/build/nr-cli $SUPI -e "deregister normal" > "$LOG/cli.log" 2>&1
sleep 2

sudo pkill -INT -f nr-ue; sleep 1; pkill -INT -f nr-gnb
pkill -TERM -f "corus-(amf|ausf|udm|udr) --config"; sleep 1; pkill -TERM -f "corus-nrf --config"; sleep 0.5

strip() { sed -E 's/\x1b\[[0-9;]*m//g' "$@"; }
if strip "$LOG/ue.log" | grep -q "Initial Registration is successful" &&
   strip "$LOG/ue.log" | grep -q "De-registration is successful"; then
  echo "PASS: the UE registered and deregistered (logs in $LOG)"
else
  echo "FAIL: see $LOG"; strip "$LOG/ue.log" | tail -20; exit 1
fi
