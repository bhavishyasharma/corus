#!/bin/bash
# The UPF's eBPF datapath with crafted GTP-U, in the lab VM:
#   limactl shell corus -- sudo "$PWD/lab/upf-datapath.sh"
#
#   netns ran (10.200.0.2) --veth-ran-- UPF (10.200.0.1 | 10.201.0.1) --veth-dn-- netns dn (10.201.0.2)
#
# An ICMP echo request from the UE (10.45.0.2) to the DN host goes up as a
# G-PDU; the UPF removes GTP-U and the kernel routes it to dn. The reply to
# the UE comes back to the UPF on N6, gets GTP-U, and goes to the "gNB" in
# ran, where it is checked.
set -euo pipefail
LAB=$(cd "$(dirname "$0")" && pwd)
B=$LAB/out/bin; LOG=$LAB/out/logs; mkdir -p "$LOG"
# Files read back at once live on the VM's disk: through the shared folder a
# file's size can show before its contents do.
RUN=$(mktemp -d)
GNB_TEID=0x77

cleanup() {
  status=$?
  pkill -INT -f "corus-upf --config" 2>/dev/null && sleep 0.5 || true
  [ -n "${RUN:-}" ] && cp "$RUN"/*.log "$LOG/" 2>/dev/null || true
  if [ "$status" -ne 0 ] && [ -n "${RUN:-}" ]; then
    echo "FAIL; the UPF's log:"; sed -E 's/\x1b\[[0-9;]*m//g' "$RUN/upf.log" 2>/dev/null | tail -30
    # In GitHub Actions, also as an annotation (readable without the job log).
    if [ -n "${GITHUB_ACTIONS:-}" ]; then
      summary=$( { cat "$RUN/pfcp-session.out" "$RUN/test.out" 2>/dev/null; sed -E 's/\x1b\[[0-9;]*m//g' "$RUN/upf.log" 2>/dev/null | grep -v "^ *;" | tail -12; } \
        | sed 's/%/%25/g' | awk '{printf "%s%%0A", $0}')
      echo "::error title=UPF datapath::$summary"
    fi
  fi
  pkill -f pfcp-session 2>/dev/null || true
  "$LAB/netns.sh" down
}
trap cleanup EXIT
cleanup

"$LAB/netns.sh" up

cat > "$LOG/upf-datapath.toml" <<CONF
[n4]
bind = "127.0.0.2:8805"
[n3]
address = "10.200.0.1"
interface = "veth-ran"
[n6]
interface = "veth-dn"
[datapath]
kind = "ebpf"
object = "$B/corus-upf-ebpf"
skb-mode = true
CONF
RUST_LOG=info "$B/corus-upf" --config "$LOG/upf-datapath.toml" > "$RUN/upf.log" 2>&1 &
# Loading the eBPF object takes a moment; wait until N4 is up.
for _ in $(seq 100); do grep -q "UPF serving N4" "$RUN/upf.log" && break; sleep 0.1; done
"$B/pfcp-session" 127.0.0.2:8805 10.45.0.2 10.200.0.2 $GNB_TEID > "$RUN/pfcp-session.out" 2>&1 &
for _ in $(seq 150); do [ -s "$RUN/pfcp-session.out" ] && break; sleep 0.1; done
UL_TEID=$(head -1 "$RUN/pfcp-session.out")
echo "uplink TEID $UL_TEID"

ip netns exec ran python3 - "$UL_TEID" "$GNB_TEID" > >(tee "$RUN/test.out") 2>&1 <<'PY'
import socket, struct, sys
ul_teid, gnb_teid = int(sys.argv[1], 16), int(sys.argv[2], 16)

def csum(b):
    if len(b) % 2: b += b"\0"
    s = sum(struct.unpack(f"!{len(b)//2}H", b))
    s = (s & 0xffff) + (s >> 16); s = (s & 0xffff) + (s >> 16)
    return ~s & 0xffff

def ipv4(src, dst, proto, payload):
    h = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 1, 0, 64, proto, 0,
                    socket.inet_aton(src), socket.inet_aton(dst))
    return h[:10] + struct.pack("!H", csum(h)) + h[12:] + payload

icmp = struct.pack("!BBHHH", 8, 0, 0, 0x1234, 1) + b"corus"
icmp = icmp[:2] + struct.pack("!H", csum(icmp)) + icmp[4:]
inner = ipv4("10.45.0.2", "10.201.0.2", 1, icmp)
# G-PDU with a PDU session container (UL, QFI 1), as a gNB sends it.
gtp = struct.pack("!BBHIHBB", 0x34, 0xff, 8 + len(inner), ul_teid, 0, 0, 0x85) + bytes([1, 0x10, 1, 0]) + inner

s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("10.200.0.2", 2152))
s.settimeout(1)
data = None
for attempt in range(3):  # as ping would, in case one is lost
    s.sendto(gtp, ("10.200.0.1", 2152))
    try:
        while True:
            data, frm = s.recvfrom(2048)
            flags, mtype, length, teid = struct.unpack("!BBHI", data[:8])
            if mtype == 0xff:
                break
            # else an echo request from the UPF (its ARP prompt)
        break
    except socket.timeout:
        print(f"no reply to attempt {attempt + 1}")
assert data is not None, "no echo reply in 3 attempts"
assert frm[0] == "10.200.0.1", frm
assert teid == gnb_teid, hex(teid)
assert flags & 0x04 and data[11] == 0x85, "PDU session container"
assert data[12] == 1 and data[14] & 0x3f == 1, "QFI 1"
assert data[15] == 0, "no further extension"
inner = data[16:]
assert len(inner) == length - 8
src, dst = socket.inet_ntoa(inner[12:16]), socket.inet_ntoa(inner[16:20])
assert (src, dst) == ("10.201.0.2", "10.45.0.2"), (src, dst)
assert inner[20] == 0 and inner[24:28] == struct.pack("!HH", 0x1234, 1), "ICMP echo reply"
assert csum(inner[:20]) == 0, "inner IPv4 checksum"
print(f"PASS: echo reply from {src} to {dst}, GTP-U TEID {teid:#x}, QFI 1")
PY
