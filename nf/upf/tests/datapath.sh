#!/bin/bash
# The UPF's eBPF datapath with crafted GTP-U, as root on Linux (CI's upf
# job), with corus-upf, corus-upf-ebpf, pfcp-session and corus-test-em in
# the directory CORUS_BIN names:
#   sudo CORUS_BIN=/path/to/bin nf/upf/tests/datapath.sh
#
#   netns ran (10.200.0.2) --veth-ran-- UPF (10.200.0.1 | 10.201.0.1) --veth-dn-- netns dn (10.201.0.2)
#
# An ICMP echo request from the UE (10.45.0.2) to the DN host goes up as a
# G-PDU; the UPF removes GTP-U and the kernel routes it to dn. The reply to
# the UE comes back to the UPF on N6, gets GTP-U, and goes to the "gNB" in
# ran, where it is checked; the same for ICMPv6 (the session is IPv4v6).
# The UE's Router Solicitation (from its link-local address) goes to the
# SMF in a GTP-U tunnel (UP to CP data forwarding).
# UDP from the DN host's port 5000, over IPv4 or IPv6, matches the
# session's PCC rule and must come with QFI 2; from another port, QFI 1.
# GTP-U signalling is answered (echo, error indication, supported
# extension headers), and a downlink packet too long for N3 arrives
# fragmented. Then, as in an N2 handover with indirect data
# forwarding to a target gNB (10.200.0.3): a G-PDU the gNB forwards to the
# UPF's forwarding tunnel is relayed to the target's, and when the downlink
# moves to the target the gNB gets an End Marker.
# Last, N3 over IPv6: a second session (UE 10.45.0.3) whose gNB is
# fd00:200::2; its echo replies come down an IPv6 tunnel the XDP program
# builds, UDP checksum and all, with the RQI and a Paging Policy Indicator.
# Then a third session (UE 10.45.0.4) held to 3 uplink packets a minute
# (TS 29.244 §5.4.15): of 5 echoes, 3 come back. Its default flow's data
# rate is monitored (§5.39), reported each second, and so is the packet
# delay of the GTP-U path to its gNB (§5.24.5), from the UPF's Echo
# Requests, and the flow's packet delay (§5.24.4), from the UPF's QoS
# monitoring packets, which the scripted gNB answers as TS 38.415 says.
# Last, traffic steering (ADR 0009): a fourth session (UE 10.45.0.5) whose
# UDP to the DN host's port 6000 is steered to a service function on an
# N6-LAN (netns sf, 10.203.0.2) by its Forwarding Policy; the function
# sees it and answers the UE, through the UPF, to the gNB. Then N6
# tunnelling: two sessions (UEs 10.45.0.6 and .7) whose traffic goes to
# the DN host through an IP-in-IP and a UDP tunnel; the host answers
# through them, and the answers reach the gNB. Last, traffic redirection:
# a session (UE 10.45.0.8) whose UDP to 10.201.0.99 port 8000 goes to the
# DN host instead, whose answer reaches the gNB from 10.201.0.99. Then an
# Ethernet PDU session (ADR 0010) on data network "lan": the UE's frame
# (from its MAC address, an ICMP echo request inside) goes out of veth-lan
# as it is; the host in lan answers to the UE's MAC address, which the UPF
# learned, and the answer reaches the gNB as a whole frame. Last, N6
# tunnels over IPv6: a session (UE 10.45.0.10) whose traffic goes to the
# DN host in UDP/IPv6, port 7778, and an Unstructured session (ADR 0010
# step 6, N6 address fd00:45:0:9::1) whose payloads go to the DN host's
# port 7779 in UDP/IPv6; the host answers both, and the answers reach the
# gNB (the Unstructured one as the bare payload). Last, framed routing:
# a session (UE 10.45.0.12) with networks behind it, 10.45.200.0/24 and
# fd00:45:0:f0::/60; echo requests from them reach the DN host, and its
# replies come back to the gNB. Last, redundant transmission on N3 (ADR
# 0013): a session (UE 10.45.0.13) with two tunnels each way; each echo
# request goes up both, numbered alike, and reaches the DN host once; each
# reply comes down both, numbered alike. Last, ATSSS (ADR 0014): an MA
# PDU session (UE 10.45.0.14) with an N3IWF (10.200.0.3) as its non-3GPP
# access, Active-Standby: the PMF answers the UE's echo over 3GPP access,
# where the downlink goes; once the UE reports 3GPP access gone, the PMF
# acknowledges and the downlink moves to the N3IWF. And one (UE
# 10.45.0.15) balancing its downlink: of 40 flows from the DN host, some
# reach the gNB and some the N3IWF, each whole.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../../.." && pwd)
B=${CORUS_BIN:?the directory with the UPF and the test tools}
LOG=$HERE/out/logs; mkdir -p "$LOG"
# Files read back at once live on local disk: through a VM's shared folder
# a file's size can show before its contents do.
RUN=$(mktemp -d)
GNB_TEID=0x77
FORWARDING_TEID=0x88
TARGET_TEID=0x99
GNB6_TEID=0x66
RATED_TEID=0x55
STEERED_TEID=0x44
IPIP_TEID=0x33
UDP_TUNNEL_TEID=0x22
REDIRECTED_TEID=0x11
ETHERNET_TEID=0x12
UDP6_TUNNEL_TEID=0x13
NON_IP_TEID=0x14
FRAMED_TEID=0x15
REDUNDANT_TEID=0x16
REDUNDANT2_TEID=0x17
MA_TEID=0x18
MA_N3IWF_TEID=0x19
BALANCED_TEID=0x1a
BALANCED_N3IWF_TEID=0x1b
TSN_TEID=0x1c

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
  "$HERE/netns.sh" down
}
trap cleanup EXIT
cleanup

"$HERE/netns.sh" up

# The UPF's bootstrap, with its managed objects in memory; then, as its EM
# would, corus-test-em creates them (deploy/test/nrm/upf.json: N3 and N6 are the
# interfaces with EP_N3's and EP_N6's addresses, N4 at 127.0.0.2:8805),
# with an N6-LAN to the service function in sf: an EP_N6 whose vendor data
# gives it Forwarding Policy "sfc", its remoteAddress the next hop; and an
# Ethernet data network "lan" on veth-lan (ADR 0010), a TSN bridge (ADR
# 0015: Bridge ID 7, its NW-TT port 1).
python3 - "$ROOT/deploy/test/nrm/upf.json" > "$LOG/upf-datapath-nrm.json" <<'PY'
import json, sys
me = json.load(open(sys.argv[1]))
upf = me["UpfFunction"][0]
upf["EP_N6"].append({"id": "sfc", "attributes": {
    "localAddress": {"addressWithVlan": {"iPAddress": "10.203.0.1"}}, "remoteAddress": "10.203.0.2"}})
upf["EP_N6"].append({"id": "lan", "attributes": {
    "localAddress": {"addressWithVlan": {"iPAddress": "10.205.0.1"}}}})
upf.setdefault("VsDataContainer", []).append({"id": "corus", "attributes": {
    "vsDataType": "corus-upf", "vsDataFormatVersion": "corus-upf/1",
    "vsData": {"n6-forwarding-policies": {"sfc": ["sfc"]},
               "n6-ethernet-networks": {"lan": ["lan"]}, "n6-interfaces": {"lan": "veth-lan"},
               "tsn-bridges": {"lan": {"bridge-id": 7, "nw-tt-port": 1}},
               "pmf-address": "10.46.0.1"}}})
json.dump(me, sys.stdout, indent=1)
PY
cat > "$LOG/upf-datapath.toml" <<CONF
[mns]
bind = "127.0.0.1:7916"
[mns.store]
kind = "memory"
[deployment.datapath]
kind = "ebpf"
object = "$B/corus-upf-ebpf"
skb-mode = true
CONF
RUST_LOG=info "$B/corus-upf" --config "$LOG/upf-datapath.toml" > "$RUN/upf.log" 2>&1 &
for _ in $(seq 100); do grep -q "provisioning MnS ready" "$RUN/upf.log" && break; sleep 0.1; done
"$B/corus-test-em" http://127.0.0.1:7916/ProvMnS/v19 "$LOG/upf-datapath-nrm.json" > "$RUN/em.log" 2>&1
# Loading the eBPF object takes a moment; wait until N4 is up.
for _ in $(seq 100); do grep -q "UPF serving N4" "$RUN/upf.log" && break; sleep 0.1; done
PFCP_SESSION_UE_IPV6=fd00:45:: "$B/pfcp-session" 127.0.0.2:8805 10.45.0.2 10.200.0.2 $GNB_TEID \
  10.200.0.3 $FORWARDING_TEID $TARGET_TEID "$RUN/switch" > "$RUN/pfcp-session.out" 2>&1 &
for _ in $(seq 150); do [ "$(wc -l < "$RUN/pfcp-session.out")" -ge 2 ] && break; sleep 0.1; done
UL_TEID=$(sed -n 1p "$RUN/pfcp-session.out")
RELAY_TEID=$(sed -n 2p "$RUN/pfcp-session.out")
echo "uplink TEID $UL_TEID, forwarding TEID $RELAY_TEID"

# The SMF's GTP-U endpoint (pfcp-session's N4 address): the Router
# Solicitation the UPF forwards.
python3 - > "$RUN/rs.out" 2>&1 <<'PY' &
import socket, struct
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", 2152))
s.settimeout(60)
while True:
    data, frm = s.recvfrom(4096)
    teid = struct.unpack("!I", data[4:8])[0]
    inner = data[16:] if data[0] & 0x04 else data[8:]
    if teid == 0x5e1d and inner[0] >> 4 == 6 and inner[6] == 58 and inner[40] == 133:
        print(f"PASS: router solicitation to the SMF, GTP-U TEID {teid:#x}")
        break
PY
RS_LISTENER=$!

ip netns exec ran python3 - "$UL_TEID" "$GNB_TEID" "$RELAY_TEID" "$FORWARDING_TEID" "$RUN/switch" > >(tee "$RUN/test.out") 2>&1 <<'PY'
import socket, struct, sys
ul_teid, gnb_teid = int(sys.argv[1], 16), int(sys.argv[2], 16)
relay_teid, forwarding_teid, trigger = int(sys.argv[3], 16), int(sys.argv[4], 16), sys.argv[5]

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

# IPv6 (the session is IPv4v6): an ICMPv6 echo request from the UE's /64
# to the DN host, and its reply back down the tunnel.
def ipv6(src, dst, nh, payload):
    return struct.pack("!IHBB16s16s", 6 << 28, len(payload), nh, 64,
                       socket.inet_pton(socket.AF_INET6, src), socket.inet_pton(socket.AF_INET6, dst)) + payload
def icmpv6(src, dst, body):
    pseudo = (socket.inet_pton(socket.AF_INET6, src) + socket.inet_pton(socket.AF_INET6, dst)
              + struct.pack("!I3xB", len(body), 58))
    return body[:2] + struct.pack("!H", csum(pseudo + body)) + body[4:]
echo6 = icmpv6("fd00:45::2", "fd00:201::2", struct.pack("!BBHHH", 128, 0, 0, 0x6666, 1) + b"corus6")
inner6 = ipv6("fd00:45::2", "fd00:201::2", 58, echo6)
gtp6 = struct.pack("!BBHIHBB", 0x34, 0xff, 8 + len(inner6), ul_teid, 0, 0, 0x85) + bytes([1, 0x10, 1, 0]) + inner6
got6 = None
for attempt in range(5):  # the first may go to neighbour discovery
    s.sendto(gtp6, ("10.200.0.1", 2152))
    try:
        while True:
            data, frm = s.recvfrom(4096)
            if data[1] == 0xff and data[16] >> 4 == 6 and data[16 + 6] == 58 and data[16 + 40] == 129:
                got6 = data
                break
    except socket.timeout:
        print(f"no ICMPv6 echo reply for attempt {attempt + 1}")
    if got6:
        break
assert got6 is not None, "no ICMPv6 echo reply came back"
flags, mtype, length, teid = struct.unpack("!BBHI", got6[:8])
assert teid == gnb_teid, hex(teid)
src6 = socket.inet_ntop(socket.AF_INET6, got6[16 + 8:16 + 24])
dst6 = socket.inet_ntop(socket.AF_INET6, got6[16 + 24:16 + 40])
assert (src6, dst6) == ("fd00:201::2", "fd00:45::2"), (src6, dst6)
print(f"PASS: ICMPv6 echo reply from {src6} to {dst6}, GTP-U TEID {teid:#x}")

# A Router Solicitation from the UE's link-local address to all routers:
# the UPF forwards it to the SMF (checked outside this namespace).
rs = icmpv6("fe80::2", "ff02::2", struct.pack("!BBHI", 133, 0, 0, 0))
inner_rs = ipv6("fe80::2", "ff02::2", 58, rs)
s.sendto(struct.pack("!BBHIHBB", 0x34, 0xff, 8 + len(inner_rs), ul_teid, 0, 0, 0x85) + bytes([1, 0x10, 1, 0]) + inner_rs,
         ("10.200.0.1", 2152))

# QoS flows: UDP from 10.201.0.2 or fd00:201::2 port 5000 is the PCC
# rule's flow.
import subprocess
def udp_from_dn(sport, v6):
    family, src, dst = (("AF_INET6", "fd00:201::2", "fd00:45::2") if v6
                        else ("AF_INET", "10.201.0.2", "10.45.0.2"))
    code = (f"import socket; s = socket.socket(socket.{family}, socket.SOCK_DGRAM); "
            f"s.bind(('{src}', {sport})); s.sendto(b'corus', ('{dst}', 9))")
    subprocess.run(["ip", "netns", "exec", "dn", "python3", "-c", code], check=True)
def is_udp_from(inner, sport, v6):
    if v6:
        return inner[0] >> 4 == 6 and inner[6] == 17 and struct.unpack("!H", inner[40:42])[0] == sport
    return inner[0] >> 4 == 4 and inner[9] == 17 and struct.unpack("!H", inner[20:22])[0] == sport
for v6 in (False, True):
    ip = "IPv6" if v6 else "IPv4"
    for sport, want in ((5000, 2), (5001, 1)):
        got = None
        for attempt in range(3):
            udp_from_dn(sport, v6)
            try:
                while True:
                    data, frm = s.recvfrom(2048)
                    if data[1] == 0xff and is_udp_from(data[16:], sport, v6):
                        got = data
                        break
            except socket.timeout:
                print(f"no {ip} UDP from port {sport} for attempt {attempt + 1}")
            if got:
                break
        assert got is not None, f"no {ip} UDP from port {sport} reached the gNB"
        assert got[11] == 0x85 and got[14] & 0x3f == want, f"{ip} port {sport}: QFI {got[14] & 0x3f}, not {want}"
        print(f"PASS: {ip} UDP from port {sport} with QFI {want}")

def expect(sock, mtype, what, send=None, tries=3):
    """The next GTP-U message of `mtype` on `sock`, sending `send` (bytes,
    address) before each try."""
    for attempt in range(tries):
        if send:
            sock.sendto(*send)
        try:
            while True:
                data, frm = sock.recvfrom(4096)
                if data[1] == mtype:
                    return data, frm
        except socket.timeout:
            print(f"no {what} for attempt {attempt + 1}")
    raise AssertionError(f"no {what}")

# GTP-U signalling on N3, answered by the UPF's userspace (TS 29.281):
# an Echo Request.
echo = struct.pack("!BBHIHBB", 0x32, 1, 4, 0, 0x1234, 0, 0)
data, frm = expect(s, 2, "echo response", (echo, ("10.200.0.1", 2152)))
assert frm == ("10.200.0.1", 2152) and data[8:10] == b"\x12\x34", (frm, data)
assert data[12] == 14, "a Recovery IE"
print("PASS: echo response")

# A G-PDU on a TEID the UPF has no tunnel for: an Error Indication with
# the TEID and the UPF's address.
unknown = struct.pack("!BBHI", 0x30, 0xff, len(inner), 0xdead) + inner
data, frm = expect(s, 26, "error indication", (unknown, ("10.200.0.1", 2152)))
at = 12 + 4 * data[12] if data[0] & 0x04 else 8
assert data[at] == 16 and struct.unpack("!I", data[at + 1:at + 5])[0] == 0xdead, data.hex()
assert data[at + 5] == 133 and socket.inet_ntoa(data[at + 8:at + 12]) == "10.200.0.1", data.hex()
print("PASS: error indication for an unknown TEID")

# An extension header that must be understood and is not (type 0x81).
odd = struct.pack("!BBHIHBB", 0x36, 0xff, 8 + len(inner), ul_teid, 7, 0, 0x81) + bytes([1, 0, 0, 0]) + inner
data, frm = expect(s, 31, "supported extension headers notification", (odd, ("10.200.0.1", 2152)))
assert data[12] == 141 and 0x85 in data[14:14 + data[13]], data.hex()
print("PASS: supported extension headers notification")

# A downlink packet too long for N3 once encapsulated: userspace sends it,
# fragmented, and it arrives whole.
code = ("import socket; s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); "
        "s.bind(('10.201.0.2', 6000)); s.sendto(b'x' * 1450, ('10.45.0.2', 9))")
got = None
for attempt in range(3):
    subprocess.run(["ip", "netns", "exec", "dn", "python3", "-c", code], check=True)
    try:
        while True:
            data, frm = s.recvfrom(4096)
            if data[1] == 0xff and len(data) > 1400:
                got = data
                break
    except socket.timeout:
        print(f"no long packet for attempt {attempt + 1}")
    if got:
        break
assert got is not None, "the long downlink packet did not reach the gNB"
flags, mtype, length, teid = struct.unpack("!BBHI", got[:8])
assert teid == gnb_teid and len(got[16:]) == 20 + 8 + 1450, (hex(teid), len(got))
print(f"PASS: a {len(got[16:])}-octet downlink packet, sent fragmented")

# Indirect data forwarding: the gNB (as the source) forwards a downlink
# packet to the UPF's forwarding tunnel; the target gets it on its own.
target = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
target.bind(("10.200.0.3", 2152))
target.settimeout(1)
packet = ipv4("10.201.0.2", "10.45.0.2", 1, icmp)
forwarded = struct.pack("!BBHIHBB", 0x34, 0xff, 8 + len(packet), relay_teid, 0, 0, 0x85) + bytes([1, 0x00, 1, 0]) + packet
relayed = None
for attempt in range(3):
    s.sendto(forwarded, ("10.200.0.1", 2152))
    try:
        while True:
            relayed, frm = target.recvfrom(2048)
            if relayed[1] == 0xff:
                break
    except socket.timeout:
        relayed = None
        print(f"nothing relayed for attempt {attempt + 1}")
    if relayed:
        break
assert relayed is not None, "the UPF relayed nothing to the target"
assert frm[0] == "10.200.0.1", frm
flags, mtype, length, teid = struct.unpack("!BBHI", relayed[:8])
assert teid == forwarding_teid, hex(teid)
assert relayed[11] == 0x85 and relayed[14] & 0x3f == 1, "PDU session container, QFI 1"
assert relayed[16:] == packet, "the packet as forwarded"
print(f"PASS: forwarded packet relayed to the target, GTP-U TEID {teid:#x}")

# The downlink moves to the target: an End Marker to the gNB.
open(trigger, "w").close()
s.settimeout(5)
while True:
    data, frm = s.recvfrom(2048)
    flags, mtype, length, teid = struct.unpack("!BBHI", data[:8])
    if mtype == 0xfe:
        break
assert frm[0] == "10.200.0.1" and teid == gnb_teid and length == 0, (frm, hex(teid), length)
print(f"PASS: End Marker to the gNB, GTP-U TEID {teid:#x}")
PY
wait "$RS_LISTENER" || { cat "$RUN/rs.out"; echo "FAIL: no router solicitation reached the SMF"; exit 1; }
cat "$RUN/rs.out" | tee -a "$RUN/test.out"

# N3 over IPv6 (ADR 0007, 6c): a session whose gNB has only an IPv6
# address, from another SMF Node ID (127.0.0.3). Its default flow has
# Reflective QoS and Paging Policy Indicator 5: the PDU session container
# grows to two units (TS 38.415 §5.5.2.1).
PFCP_SESSION_BIND=127.0.0.3:0 PFCP_SESSION_PPI=5 "$B/pfcp-session" 127.0.0.2:8805 10.45.0.3 fd00:200::2 $GNB6_TEID \
  > "$RUN/pfcp-session6.out" 2>&1 &
for _ in $(seq 150); do [ -s "$RUN/pfcp-session6.out" ] && break; sleep 0.1; done
UL6_TEID=$(sed -n 1p "$RUN/pfcp-session6.out")
echo "uplink TEID over IPv6 $UL6_TEID"
ip netns exec ran python3 - "$UL6_TEID" "$GNB6_TEID" > >(tee -a "$RUN/test.out") 2>&1 <<'PY'
import socket, struct, sys
ul_teid, gnb_teid = int(sys.argv[1], 16), int(sys.argv[2], 16)
UPF, GNB = "fd00:200::1", "fd00:200::2"

def csum(b):
    if len(b) % 2: b += b"\0"
    s = sum(struct.unpack(f"!{len(b)//2}H", b))
    s = (s & 0xffff) + (s >> 16); s = (s & 0xffff) + (s >> 16)
    return ~s & 0xffff

def ipv4(src, dst, proto, payload):
    h = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 1, 0, 64, proto, 0,
                    socket.inet_aton(src), socket.inet_aton(dst))
    return h[:10] + struct.pack("!H", csum(h)) + h[12:] + payload

s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
s.bind((GNB, 2152))
s.settimeout(1)
# The same datagrams with their UDP headers, to check the checksum: veth
# marks what it delivers as checked, so the kernel would not.
raw = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_UDP)
raw.settimeout(1)

# A short echo, and one whose T-PDU (1229 octets, odd) the XDP program
# sums in two 512-octet chunks, whole words and a last octet.
for size in (5, 1201):
    icmp = struct.pack("!BBHHH", 8, 0, 0, 0x4321, size) + b"x" * size
    icmp = icmp[:2] + struct.pack("!H", csum(icmp)) + icmp[4:]
    inner = ipv4("10.45.0.3", "10.201.0.2", 1, icmp)
    gtp = struct.pack("!BBHIHBB", 0x34, 0xff, 8 + len(inner), ul_teid, 0, 0, 0x85) + bytes([1, 0x10, 1, 0]) + inner
    got = None
    for attempt in range(5):  # the first may go to neighbour discovery
        s.sendto(gtp, (UPF, 2152))
        try:
            while True:
                data, frm = s.recvfrom(4096)
                if data[1] == 0xff:
                    got = data
                    break
        except socket.timeout:
            print(f"no echo reply over IPv6 for attempt {attempt + 1}")
        if got:
            break
    assert got is not None, f"no {size}-octet echo reply came back over IPv6"
    assert frm[0] == UPF, frm
    flags, mtype, length, teid = struct.unpack("!BBHI", got[:8])
    assert teid == gnb_teid, hex(teid)
    assert length == len(got) - 8, f"GTP-U length {length}, {len(got)} octets"
    assert got[11] == 0x85 and got[12] == 2, f"a PDU session container of 2 units: {got[8:20].hex()}"
    assert got[13] == 0 and got[14] == 0x80 | 0x40 | 1, f"DL, PPP, RQI, QFI 1: {got[13:15].hex()}"
    assert got[15] == 5 << 5 and got[19] == 0, f"PPI 5, no further extension: {got[15:20].hex()}"
    reply = got[20:]
    assert len(reply) == 20 + 8 + size and reply[20] == 0, "an ICMP echo reply"
    assert reply[24:28] == struct.pack("!HH", 0x4321, size), "the echo's identifier and sequence"
    udp = None
    while udp is None:
        d, f = raw.recvfrom(4096)
        if f[0] == UPF and d[8:] == got:
            udp = d
    pseudo = socket.inet_pton(socket.AF_INET6, UPF) + socket.inet_pton(socket.AF_INET6, GNB) + struct.pack("!I3xB", len(udp), 17)
    assert udp[6:8] != b"\0\0" and csum(pseudo + udp) == 0, f"UDP checksum {udp[6:8].hex()}"
    print(f"PASS: a {len(reply)}-octet echo reply over an IPv6 N3, GTP-U TEID {teid:#x}, RQI and PPI 5, UDP checksum {udp[6:8].hex()}")
PY

# Small data rate control: a session from Node ID 127.0.0.4 whose uplink
# is limited to 3 packets a minute; the XDP program drops the rest.
PFCP_SESSION_BIND=127.0.0.4:0 PFCP_SESSION_UPLINK_RATE=3 PFCP_SESSION_MONITOR_PERIOD=1 PFCP_SESSION_MONITOR_DELAY=1 \
  PFCP_SESSION_PATH_QOS_PERIOD=1 \
  "$B/pfcp-session" 127.0.0.2:8805 10.45.0.4 10.200.0.2 $RATED_TEID \
  > "$RUN/pfcp-session-rated.out" 2>&1 &
for _ in $(seq 150); do [ -s "$RUN/pfcp-session-rated.out" ] && break; sleep 0.1; done
RATED_UL_TEID=$(sed -n 1p "$RUN/pfcp-session-rated.out")
echo "uplink TEID with a packet rate $RATED_UL_TEID"
ip netns exec ran python3 - "$RATED_UL_TEID" "$RATED_TEID" > >(tee -a "$RUN/test.out") 2>&1 <<'PY'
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

s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("10.200.0.2", 2152))
for seq in range(1, 6):
    icmp = struct.pack("!BBHHH", 8, 0, 0, 0x5150, seq) + b"rate"
    icmp = icmp[:2] + struct.pack("!H", csum(icmp)) + icmp[4:]
    inner = ipv4("10.45.0.4", "10.201.0.2", 1, icmp)
    gtp = struct.pack("!BBHIHBB", 0x34, 0xff, 8 + len(inner), ul_teid, 0, 0, 0x85) + bytes([1, 0x10, 1, 0]) + inner
    s.sendto(gtp, ("10.200.0.1", 2152))
replies = set()
# Two seconds, however many packets come: the UPF's Echo Requests (path
# monitoring, below) arrive here every second too.
import time
end = time.time() + 2
while time.time() < end:
    s.settimeout(max(end - time.time(), 0.01))
    try:
        data, frm = s.recvfrom(4096)
    except socket.timeout:
        break
    flags, mtype, length, teid = struct.unpack("!BBHI", data[:8])
    # Echo replies, not the UPF's QoS monitoring packets (no T-PDU).
    if mtype == 0xff and teid == gnb_teid and len(data) >= 16 + 28:
        replies.add(struct.unpack("!H", data[16 + 26:16 + 28])[0])
assert replies == {1, 2, 3}, f"echo replies {sorted(replies)}: 3 packets a minute"
print("PASS: 3 of 5 echoes within an uplink packet rate of 3 a minute")
PY

# The echoes' traffic in the QoS monitoring reports: some window with a
# rate both ways (3 echoes and their replies, rounded up to 1 kbit/s).
for _ in $(seq 50); do
  awk '$1 == "qos" && $4 > 0 && $6 > 0 { found = 1 } END { exit !found }' "$RUN/pfcp-session-rated.out" && break
  sleep 0.1
done
grep '^qos' "$RUN/pfcp-session-rated.out" | tail -5 | tee -a "$RUN/test.out"
awk '$1 == "qos" && $4 > 0 && $6 > 0 { found = 1 } END { exit !found }' "$RUN/pfcp-session-rated.out" \
  || { echo "FAIL: no QoS monitoring report with the echoes' data rate"; exit 1; }
echo "PASS: QoS monitoring reports the default flow's data rate" | tee -a "$RUN/test.out"

# GTP-U path QoS monitoring: the gNB answers the UPF's Echo Requests (to
# their own port) for 4 seconds; the SMF gets an immediate report (QoS
# Report Trigger 4) and periodic ones (1) with the path's delay. And
# packet delay: it answers each QoS monitoring packet (DL PDU session
# information with QMP) with UL PDU session information carrying the DL
# Sending Time Stamp, its own time stamps, and 3 ms DL and 5 ms UL in the
# RAN, on the session's uplink tunnel.
ip netns exec ran python3 - "$RATED_UL_TEID" > >(tee -a "$RUN/test.out") 2>&1 <<'PY'
import socket, struct, sys, time
ul_teid = int(sys.argv[1], 16)
def ntp():
    t = time.time() + 2208988800
    return (int(t) << 32) | int((t % 1) * (1 << 32))
qmp = 0
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("10.200.0.2", 2152))
s.settimeout(0.2)
answered, end = 0, time.time() + 4
while time.time() < end:
    try:
        data, frm = s.recvfrom(4096)
    except socket.timeout:
        continue
    if len(data) >= 12 and data[1] == 1:
        seq = struct.unpack("!H", data[8:10])[0]
        s.sendto(struct.pack("!BBHIHBB", 0x32, 2, 6, 0, seq, 0, 0) + bytes([14, 0]), frm)
        answered += 1
    elif len(data) == 24 and data[1] == 0xff and data[11] == 0x85 and data[13] == 0x08:
        t2 = ntp()
        qfi, t1 = data[14], data[15:23]
        container = bytes([9, 0x10 | 0x08 | 0x04 | 0x02, qfi]) + t1 + struct.pack("!QQII", t2, ntp(), 3, 5) + b"\0"
        gtp = struct.pack("!BBHIHBB", 0x34, 0xff, 4 + len(container), ul_teid, 0, 0, 0x85) + container
        s.sendto(gtp, ("10.200.0.1", 2152))
        qmp += 1
assert answered > 0, "no Echo Request from the UPF"
assert qmp > 0, "no QoS monitoring packet from the UPF"
print(f"answered {answered} Echo Requests and {qmp} QoS monitoring packets from the UPF")
PY
for _ in $(seq 20); do
  grep -q '^path 10.200.0.2 trigger 1 ' "$RUN/pfcp-session-rated.out" && break
  sleep 0.1
done
grep '^path' "$RUN/pfcp-session-rated.out" | tail -5 | tee -a "$RUN/test.out"
grep -q '^path 10.200.0.2 trigger 4 avg [1-9]' "$RUN/pfcp-session-rated.out" \
  && grep -q '^path 10.200.0.2 trigger 1 avg [1-9]' "$RUN/pfcp-session-rated.out" \
  || { echo "FAIL: no immediate and periodic GTP-U path QoS reports"; exit 1; }
echo "PASS: GTP-U path QoS monitoring reports the gNB path's delay" | tee -a "$RUN/test.out"
# Packet delay: the RAN's 3 ms DL and 5 ms UL, plus half the N3 round trip.
grep '^qos' "$RUN/pfcp-session-rated.out" | tail -3 | tee -a "$RUN/test.out"
awk '$1 == "qos" && $12 == 0 && $8 >= 3 && $9 >= 5 && $10 >= 8 { found = 1 } END { exit !found }' "$RUN/pfcp-session-rated.out" \
  || { echo "FAIL: no QoS monitoring report with the flow's packet delay"; exit 1; }
echo "PASS: QoS monitoring reports the default flow's packet delay" | tee -a "$RUN/test.out"

# Traffic steering (ADR 0009 step 1): UDP from the UE to 10.201.0.2 port
# 6000 matches a PCC rule whose traffic control data names Forwarding
# Policy "sfc"; the XDP program sends it to the N6-LAN's next hop, the
# service function in sf, which never routes it on to dn. The function
# answers the UE as the DN host would; that comes back on the N6-LAN and
# down the session's tunnel to the gNB.
PFCP_SESSION_BIND=127.0.0.5:0 PFCP_SESSION_STEER=sfc \
  "$B/pfcp-session" 127.0.0.2:8805 10.45.0.5 10.200.0.2 $STEERED_TEID \
  > "$RUN/pfcp-session-steered.out" 2>&1 &
for _ in $(seq 150); do [ -s "$RUN/pfcp-session-steered.out" ] && break; sleep 0.1; done
STEERED_UL_TEID=$(sed -n 1p "$RUN/pfcp-session-steered.out")
echo "uplink TEID with traffic steering $STEERED_UL_TEID"
ip netns exec sf python3 - > "$RUN/sf.out" 2>&1 <<'PY' &
import socket, struct, time
# The function: what comes on sf0 for 10.201.0.2:6000 from the UE, seen
# below IP (it is not this host's address), answered from that address.
rx = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(0x0800))
rx.bind(("sf0", 0))
rx.settimeout(0.5)
tx = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
def csum(b):
    if len(b) % 2: b += b"\0"
    s = sum(struct.unpack(f"!{len(b)//2}H", b))
    s = (s & 0xffff) + (s >> 16); s = (s & 0xffff) + (s >> 16)
    return ~s & 0xffff
seen, end = 0, time.time() + 10
while time.time() < end:
    try:
        ip = rx.recv(4096)
    except socket.timeout:
        continue
    if ip[9] != 17 or ip[12:16] != socket.inet_aton("10.45.0.5") or ip[16:20] != socket.inet_aton("10.201.0.2"):
        continue
    hl = (ip[0] & 0x0f) * 4
    sport, dport = struct.unpack("!HH", ip[hl:hl + 4])
    if dport != 6000:
        continue
    seen += 1
    payload = b"steered " + ip[hl + 8:]
    udp = struct.pack("!HHHH", 6000, sport, 8 + len(payload), 0) + payload
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0,
                      socket.inet_aton("10.201.0.2"), socket.inet_aton("10.45.0.5"))
    hdr = hdr[:10] + struct.pack("!H", csum(hdr)) + hdr[12:]
    tx.sendto(hdr + udp, ("10.45.0.5", 0))
print(f"service function saw {seen} steered datagrams")
PY
SF_PID=$!
ip netns exec ran python3 - "$STEERED_UL_TEID" "$STEERED_TEID" > >(tee -a "$RUN/test.out") 2>&1 <<'PY'
import socket, struct, sys, time
ul_teid, gnb_teid = int(sys.argv[1], 16), int(sys.argv[2], 16)
def csum(b):
    if len(b) % 2: b += b"\0"
    s = sum(struct.unpack(f"!{len(b)//2}H", b))
    s = (s & 0xffff) + (s >> 16); s = (s & 0xffff) + (s >> 16)
    return ~s & 0xffff
def udp4(src, dst, sport, dport, payload):
    udp = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0,
                      socket.inet_aton(src), socket.inet_aton(dst))
    return hdr[:10] + struct.pack("!H", csum(hdr)) + hdr[12:] + udp
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("10.200.0.2", 2152))
s.settimeout(1)
time.sleep(0.5)
got = None
for attempt in range(5):
    inner = udp4("10.45.0.5", "10.201.0.2", 7000, 6000, b"corus")
    # A G-PDU with a PDU session container (UL, QFI 2).
    s.sendto(struct.pack("!BBHIHBB", 0x34, 0xff, 8 + len(inner), ul_teid, 0, 0, 0x85)
             + bytes([1, 0x10, 2, 0]) + inner, ("10.200.0.1", 2152))
    end = time.time() + 1
    while got is None and time.time() < end:
        try:
            data, frm = s.recvfrom(4096)
        except socket.timeout:
            break
        flags, mtype, length, teid = struct.unpack("!BBHI", data[:8])
        if mtype != 0xff or teid != gnb_teid:
            continue
        off = 12 if flags & 0x07 else 8
        while flags & 0x04 and data[off - 1]:
            off += data[off] * 4
        ip = data[off:]
        if len(ip) > 28 and ip[9] == 17 and ip[28:].startswith(b"steered corus"):
            got = ip
    if got:
        break
    print(f"no answer from the service function for attempt {attempt + 1}")
assert got is not None, "the steered datagram's answer did not reach the gNB"
assert struct.unpack("!HH", got[20:24]) == (6000, 7000), "the answer's ports"
print("PASS: UDP to port 6000 steered to the service function, and its answer reached the gNB")
PY
wait $SF_PID || true
cat "$RUN/sf.out" | tee -a "$RUN/test.out"
grep -q "saw [1-9]" "$RUN/sf.out" || { echo "FAIL: the service function saw nothing"; exit 1; }
echo "PASS: traffic steering to an N6-LAN" | tee -a "$RUN/test.out"

# N6 tunnelling (ADR 0009 step 2): sessions whose uplink FAR has an
# Outer Header Creation IPv4 (IP-in-IP) or UDP/IPv4 (port 7777) to the DN
# host, and whose downlink PDR removes it. The XDP program adds the outer
# header and sends the packet to the DN host, which answers the inner
# packet through the same tunnel; the N6 program removes the outer header
# and the answer goes down to the gNB.
PFCP_SESSION_BIND=127.0.0.6:0 PFCP_SESSION_N6_TUNNEL=10.201.0.2 \
  "$B/pfcp-session" 127.0.0.2:8805 10.45.0.6 10.200.0.2 $IPIP_TEID \
  > "$RUN/pfcp-session-ipip.out" 2>&1 &
PFCP_SESSION_BIND=127.0.0.7:0 PFCP_SESSION_N6_TUNNEL=10.201.0.2:7777 \
  "$B/pfcp-session" 127.0.0.2:8805 10.45.0.7 10.200.0.2 $UDP_TUNNEL_TEID \
  > "$RUN/pfcp-session-udp.out" 2>&1 &
for _ in $(seq 150); do
  [ -s "$RUN/pfcp-session-ipip.out" ] && [ -s "$RUN/pfcp-session-udp.out" ] && break
  sleep 0.1
done
IPIP_UL_TEID=$(sed -n 1p "$RUN/pfcp-session-ipip.out")
UDP_UL_TEID=$(sed -n 1p "$RUN/pfcp-session-udp.out")
echo "uplink TEIDs with N6 tunnels: IP-in-IP $IPIP_UL_TEID, UDP $UDP_UL_TEID"
ip netns exec dn python3 - > "$RUN/n6-tunnels.out" 2>&1 <<'PY' &
import select, socket, struct, time
# The tunnels' far end: IP-in-IP (protocol 4) and UDP port 7777. Each
# inner UDP datagram is answered, ports swapped, through its tunnel.
ipip = socket.socket(socket.AF_INET, socket.SOCK_RAW, 4)
udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.bind(("10.201.0.2", 7777))
def csum(b):
    if len(b) % 2: b += b"\0"
    s = sum(struct.unpack(f"!{len(b)//2}H", b))
    s = (s & 0xffff) + (s >> 16); s = (s & 0xffff) + (s >> 16)
    return ~s & 0xffff
def answer(inner, how):
    if len(inner) < 28 or inner[0] != 0x45 or inner[9] != 17:
        return None
    src, dst = inner[12:16], inner[16:20]
    sport, dport = struct.unpack("!HH", inner[20:24])
    payload = f"{how} ".encode() + inner[28:]
    u = struct.pack("!HHHH", dport, sport, 8 + len(payload), 0) + payload
    h = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(u), 0, 0, 64, 17, 0, dst, src)
    return h[:10] + struct.pack("!H", csum(h)) + h[12:] + u
seen = {"ipip": 0, "udp": 0}
end = time.time() + 10
while time.time() < end:
    ready, _, _ = select.select([ipip, udp], [], [], 0.5)
    for sock in ready:
        data, frm = sock.recvfrom(4096)
        if sock is ipip:
            outer = (data[0] & 0x0f) * 4
            reply = answer(data[outer:], "ipip")
            if reply:
                seen["ipip"] += 1
                ipip.sendto(reply, (frm[0], 0))
        else:
            reply = answer(data, "udp")
            if reply:
                seen["udp"] += 1
                udp.sendto(reply, frm)
print(f"DN host answered {seen['ipip']} IP-in-IP and {seen['udp']} UDP tunnelled datagrams")
PY
DN_PID=$!
ip netns exec ran python3 - "$IPIP_UL_TEID" "$IPIP_TEID" "$UDP_UL_TEID" "$UDP_TUNNEL_TEID" > >(tee -a "$RUN/test.out") 2>&1 <<'PY'
import socket, struct, sys, time
def csum(b):
    if len(b) % 2: b += b"\0"
    s = sum(struct.unpack(f"!{len(b)//2}H", b))
    s = (s & 0xffff) + (s >> 16); s = (s & 0xffff) + (s >> 16)
    return ~s & 0xffff
def udp4(src, dst, sport, dport, payload):
    u = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    h = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(u), 0, 0, 64, 17, 0,
                    socket.inet_aton(src), socket.inet_aton(dst))
    return h[:10] + struct.pack("!H", csum(h)) + h[12:] + u
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("10.200.0.2", 2152))
s.settimeout(1)
time.sleep(0.5)
for how, ue, ul_teid, gnb_teid in (("ipip", "10.45.0.6", sys.argv[1], sys.argv[2]),
                                   ("udp", "10.45.0.7", sys.argv[3], sys.argv[4])):
    ul_teid, gnb_teid = int(ul_teid, 16), int(gnb_teid, 16)
    got = None
    for attempt in range(5):
        inner = udp4(ue, "10.204.0.1", 7000, 9000, b"corus")
        s.sendto(struct.pack("!BBHIHBB", 0x34, 0xff, 8 + len(inner), ul_teid, 0, 0, 0x85)
                 + bytes([1, 0x10, 1, 0]) + inner, ("10.200.0.1", 2152))
        end = time.time() + 1
        while got is None and time.time() < end:
            try:
                data, frm = s.recvfrom(4096)
            except socket.timeout:
                break
            flags, mtype, length, teid = struct.unpack("!BBHI", data[:8])
            if mtype != 0xff or teid != gnb_teid:
                continue
            off = 12 if flags & 0x07 else 8
            while flags & 0x04 and data[off - 1]:
                off += data[off] * 4
            ip = data[off:]
            if len(ip) > 28 and ip[9] == 17 and ip[28:].startswith(f"{how} corus".encode()):
                got = ip
        if got:
            break
        print(f"no {how} tunnel answer for attempt {attempt + 1}")
    assert got is not None, f"the DN host's answer through the {how} tunnel did not reach the gNB"
    assert got[12:16] == socket.inet_aton("10.204.0.1") and struct.unpack("!HH", got[20:24]) == (9000, 7000)
    print(f"PASS: through an N6 {how} tunnel to the DN host and back to the gNB")
PY
wait $DN_PID || true
tee -a "$RUN/test.out" < "$RUN/n6-tunnels.out"
grep -q "answered [1-9][0-9]* IP-in-IP and [1-9]" "$RUN/n6-tunnels.out" \
  || { echo "FAIL: the DN host did not get both tunnels' datagrams"; exit 1; }
echo "PASS: N6 tunnelling, IP-in-IP and UDP" | tee -a "$RUN/test.out"

# Traffic redirection (ADR 0009 step 3): UDP from the UE to 10.201.0.99
# port 8000 matches a PCC rule whose traffic control data redirects it to
# 10.201.0.2. The XDP program rewrites the destination (checksums too: the
# DN host's kernel checks the UDP one), the DN host answers, and the N6
# program puts 10.201.0.99 back as the answer's source, checksums
# updated, on its way to the gNB.
PFCP_SESSION_BIND=127.0.0.8:0 PFCP_SESSION_REDIRECT=10.201.0.2 \
  "$B/pfcp-session" 127.0.0.2:8805 10.45.0.8 10.200.0.2 $REDIRECTED_TEID \
  > "$RUN/pfcp-session-redirected.out" 2>&1 &
for _ in $(seq 150); do [ -s "$RUN/pfcp-session-redirected.out" ] && break; sleep 0.1; done
REDIRECTED_UL_TEID=$(sed -n 1p "$RUN/pfcp-session-redirected.out")
echo "uplink TEID with traffic redirection $REDIRECTED_UL_TEID"
ip netns exec dn python3 - > "$RUN/redirect-server.out" 2>&1 <<'PY' &
import socket, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("10.201.0.2", 8000))
s.settimeout(0.5)
seen, end = 0, time.time() + 10
while time.time() < end:
    try:
        data, frm = s.recvfrom(4096)
    except socket.timeout:
        continue
    seen += 1
    s.sendto(b"redirected " + data, frm)
print(f"redirect server answered {seen} datagrams")
PY
SERVER_PID=$!
ip netns exec ran python3 - "$REDIRECTED_UL_TEID" "$REDIRECTED_TEID" > >(tee -a "$RUN/test.out") 2>&1 <<'PY'
import socket, struct, sys, time
ul_teid, gnb_teid = int(sys.argv[1], 16), int(sys.argv[2], 16)
def csum(b):
    if len(b) % 2: b += b"\0"
    s = sum(struct.unpack(f"!{len(b)//2}H", b))
    s = (s & 0xffff) + (s >> 16); s = (s & 0xffff) + (s >> 16)
    return ~s & 0xffff
UE, PORTAL = "10.45.0.8", "10.201.0.99"
def udp4(src, dst, sport, dport, payload):
    u = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    pseudo = socket.inet_aton(src) + socket.inet_aton(dst) + struct.pack("!BBH", 0, 17, len(u))
    u = u[:6] + struct.pack("!H", csum(pseudo + u) or 0xffff) + u[8:]
    h = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(u), 0, 0, 64, 17, 0,
                    socket.inet_aton(src), socket.inet_aton(dst))
    return h[:10] + struct.pack("!H", csum(h)) + h[12:] + u
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("10.200.0.2", 2152))
s.settimeout(1)
time.sleep(0.5)
got = None
for attempt in range(5):
    inner = udp4(UE, PORTAL, 7000, 8000, b"corus")
    s.sendto(struct.pack("!BBHIHBB", 0x34, 0xff, 8 + len(inner), ul_teid, 0, 0, 0x85)
             + bytes([1, 0x10, 2, 0]) + inner, ("10.200.0.1", 2152))
    end = time.time() + 1
    while got is None and time.time() < end:
        try:
            data, frm = s.recvfrom(4096)
        except socket.timeout:
            break
        flags, mtype, length, teid = struct.unpack("!BBHI", data[:8])
        if mtype != 0xff or teid != gnb_teid:
            continue
        off = 12 if flags & 0x07 else 8
        while flags & 0x04 and data[off - 1]:
            off += data[off] * 4
        ip = data[off:]
        if len(ip) > 28 and ip[9] == 17 and ip[28:].startswith(b"redirected corus"):
            got = ip
    if got:
        break
    print(f"no answer from the redirect server for attempt {attempt + 1}")
assert got is not None, "the redirected datagram's answer did not reach the gNB"
assert got[12:16] == socket.inet_aton(PORTAL), f"the answer is from {socket.inet_ntoa(got[12:16])}, not {PORTAL}"
assert csum(got[:20]) == 0, "the answer's IPv4 header checksum"
udp = got[20:struct.unpack("!H", got[2:4])[0]]
pseudo = got[12:20] + struct.pack("!BBH", 0, 17, len(udp))
assert udp[6:8] == b"\0\0" or csum(pseudo + udp) == 0, f"the answer's UDP checksum {udp[6:8].hex()}"
print(f"PASS: UDP to {PORTAL} redirected to the DN host, its answer from {PORTAL} with good checksums")
PY
wait $SERVER_PID || true
tee -a "$RUN/test.out" < "$RUN/redirect-server.out"
grep -q "answered [1-9]" "$RUN/redirect-server.out" || { echo "FAIL: the redirect server got nothing"; exit 1; }
echo "PASS: traffic redirection" | tee -a "$RUN/test.out"

# An Ethernet PDU session (ADR 0010) on "lan": frames go out of veth-lan as
# they are, and frames to the UE's MAC address (learned from its uplink)
# come back whole. The UE's ARP request is broadcast on lan, and the host's
# reply comes back; the host's broadcasts are flooded to the session; and
# once the UE's ARP and Neighbour Advertisement have shown its addresses,
# the UPF answers the host's ARP requests and Neighbour Solicitations for
# them itself (proxying), so the host's pings reach the UE.
PFCP_SESSION_BIND=127.0.0.9:0 PFCP_SESSION_ETHERNET=lan \
  "$B/pfcp-session" 127.0.0.2:8805 - 10.200.0.2 $ETHERNET_TEID \
  > "$RUN/pfcp-session-ethernet.out" 2>&1 &
for _ in $(seq 150); do [ -s "$RUN/pfcp-session-ethernet.out" ] && break; sleep 0.1; done
ETHERNET_UL_TEID=$(sed -n 1p "$RUN/pfcp-session-ethernet.out")
echo "uplink TEID of the Ethernet session $ETHERNET_UL_TEID"
ip netns exec ran python3 - "$ETHERNET_UL_TEID" "$ETHERNET_TEID" > >(tee -a "$RUN/test.out") 2>&1 <<'PY'
import socket, struct, subprocess, sys, time
ul_teid, gnb_teid = int(sys.argv[1], 16), int(sys.argv[2], 16)
def csum(b):
    if len(b) % 2: b += b"\0"
    s = sum(struct.unpack(f"!{len(b)//2}H", b))
    s = (s & 0xffff) + (s >> 16); s = (s & 0xffff) + (s >> 16)
    return ~s & 0xffff
UE_MAC, HOST_MAC = bytes.fromhex("020000000510"), bytes.fromhex("020000000502")
UE, HOST = "10.205.0.10", "10.205.0.2"
UE6 = socket.inet_pton(socket.AF_INET6, "fd00:205::10")
def eth(dst, ty, payload):
    return dst + UE_MAC + struct.pack("!H", ty) + payload
def arp_request():
    return eth(b"\xff" * 6, 0x0806, struct.pack("!HHBBH6s4s6s4s", 1, 0x0800, 6, 4, 1, UE_MAC,
               socket.inet_aton(UE), b"\0" * 6, socket.inet_aton(HOST)))
def echo(seq):
    icmp = struct.pack("!BBHHH", 8, 0, 0, 0x5e5e, seq) + b"corus ethernet"
    icmp = icmp[:2] + struct.pack("!H", csum(icmp)) + icmp[4:]
    h = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(icmp), 0, 0, 64, 1, 0,
                    socket.inet_aton(UE), socket.inet_aton(HOST))
    return eth(HOST_MAC, 0x0800, h[:10] + struct.pack("!H", csum(h)) + h[12:] + icmp)
def advertisement():
    # Unsolicited, to all nodes: flags O, the target UE6, its MAC.
    all_nodes = socket.inet_pton(socket.AF_INET6, "ff02::1")
    icmp = struct.pack("!BBHI16sBB6s", 136, 0, 0, 0x20000000, UE6, 2, 1, UE_MAC)
    pseudo = UE6 + all_nodes + struct.pack("!IxxxB", len(icmp), 58)
    icmp = icmp[:2] + struct.pack("!H", csum(pseudo + icmp)) + icmp[4:]
    ip6 = struct.pack("!IHBB16s16s", 0x60000000, len(icmp), 58, 255, UE6, all_nodes)
    return eth(bytes.fromhex("333300000001"), 0x86dd, ip6 + icmp)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("10.200.0.2", 2152))
s.settimeout(0.2)
def send(frame):
    s.sendto(struct.pack("!BBHIHBB", 0x34, 0xff, 8 + len(frame), ul_teid, 0, 0, 0x85)
             + bytes([1, 0x10, 1, 0]) + frame, ("10.200.0.1", 2152))
def frames(seconds):
    end = time.time() + seconds
    while time.time() < end:
        try:
            data, frm = s.recvfrom(4096)
        except socket.timeout:
            continue
        flags, mtype, length, teid = struct.unpack("!BBHI", data[:8])
        if mtype != 0xff or teid != gnb_teid:
            continue
        off = 12 if flags & 0x07 else 8
        while flags & 0x04 and data[off - 1]:
            off += data[off] * 4
        yield data[off:]
def until(what, frame, check, attempts=5):
    for attempt in range(attempts):
        if frame is not None:
            send(frame)
        for f in frames(1):
            if check(f):
                return f
        print(f"no {what} for attempt {attempt + 1}")
    raise AssertionError(f"no {what} reached the gNB")
time.sleep(0.5)
# Broadcast up, the host's ARP reply down to the UE's MAC address.
until("ARP reply", arp_request(),
      lambda f: f[:6] == UE_MAC and f[12:14] == b"\x08\x06" and f[20:22] == b"\x00\x02"
      and f[28:32] == socket.inet_aton(HOST))
print("PASS: the UE's ARP request out to the data network, the host's reply back")
until("echo reply", echo(1),
      lambda f: f[:6] == UE_MAC and f[12:14] == b"\x08\x00" and f[23] == 1 and f[34] == 0
      and f[42:].startswith(b"corus ethernet"))
print("PASS: an Ethernet PDU session's echo request out, the host's reply frame back to the gNB")
# Its IPv6 address, from an unsolicited advertisement; then the host,
# with its neighbours forgotten, pings the UE over IPv4 and IPv6: the UPF
# answers its ARP request and Neighbour Solicitation.
for _ in range(3):
    send(advertisement())
time.sleep(0.5)
subprocess.run(["ip", "-n", "lan", "neigh", "flush", "dev", "lan0"], check=True)
pings = [subprocess.Popen(["ip", "netns", "exec", "lan", "ping", "-c", "4", "-i", "0.5", "-W", "1", ip],
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
         for ip in (UE, "fd00:205::10")]
seen = set()
for f in frames(4):
    if f[:6] != UE_MAC or f[6:12] != HOST_MAC:
        continue
    if f[12:14] == b"\x08\x00" and f[23] == 1 and f[34] == 8:
        seen.add(4)
    if f[12:14] == b"\x86\xdd" and f[20] == 58 and f[54] == 128:
        seen.add(6)
for p in pings:
    p.wait()
neigh = subprocess.run(["ip", "-n", "lan", "neigh", "show", "dev", "lan0"], capture_output=True, text=True).stdout
print(neigh.strip())
assert 4 in seen, "the host's IPv4 echo request did not reach the gNB: its ARP request was not answered"
assert 6 in seen, "the host's IPv6 echo request did not reach the gNB: its Neighbour Solicitation was not answered"
print("PASS: the UPF answered the host's ARP request and Neighbour Solicitation for the UE")
# A broadcast from the host (a local experimental Ethertype): flooded.
flood = subprocess.Popen(["ip", "netns", "exec", "lan", "python3", "-c",
    "import socket, time\n"
    "s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)\n"
    "s.bind(('lan0', 0))\n"
    "for _ in range(5):\n"
    "    s.send(b'\\xff' * 6 + bytes.fromhex('020000000502') + b'\\x88\\xb5' + b'corus flood')\n"
    "    time.sleep(0.3)\n"])
until("flooded broadcast", None, lambda f: f[:6] == b"\xff" * 6 and f[12:14] == b"\x88\xb5"
      and f[14:].startswith(b"corus flood"), attempts=3)
flood.wait()
print("PASS: a broadcast on the data network flooded to the session")
PY
echo "PASS: Ethernet PDU sessions" | tee -a "$RUN/test.out"

# N6 tunnels over IPv6 (ADR 0009 step 4, ADR 0010 step 6): an IP session
# whose uplink FAR has Outer Header Creation UDP/IPv6 to the DN host's
# port 7778, and an Unstructured session, whose payloads go in UDP/IPv6
# from its N6 address to port 7779. The DN host answers each through its
# tunnel; the N6 program removes the outer headers, and the answers reach
# the gNB.
PFCP_SESSION_BIND=127.0.0.10:0 PFCP_SESSION_N6_TUNNEL='[fd00:201::2]:7778' \
  "$B/pfcp-session" 127.0.0.2:8805 10.45.0.10 10.200.0.2 $UDP6_TUNNEL_TEID \
  > "$RUN/pfcp-session-udp6.out" 2>&1 &
PFCP_SESSION_BIND=127.0.0.11:0 PFCP_SESSION_NON_IP=1 PFCP_SESSION_UE_IPV6=fd00:45:0:9::1 \
  PFCP_SESSION_N6_TUNNEL='[fd00:201::2]:7779' \
  "$B/pfcp-session" 127.0.0.2:8805 - 10.200.0.2 $NON_IP_TEID \
  > "$RUN/pfcp-session-non-ip.out" 2>&1 &
for _ in $(seq 150); do
  [ -s "$RUN/pfcp-session-udp6.out" ] && [ -s "$RUN/pfcp-session-non-ip.out" ] && break
  sleep 0.1
done
UDP6_UL_TEID=$(sed -n 1p "$RUN/pfcp-session-udp6.out")
NON_IP_UL_TEID=$(sed -n 1p "$RUN/pfcp-session-non-ip.out")
echo "uplink TEIDs: UDP/IPv6 tunnel $UDP6_UL_TEID, Unstructured $NON_IP_UL_TEID"
ip netns exec dn python3 - > "$RUN/n6-tunnels6.out" 2>&1 <<'PY' &
import select, socket, struct, time
# Port 7778: an IP session's inner IPv4 UDP datagrams, answered (ports
# swapped) through the tunnel. Port 7779: an Unstructured session's
# payloads, answered with "unstructured " and the payload.
def csum(b):
    if len(b) % 2: b += b"\0"
    s = sum(struct.unpack(f"!{len(b)//2}H", b))
    s = (s & 0xffff) + (s >> 16); s = (s & 0xffff) + (s >> 16)
    return ~s & 0xffff
def answer(inner):
    if len(inner) < 28 or inner[0] != 0x45 or inner[9] != 17:
        return None
    src, dst = inner[12:16], inner[16:20]
    sport, dport = struct.unpack("!HH", inner[20:24])
    payload = b"udp6 " + inner[28:]
    u = struct.pack("!HHHH", dport, sport, 8 + len(payload), 0) + payload
    h = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(u), 0, 0, 64, 17, 0, dst, src)
    return h[:10] + struct.pack("!H", csum(h)) + h[12:] + u
tunnel = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
tunnel.bind(("fd00:201::2", 7778))
unstructured = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
unstructured.bind(("fd00:201::2", 7779))
# Every UDP/IPv6 frame on dn0 to or from port 7779, both ways, with its
# checksum checked: where an Unstructured payload stops, if it does.
sniff = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x86dd))
sniff.bind(("dn0", 0))
def frame(f, pkttype):
    ip = f[14:]
    if len(ip) < 48 or ip[6] != 17:
        return
    sport, dport, length = struct.unpack("!HHH", ip[40:46])
    if 7779 not in (sport, dport):
        return
    udp = ip[40:40 + length]
    pseudo = ip[8:40] + struct.pack("!IxxxB", length, 17)
    good = csum(pseudo + udp) == 0
    print(f"dn0 {'out' if pkttype == 4 else 'in'}: {socket.inet_ntop(socket.AF_INET6, ip[8:24])} port {sport}"
          f" to {socket.inet_ntop(socket.AF_INET6, ip[24:40])} port {dport}, {length - 8} octets,"
          f" checksum {'good' if good else 'bad'}, payload {udp[8:24]!r}")
seen = {"udp6": 0, "unstructured": 0}
end = time.time() + 10
while time.time() < end:
    ready, _, _ = select.select([tunnel, unstructured, sniff], [], [], 0.5)
    for sock in ready:
        data, frm = sock.recvfrom(4096)
        if sock is sniff:
            frame(data, frm[2])
        elif sock is tunnel:
            reply = answer(data)
            if reply:
                seen["udp6"] += 1
                tunnel.sendto(reply, frm)
        else:
            print(f"unstructured payload from {frm[0]} port {frm[1]}")
            seen["unstructured"] += 1
            unstructured.sendto(b"unstructured " + data, frm)
print(f"DN host answered {seen['udp6']} UDP/IPv6 tunnelled datagrams and {seen['unstructured']} Unstructured payloads")
PY
DN_PID=$!
if ip netns exec ran python3 - "$UDP6_UL_TEID" "$UDP6_TUNNEL_TEID" "$NON_IP_UL_TEID" "$NON_IP_TEID" > >(tee -a "$RUN/test.out") 2>&1 <<'PY'
import socket, struct, sys, time
def csum(b):
    if len(b) % 2: b += b"\0"
    s = sum(struct.unpack(f"!{len(b)//2}H", b))
    s = (s & 0xffff) + (s >> 16); s = (s & 0xffff) + (s >> 16)
    return ~s & 0xffff
def udp4(src, dst, sport, dport, payload):
    u = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    h = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(u), 0, 0, 64, 17, 0,
                    socket.inet_aton(src), socket.inet_aton(dst))
    return h[:10] + struct.pack("!H", csum(h)) + h[12:] + u
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("10.200.0.2", 2152))
s.settimeout(1)
time.sleep(0.5)
def through(how, ul_teid, gnb_teid, payload, check):
    ul_teid, gnb_teid = int(ul_teid, 16), int(gnb_teid, 16)
    for attempt in range(5):
        s.sendto(struct.pack("!BBHIHBB", 0x34, 0xff, 8 + len(payload), ul_teid, 0, 0, 0x85)
                 + bytes([1, 0x10, 1, 0]) + payload, ("10.200.0.1", 2152))
        end = time.time() + 1
        while time.time() < end:
            try:
                data, frm = s.recvfrom(4096)
            except socket.timeout:
                break
            flags, mtype, length, teid = struct.unpack("!BBHI", data[:8])
            if mtype != 0xff or teid != gnb_teid:
                continue
            off = 12 if flags & 0x07 else 8
            while flags & 0x04 and data[off - 1]:
                off += data[off] * 4
            if check(data[off:]):
                print(f"PASS: through an N6 {how} tunnel to the DN host and back to the gNB")
                return
        print(f"no {how} answer for attempt {attempt + 1}")
    raise AssertionError(f"the DN host's {how} answer did not reach the gNB")
through("UDP/IPv6", sys.argv[1], sys.argv[2], udp4("10.45.0.10", "10.204.0.1", 7000, 9000, b"corus"),
        lambda ip: len(ip) > 28 and ip[9] == 17 and ip[12:16] == socket.inet_aton("10.204.0.1")
        and struct.unpack("!HH", ip[20:24]) == (9000, 7000) and ip[28:] == b"udp6 corus")
# The Unstructured payload is not IP; the answer comes down bare.
through("Unstructured", sys.argv[3], sys.argv[4], b"\x00corus unstructured",
        lambda p: p == b"unstructured \x00corus unstructured")
PY
then RAN_OK=1; else RAN_OK=0; fi
wait $DN_PID || true
tee -a "$RUN/test.out" < "$RUN/n6-tunnels6.out"
[ "$RAN_OK" = 1 ] || { echo "FAIL: an answer through an IPv6 N6 tunnel did not reach the gNB"; exit 1; }
grep -q "unstructured payload from fd00:45:0:9::1 port 7779" "$RUN/n6-tunnels6.out" \
  || { echo "FAIL: the Unstructured payload did not come from the session's N6 address and the server's port"; exit 1; }
grep -q "answered [1-9][0-9]* UDP/IPv6 tunnelled datagrams and [1-9]" "$RUN/n6-tunnels6.out" \
  || { echo "FAIL: the DN host did not get both sessions' datagrams"; exit 1; }
echo "PASS: N6 tunnels over IPv6 and Unstructured PDU sessions" | tee -a "$RUN/test.out"

# Framed routing (TS 23.501 §5.6.14, F9): the session's downlink PDR has
# Framed-Route 10.45.200.0/24 and Framed-IPv6-Route fd00:45:0:f0::/60
# (inside the prefixes the DN host routes through the UPF). Uplink from
# those networks passes the UPF's source check, and downlink to them goes
# to the session by longest prefix.
PFCP_SESSION_BIND=127.0.0.12:0 PFCP_SESSION_UE_IPV6=fd00:45:0:12:: \
  PFCP_SESSION_FRAMED_ROUTES=10.45.200.0/24,fd00:45:0:f0::/60 \
  "$B/pfcp-session" 127.0.0.2:8805 10.45.0.12 10.200.0.2 $FRAMED_TEID \
  > "$RUN/pfcp-session-framed.out" 2>&1 &
for _ in $(seq 150); do [ -s "$RUN/pfcp-session-framed.out" ] && break; sleep 0.1; done
FRAMED_UL_TEID=$(sed -n 1p "$RUN/pfcp-session-framed.out")
echo "uplink TEID of the session with framed routes $FRAMED_UL_TEID"
ip netns exec ran python3 - "$FRAMED_UL_TEID" "$FRAMED_TEID" > >(tee -a "$RUN/test.out") 2>&1 <<'PY'
import socket, struct, sys, time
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
def ipv6(src, dst, nh, payload):
    return struct.pack("!IHBB16s16s", 6 << 28, len(payload), nh, 64,
                       socket.inet_pton(socket.AF_INET6, src), socket.inet_pton(socket.AF_INET6, dst)) + payload
def echo4(src, dst):
    icmp = struct.pack("!BBHHH", 8, 0, 0, 0x4646, 1) + b"framed"
    return ipv4(src, dst, 1, icmp[:2] + struct.pack("!H", csum(icmp)) + icmp[4:])
def echo6(src, dst):
    body = struct.pack("!BBHHH", 128, 0, 0, 0x4646, 1) + b"framed6"
    pseudo = (socket.inet_pton(socket.AF_INET6, src) + socket.inet_pton(socket.AF_INET6, dst)
              + struct.pack("!I3xB", len(body), 58))
    return ipv6(src, dst, 58, body[:2] + struct.pack("!H", csum(pseudo + body)) + body[4:])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("10.200.0.2", 2152))
s.settimeout(1)
time.sleep(0.5)
def reply(inner, check, what):
    gtp = struct.pack("!BBHIHBB", 0x34, 0xff, 8 + len(inner), ul_teid, 0, 0, 0x85) + bytes([1, 0x10, 1, 0]) + inner
    for attempt in range(5):  # the first may go to neighbour discovery
        s.sendto(gtp, ("10.200.0.1", 2152))
        end = time.time() + 1
        while time.time() < end:
            try:
                data, frm = s.recvfrom(4096)
            except socket.timeout:
                break
            flags, mtype, length, teid = struct.unpack("!BBHI", data[:8])
            if mtype != 0xff or teid != gnb_teid:
                continue
            off = 12 if flags & 0x07 else 8
            while flags & 0x04 and data[off - 1]:
                off += data[off] * 4
            if check(data[off:]):
                print(f"PASS: {what}")
                return
        print(f"no reply for attempt {attempt + 1}: {what}")
    raise AssertionError(f"no reply: {what}")
reply(echo4("10.45.200.7", "10.201.0.2"),
      lambda ip: ip[0] >> 4 == 4 and ip[9] == 1 and ip[20] == 0
      and ip[16:20] == socket.inet_aton("10.45.200.7") and ip[24:26] == b"\x46\x46",
      "an echo reply to 10.45.200.7, behind the UE, through its framed route")
reply(echo6("fd00:45:0:f0::7", "fd00:201::2"),
      lambda ip: ip[0] >> 4 == 6 and ip[6] == 58 and ip[40] == 129
      and ip[24:40] == socket.inet_pton(socket.AF_INET6, "fd00:45:0:f0::7"),
      "an ICMPv6 echo reply to fd00:45:0:f0::7, behind the UE, through its framed route")
PY
echo "PASS: framed routing" | tee -a "$RUN/test.out"

# Redundant transmission on N3 (TS 29.244 §5.24.2, ADR 0013): the session
# has a second uplink F-TEID and a second gNB tunnel (10.200.0.3). The
# scripted gNB sends each echo request down both uplink tunnels with the
# same UL QFI Sequence Number: the UPF forwards one, so each is answered
# once. Each reply reaches the gNB on both tunnels, with the same DL QFI
# Sequence Number, the numbers going up.
PFCP_SESSION_BIND=127.0.0.13:0 PFCP_SESSION_REDUNDANT=10.200.0.3:$REDUNDANT2_TEID \
  "$B/pfcp-session" 127.0.0.2:8805 10.45.0.13 10.200.0.2 $REDUNDANT_TEID \
  > "$RUN/pfcp-session-redundant.out" 2>&1 &
for _ in $(seq 150); do grep -q "^redundant" "$RUN/pfcp-session-redundant.out" 2>/dev/null && break; sleep 0.1; done
REDUNDANT_UL_TEID=$(sed -n 1p "$RUN/pfcp-session-redundant.out")
REDUNDANT_UL2_TEID=$(sed -n 's/^redundant //p' "$RUN/pfcp-session-redundant.out")
echo "uplink TEIDs of the redundant session $REDUNDANT_UL_TEID $REDUNDANT_UL2_TEID"
[ -n "$REDUNDANT_UL2_TEID" ] || { echo "FAIL: no second uplink F-TEID"; cat "$RUN/pfcp-session-redundant.out"; exit 1; }
ip netns exec ran python3 - "$REDUNDANT_UL_TEID" "$REDUNDANT_UL2_TEID" "$REDUNDANT_TEID" "$REDUNDANT2_TEID" \
  > >(tee -a "$RUN/test.out") 2>&1 <<'PY'
import socket, struct, sys, time
ul, ul2, dl, dl2 = (int(a, 16) for a in sys.argv[1:5])
def csum(b):
    if len(b) % 2: b += b"\0"
    s = sum(struct.unpack(f"!{len(b)//2}H", b))
    s = (s & 0xffff) + (s >> 16); s = (s & 0xffff) + (s >> 16)
    return ~s & 0xffff
def echo(seq):
    icmp = struct.pack("!BBHHH", 8, 0, 0, 0x5252, seq) + b"redundant"
    icmp = icmp[:2] + struct.pack("!H", csum(icmp)) + icmp[4:]
    h = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(icmp), seq, 0, 64, 1, 0,
                    socket.inet_aton("10.45.0.13"), socket.inet_aton("10.201.0.2"))
    return h[:10] + struct.pack("!H", csum(h)) + h[12:] + icmp
def g_pdu(teid, number, inner):
    # UL PDU session information with SNP and the UL QFI Sequence Number
    # (TS 38.415 §5.5.2.2): two 4-octet units.
    container = bytes([2, 0x11, 1]) + number.to_bytes(3, "big") + bytes([0, 0])
    return struct.pack("!BBHIHBB", 0x34, 0xff, 4 + len(container) + len(inner), teid, 0, 0, 0x85) + container + inner
first = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); first.bind(("10.200.0.2", 2152))
second = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); second.bind(("10.200.0.3", 2152))
def receive(sock, teid, until):
    got = []
    sock.settimeout(0.05)
    while time.time() < until:
        try:
            data, _ = sock.recvfrom(4096)
        except socket.timeout:
            continue
        flags, mtype, length, t = struct.unpack("!BBHI", data[:8])
        if mtype != 0xff or t != teid or not flags & 0x04 or data[11] != 0x85:
            continue
        units, octet1, octet2 = data[12], data[13], data[14]
        number = None
        if octet1 & 0x04:
            at = 16 if octet2 & 0x80 else 15
            number = int.from_bytes(data[at:at + 3], "big")
        inner = data[12 + 4 * units:]
        if len(inner) >= 28 and inner[9] == 1 and inner[20] == 0:
            got.append((struct.unpack("!H", inner[26:28])[0], number))
    return got
time.sleep(0.5)
replies, copies = [], []
for seq in range(1, 6):
    packet = echo(seq)
    first.sendto(g_pdu(ul, 100 + seq, packet), ("10.200.0.1", 2152))
    second.sendto(g_pdu(ul2, 100 + seq, packet), ("10.200.0.1", 2152))
    end = time.time() + 1
    replies += receive(first, dl, end)
    copies += receive(second, dl2, time.time() + 0.2)
print("replies on the first tunnel", replies)
print("copies on the second tunnel", copies)
seqs = [r[0] for r in replies]
assert len(seqs) >= 3, "too few echo replies"
assert len(seqs) == len(set(seqs)), "an echo request went up twice: a duplicate was not eliminated"
assert all(r[1] is not None for r in replies), "a reply without a DL QFI Sequence Number"
assert sorted(replies) == sorted(copies), "the second tunnel's copies differ from the first's"
numbers = [r[1] for r in replies]
assert numbers == sorted(numbers) and len(set(numbers)) == len(numbers), "DL numbers not increasing"
print("PASS: each echo request forwarded once, each reply down both tunnels numbered alike")
PY
echo "PASS: redundant transmission" | tee -a "$RUN/test.out"

# ATSSS (TS 29.244 §5.20, ADR 0014): an MA PDU session, its non-3GPP
# access through an N3IWF (10.200.0.3), Active-Standby with 3GPP access
# active. The scripted UE's PMF echo over 3GPP access is answered there,
# as its pings are; after its ACCESS REPORT (3GPP access gone) over
# non-3GPP access, acknowledged there, the replies come from the N3IWF's
# tunnel.
PFCP_SESSION_BIND=127.0.0.14:0 PFCP_SESSION_MULTI_ACCESS=10.200.0.3:$MA_N3IWF_TEID \
  "$B/pfcp-session" 127.0.0.2:8805 10.45.0.14 10.200.0.2 $MA_TEID \
  > "$RUN/pfcp-session-ma.out" 2>&1 &
for _ in $(seq 150); do grep -q "^pmf" "$RUN/pfcp-session-ma.out" 2>/dev/null && break; sleep 0.1; done
MA_UL_TEID=$(sed -n 1p "$RUN/pfcp-session-ma.out")
MA_UL2_TEID=$(sed -n 's/^non-3gpp //p' "$RUN/pfcp-session-ma.out")
MA_PMF=$(sed -n 's/^pmf //p' "$RUN/pfcp-session-ma.out")
echo "MA PDU session: uplink TEIDs $MA_UL_TEID $MA_UL2_TEID, PMF ports $MA_PMF"
[ -n "$MA_PMF" ] || { echo "FAIL: no MA PDU session"; cat "$RUN/pfcp-session-ma.out"; exit 1; }
cat > "$RUN/atsss.py" <<'PY'
import socket, struct, sys, time
def csum(b):
    if len(b) % 2: b += b"\0"
    s = sum(struct.unpack(f"!{len(b)//2}H", b))
    s = (s & 0xffff) + (s >> 16); s = (s & 0xffff) + (s >> 16)
    return ~s & 0xffff
def ipv4(src, dst, proto, payload):
    h = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 1, 0, 64, proto, 0,
                    socket.inet_aton(src), socket.inet_aton(dst))
    return h[:10] + struct.pack("!H", csum(h)) + h[12:] + payload
def udp(src, dst, sport, dport, payload):
    u = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    pseudo = socket.inet_aton(src) + socket.inet_aton(dst) + struct.pack("!BBH", 0, 17, len(u))
    u = u[:6] + struct.pack("!H", csum(pseudo + u) or 0xffff) + u[8:]
    return ipv4(src, dst, 17, u)
def g_pdu(teid, inner):
    return struct.pack("!BBHIHBB", 0x34, 0xff, 8 + len(inner), teid, 0, 0, 0x85) + bytes([1, 0x10, 1, 0]) + inner
def inner_of(data):
    # A G-PDU's payload, after any extension headers.
    flags, mtype, length, teid = struct.unpack("!BBHI", data[:8])
    if mtype != 0xff:
        return teid, None
    at, nxt = 8, 0
    if flags & 0x07:
        at, nxt = 12, data[11]
    while nxt:
        units = data[at]
        at += 4 * units
        nxt = data[at - 1]
    return teid, data[at:]
def tunnel(address):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((address, 2152))
    s.settimeout(0.05)
    return s
def receive(sock, want, until):
    # The first payload `want` accepts, else None by `until`.
    while time.time() < until:
        try:
            data, _ = sock.recvfrom(4096)
        except socket.timeout:
            continue
        teid, inner = inner_of(data)
        if inner is not None and (got := want(teid, inner)) is not None:
            return got
    return None
PY
ip netns exec ran python3 - "$RUN/atsss.py" $MA_UL_TEID $MA_UL2_TEID $MA_TEID $MA_N3IWF_TEID $MA_PMF \
  > >(tee -a "$RUN/test.out") 2>&1 <<'PY'
import sys
exec(open(sys.argv[1]).read())
ul, ul2, dl, dl2 = (int(a, 16) for a in sys.argv[2:6])
port, port2 = int(sys.argv[6]), int(sys.argv[7])
UE, PMF = "10.45.0.14", "10.46.0.1"
gnb, n3iwf = tunnel("10.200.0.2"), tunnel("10.200.0.3")
def pmf_message(teid, inner, sport, kind):
    # A PMFP message of type `kind` from PMF port `sport` to the UE.
    if len(inner) < 29 or inner[9] != 17 or inner[12:16] != socket.inet_aton(PMF) or inner[16:20] != socket.inet_aton(UE):
        return None
    if struct.unpack("!HH", inner[20:24]) != (sport, 40000) or inner[28] != kind:
        return None
    return teid, inner[28:]
def ping(sock, teid, seq):
    icmp = struct.pack("!BBHHH", 8, 0, 0, 0xa7a5, seq) + b"atsss"
    icmp = icmp[:2] + struct.pack("!H", csum(icmp)) + icmp[4:]
    sock.sendto(g_pdu(teid, ipv4(UE, "10.201.0.2", 1, icmp)), ("10.200.0.1", 2152))
def reply(teid, inner):
    if len(inner) >= 28 and inner[9] == 1 and inner[20] == 0 and inner[24:28] == struct.pack("!HH", 0xa7a5, seq):
        return teid
    return None
time.sleep(0.5)
# The PMF's echo (TS 24.193 §6.2.2.2.1): EPTI 0x0001, RI 7.
gnb.sendto(g_pdu(ul, udp(UE, PMF, 40000, port, bytes([1, 0, 1, 7]))), ("10.200.0.1", 2152))
answer = receive(gnb, lambda t, i: pmf_message(t, i, port, 2), time.time() + 2)
assert answer is not None, "no PMF echo response over 3GPP access"
assert answer[0] == dl and answer[1][:4] == bytes([2, 0, 1, 7]), answer
print(f"PASS: PMF echo response over 3GPP access, TEID {answer[0]:#x}")
seq = 1
for attempt in range(3):
    ping(gnb, ul, seq)
    got = receive(gnb, reply, time.time() + 1)
    if got is not None:
        break
assert got == dl, f"no echo reply over 3GPP access: {got}"
print("PASS: downlink over 3GPP access, the active one")
# ACCESS REPORT over non-3GPP access: 3GPP access unavailable.
n3iwf.sendto(g_pdu(ul2, udp(UE, PMF, 40000, port2, bytes([3, 0, 2, 0x02]))), ("10.200.0.1", 2152))
ack = receive(n3iwf, lambda t, i: pmf_message(t, i, port2, 4), time.time() + 2)
assert ack is not None, "no ACK of the ACCESS REPORT over non-3GPP access"
assert ack[0] == dl2 and ack[1][:3] == bytes([4, 0, 2]), ack
print(f"PASS: ACCESS REPORT acknowledged over non-3GPP access, TEID {ack[0]:#x}")
seq = 2
for attempt in range(3):
    ping(n3iwf, ul2, seq)
    got = receive(n3iwf, reply, time.time() + 1)
    if got is not None:
        break
assert got == dl2, f"no echo reply over non-3GPP access: {got}"
print("PASS: downlink moved to the N3IWF, the standby access, with 3GPP access gone")
PY
echo "PASS: ATSSS Active-Standby" | tee -a "$RUN/test.out"

# Load Balancing (steering mode 2): 50% each way. Each of 40 UDP flows from
# the DN host goes one way, all of its packets alike.
PFCP_SESSION_BIND=127.0.0.15:0 PFCP_SESSION_MULTI_ACCESS=10.200.0.3:$BALANCED_N3IWF_TEID PFCP_SESSION_STEERING_MODE=2 \
  "$B/pfcp-session" 127.0.0.2:8805 10.45.0.15 10.200.0.2 $BALANCED_TEID \
  > "$RUN/pfcp-session-balanced.out" 2>&1 &
for _ in $(seq 150); do grep -q "^pmf" "$RUN/pfcp-session-balanced.out" 2>/dev/null && break; sleep 0.1; done
grep -q "^pmf" "$RUN/pfcp-session-balanced.out" || { echo "FAIL: no balanced MA PDU session"; cat "$RUN/pfcp-session-balanced.out"; exit 1; }
ip netns exec ran python3 - "$RUN/atsss.py" $BALANCED_TEID $BALANCED_N3IWF_TEID \
  > >(tee -a "$RUN/test.out") 2>&1 <<'PY'
import subprocess, sys
exec(open(sys.argv[1]).read())
dl, dl2 = (int(a, 16) for a in sys.argv[2:4])
gnb, n3iwf = tunnel("10.200.0.2"), tunnel("10.200.0.3")
code = ("import socket, time\n"
        "for _ in range(2):\n"
        "    for port in range(21000, 21040):\n"
        "        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('10.201.0.2', port))\n"
        "        s.sendto(b'balanced', ('10.45.0.15', 7000)); s.close()\n"
        "    time.sleep(0.3)\n")
time.sleep(0.5)
subprocess.run(["ip", "netns", "exec", "dn", "python3", "-c", code], check=True)
def flow(teid, inner):
    if len(inner) >= 22 and inner[9] == 17 and inner[16:20] == socket.inet_aton("10.45.0.15"):
        return teid, struct.unpack("!H", inner[20:22])[0]
    return None
ways = {}
for sock in (gnb, n3iwf):
    while (got := receive(sock, flow, time.time() + 0.3)) is not None:
        ways.setdefault(got[1], set()).add(got[0])
by_3gpp = sorted(p for p, t in ways.items() if t == {dl})
by_non_3gpp = sorted(p for p, t in ways.items() if t == {dl2})
print(f"flows over 3GPP access: {len(by_3gpp)}, over non-3GPP access: {len(by_non_3gpp)}, of {len(ways)}")
assert len(ways) >= 35, "flows lost"
assert all(len(t) == 1 for t in ways.values()), "a flow split between the accesses"
assert len(by_3gpp) >= 5 and len(by_non_3gpp) >= 5, "not balanced"
print("PASS: downlink flows balanced between the accesses, each flow one way")
PY
echo "PASS: ATSSS Load Balancing" | tee -a "$RUN/test.out"

# A 5GS TSN bridge (ADR 0015): an Ethernet session on "lan" asking for the
# bridge gets a DS-TT port. A static filtering entry from a UMIC sends
# frames to a MAC address the UE has not sent from to the session. The
# host's LLDPDU becomes the NW-TT port's neighbour, which a PMIC reads, and
# the UPF's LLDPDUs reach the host.
PFCP_SESSION_BIND=127.0.0.16:0 PFCP_SESSION_ETHERNET=lan PFCP_SESSION_TSN=1 PFCP_SESSION_TSN_STATIC=02:00:00:00:05:42 \
  "$B/pfcp-session" 127.0.0.2:8805 - 10.200.0.2 $TSN_TEID \
  > "$RUN/pfcp-session-tsn.out" 2>&1 &
for _ in $(seq 150); do grep -q "^static" "$RUN/pfcp-session-tsn.out" 2>/dev/null && break; sleep 0.1; done
cat "$RUN/pfcp-session-tsn.out" | tee -a "$RUN/test.out"
grep -q "^bridge 7 port [0-9]" "$RUN/pfcp-session-tsn.out" || { echo "FAIL: no DS-TT port on bridge 7"; exit 1; }
grep -q "^static" "$RUN/pfcp-session-tsn.out" || { echo "FAIL: the static filtering entry"; exit 1; }
echo "PASS: a DS-TT port on the UPF's TSN bridge, and a static filtering entry" | tee -a "$RUN/test.out"
# The host's LLDPDUs (and a capture of the UPF's, at most one TX interval
# away), while it sends to the static entry's address.
ip netns exec lan python3 - > "$RUN/lldp-host.out" 2>&1 <<'PY' &
import socket, struct, time
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
s.bind(("lan0", 0))
s.settimeout(0.5)
HOST = bytes.fromhex("020000000502")
def tlv(t, v):
    return struct.pack("!H", t << 9 | len(v)) + v
lldpdu = (bytes.fromhex("0180c200000e") + HOST + b"\x88\xcc" + tlv(1, b"\x04" + HOST)
          + tlv(2, b"\x05lan0") + tlv(3, struct.pack("!H", 120)) + tlv(0, b""))
end, next_send, upf = time.time() + 35, 0, None
while time.time() < end and upf is None:
    if time.time() >= next_send:
        s.send(lldpdu)
        next_send = time.time() + 1
    try:
        f = s.recv(2048)
    except socket.timeout:
        continue
    if f[12:14] == b"\x88\xcc" and f[6:12] != HOST:
        upf = f
print("upf-lldpdu", upf.hex() if upf else "none", flush=True)
PY
LLDP_HOST_PID=$!
ip netns exec ran python3 - "$TSN_TEID" > >(tee -a "$RUN/test.out") 2>&1 <<'PY'
import socket, struct, subprocess, sys, time
gnb_teid = int(sys.argv[1], 16)
STATIC = bytes.fromhex("020000000542")
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("10.200.0.2", 2152))
s.settimeout(0.2)
send = subprocess.Popen(["ip", "netns", "exec", "lan", "python3", "-c",
    "import socket, time\n"
    "s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)\n"
    "s.bind(('lan0', 0))\n"
    "for _ in range(10):\n"
    "    s.send(bytes.fromhex('020000000542020000000502') + b'\\x88\\xb5' + b'corus static')\n"
    "    time.sleep(0.3)\n"])
got, end = None, time.time() + 4
while got is None and time.time() < end:
    try:
        data, _ = s.recvfrom(4096)
    except socket.timeout:
        continue
    flags, mtype, _, teid = struct.unpack("!BBHI", data[:8])
    if mtype != 0xff or teid != gnb_teid:
        continue
    off = 12 if flags & 0x07 else 8
    while flags & 0x04 and data[off - 1]:
        off += data[off] * 4
    f = data[off:]
    if f[:6] == STATIC and f[12:14] == b"\x88\xb5" and f[14:].startswith(b"corus static"):
        got = f
send.wait()
assert got is not None, "the frame to the static entry's address did not reach the session"
print("PASS: a frame to a static filtering entry's address went to its DS-TT port's session")
PY
for _ in $(seq 100); do grep -q "^lldp-remote" "$RUN/pfcp-session-tsn.out" 2>/dev/null && break; sleep 0.1; done
grep "^lldp-remote" "$RUN/pfcp-session-tsn.out" | tee -a "$RUN/test.out"
grep -q "^lldp-remote 020000000502" "$RUN/pfcp-session-tsn.out" || { echo "FAIL: the host is not the NW-TT port's LLDP neighbour"; cat "$RUN/pfcp-session-tsn.out"; exit 1; }
echo "PASS: the host's LLDPDU made it the NW-TT port's neighbour, read by a PMIC" | tee -a "$RUN/test.out"
wait $LLDP_HOST_PID || true
tee -a "$RUN/test.out" < "$RUN/lldp-host.out"
grep -q "^upf-lldpdu 0180c200000e" "$RUN/lldp-host.out" || { echo "FAIL: no LLDPDU from the UPF reached the host"; exit 1; }
echo "PASS: TSN bridge" | tee -a "$RUN/test.out"
