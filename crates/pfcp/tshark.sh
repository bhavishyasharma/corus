#!/bin/bash
# Check PFCP messages with Wireshark's dissector: each line of the input is
# one message in hex (as `CORUS_PFCP_DUMP` writes them). Run in the benchmark VM (bench/vm.sh):
#   limactl shell corus -- "$PWD/crates/pfcp/tshark.sh" "$PWD/pfcp.hex"
set -euo pipefail
in=$1; pcap=${in%.hex}.pcap
command -v tshark >/dev/null || {
  echo "wireshark-common wireshark-common/install-setuid boolean false" | sudo debconf-set-selections
  sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -q tshark >/dev/null
}
# A pcap of IPv4/UDP datagrams to port 8805, one per message.
python3 - "$in" "$pcap" <<'PY'
import struct, sys
lines = [bytes.fromhex(l) for l in open(sys.argv[1]).read().split()]
with open(sys.argv[2], "wb") as f:
    f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101))  # raw IP
    for i, p in enumerate(lines):
        udp = struct.pack("!HHHH", 8805, 8805, 8 + len(p), 0) + p
        ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), i, 0, 64, 17, 0,
                         bytes([10, 0, 0, 1]), bytes([10, 0, 0, 2])) + udp
        f.write(struct.pack("<IIII", i, 0, len(ip), len(ip)) + ip)
PY
tshark -r "$pcap" -V -O pfcp 2>&1
