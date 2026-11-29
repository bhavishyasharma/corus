"""Turn lab/bench/run.sh's results (key=value lines) into Markdown tables."""

import re
import sys

rows = []
for line in open(sys.argv[1]):
    parts = line.split()
    if not parts:
        continue
    fields = dict(p.split("=", 1) for p in parts if "=" in p)
    words = [p for p in parts if "=" not in p]
    rows.append((words, fields))


def get(who, key, extra=None):
    for words, f in rows:
        if words and words[0] == who and key in f and (extra is None or extra in words):
            return f[key]
    return "–"


def find(who, kind, size):
    for words, f in rows:
        if words[:2] == [who, kind] and f.get("size") == size:
            return f
    return {}


bench = next((f for w, f in rows if w and w[0] == "bench"), {})
print(f"Setup: {bench.get('cpus', '?')} vCPUs, {bench.get('mem_mib', '?')} MiB, "
      f"{bench.get('ues', '?')} UEs at once, {bench.get('seconds', '?')} s per traffic run, "
      f"{bench.get('threads', '?')} sender threads.\n")

print("## Control plane: UEs registering and opening a PDU session at once\n")
print("| | corus | Open5GS |\n|---|---|---|")
for label, key in [
    ("UEs with a session", "cp_ok"),
    ("UEs that retried cell selection (UERANSIM; not in the rate)", "cp_cell_retries"),
    ("First request to last session (s)", "cp_total_s"),
    ("Registration, median per UE (ms)", "cp_reg_p50_ms"),
    ("Registration, p99 per UE (ms)", "cp_reg_p99_ms"),
    ("Registration and session, median per UE (ms)", "cp_p50_ms"),
    ("Registration and session, p99 per UE (ms)", "cp_p99_ms"),
    ("Sessions per second", "cp_rate_per_s"),
    ("CPU time of the core's NFs for it (ms)", "load_cpu_ms"),
]:
    print(f"| {label} | {get('corus', key)} | {get('open5gs', key)} |")

print("\n## Footprint (resident memory, MiB)\n")
print("| | corus | Open5GS |\n|---|---|---|")
for label, key in [
    ("NFs, idle", "idle_rss_mib"),
    ("NFs, with the UEs", "load_rss_mib"),
    ("Database (PostgreSQL / MongoDB), idle", "db_rss_mib"),
    ("Database, with the UEs", "load_db_rss_mib"),
]:
    print(f"| {label} | {get('corus', key)} | {get('open5gs', key)} |")

print("\n## End to end through UERANSIM (one UE)\n")
print("| | corus | Open5GS |\n|---|---|---|")
for label, key in [
    ("Ping to the DN host, average (ms)", "e2e_ping_avg_ms"),
    ("iperf3 uplink (Mbit/s)", "e2e_iperf_up_mbps"),
    ("iperf3 downlink (Mbit/s)", "e2e_iperf_down_mbps"),
]:
    print(f"| {label} | {get('corus', key)} | {get('open5gs', key)} |")

sizes = sorted({f["size"] for w, f in rows if "size" in f}, key=int)
print("\n## User plane: each UPF alone, GTP-U from gtp-load\n")
print("| Direction | IP packet (octets) | corus UPF (kpps / Mbit/s / loss) | Open5GS UPF (kpps / Mbit/s / loss) |")
print("|---|---|---|---|")
for kind, name in [("ul", "Uplink"), ("dl", "Downlink")]:
    for size in sizes:
        cells = []
        for who in ["corus-upf", "open5gs-upf"]:
            f = find(who, kind, size)
            if not f:
                cells.append("–")
                continue
            sent, got = int(f.get("sent", 0)), int(f.get("received", 0))
            loss = 100 * (1 - got / sent) if sent else 0
            cells.append(f"{float(f.get('pps', 0)) / 1000:.0f} / {f.get('mbps', '?')} / {loss:.0f}%")
        print(f"| {name} | {size} | {cells[0]} | {cells[1]} |")

print("\n| Round trip through the UPF (ICMP echo, µs) | corus UPF | Open5GS UPF |\n|---|---|---|")
for label, key in [("Median", "p50_us"), ("p99", "p99_us"), ("Replies", "replies")]:
    print(f"| {label} | {get('corus-upf', key, 'rtt')} | {get('open5gs-upf', key, 'rtt')} |")
