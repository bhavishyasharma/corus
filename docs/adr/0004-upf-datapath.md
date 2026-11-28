# ADR 0004: UPF datapath

- Status: accepted
- Date: 2026-11-28

## Context

The UPF forwards in the kernel with eBPF (see ARCHITECTURE.md). corus is
offered under AGPL-3.0-only and under commercial licences (ADR 0003). Some
kernel eBPF helpers are GPL-only: a program can call them only if its object
declares a GPL-compatible licence. `bpf_fib_lookup`, the usual way for an XDP
program to find the next hop's MAC address, is one of them.

## Decision

- Two XDP programs, `upf_n3` and `upf_n6`, in `nf/upf/ebpf`, using only
  helpers that are not GPL-only: map lookups, `bpf_xdp_adjust_head` and
  `bpf_redirect`. The object declares its licence as `AGPL-3.0-only`.
- Uplink removes GTP-U and passes the inner packet to the kernel, which
  routes it to N6. Downlink adds GTP-U and redirects to the N3 interface.
- The next hop to the gNB (interface, MAC addresses) is resolved in
  userspace from the kernel's neighbour table and stored in the downlink
  rule. If the gNB is not in the table, the UPF sends it a GTP-U Echo Request
  to prompt ARP and retries; until then the rule drops.
- Rule values are `repr(C)` structs in `nf/upf/common`. Userspace writes them
  as octet arrays, so the workspace needs no `unsafe impl` of aya's `Pod`.
- GTP-U parsing reads at fixed offsets so the verifier can check every
  access: up to two 4-octet extension headers (a gNB sends one, the PDU
  session container); other G-PDUs are dropped.

- For a UE in CM-IDLE the SMF sets the downlink FAR to buffer and notify.
  The program copies each downlink packet (up to 1500 octets) to a BPF ring
  buffer with `bpf_xdp_load_bytes` and drops it; neither those nor the ring
  buffer helpers are GPL-only. Userspace holds up to 64 packets per
  session, sends one PFCP Session Report Request for the first after the
  SMF asks to be notified, and sends the held packets to the gNB
  (GTP-U from the N3 address) once the FAR forwards again.

- Usage reporting: the programs add each forwarded packet's IP length to a
  per-CPU hash map keyed by the UE's address (no atomics needed), for
  sessions with a URR. Userspace sums the CPUs, adds what it sent itself
  (held packets), and reports the volume since the last report: every
  measurement period (PFCP Session Report Request) and when the session is
  deleted (in the Session Deletion Response).

- Session-AMBR: the SMF puts it in the QER's MBR; the UPF gives the
  programs a token bucket per UE and direction (100 ms of burst, at least
  16 KiB), refilled from `bpf_ktime_get_ns` (not GPL-only), and packets
  over the rate are dropped. The bucket is shared by the CPUs without a
  lock (spin locks in maps need BTF, which these map definitions lack), so
  packets processed at the same moment on several CPUs may overshoot it
  slightly.

- Handover: indirect data forwarding is a PDR from Access on an N3 F-TEID
  whose FAR forwards back to Access with an outer header. Its uplink rule
  (`ACTION_RELAY`) has the program pass the G-PDU up unchanged; userspace
  reads it from the GTP-U socket on the N3 address and sends it, with its
  QFI, down the target gNB's forwarding tunnel. Forwarding lasts only a
  handover, so userspace speed is enough. A FAR update with SNDEM sends an
  End Marker down the tunnel the downlink leaves.

## Consequences

- The gNB must be on the N3 interface's link (or reached through a next hop
  the UPF would have to be told about); routed N3 needs next-hop resolution
  through the routing table, still to do.
- The eBPF programs stay free of GPL-only helpers. Using one later would mean
  changing their licence string and revisiting ADR 0003.
- Building needs a pinned nightly and `bpf-linker` (`lab/Containerfile`, CI).
