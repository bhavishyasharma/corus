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
- Rules carry the index of their session (assigned by userspace), which
  rate limits, usage counts and QoS flows are keyed by, so a session's
  traffic of either IP version counts and is limited together (ADR 0007).
- Rule values are `repr(C)` structs in `nf/upf/common`. Userspace writes them
  as octet arrays, so the workspace needs no `unsafe impl` of aya's `Pod`.
- GTP-U parsing reads at fixed offsets so the verifier can check every
  access: a first extension header of up to 16 octets (a gNB sends the PDU
  session container, longer with QoS monitoring) and a second of 4, each
  length on its own branch; longer chains are dropped. A G-PDU with an
  extension header that must be understood and is not, or on an unknown
  TEID, or in outer IPv4 fragments, goes to userspace, which answers it
  (Supported Extension Headers Notification, Error Indication) or, for the
  fragments the kernel reassembled, sends the inner packet to N6 on a raw
  socket bound to the N6 interface.
- Settings the programs need (the N3 address, to ignore GTP-U for others;
  the N3 MTU) are in an array map userspace fills at load.
- A downlink packet too long for N3 once encapsulated goes to userspace
  through the ring buffer, which sends it on its UDP socket; the kernel
  fragments the outer packet. The SMF gives UEs an IPv4 link MTU of 1400
  so this stays rare.

- For a UE in CM-IDLE the SMF sets the downlink FAR to buffer and notify.
  The program copies each downlink packet (up to 1500 octets) to a BPF ring
  buffer with `bpf_xdp_load_bytes` and drops it; neither those nor the ring
  buffer helpers are GPL-only. Userspace holds up to 64 packets per
  session, sends one PFCP Session Report Request for the first after the
  SMF asks to be notified, and sends the held packets to the gNB
  (GTP-U from the N3 address) once the FAR forwards again.

- Usage reporting: the programs add each forwarded packet's IP length to a
  per-CPU hash map keyed by the session's index (and QoS flow) (no atomics needed), for
  sessions with a URR. Userspace sums the CPUs, adds what it sent itself
  (held packets), and reports the volume since the last report: every
  measurement period (PFCP Session Report Request) and when the session is
  deleted (in the Session Deletion Response).

- Session-AMBR: the SMF puts it in the QER's MBR; the UPF gives the
  programs a token bucket per session and direction (100 ms of burst, at least
  16 KiB), refilled from `bpf_ktime_get_ns` (not GPL-only), and packets
  over the rate are dropped. The bucket is shared by the CPUs without a
  lock (spin locks in maps need BTF, which these map definitions lack), so
  packets processed at the same moment on several CPUs may overshoot it
  slightly.

- Tunnels: a G-PDU on a TEID whose FAR forwards with an outer header
  (`ACTION_TUNNEL`) loses its GTP-U header and gets the one of its tunnel
  (`TUNNELS`, by TEID, with its next hop resolved as for downlink rules),
  keeping its QFI, and is redirected out of N3: uplink to a PSA over N9
  (an intermediate UPF), downlink from a PSA to the gNB, or to a target
  gNB during a handover (indirect data forwarding). An uplink classifier's
  filters (`UL_FLOWS`) route their packets out to N6 here or on in the
  TEID's tunnel, whichever its default is not; one remote PSA per TEID.
  N9 shares N3's interface and address. Tunnelled packets too long for N3
  once re-encapsulated, and End Markers, are relayed by userspace. A FAR
  update with SNDEM sends an End Marker down the tunnel the downlink
  leaves.

## Consequences

- The next hop to a gNB is the gateway of the most specific route to it on
  the N3 interface (from `/proc/net/route`), or the gNB itself on the link.
- The eBPF programs stay free of GPL-only helpers. Using one later would mean
  changing their licence string and revisiting ADR 0003.
- Building needs a pinned nightly and `bpf-linker` (`bench/Containerfile`, CI).
