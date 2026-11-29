# corus and Open5GS: performance

A comparison of corus with Open5GS 2.8.0 on one machine, run by
[lab/bench/run.sh](../lab/bench/run.sh) (how, and how to repeat it:
[lab/bench/README.md](../lab/bench/README.md)). Measured 2026-11-29.

**In short.** corus's UPF forwards 3 to 4 times the packets Open5GS's does,
with a seventh of the round-trip time, and corus uses well under half the
memory for its NFs. The control plane could not be told apart: UERANSIM,
not either core, sets the pace at 200 UEs.

## Setup

| | |
|---|---|
| Host | Apple M2 Max |
| VM | Lima, Ubuntu 24.04, Linux 6.8, 6 vCPUs, 7.7 GiB |
| corus | this commit, release build (lab/build.sh); UPF in XDP generic (skb) mode on veth |
| Open5GS | 2.8.0 (PPA `open5gs/latest`), packaged configuration, no SCP |
| Stores | PostgreSQL 16 (corus UDR), MongoDB 8.0 (Open5GS) |
| RAN | UERANSIM 3.2.7: one `nr-gnb`, one `nr-ue -n 200` |
| Traffic | iperf3 3.16; `gtp-load` (nf/upf/examples) as the gNB for the UPF alone |

Both cores run the same NF set for the test (NRF, UDR, UDM, AUSF, PCF, NSSF,
AMF, SMF, UPF; Open5GS also its BSF, which its PCF needs) and get the same
200 subscribers: Milenage, DNN `internet`, slice SST 1, 10 Gbit/s AMBRs.

## Control plane: 200 UEs at once

| | corus | Open5GS |
|---|---|---|
| UEs with a session | 200 | 200 |
| First request to last session (s) | 2.65 | 2.63 |
| Registration, median per UE (ms) | 323 | 663 |
| Registration, p99 per UE (ms) | 403 | 737 |
| Registration and PDU session, median per UE (ms) | 424 | 751 |
| Registration and PDU session, p99 per UE (ms) | 542 | 822 |
| CPU time of the NFs for it (ms) | 580 | 760 |

Both cores took the same 2.6 s for all 200 UEs. Per UE, corus was faster in
this run, but in an earlier full run (with the host busy) the two were
within 2% (625 and 632 ms median). The single `nr-ue` process, doing every
UE's NAS and Milenage on its own, is what runs out first. A fair measure of
how many registrations each core can do in a second needs several UE
simulators, or a load tool that skips the radio side.

Some UEs (37 and 17 here) start before the simulated cell is announced and
try again seconds later. That is UERANSIM's doing; their time is counted
from their second attempt.

## Footprint (resident memory, MiB)

| | corus | Open5GS |
|---|---|---|
| NFs, idle | 89 | 219 |
| NFs, with 200 UEs | 139 | 324 |
| Database, idle | 92 | 189 |
| Database, with 200 UEs | 290 | 189 |

PostgreSQL grew under load (its backends and shared buffers); MongoDB's
resident size did not change.
NFs and database together, idle: 181 MiB for corus, 408 MiB for Open5GS.

## End to end through UERANSIM (one UE)

| | corus | Open5GS |
|---|---|---|
| Ping to the DN host, average (ms) | 0.49 | 0.56 |
| iperf3 TCP, uplink (Mbit/s) | 1284 | 1613 |
| iperf3 TCP, downlink (Mbit/s) | 2811 | 1796 |

These measure UERANSIM as much as the core: its gNB and UE move every
packet through user space and a tun device. Uplink varied a lot between
runs: corus 1284 to 1446 Mbit/s with the host idle (915 with it busy),
Open5GS 1250 to 1613. Downlink was higher with corus in every run.

## User plane: each UPF alone

Each UPF with one session, set up with corus's own PFCP. `gtp-load` sends
UDP as fast as two threads can, as G-PDUs to N3 (uplink) or to the UE
address on N6 (downlink). "kpps" is what came out of the UPF; "loss" is
offered load the UPF could not take.

| Direction | IP packet (octets) | corus (kpps / Mbit/s / loss) | Open5GS (kpps / Mbit/s / loss) |
|---|---|---|---|
| Uplink | 128 | 988 / 1011 / 0% | 291 / 298 / 84% |
| Uplink | 512 | 957 / 3921 / 0% | 281 / 1153 / 85% |
| Uplink | 1400 | 826 / 9250 / 0% | 256 / 2871 / 85% |
| Downlink | 128 | 734 / 751 / 0% | 209 / 214 / 86% |
| Downlink | 512 | 751 / 3076 / 0% | 206 / 843 / 86% |
| Downlink | 1400 | 662 / 7417 / 0% | 196 / 2194 / 86% |

| Round trip through the UPF, ICMP echo (µs) | corus | Open5GS |
|---|---|---|
| Median | 9 | 62 |
| p99 | 25 | 108 |

corus lost nothing at any size: the two sender threads were the limit, so
its UPF's ceiling is higher than shown. Open5GS's UPF is one thread doing a
socket read, a tun write (or the other way round) and a context lookup per
packet; corus's does the GTP-U work in XDP, in the kernel's receive path.

## What to keep in mind

- **One machine.** Sender, UPF and receiver share six vCPUs of a VM, so
  every number is a lower bound and relative. The two cores ran one after
  the other on the same VM.
- **XDP generic mode.** On veth, corus's UPF runs XDP in its generic (skb)
  mode, the slowest; a NIC with native XDP would do better.
- **No QoS work.** One session and no PCC rules: no SDF filtering or
  per-flow policing on the measured path.
- **Session-AMBR.** corus's UPF enforces the Session-AMBR; with 1 Gbit/s,
  Open5GS's carried more than that over iperf3. Both had 10 Gbit/s here,
  so it limited neither.
- **One run each.** The tables are one run with the host idle. Control-plane
  and iperf3 numbers vary from run to run. Between two full runs, Open5GS's
  UPF-alone numbers moved within 3%, corus's by up to 25% (957 and 717 kpps
  uplink at 512 octets); the order was the same in both.

## Found on the way

Running Open5GS's UPF from corus's SMF code turned up interoperability
bugs in corus, now fixed:

- **Network Instance** went as the plain DNN; TS 29.244 §8.2.4 encodes it
  as TS 23.003 §9.1 does an APN, as length-prefixed labels.
- **PDN Type**, needed in a Session Establishment Request for a PDU session
  (TS 29.244 §7.5.2.1), was missing.
- **3GPP Interface Type** (§8.2.118) was never sent. It is optional, but
  Open5GS's UPF sends uplink to N6 only when the FAR says N6; the SMF now
  marks N3 and N6.
- **SCTP delayed acknowledgement** cost about 200 ms per registration: a
  gNB's second message in a row waited for the AMF's SACK of the first.
  The AMF's N2 associations now have `SCTP_NODELAY` and delayed SACK off,
  which took a UE's registration and PDU session from 274 ms to 51 ms
  with 5 UEs.

SBI connections are now TCP_NODELAY too. In the lab this made no
measurable difference, but it prevents the same kind of stall on HTTP.
