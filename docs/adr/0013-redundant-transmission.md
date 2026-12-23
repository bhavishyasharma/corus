# ADR 0013: Redundant transmission on N3 (URLLC)

- Status: accepted
- Date: 2026-12-10

## Context

TS 23.501 §5.33.2 gives three ways to make a URLLC QoS flow survive the
loss of one user plane path:

1. **Dual connectivity, end to end** (§5.33.2.1): two PDU sessions, each
   on its own gNB and UPF. The UE and the data network do the
   duplication. The core only selects disjoint paths for the two sessions.
2. **Redundant transmission on N3/N9** (§5.33.2.2): one PDU session with
   two GTP-U tunnels between the gNB and the PSA UPF. The sender copies
   each packet of the QoS flow onto both tunnels with the same sequence
   number, and the receiver drops the second copy.
3. **Redundant transmission at the transport layer** (§5.33.2.3): one
   tunnel, made redundant by the transport network. The UPF advertises
   RTTL, and how it does this is up to the implementation (TS 29.244
   §5.24.3).

UPF-COMPLIANCE F11 lists "redundant transmission (URLLC)". This ADR
covers (2), which is the one that needs UPF and SMF work.

### The PFCP side (TS 29.244 §5.24.2)

- **Uplink.** The UL PDR's PDI carries Redundant Transmission Detection
  Parameters (IE 255): a second Local F-TEID (CHOOSE), and a Network
  Instance if that tunnel uses a different one. The UPF answers with the
  allocated F-TEID as a second F-TEID in Created PDR. The UL FAR sets
  EDRT (Apply Action octet 6, bit 1) together with FORW. The UPF forwards
  one copy of each packet and drops the duplicates. Duplicates are
  identified by the UL QFI Sequence Number in the PDU Session Container
  (TS 38.415 §5.5.2.2: SNP flag, a 3-octet number).
- **Downlink.** The DL FAR sets DFRT (Apply Action octet 5, bit 8)
  together with FORW. Redundant Transmission Forwarding Parameters
  (IE 270) give the second tunnel's Outer Header Creation and, if it
  differs, its Network Instance. The UPF numbers each downlink packet of
  the flow and sends it down both tunnels with the same DL QFI Sequence
  Number (TS 38.415 §5.5.2.1, SNP).
- **Removal.** A null-length IE 255 or IE 270 removes the second tunnel.
  Clearing DFRT or EDRT stops duplication or elimination.
- **Usage.** Usage reporting counts the flow once, not each copy
  (§5.2.2.3.3).

There is no UP Function Features flag for (2). The SMF simply asks for
it.

### The N2 side (TS 38.413)

- **PDU Session Resource Setup Request Transfer:**
  - Redundant UL NG-U UP TNL Information: the UPF's second UL F-TEID.
  - Redundant Common Network Instance, if the second tunnel needs one.
  - Redundant QoS Flow Indicator, set per QoS flow.
- **The gNB's response transfer:** Redundant DL QoS Flow per TNL
  Information, the second DL F-TEID.

The SMF decides which flows are redundant (TS 23.501 §5.33.2.2). It bases
this on the authorized 5QI, operator policy, and whether the gNB accepts.

### The datapath today (ADR 0004)

- Two XDP programs. XDP cannot clone a packet.
- Packets that XDP cannot handle go to userspace through a ring buffer,
  and userspace sends them on its UDP socket. Oversized and buffered
  downlink packets already work this way.
- Per-CPU maps hold counters. The two copies of an uplink packet arrive
  on different TEIDs and can be handled on different CPUs, so a per-CPU
  "seen" set cannot find duplicates.

## Decision

### UPF

- **Uplink tunnel.** A second Local F-TEID per UL PDR is allocated like
  the first, in the same TEID space, and returned after the first in
  Created PDR or Updated PDR. If only the second is new, the first goes
  in too, so the CP function can tell them apart. CHOOSE IDs group second
  F-TEIDs separately from first ones. The second TEID gets the same
  uplink rule as the first.
- **Which flows.** A flow is eliminated if its UL FAR has EDRT. It is
  duplicated if its DL FAR has DFRT and a second tunnel. Each such flow
  is keyed by session index and QFI. A Network Instance for the second
  tunnel is accepted and ignored, because the UPF has one N3 network.
- **Uplink elimination in XDP.**
  - Each redundant (session, QFI) gets a window of 1024 slots in a hash
    map, keyed by the session index and QFI. The slot for a packet is its
    sequence number mod 1024. The slot is a 64-bit word that holds the
    last sequence number seen there, plus a "seen" bit.
  - A packet whose number is already in its slot is a duplicate and is
    dropped. Otherwise the program writes the number with an atomic
    compare-and-swap. If the swap finds that another CPU wrote the same
    number first, the packet is a duplicate.
  - A packet that falls more than 1024 numbers behind can pass twice.
    TS 23.501 leaves the window to the implementation.
  - A packet without SNP on an eliminating rule is forwarded. So is one
    whose container also has QMP: its number comes after the time
    stamps, beyond what the program reads.
  - The first check is a plain load (BPF has no atomic load). The
    compare-and-swap then decides between two copies.
- **Downlink duplication.**
  - The DL rule gets a "duplicate" flag, the second tunnel's TEID and
    address, and its next hop. The second next hop is resolved like the
    first (ADR 0004).
  - The second tunnel is in its own map (`REDUNDANT`), keyed by session
    index and QFI, and its value holds the flow's counter. A lookup
    happens only once a redundant flow exists (`CONFIG_REDUNDANT`).
  - The program takes the flow's next sequence number with a bounded
    compare-and-swap loop on the 64-bit word that holds the counter and
    the TEID. The swap changes only the counter. The BPF backend compiled
    fetch-and-add without returning the old value. It writes the number into the PDU Session
    Container with SNP set. The container is then two units, as with a
    PPI.
  - It sends the primary copy from XDP as today. It copies the packet,
    with its number and the second tunnel, to its own ring buffer
    (`REDUNDANT_COPIES`).
  - A userspace thread waits on that ring with `poll(2)`, not on a timer,
    so a copy leaves at once. It sends the copy from the N3 socket, with
    the same number. It needs no session lookup, because the record
    names the tunnel.
  - Once any flow is redundant, the N3 MTU check reserves room for the
    number for every packet.
  - The second copy therefore takes the slow path. Redundant QoS flows
    are low-rate URLLC traffic, so this cost is acceptable. A kernel
    clone (TC `bpf_clone_redirect`) would need a second program type. It
    stays an option if the rate matters.
- **Atomics.** Both use 64-bit compare-and-swap, which LLVM emits for the
  default BPF CPU. It needs Linux 5.12; the UPF already needs 5.18, for
  `bpf_xdp_load_bytes`. It is not a helper call, so the licence rules of
  ADR 0004 are unaffected. The 32-bit atomics need ALU32 code (BPF CPU
  v3). With ALU32, LLVM spilled a register that a helper call had just
  clobbered, in `upf_n3`, and the verifier rejected the program. So the
  object stays on the default CPU.
- **Usage.** URRs count only the primary uplink copy that is forwarded
  and the primary downlink copy, so the flow is counted once.
- **Removal.** Null-length IE 255 and IE 270 are handled, and so is
  clearing DFRT or EDRT.
- **Transport layer.** RTTL is not advertised. The UPF does nothing at
  the transport layer, and claiming the feature would mislead the SMF.

### SMF

- **Which sessions.** A list of 5QIs, in the SMF's vsData
  (`redundant-5qis`). A PDU session whose default QoS flow has such a
  5QI gets redundant transmission for all its flows. The SMF shares FAR
  1 and FAR 2 among a session's flows, so redundancy per PCC flow would
  need a FAR per flow; that is left for later.
- **PFCP.** The SMF sends IE 255 with CHOOSE in every uplink PDR, sharing
  one CHOOSE ID, and EDRT on FAR 1. Once the gNB answers with a second
  DL tunnel, it sends IE 270 and DFRT on FAR 2.
- **N2.** The SMF sends Redundant UL NG-U UP TNL Information and a
  Redundant QoS Flow Indicator on each flow. It reads Redundant DL QoS
  Flow per TNL Information from the response.
  - If the gNB gives no second DL tunnel, the downlink is not
    duplicated. The UPF's second UL tunnel stays, unused.
  - A handover or path switch moves the downlink with a null-length IE
    270. Redundancy toward the target is not set up again.

### Tests

- **PFCP codec tests** for IE 255, IE 270 and the Apply Action flags.
- **UPF N4 tests:** the second F-TEID comes back, and removal works.
- **SMF tests** of the N2 transfers.
- **`nf/upf/tests/datapath.sh`**, extended with a session that has a redundant
  QoS flow:
  - The scripted gNB sends each uplink echo request on both tunnels, with
    the same sequence number. The DN host must see it once.
  - The echo reply must reach the gNB on both tunnels with the same DL
    sequence number.
- **No full-stack lab test.** UERANSIM does not support redundant
  tunnels.

## Steps (all built)

1. PFCP: Apply Action flags; IE 255 and IE 270 builders and parsers;
   Created PDR's second F-TEID.
2. UPF: session model and N4 handling for the second tunnel, with N4
   tests.
3. UPF eBPF: uplink elimination, downlink sequence numbers, and
   the ring buffer copy to userspace for the second tunnel; the lab test.
4. SMF: `redundant-5qis`, PFCP and N2.

## Consequences

- The eBPF object uses BPF atomics, so kernels older than 5.12 cannot
  load it. They are already unsupported.
- The second downlink copy goes through userspace. It is slower than the
  primary and costs CPU per packet. It still reaches the gNB, which
  keeps whichever copy arrives first.
- Dual connectivity (1) needs no UPF work. RTTL (3) is not claimed.
