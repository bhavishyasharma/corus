# ADR 0014: ATSSS on the UPF (ATSSS-LL and PMF)

- Status: accepted
- Date: 2026-12-10

## Context

ATSSS (Access Traffic Steering, Switching and Splitting) lets one PDU
session, an MA PDU session, use a 3GPP access and a non-3GPP access at
once (TS 23.501 §5.32). Each access has its own N3 tunnel to the PSA UPF.
The UE steers uplink traffic and the UPF steers downlink traffic, each
following rules set by the network.

UPF-COMPLIANCE F11 lists ATSSS. Two facts shape the scope:

- **corus has no non-3GPP access.** There is no N3IWF, TNGF or TWIF, and
  the AMF registers UEs over 3GPP access only. No UE can bring up the
  second access yet. UERANSIM has no non-3GPP access either.
- **The minimum is small; the rest is large.** A UPF that claims ATSSS
  must support at least ATSSS-LL with the Active-Standby steering mode
  (TS 29.244 §5.20.1, NOTE 2). MPTCP and the MPQUIC functionalities each
  need a transport proxy in the UPF.

### The PFCP side (TS 29.244 §5.2.7, §5.20)

- **Features.** The UPF advertises ATSSS-LL in UP Function Features
  (octet 9, bit 1). It does not advertise MPTCP, MPQUIC-* or REDSM.
- **Tunnels.** The SMF sends two UL PDRs, one per access, each with its
  own F-TEID. A DL PDR of non-GBR traffic carries a MAR ID.
- **MAR (Create MAR, IE 165).** A MAR holds:
  - MAR ID.
  - Steering Functionality (ATSSS-LL 0, MPTCP 1, MPQUIC-UDP 2,
    MPQUIC-IP 3, MPQUIC-E 4).
  - Steering Mode (Active-Standby 0, Smallest Delay 1, Load Balancing 2,
    Priority-based 3, Redundant 4).
  - 3GPP and Non-3GPP Access Forwarding Action Information (IE 166 and
    IE 167). Each names a FAR, with a Weight (Load Balancing, 0–100,
    summing to 100), a Priority (Active 0, Standby 1, No Standby 2,
    High 3, Low 4, Primary 5, Secondary 6), URR IDs for usage per
    access, and a RAT Type.
  - Thresholds (IE 288): an RTT in milliseconds and/or a packet loss rate
    in percent.
  - Steering Mode Indicator (IE 289): ALBI (autonomous load balancing)
    or UEAI (UE assistance), never both, and never with Thresholds.
- **Update MAR (IE 169) and Remove MAR (IE 168).** A null-length Update
  Access Forwarding Action Information removes that access: the UE has
  deregistered from it (§5.20.5).
- **Provide ATSSS Control Information (IE 220).** It carries ATSSS-LL
  Control Information (IE 223, LLI) and PMF Control Information
  (IE 224: PMFI, DRTTI (no PMF RTT), PQPM with a list of QFIs). The UPF
  answers with ATSSS Control Parameters (IE 221):
  - ATSSS-LL Parameters (IE 226), containing ATSSS-LL Information
    (IE 231, LLI).
  - PMF Parameters (IE 227), containing PMF Address Information (IE 230:
    the PMF's IPv4 and/or IPv6 address, plus one UDP port for the 3GPP
    access and one for the non-3GPP access). There is one set for the
    session and, with PQPM, one more per QFI.
- **Access availability.**
  - The SMF may say that an access has become transiently unavailable,
    or available again, with Access Availability Information (IE 219) in
    a Session Modification Request.
  - An SRR with Access Availability Control Information (IE 216, RRCA)
    asks the UPF to report changes. The UPF reports them in an Access
    Availability Report (IE 218) in a Session Report Request.
- **Ethernet.** An Ethernet MA PDU session would use MAC addresses for
  its PMF. corus supports IP MA PDU sessions only.

### PMF (TS 24.193 §5.4, §6.2)

The PMF protocol (PMFP) runs between the UE and the UPF inside the
session's user plane: UDP to the PMF address and to the port of the
access it travels over. Each message starts with a message type and a
2-octet EPTI (UE transactions use 0000–7FFF, UPF transactions use
8000–FFFF). The messages are:

- **RTT.** ECHO REQUEST and ECHO RESPONSE, with a request identity and
  optional padding. Either side starts a measurement. The answer goes
  back over the access the request came on.
- **Access report.** ACCESS REPORT from the UE (A3A and AN3A bits) and
  ACKNOWLEDGEMENT from the UPF. The UE sends one right after the session
  is set up. From it the UPF learns the UE's PMF port, and its IPv6
  address for IPv6.
- **Packet loss rate.** PLR COUNT REQUEST and RESPONSE, then PLR REPORT
  REQUEST and RESPONSE with a 4-octet counting result. Either side
  starts. The responder counts the packets it receives on that QoS flow
  and access.
- **UE assistance.** UAD PROVISIONING (a DL split in steps of 10%) and
  UAD PROVISIONING COMPLETE; UAT COMMAND and UAT COMPLETE to end it.
- **Traffic duplication.** TDS and TDR are for the Redundant mode only,
  which ATSSS-LL never uses.

### Steering modes (TS 24.193 §6.1.3.1; the UPF applies them to downlink)

- **Active-Standby:** use the active access while it is available, else
  the standby access.
- **Smallest Delay:** use the access with the smaller RTT. If only one
  is available, use it.
- **Load Balancing:** split traffic by the weights. If only one access
  is available, use it. With Thresholds, an access whose RTT or PLR
  exceeds them carries less traffic.
- **Priority-based:** use the high-priority access. Spill traffic over
  onto the low-priority access when the high one is congested (over a
  threshold) or unavailable.
- An access without measurements counts as within the thresholds
  (NOTE 4).

## Decision

Build ATSSS-LL with all four of its steering modes, and PMF, on the UPF.
Build the N4 side of an MA PDU session on the SMF. MPTCP, MPQUIC and the
Redundant mode are not built. The NAS side (ATSSS rules and measurement
assistance information to the UE, TS 24.193 §6.1), the PCF's MA PDU
policy, and a non-3GPP access (an N3IWF, and non-3GPP registration in the
AMF) are later items.

### Session model (UPF)

- Each UL PDR gets its access from its PDI's Source Interface Type
  (3GPP Interface Type: 12 or 13 means non-3GPP, anything else 3GPP). The
  uplink rule carries it.
- A MAR is kept by its ID, with its two pieces of Access Forwarding
  Action Information.
  - Its FARs must exist and be forwarding to the access side, or the MAR
    is rejected with "Rule creation/modification Failure" and the MAR in
    Failed Rule ID.
  - A steering functionality other than ATSSS-LL, or the Redundant mode,
    gets "Service not supported".
- Each DL PDR with a MAR ID resolves to its QoS flow, as DL PDRs do now
  (session QFI or flow QFI). Steering is therefore per (session, QFI), the
  same key redundant transmission uses. Two MARs on one QoS flow are
  rejected.
- Provide ATSSS Control Information:
  - LLI and PMFI are answered in ATSSS Control Parameters.
  - With PMFI, the UPF allocates two UDP ports, one per access, from the
    configured PMF port range. With PQPM, it allocates two more for each
    listed QFI. Ports are released with the session.
  - The PMF address is configured (`pmf-address`, IPv4 and/or IPv6). The
    UPF intercepts uplink traffic to it, so it need not be routable. A
    session that asks for PMF when none is configured is accepted
    without PMF Parameters.
- Access Availability Information in a Session Modification Request marks
  an access transiently unavailable or available. An SRR with RRCA turns
  on Access Availability Reports.

### Datapath (eBPF)

- **Steering maps.** Two maps are keyed like `REDUNDANT`, by
  `redundancy_key(session, qfi)`:
  - `STEERING` holds `share`: how much of the flow goes over 3GPP
    access, as a percentage. 100 means all of it, 0 means none, and 255
    means no access is usable.
  - `ACCESS_RULES` holds the non-3GPP tunnel as a full `DownlinkRule`:
    TEID, far end, MACs and ifindex, resolved like the 3GPP one
    (ADR 0004).

  The 3GPP tunnel is the downlink rule's. A downlink PDR with a MAR has
  no FAR ID, so its downlink rule takes the 3GPP access's FAR while that
  forwards, else the non-3GPP access's (and `share` is then 0). The maps
  are looked up only once some session is multi-access
  (`CONFIG_MULTI_ACCESS`).
- **Userspace decides.** `share` folds mode, availability, measurements,
  weights, UE assistance and thresholds into one number. XDP needs only
  one comparison.
- **Downlink.** When `share` is strictly between 0 and 100, XDP hashes
  the inner packet's addresses and ports into 0–99 and compares the
  result with `share`.
  - Splitting per flow keeps a flow on one access. ATSSS-LL has no
    reordering at the receiver, and TS 24.193 doesn't require splitting
    per packet.
  - The hash runs in a small `#[inline(never)]` subprogram, `access_of`.
    That keeps it out of `upf_n6`'s frame and out of the
    `upf_n6` → `encapsulate_out` chain, which is at the limit (ADR 0013).
  - For non-3GPP access, `upf_n6` passes the `ACCESS_RULES` value to
    `encapsulate_out`; nothing is copied to the stack.
  - With `share` 255, the packet is dropped and counted.
  - The N3 MTU check uses the chosen access's tunnel.
- **Uplink.** The two accesses' TEIDs are two `UPLINK` entries.
  `UplinkRule` gains an `access` octet, taken from its padding: bit 0 is
  non-3GPP, bit 1 is multi-access.
  - On a multi-access session, a G-PDU whose inner packet is UDP to the
    PMF address goes to userspace whole (`XDP_PASS`), with its TEID and
    QFI.
  - The check runs in an `#[inline(never)]` subprogram, which reads the
    inner header with `bpf_xdp_load_bytes`. This copes with the GTP-U
    header's varying length.
- **Usage per access.** The `USAGE` key gains an `access` octet, taken
  from its padding. Traffic over non-3GPP access is counted under
  access 1.
  - Userspace adds the two together for PDR and session URRs.
  - It keeps them apart for the URRs named in a MAR's Access Forwarding
    Action Information, and for PLR counting. Such a URR measures that
    access's traffic of the MAR's QFIs: non-3GPP from access 1, 3GPP as
    the rest.
  - Counting runs for every MA PDU session with the PMF, as PLR needs
    it even without such URRs.

### PMF and steering (userspace)

- **Module `atsss`** holds the MARs and computes `share`. It runs on
  every change: MAR, availability, a new measurement, UE assistance, or
  a session update.
  - Active-Standby: the active access if available, else the standby
    access. With Thresholds, the standby access while the active one is
    over them and the standby one is not.
  - Smallest Delay: the access with the smaller measured RTT. With no
    RTT yet, 3GPP access.
  - Load Balancing:
    - the 3GPP weight;
    - if UEAI is set and the UE has sent a UAD, the UE's split instead,
      until it sends a UAT;
    - with Thresholds, an access over them gets nothing while the other
      is within them.
    - ALBI permits autonomous adjustment, but the UPF keeps the weights.
  - Priority-based: the high-priority access. When it is over a
    threshold, half the flows spill to the low-priority access. When it
    is unavailable, everything goes to the low-priority access.
  - In every mode, only the accesses that are present, forwarding and
    available count. When none is available, the present and forwarding
    ones still do: availability may be stale, and the tunnels are there.
    With none present, `share` is 255.
- **Module `pmf`** encodes and decodes PMFP, and runs the procedures:
  - It answers ECHO REQUEST on the access it came from, with the same
    length.
  - It learns the UE's address and port for each PMF port from any
    message the UE sends there; the UPF's own probes go to them.
  - It acknowledges ACCESS REPORT, updates availability, and reports to
    the SMF when an SRR asks (RRCA).
  - It takes part in UE-initiated PLR (counting received uplink packets
    with the per-access counters) and in UAD and UAT.
  - With Smallest Delay, or with an RTT threshold, it starts an RTT
    measurement on each available access every 5 seconds (3 echoes,
    T201 of 2 seconds). It doesn't when DRTTI is set.
  - With a PLR threshold, it starts a network-initiated PLR measurement
    every 10 seconds (T203 and T204 of 2 seconds).
  - Downlink PMFP messages go out as G-PDUs from the N3 socket. Each is
    sent to the access's tunnel, on the QoS flow the UE used: the
    default flow, or the flow's own with PQPM.

### SMF (N4 only)

- **AMF.** A NAS Request Type of "MA PDU request" (6) creates the SM
  context with `maRequestInd`.
- **SMF.** The SMF makes the session multi-access only when all of these
  hold:
  - the request has `maRequestInd`;
  - the subscription's DnnConfiguration has `atsssAllowed`;
  - ATSSS is configured (vsData `atsss`, off by default).
- **PFCP for a multi-access session:**
  - the UL PDR on N3 stays as it is: without a Source Interface Type, the
    UPF takes it as 3GPP access;
  - the default DL PDR names MAR 1 instead of FAR 2. MAR 1 has ATSSS-LL,
    the configured mode (`atsss-steering-mode`), and a 3GPP Access
    Forwarding Action Information on FAR 2: active (Active-Standby), high
    (Priority-based), weight 100 (Load Balancing). The PCC rules' DL
    PDRs keep their FARs, so their flows stay on 3GPP access;
  - there is no non-3GPP Access Forwarding Action Information, because
    the UE has no non-3GPP access;
  - Provide ATSSS Control Information asks for LLI and, if configured
    (`atsss-pmf`, on by default), PMFI.
- **A non-3GPP access.** `add_non_3gpp_access` adds UL PDR 6 (Source
  Interface Type N3 untrusted or trusted non-3GPP access, on its own
  chosen F-TEID), FAR 6 down the N3IWF's or TNGF's tunnel, and MAR 1's
  non-3GPP Access Forwarding Action Information: standby, low, or
  weight 50 with 3GPP access at 50. `remove_non_3gpp_access` undoes it.
  Nothing in the SMF calls them yet, as no non-3GPP access reaches it;
  the lab test and the N4 tests do.
- **After the response.** The SMF keeps the PMF address and ports from
  ATSSS Control Parameters for the NAS side to send later. It answers
  the AMF's update with the gNB's setup response with `maAcceptedInd`
  (`SmContextCreatedData` has no such attribute).
- **Off by default.** Until the NAS side exists, the PDU Session
  Establishment Accept has no ATSSS container, so a real UE would not
  treat the session as multi-access. That is why ATSSS stays off unless
  configured.

## Steps

1. PFCP: IEs 165–174, 216–219, 220–231, 288 and 289, with builders,
   parsers and tests.
2. UPF: the session model (MARs, per-access UL PDRs, ATSSS control,
   PMF ports, access availability), with N4 tests.
3. UPF eBPF: `STEERING`, `access_of`, uplink PMF interception, usage per
   access.
4. UPF: the `pmf` and `atsss` modules, SRR access availability reports,
   per-access URRs; the lab test with a fake gNB and a fake N3IWF, covering
   Active-Standby switching on an access report, Load Balancing across
   flows, and the echo answers.
5. SMF and AMF: `maRequestInd`, vsData `atsss`, MARs and ATSSS control
   over N4.

## Consequences

- The UPF advertises ATSSS-LL and implements every ATSSS-LL steering
  mode. An SMF with non-3GPP access can use it as an MA PDU session's
  PSA.
- Per-flow splitting follows the weights only approximately, and a
  single large flow can't be split.
- Downlink packets that userspace sends (held while buffering, or too
  long for N3) go over the downlink rule's access, not the steered one.
- PMF messages and RTT and PLR probes go through userspace. They are
  low-rate.
- An MA PDU session in corus does not yet reach a UE end to end. Doing
  so needs the NAS ATSSS container, the PCF's MA PDU policy, and a
  non-3GPP access.
