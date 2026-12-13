# UPF compliance work

What the UPF (`nf/upf`, `crates/pfcp`, `crates/gtpu`) lacks or gets wrong
against TS 29.244 (N4), TS 29.281 (GTP-U), TS 38.415 and TS 23.501, from an
audit on 2026-12-06. Items are in the order we intend to do them. Tick an
item when it lands, with the commit.

## P1: GTP-U path with real gNBs

- [x] **G1** Answer GTP-U Echo Request with Echo Response, Recovery 0
  (TS 29.281 §7.2.2).
- [x] **G2** Send Error Indication for a G-PDU on an unknown TEID, with the
  UDP Port extension header, rate limited (§7.3.1, §5.2.2.1).
- [x] **G3** Error Indication from a gNB: report it to the SMF (Report Type
  ERIR, Error Indication Report with the Remote F-TEID; TS 29.244 §7.5.8).
- [x] **G4** The SMF acts on an ERIR (TS 23.527): it deactivates the
  session's user plane, so the UPF buffers and notifies (see
  [SMF-COMPLIANCE.md](SMF-COMPLIANCE.md) C12).
- [x] **G5** End Marker on an indirect forwarding tunnel is relayed to the
  target gNB.

## P2: PFCP node procedures

- [x] **N1** Reject session requests without a PFCP association (cause 72,
  §6.2.6).
- [x] **N2** Association Release deletes the peer's sessions; a new
  Association Setup from a peer with a new Recovery Time Stamp replaces its
  sessions.
- [x] **N3** Send Heartbeats to associated SMFs; on a restart (new Recovery
  Time Stamp) or no answer, drop that SMF's sessions (§6.2.2, §6.2.6).
- [x] **N4** Answer Association Update (§6.2.7) and Session Set Deletion
  (§6.2.8); answer Session Set Modification with a cause rather than not
  at all (PFD Management: F6). Also fixed: `corus_pfcp::is_request` took
  Node Report and Session Set requests (12, 14, 16) for responses.
- [x] **N5** Answer an unsupported PFCP version with Version Not Supported
  Response.
- [x] **N6** Offending IE in responses with Mandatory IE missing/incorrect;
  Failed Rule ID with Rule creation/modification failure. Done for node
  messages and session rules.
- [x] **N7** The UPF's F-SEID and Node ID carry the N4 address, not N3's,
  when N4 is bound to the unspecified address (`n4.address`, from
  `EP_N4` in a VNF).
- [x] **N8** An SMF that restarted keeps its sessions when its Association
  Setup Request carries PFCP Session Retention Information (for SMF F13).

## P3: Session correctness

- [x] **S1** Removing the session MBR removes the datapath policer.
- [x] **S2** URRs created by a Session Modification are counted.
- [x] **S3** Remove URR, with its final Usage Report in the Modification
  Response (§7.5.5).
- [x] **S4** Query URR / QAURR: immediate usage reports in the response.
- [x] **S5** A rejected modification changes nothing (validate, then apply).
- [x] **S6** Rejections for a known session carry the SMF's SEID.
- [x] **S7** Update PDR (PDI, FAR ID, QER IDs, URR IDs, precedence).
- [x] **S8** Gate Status (UL/DL) of Create/Update QER; closed gates drop.
- [x] **S9** TEID allocation skips 0 and TEIDs in use; freed TEIDs reused.
- [x] **S10** Update URR: new period and triggers, not just the quota.
- [ ] **S11** Moved to D11 (it needs the XDP programs to know GBR flows).
- [x] **S12** Change of CP F-SEID in a Session Modification.

## P4: Reporting and charging

- [x] **R1** Retransmit Session Report Requests (T1/N1, §6.4); act on the
  Report Response's cause (context not found: delete the session).
- [x] **R2** Send reports to the CP F-SEID's address (at the port the SMF
  sends from, PFCP's for a real SMF).
- [x] **R3** URRs measure the PDRs that list them (per rating group), not the
  whole session: the XDP programs count by UE and QoS flow, and a URR sums
  the flows and directions of its PDRs (the whole session if no PDR lists
  it).
- [x] **R4a** Reporting triggers: only those the URR asks for (a used-up
  quota still stops traffic); volume threshold (VOLTH).
- [x] **R4b** Time-based: DURAT measurement (paused after the Inactivity
  Detection Time), TIMTH, TIMQU, QUHTI; Start/Stop of Traffic (stop after
  the Inactivity Detection Time); linked URRs (LIUSA).
- [x] **R5** Volume quota and threshold per direction (ULVOL/DLVOL).
- [x] **R6** BAR: Create/Update/Remove BAR, DL Buffering Duration, Suggested
  Buffering Packets Count, DROBU from the Report Response.
- [x] **R7** DL Data Service Information (QFI, PPI) in Downlink Data Reports.

## P5: Datapath

- [x] **D1** Downlink MTU: encapsulated packets must fit N3 (with the SMF's
  IPv4 Link MTU to the UE, TS 24.501 PCO).
- [x] **D2** PDR precedence, not most-specific filter, for downlink.
- [x] **D3** Uplink PDR matching with SDF filters; QFI checked against the
  session's QoS flows (a G-PDU marked with a flow's QFI must match that
  flow's uplink filters; the default QFI is accepted for any traffic, as
  gNBs that do not apply QoS rules mark).
- [x] **D4** GTP-U extension headers: longer UL PDU Session Information
  (TS 38.415), comprehension-required bit, Supported Extension Headers
  Notification.
- [x] **D5** Uplink: outer destination must be the N3 address; outer IPv4
  fragments handled.
- [x] **D6** Transport Level Marking (outer DSCP) from the FAR.
- [x] **D7** Network Instance: several N6 networks / DNNs. The first
  `EP_N6` is the default; each other one serves the Network Instances its
  vendor data lists (`n6-network-instances`; TS 28.541 does not say which
  data network an `EP_N6` serves). A session's uplink is routed by its
  FAR's (or downlink PDR's) Network Instance; XDP runs on every N6.
- [x] **D8** Outer Header Removal honoured as given.
- [x] **D9** Routed N3: next hop through the routing table.
- [ ] **D10** Duplicating Parameters (DUPL): with lawful interception (F11),
  which defines where copies go and in what form.
- [x] **D11** Session-AMBR limits non-GBR flows only (TS 23.501 §5.7.2.6).

## P6: Features

- [x] **F1** IPv6 and IPv4v6 PDU sessions (N3, N6, UE IP Address V6): in
  steps, ADR 0007: sessions, datapath, Router Advertisements from the SMF,
  CHV6, IPv6 SDF filters, Router Solicitations to the SMF, and N3 and N9
  over IPv6 (dual-stack N3, IPv6 F-TEIDs and Outer Header Creation, IPv6
  tunnels decapsulated and encapsulated in XDP with the UDP checksum, IPv6
  next hops; the SMF asks for both families and carries 32, 128 or
  160-bit NGAP Transport Layer Addresses).
- [x] **F2** UE IP address allocation by the UPF (CHV4, and CHV6 for /64s
  with F1), from the `ipv4AddressRanges` and `ipv6PrefixRanges` of
  `upfInfo`'s DNNs (TS 28.541); UEIP advertised.
- [x] **F3** N9 and the uplink classifier: tunnels re-encapsulated in XDP
  (to a PSA, from a PSA to the gNB, indirect forwarding); an uplink
  classifier routes its filters' traffic out locally or to one remote PSA.
  N9 shares N3's interface and address. The IPv6 branching point comes with
  F1.
- [x] **F4** Reflective QoS (RQI) and Paging Policy Indicator: a QER's RQI
  (TS 29.244 §8.2.88) and PPI (§8.2.116) go into the DL PDU session
  information of its packets (TS 38.415 §5.5.2.1; a PPI makes the PDU
  session container two units long), in XDP and from userspace. The SMF
  can ask for them on the default flow's QER. The CI datapath test checks
  them over an IPv6 N3.
- [ ] **F5** GBR enforcement, packet rate, QoS monitoring.
  - [x] Packet rate (§5.4.15): the QER's uplink and downlink rates, the
    additional rates sharing their window, counted per session in XDP; a
    Packet Rate Status applies first until its validity time; Query Packet
    Rate Status answered with the status from before the request's
    changes; reported at release with RCSR. Up to two rated QERs a
    direction. The SMF sets it for small data rate control.
  - [x] GBR: QoS control enforces the maximum authorized QoS (§5.4.4); a
    GBR flow's QER is policed to its MBR and kept out of the Session-AMBR,
    and its GBR guarantee is the RAN's scheduling. Nothing more for the
    UPF.
  - [ ] QoS monitoring (§5.24, §5.39): design in ADR 0008, built in steps:
    - [x] SRRs and data rate (QMDRM): Create, Update (the list replaced)
      and Remove SRR; each flow's rate over a 2 s averaging window from
      the datapath's counts; periodic and event triggered reports (with
      the Minimum Wait Time) in Session Report Requests (SESR); what stops
      is reported, at release in the Deletion Response.
    - [x] GTP-U path delay (GPQM): GTP-U Path QoS Control Information in
      Association Setup and Update (replaced; null length stops it), for
      named peers or every N3/N9 peer of the sessions' FARs; an Echo
      Request per path (and DSCP) each second from userspace sockets,
      delay RTT/2; immediate, periodic and threshold reports (average,
      minimum, maximum over the last 10 echoes, with the Minimum Waiting
      Time) in Node Report Requests. The GTPUPM use of path delays
      (Transport Delay Reporting on UL PDRs) comes with QFQM.
    - [x] Per flow packet delay with QMP (QFQM): DL, UL and round trip
      for SRRs that request them; a dummy G-PDU with QMP and the DL
      Sending Time Stamp down each measured flow's tunnel each second;
      the gNB's UL answer (passed up by XDP) gives the N3 round trip
      without clock synchronisation, plus the RAN's delay results;
      periodic and threshold reports, and a measurement failure for a
      period with no answer. GTPUPM is not built.
    - [ ] Congestion, available bitrate, direct and UE level reporting.
- [x] **F6** Application detection: PFD Management, Application ID. PDRs
  with an Application ID match its PFDs' flow descriptions (as SDF filters;
  URL and domain PFDs need DPI, which XDP does not do, and are left out);
  start and stop reports carry the Application Detection Information.
- [ ] **F7** Traffic steering and N6 tunnelling: design in ADR 0009, built
  in steps:
  - [x] Forwarding policies (TRST): steering to N6-LAN by XDP redirect,
    return traffic from N6-LAN.
  - [x] N6 tunnelling: IP-in-IP and UDP/IP Outer Header Creation and
    Removal on N6.
  - [x] Traffic redirection (TREU) to an IPv4 address.
  - [x] UDP/IPv6 N6 tunnels.
  - [ ] IP-in-IPv6, IPv6 redirection, AFSFC metadata, Header Enrichment.
- [x] **F8** Ethernet and Unstructured PDU sessions: design in ADR 0010,
  built in steps:
  - [x] Session types: SMF accepts Ethernet and Unstructured (DNN and
    subscription), N4 PDN Type; the UPF refuses them until it serves them.
  - [x] Ethernet unicast datapath: MAC learning, N6 as a layer-2
    interface (`upf_n6_ethernet`).
  - [x] Broadcast and multicast flooding, ARP and Neighbour Discovery
    proxying.
  - [x] MAC address reporting (MACAR, Ethernet Inactivity Timer), Ethernet
    Context Information; the SMF reports addresses to the PCF
    (`UE_MAC_CH`).
  - [x] Ethernet Packet Filters: downlink QoS flows by the peer's MAC
    address, Ethertype and VLAN ID, from the PCF's PCC rules
    (`ethFlowDescription`) through the SMF.
  - [x] Unstructured sessions over UDP/IPv6 N6 tunnels: the SMF's
    `unstructured-server`, payloads unparsed both ways.
- [x] **F9** Framed Routing: design in ADR 0011. Framed-Route and
  Framed-IPv6-Route (FRRT) from the subscription through the SMF;
  longest-prefix downlink to the session, and the uplink source check;
  the PCF's BSF binding carries them.
- [x] **F10** Node-level PFCP: design in ADR 0012. GTP-U path
  supervision by Echo Request (vsData `gtpu-echo-interval-ms`,
  `gtpu-t3-ms`, `gtpu-n3`), reported per SMF with Node Report UPFR and
  UPRR; Session Set Modification moves sessions to an alternative SMF;
  load and overload control (LOAD, OVRL) from `max-sessions` and
  `overload-threshold`, and the SMF sheds that share of new PDU sessions
  with 5GSM cause #26.
- [ ] **F11** Redundant transmission (URLLC), ATSSS, TSN, 5G LAN, MBS,
  lawful interception: each its own design first.
  - [x] Redundant transmission on N3 (§5.24.2): design in ADR 0013. A
    second uplink F-TEID, duplicates eliminated by UL QFI Sequence
    Number in XDP (EDRT); downlink numbered and copied down a second
    tunnel (DFRT); the SMF sets it up per session for `redundant-5qis`,
    over N2 too. RTTL (transport layer) is not claimed.
  - [x] ATSSS (§5.20): design in ADR 0014. ATSSS-LL with every steering
    mode (Active-Standby, Smallest Delay, Load Balancing, Priority-based;
    thresholds, UE assistance) applied per downlink flow in XDP; MARs,
    per-access UL PDRs and usage, ATSSS control parameters; the PMF
    (echo and RTT, access reports, PLR, UAD/UAT) with SRR access
    availability reports; the SMF builds MA PDU sessions over N4 for
    `maRequestInd` when vsData `atsss` and the subscription allow.
    MPTCP, MPQUIC and Redundant steering are not supported; the NAS
    ATSSS container is not sent yet.
  - [x] TSN (§5.26): design in ADR 0015. An Ethernet data network can
    be a 5GS TSN bridge (vsData `tsn-bridges`: Bridge ID, NW-TT port,
    DS-TT port range); Create Bridge/Router Info gives a session a DS-TT
    port. The NW-TT answers TS 24.539 port and user plane node
    management (UMIC, PMIC): capabilities, LLDP (802.1AB agent on the
    data network's interface, neighbour reads), traffic class table,
    txPropagationDelay, static filtering entries (to a session's DS-TT
    port or the NW-TT port), subscriptions with notifications in TMIR
    reports until acknowledged. The SMF asks for the bridge on `tsc`
    DNNs and relays the containers to and from the PCF
    (TSN_BRIDGE_INFO). gPTP, gate control, PSFP and the DS-TT/NAS side
    are not supported.
  - [ ] 5G LAN.
  - [ ] MBS.
  - [ ] Lawful interception.
- [ ] **F12** Redirect Information in the FAR (IPv4/URL redirection), for
  the PCF's redirection of a PCC rule's traffic (SMF P4).
- [ ] **F13** Register at the NRF, with `upfInfo` (S-NSSAIs, DNNs, N3
  and N6 interfaces), so that SMFs discover it (SMF F4b).
