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
- [x] **G4** The SMF acts on an ERIR (TS 23.527): see
  [SMF-COMPLIANCE.md](SMF-COMPLIANCE.md) C12.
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
  (§6.2.8); answer PFD Management and Session Set Modification with a
  cause rather than not at all. Also fixed: `corus_pfcp::is_request` took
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
- [ ] **R3** URRs measure the PDRs that list them (per rating group), not the
  whole session. Needs per-flow counts in the XDP programs (with D2, D3).
  For SMF H5.
- [x] **R4a** Reporting triggers: only those the URR asks for (a used-up
  quota still stops traffic); volume threshold (VOLTH).
- [ ] **R4b** Time-based: DURAT measurement, TIMTH, TIMQU, QUHTI; Start/Stop
  of Traffic; linked URRs. For SMF H6b.
- [x] **R5** Volume quota and threshold per direction (ULVOL/DLVOL).
- [ ] **R6** BAR: Create/Update/Remove BAR, DL Buffering Duration, Suggested
  Buffering Packets Count, DROBU from the Report Response.
- [ ] **R7** DL Data Service Information (QFI, PPI) in Downlink Data Reports.

## P5: Datapath

- [ ] **D1** Downlink MTU: encapsulated packets must fit N3 (with the SMF's
  IPv4 Link MTU to the UE, TS 24.501 PCO).
- [ ] **D2** PDR precedence, not most-specific filter, for downlink.
- [ ] **D3** Uplink PDR matching with SDF filters; QFI checked against the
  session's QoS flows.
- [ ] **D4** GTP-U extension headers: longer UL PDU Session Information
  (TS 38.415), comprehension-required bit, Supported Extension Headers
  Notification.
- [ ] **D5** Uplink: outer destination must be the N3 address; outer IPv4
  fragments handled.
- [ ] **D6** Transport Level Marking (outer DSCP) from the FAR.
- [ ] **D7** Network Instance: several N6 networks / DNNs.
- [ ] **D8** Outer Header Removal honoured as given.
- [ ] **D9** Routed N3: next hop through the routing table.
- [ ] **D10** Duplicating Parameters (DUPL).
- [ ] **D11** Session-AMBR limits non-GBR flows only (TS 23.501 §5.7.2.6).

## P6: Features

- [ ] **F1** IPv6 and IPv4v6 PDU sessions (N3, N6, UE IP Address V6).
- [ ] **F2** UE IP address allocation by the UPF (CHV4/CHV6).
- [ ] **F3** N9, uplink classifier and branching point, several PSAs.
- [ ] **F4** Reflective QoS (RQI) and Paging Policy Indicator.
- [ ] **F5** GBR enforcement, packet rate, QoS monitoring.
- [ ] **F6** Application detection: PFD Management, Application ID.
- [ ] **F7** Traffic steering and N6 tunnelling.
- [ ] **F8** Ethernet and Unstructured PDU sessions.
- [ ] **F9** Framed Routing.
- [ ] **F10** Node Report (user plane path failure), Session Set
  Modification, load and overload control.
- [ ] **F11** Redundant transmission (URLLC), ATSSS, TSN, 5G LAN, MBS,
  lawful interception: each its own design first.
- [ ] **F12** Redirect Information in the FAR (IPv4/URL redirection), for
  the PCF's redirection of a PCC rule's traffic (SMF P4).
- [ ] **F13** Register at the NRF, with `upfInfo` (S-NSSAIs, DNNs, N3
  and N6 interfaces), so that SMFs discover it (SMF F4b).