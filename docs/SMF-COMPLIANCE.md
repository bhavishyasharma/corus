# SMF compliance work

What the SMF (`nf/smf`) lacks or gets wrong against TS 23.502, TS 29.502
(Nsmf_PDUSession), TS 29.244 (N4), TS 24.501 (5GSM), TS 38.413 (N2 SM
information), TS 29.512 (SM policy), TS 32.255/32.291 (charging), TS 29.503
(UDM) and TS 23.527 (restoration), from an audit on 2026-12-06. Items are in
the order we intend to do them. Tick an item when it lands, with the commit.

Items that need the UPF too name the item in
[UPF-COMPLIANCE.md](UPF-COMPLIANCE.md) (as "UPF R4b").

## P1: Session and N4 correctness

- [x] **C1** Detect retransmitted PFCP requests from the UPF (TS 29.244
  §6.4): a Session Report Request with a sequence number already answered
  gets the same response again, and its usage is not counted or charged
  twice. (The UPF retransmits: UPF R1.)
- [x] **C2** UPF restart and failure (TS 23.527 §4.4, TS 29.244 §6.2.2,
  §6.2.6): send Heartbeats; compare the UPF's Recovery Time Stamp in
  Heartbeats and Association Setup; on a restart or no answer, release the
  UPF's PDU sessions (network-requested release) and set up the association
  again. (UPF side: UPF N3.)
- [x] **C3** Answer the UPF's node requests (TS 29.244 §6.2.7, §6.2.8):
  Association Update (with SARR, release the association and its
  sessions), Association Release (its sessions are gone), Node Report (user
  plane path failure: logged and answered), Session Set Deletion; Version
  Not Supported for an unknown version.
  (UPF side: UPF N4, F10.)
- [x] **C4** UP Function Features from the Association Setup Response
  (TS 29.244 §8.2.25): without FTUP, the SMF allocates N3 F-TEIDs itself
  instead of CHOOSE.
- [x] **C5** Reject a PDU session when the UDM cannot be asked for the
  subscription (TS 23.502 §4.3.2.2.1 step 4), unless the DNN is configured
  to allow local policy; today it proceeds with the DNN's settings.
- [x] **C6** A DNN is served only in the slices it is configured for; with
  no DNN in the request, the subscription's default DNN
  (`defaultDnnIndicator`), not the first configured.
- [x] **C7** An Initial Request for a SUPI and PDU Session ID that already
  has an SM context releases the old context first (TS 23.502 §4.3.2.2.1
  step 3); today the old PFCP session, address and policy association leak.
- [x] **C8** Network-requested release with the user plane down (TS 23.502
  §4.3.4.2 step 3b): the PDU SESSION RELEASE COMMAND goes to the AMF with
  the skip indicator instead of a silent local release; for a UE in
  CM-IDLE the AMF answers `N1_MSG_NOT_TRANSFERRED` without paging (it
  used to drop the N1 message and page), the SMF releases the session and
  notifies the AMF (C9), and the UE learns it from the PDU session status.
- [x] **C9** Nsmf_PDUSession_SMContextStatusNotify (TS 29.502 §5.2.2.5) to
  the AMF's `smContextStatusUri` whenever the SMF releases an SM context on
  its own; the AMF serves the callback and forgets the session.
- [x] **C10** A new `servingNfId` and `smContextStatusUri` in an
  SmContextUpdateData replace the stored ones (TS 29.502 §5.2.2.3.1), so
  N1N2 transfers and status notifications reach the new AMF after an AMF
  change. (`servingNetwork` and `anType` matter with roaming and non-3GPP
  access: F7, F12.)
- [x] **C11** User plane security policy (TS 33.501 §6.6.1): the Security
  Indication in the PDU Session Resource Setup Request Transfer, from the
  subscription's `upSecurity` or the DNN's configuration, honouring the UE's
  integrity protection maximum data rate.
- [x] **C12** Act on a GTP-U Error Indication report: for the session's
  current gNB tunnel, buffer the downlink and forget the tunnel, so the
  next downlink data sets the user plane up again through the AMF (paging
  if need be); reports for older tunnels are ignored. (UPF side: UPF G3;
  this is UPF G4.)
- [ ] **C13** A failed PDU Session Resource Setup (`PDU_RES_SETUP_FAIL`):
  check TS 38.413 §8.2.1 and TS 23.502 §4.3.2.2.1 on whether the UE got the
  ACCEPT; if it may have, release the session towards the UE, with the AMF
  keeping the session until then. Today both the SMF and the AMF release it
  locally (the SMF now notifies the AMF).

## P2: 5GSM (TS 24.501)

- [x] **M1** Read the requested PDU session type and SSC mode: IPv4v6 is
  accepted as IPv4 with cause #50; IPv6 rejected with #50; Ethernet and
  Unstructured with #28; SSC modes other than 1 rejected with #68 (until F1,
  F2, F3).
- [x] **M2** UE-requested PDU session modification (§6.4.2, TS 23.502
  §4.3.3.2): what the UE reports (capabilities) is accepted with a
  MODIFICATION COMMAND; requested QoS is rejected (#32) until the PCF is
  asked (P2); never an SBI error.
- [x] **M3** 5GSM STATUS: sent for unknown or unexpected messages (#97,
  #98); a received one acted on (#43 releases the session locally).
- [x] **M4** T3591 and T3592: retransmit PDU SESSION MODIFICATION COMMAND
  and RELEASE COMMAND (§6.3.2, §6.3.3), and give up as the spec says.
- [ ] **M5** PDU SESSION MODIFICATION COMMAND REJECT: the SMF's record of
  what the UE has is restored (with M4); still to do with P2: report the
  failure to the PCF (rule reports) and undo at the UPF as it decides.
- [x] **M6** Extended PCO only with the containers the UE asked for; add
  IPv4 Link MTU (per DNN, default 1400; with UPF D1) and P-CSCF;
  Always-on PDU session indication when requested (§6.4.1.3): not
  allowed, as the AMF does not re-activate always-on sessions.
- [x] **M7** UE-requested release: release the N4 session and the address
  before sending the RELEASE COMMAND (TS 23.502 §4.3.4.2 step 2).

## P3: N2 SM information (TS 38.413, TS 29.502)

- [x] **R1** QoS flows the gNB failed to set up or released (setup
  response, path switch, handover acknowledge, modify response, notify)
  are removed with their PCC rules, at the UPF and the UE; without its
  default QoS flow the session is released. Telling the PCF waits for P2
  (rule reports).
- [x] **R2** Handle `PDU_RES_MOD_FAIL`, `PDU_RES_NTY` and `PDU_RES_NTY_REL`
  (the AMF now forwards PDU Session Resource Notify), `PDU_RES_MOD_IND`
  (gNB-initiated modification, answered with `PDU_RES_MOD_CFM`; the AMF
  sends Modify Confirm), `PATH_SWITCH_SETUP_FAIL` and
  `HANDOVER_RES_ALLOC_FAIL` (the AMF sends them instead of deciding
  itself; the SMF deactivates the session's user plane). GBR (not)
  fulfilled is logged until the PCF hears it (P2).
- [x] **R3** Additional DL QoS flow per TNL information (dual
  connectivity): a FAR per additional tunnel, with its flows' downlink
  PDRs on it, from setup response, modify response and modify
  indication; dropped before the user plane is deactivated or moved by a
  handover.

## P4: Policy (TS 29.512, TS 23.503)

- [ ] **P1** `{notificationUri}/terminate` (§4.2.3.3): the PCF ends the
  association; the SMF releases the session.
- [ ] **P2** Npcf_SMPolicyControl_Update (§4.2.4): Policy Control Request
  Triggers, `revalidationTime`, and rule reports for PCC rules that could
  not be installed or enforced.
- [ ] **P3** Answer UpdateNotify with what was enforced: 200 with a partial
  success report, or an error report (§4.2.3.2).
- [ ] **P4** The rest of the decision: `traffContDecs` (gating, redirect),
  `chgDecs`, `umDecs`, `conds`; ARP pre-emption from the subscription and
  the decision, not fixed.

## P5: Charging (TS 32.255, TS 32.291)

- [ ] **H1** `notifyUri` in ChargingDataRequest and the callback:
  re-authorisation and abort from the CHF.
- [ ] **H2** Quota management: volume quota threshold (VOLTH, UPF R4a),
  validity time and quota holding time (UPF R4b), so quotas renew before
  traffic stops.
- [ ] **H3** Failure handling configurable (TS 32.290: CONTINUE, TERMINATE,
  RETRY_AND_TERMINATE) for the initial and later requests.
- [ ] **H4** A unique Charging ID per session, not the SEID's low 32 bits.
- [ ] **H5** Rating groups and online/offline per PCC rule, from the
  decision's `chgDecs` (UPF R3).
- [ ] **H6** Time-based usage (UPF R4b) and charging-condition changes (QoS
  and Session-AMBR changes) in the used unit containers.

## P6: UDM and NRF

- [ ] **U1** Nudm_UECM Registration of the SMF for each PDU session, and
  Deregistration at release (TS 23.502 §4.3.2.2.1 step 4, §4.3.4.2).
- [ ] **U2** Nudm_SDM Subscribe to sm-data changes; a change is applied as
  for a policy update; Unsubscribe at release.
- [ ] **U3** The rest of the subscription: allowed PDU session types and SSC
  modes, `staticIpAddress`, `upSecurity`, charging characteristics.
- [ ] **U4** `smfInfo` (S-NSSAIs and DNNs) in the SMF's NF profile (TS
  29.510), so AMFs select it by slice and DNN.

## P7: Features

- [ ] **F1** IPv6 and IPv4v6 PDU sessions (router advertisement, prefix
  delegation; UPF F1).
- [ ] **F2** Ethernet and Unstructured PDU sessions (UPF F8).
- [ ] **F3** SSC modes 2 and 3.
- [ ] **F4** Several UPFs: selection by DNN, slice and location (TS 23.501
  §6.3.3), discovered through the NRF.
- [ ] **F5** Uplink classifier, branching point, I-UPF and N9; handover with
  a UPF change (UPF F3).
- [ ] **F6** SM context retrieve (AMF relocation, N26) and `send-mo-data`.
- [ ] **F7** Home-routed roaming: the `pdu-sessions` resource (H-SMF and
  V-SMF).
- [ ] **F8** Nsmf_EventExposure (TS 29.508), for the NEF and NWDAF.
- [ ] **F9** LADN and emergency PDU sessions.
- [ ] **F10** Secondary authentication with a DN-AAA (PDU SESSION
  AUTHENTICATION, TS 23.502 §4.3.2.3).
- [ ] **F11** EPS interworking (SMF+PGW-C) and I-SMF.
- [ ] **F12** MA PDU sessions (ATSSS) and redundant PDU sessions (UPF F11).
- [ ] **F13** SM contexts stored outside the process (UDSF), restored after
  an SMF restart (TS 23.527).
