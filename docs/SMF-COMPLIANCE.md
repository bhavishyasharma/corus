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
- [x] **C13** A failed PDU Session Resource Setup (`PDU_RES_SETUP_FAIL`):
  the UE may have got the ACCEPT, so the SMF releases the session towards
  it (RELEASE COMMAND, #26, as NAS alone; a UE without the session
  completes the release too) and removes it on the answer; the AMF keeps
  the session until the SMF's SM context status says it is released.

## P2: 5GSM (TS 24.501)

- [x] **M1** Read the requested PDU session type and SSC mode: IPv4v6 is
  accepted as IPv4 with cause #50; IPv6 rejected with #50; Ethernet and
  Unstructured with #28; SSC modes other than 1 rejected with #68 (until F1,
  F2, F3; since F3, the SSC mode is selected as ADR 0018 says).
- [x] **M2** UE-requested PDU session modification (§6.4.2, TS 23.502
  §4.3.3.2): what the UE reports (capabilities) is accepted with a
  MODIFICATION COMMAND; requested QoS is rejected (#32) until the PCF is
  asked (P2); never an SBI error.
- [x] **M3** 5GSM STATUS: sent for unknown or unexpected messages (#97,
  #98); a received one acted on (#43 releases the session locally).
- [x] **M4** T3591 and T3592: retransmit PDU SESSION MODIFICATION COMMAND
  and RELEASE COMMAND (§6.3.2, §6.3.3), and give up as the spec says.
- [x] **M5** PDU SESSION MODIFICATION COMMAND REJECT (and no answer, or
  the gNB's Modify Failure): the UE keeps what it had and so does the
  session. Rules the command created go, rules it changed go back, at the
  UPF and (N2 only) at the gNB; removals stay. The PCF gets rule reports
  (new rules INACTIVE, changed ones ACTIVE, RES_ALLO_FAIL) and a session
  rule report if the Session-AMBR or default QoS change was refused.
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
  fulfilled goes to the PCF with QOS_NOTIF (P2).
- [x] **R3** Additional DL QoS flow per TNL information (dual
  connectivity): a FAR per additional tunnel, with its flows' downlink
  PDRs on it, from setup response, modify response and modify
  indication; dropped before the user plane is deactivated or moved by a
  handover.

## P4: Policy (TS 29.512, TS 23.503)

- [x] **P1** `{notificationUri}/terminate` (§4.2.3): the PCF ends the
  association; the SMF releases the session (#36), which deletes the
  association.
- [x] **P2** Npcf_SMPolicyControl_Update (§4.2.4), and the decision it
  answers with enforced. Rule reports for PCC rules not enforced: those
  the SMF cannot parse or bind at creation, those the gNB failed or
  released, those the UPF refused. Triggers reported when the PCF
  subscribed to them: RE_TIMEOUT at `revalidationTime`, SUCC_RES_ALLO for
  the rules in `lastReqRuleData`, QOS_NOTIF from the gNB's GBR
  notifications (with notification control asked of the gNB for `qnc`
  flows), SCNN_CH on an AMF change.
- [x] **P2b** RES_MO_RE: UE-requested QoS (requested QoS rules and flow
  descriptions) to the PCF as `ueInitResReq`, when the PCF armed the
  trigger, and the UE answered from its decision: a MODIFICATION COMMAND
  with the request's PTI, or a REJECT (#31) if nothing was granted; one
  rule operation per request, creating a rule or deleting one. The PCF
  grants the 5QIs configured for UE requests (`ue-requests`), a GBR one up
  to a bit rate limit. (SE_AMBR_CH and DEF_QOS_CH came with U2.)
- [x] **P2c** The other requested rule operations: modify a rule by
  adding, replacing or deleting packet filters (by the IDs the UE has;
  not all of them, else #44), or without them (precedence, QoS); several
  operations in one request, each a `ueInitResReq` to the PCF in turn,
  answered in one MODIFICATION COMMAND; a requested QoS flow description
  alone modifies or deletes the PCC rules on its flow. The PCF authorises
  these on the rules the UE created, re-checking any QoS asked for. Two
  `RuleOperation` values carry a stray space in TS 29.512's OpenAPI: the
  SMF sends them without it, and the PCF takes either.
- [x] **P3** UpdateNotify enforced at the UPF before the answer: 204, or
  200 with a PartialSuccessReport (PCC_RULE_EVENT) and the rule reports.
  What the UE and gNB then refuse goes in an update (P2, M5).
- [x] **P4** The rest of the decision. Traffic control data: gating by
  `flowStatus` (a closed direction's PDRs also point at a QER with both
  gates closed); uplink traffic steering (`trafficSteeringPolIdUl`, a
  Forwarding Policy) and redirection, from main (ADR 0009); downlink
  steering is reported as not enforced; `routeToLocs` is local breakout
  at an uplink classifier (F5). Condition data: rules wait for
  their activation time and go at their deactivation time. ARP
  pre-emption capability and vulnerability from the subscription and the
  decision, to the gNB. `chgDecs` and `umDecs` are charging and usage
  monitoring: H5, H2 and H6.

## P5: Charging (TS 32.255, TS 32.291)

- [x] **H1** `notifyUri` in the initial ChargingDataRequest and the
  callback: REAUTHORIZATION has the SMF take the usage so far (Query URR),
  report it (FORCED_REAUTHORISATION) and ask for quota; ABORT_CHARGING
  releases the PDU session, with no release to the CHF.
- [x] **H2** Quota management: the volume quota threshold goes to the UPF
  as VOLTH (re-armed after every report, as the UPF counts it from its
  last report), and reached, the SMF asks for more (QUOTA_THRESHOLD)
  while traffic goes on. Validity time: at its end the SMF reports the
  usage so far and asks again (VALIDITY_TIME). Quota holding time: H6b.
- [x] **H3** Failure handling configurable (`charging-failure-handling`:
  CONTINUE, TERMINATE, RETRY_AND_TERMINATE, TS 32.290) for the initial
  and later requests; a CHF that answers 403 refuses whatever it says.
- [x] **H4** A Charging ID per session, unique in the SMF (a counter from
  a random start), not the SEID's low 32 bits.
- [x] **H5** Rating groups and online/offline per PCC rule, from the
  decision's `chgDecs`, and usage monitoring from `umDecs` (US_RE): a URR
  per rating group on the rules' PDRs. Design in ADR 0017. Built in steps:
  - [x] Rating groups, offline: a URR per charging key, usage to the CHF
    per rating group (and service).
  - [x] Online per rating group: quotas, thresholds, validity and final
    units per key.
  - [x] Usage monitoring (`umDecs`, US_RE, `lastReqUsageData`).
- [x] **H6** Charging-condition changes: a new Session-AMBR
  (SESSION_AMBR_CHANGE) or default QoS (QOS_CHANGE) closes the usage so
  far, taken from the UPF (Query URR) before the change.
- [x] **H6b** Time-based usage and quota holding time (DURAT, TIMTH,
  TIMQU, QUHTI), and the QHT trigger. Charging and monitoring URRs
  measure duration. A grant of time (`grantedUnit.time`, with
  `timeQuotaThreshold`) goes to the URR as Time Quota and Time Threshold;
  the time used goes to the CHF (`time` in the used unit container) for
  time-metered keys and time quotas. At the quota holding time the UPF
  reports (QUHTI): the SMF reports QHT, gives the quota back and has the
  UPF report the start of traffic (START), then asks for units. Usage
  monitoring by time: `timeThreshold`, `nextTimeThreshold` and
  `inactivityTime` go to the monitoring URR (TIMTH, Inactivity Detection
  Time), and reports carry `timeUsage` and `nextTimeUsage`.
- [ ] **H7** Secondary RAT usage (TS 23.502 §4.21, TS 32.255 §5.2.2.11):
  the AMF forwards the gNB's report (`SECONDARY_RAT_USAGE`, AMF S7); the
  SMF decodes its session volumes and logs them, but does not yet send
  them to the CHF (`nGApSecondaryRATUsageReport`, NG-RAN secondary RAT
  usage trigger) or the PCF.

## P6: UDM and NRF

- [x] **U1** Nudm_UECM Registration of the SMF for each PDU session, and
  Deregistration at release (TS 23.502 §4.3.2.2.1 step 4, §4.3.4.2). The
  UDM keeps it in the UDR (`context-data/smf-registrations/{pduSessionId}`)
  and offers RetrieveSmfRegistration and GetSmfRegistration too.
- [x] **U2** Nudm_SDM Subscribe to sm-data changes (for the session's
  slice and DNN), Unsubscribe at release. The UDM subscribes at the UDR
  (`subscription-data/subs-to-notify`, with the SDM subscription in it;
  the UDR follows the store's change feed, so provisioning writes count)
  and passes changes on as a `ModificationNotification`. With a PCF, a
  new Session-AMBR or default QoS is reported when armed (SE_AMBR_CH,
  DEF_QOS_CH, with `subsSessAmbr`, `subsDefQos`) and the PCF's answer
  enforced; without one, the subscription is applied as a decision would
  be. A DNN no longer subscribed releases the session (#36).
- [x] **U3** The rest of the subscription: allowed PDU session types (IPv4,
  or IPv4v6 of which the SMF gives IPv4; else #51 if only IPv6, #28) and
  SSC modes (the requested one if allowed, else the default: F3); `staticIpAddress` (the UE's IPv4
  address, claimed from the pool if it is the pool's); `upSecurity` (P2);
  `3gppChargingCharacteristics` to the CHF (`HOME_DEFAULT`).
- [x] **U4** `smfInfo` (S-NSSAIs and DNNs, 3GPP access) in the SMF's NF
  profile (TS 29.510); the NRF matches discovery by DNN against it. The
  AMF does not yet discover SMFs by slice and DNN: an AMF item.
- [x] **U5** The UDM's deregistration notification (TS 29.503
  §5.3.2.3.2, for UDM D7 in [UDM-COMPLIANCE.md](UDM-COMPLIANCE.md)): a
  `deregCallbackUri` in the SMF registration, and on
  `SMF_CONTEXT_TRANSFERRED` or `DUPLICATE_PDU_SESSION` the session
  released without an SM context status notification to the AMF; on
  `PDU_SESSION_REACTIVATION_REQUIRED` a network-requested release with
  #39 (reactivation requested). Done: the callback is
  `/nsmf-callback/v1/udm-dereg-notify/{smContextRef}`. When another SMF
  has the session, its registration at the UDM is left alone; any other
  reason is a network-requested release with #36. Not done: handing the SM
  context to the new SMF on `SMF_CONTEXT_TRANSFERRED` (the session is
  released here with its PCF and CHF sessions).

## P7: Features

- [x] **F1** IPv6 and IPv4v6 PDU sessions (ADR 0007, from main): a /64
  per session from the DNN's `ipv6-pool`, the PDU session type from what
  the UE asks, the DNN serves and the subscription allows (#50, #51 when
  narrower), IPv6 DNS servers in the extended PCO, Router Advertisements
  over the UPF's CP-function tunnel, dual-stack N3; framed routes from the
  subscription (ADR 0011). The address events carry the prefix.
- [x] **F1b** IPv6 prefix delegation (TS 23.501 §5.8.2.2.4, DHCPv6) and
  a static IPv6 prefix from the subscription (ADR 0007). The SMF is the
  DHCPv6 server: the UE's messages come over the user plane (PDR 8 to the
  CP function), and a prefix of the DNN's `ipv6-delegation-pool` (/56 by
  default) is delegated per session, routed by the UPF as a framed route
  and reported to the PCF (UE_IP_CH, `addIpv6AddrPrefixes`). The
  subscription's `staticIpAddress` IPv6 prefix becomes the session's /64.
  Not done: relaying to an external DHCPv6 server, and the delegated
  prefix in the UE_IP_CH event exposure.
- [x] **F2** Ethernet and Unstructured PDU sessions (ADR 0010, from main):
  Ethernet flows in PCC rules, MAC addresses behind the UE reported to
  the PCF (UE_MAC_CH), Unstructured sessions over an N6 tunnel; TSN
  bridges for TSC DNNs (ADR 0015). URR 1 keeps MAC address reporting when
  a new quota replaces its triggers.
- [x] **F3** SSC modes 2 and 3 (ADR 0018). The SSC mode is selected from
  the UE's request and the subscription (the default when the requested
  one is not allowed; SSC mode 1 for emergency sessions), and goes in the
  accept, to the CHF and in events. After a path switch or handover into
  an area the anchor does not serve and another UPF does: SSC mode 2
  releases the session with #39; SSC mode 3 sends a MODIFICATION COMMAND
  with #39 and the address lifetime (`ssc-mode-3-lifetime`), and releases
  the old session when it ends. The AMF passes the UE's Old PDU session
  ID on (`oldPduSessionId`), and the new session avoids the old anchor.
  Not done: SSC mode 3 with IPv6 multi-homing (F5b).
- [x] **F4** Several UPFs (`[[upfs]]`), on one N4 endpoint: selection by
  DNN, slice and the UE's tracking area (from `ueLocation`, which the AMF
  now sends), then the fewest sessions (TS 23.501 §6.3.3); a UPF may have
  its own address pool per DNN; a lost UPF releases only its sessions.
  In the NRM, an `EP_N4` per UPF.
- [ ] **F4b** UPFs discovered through the NRF (`upfInfo`): waits on the UPF
  registering there (UPF F13).
- [x] **F5** Uplink classifier, I-UPF and N9; handover with a UPF change.
  Design in ADR 0016; the UPF side is UPF F3. Built in steps:
  - [x] An intermediate UPF at establishment, when no UPF for the DNN
    serves the UE's tracking area: its own PFCP session relaying N3 and
    N9, the anchor's downlink to it, buffering and downlink data reports
    there; release deletes both, a lost one releases the session, kept
    contexts restore it.
  - [x] I-UPF insertion, relocation and removal at an Xn handover, from
    the UE's new tracking area; the old edge's session deleted after the
    forwarding hold.
  - [x] The same at an N2 handover, from the target's TAI: the target
    prepared with the new UPF, forwarding through the source's, the old
    one deleted after the hold; a cancel drops the prepared one.
  - [x] Uplink classifiers for DNAIs (`routeToLocs`; UPF `dnais`): the
    routed rules break out to N6 at a UPF reaching the DNAI where the UE
    is; inserted, changed and removed as the policy changes, the gNB
    told the new uplink tunnel; DNAI_STEERING_ERROR for what cannot be
    routed; UP_PATH_CH (`LATE`, source and target DNAI).
  - [x] Usage and QoS at the classifier: its URR in the session's usage
    and charging (periodic reports, queries, its last count on removal);
    the Session-AMBR and the routed flows' QERs there, the downlink from
    N6 marked with its flow's QFI; gated rules stay at the anchor.
- [ ] **F5b** The IPv6 multi-homing branching point (TS 23.501 §5.6.4.3):
  needs a branching point in the UPF first (it has none), then the SMF
  side as ADR 0016's classifier, by source prefix.
- [ ] **F6** SM context retrieve and `send-mo-data`. Waits on others:
  retrieve answers with the EPS PDN connection (`ueEpsPdnConnection`,
  required) for N26 mobility, which needs F11, and with the SM context
  for an I-SMF or V-SMF change (F11, F7); `send-mo-data` is control plane
  CIoT data (NAS to the SMF, then the NEF or UPF), which the core does not
  have.
- [x] **F7** Home-routed roaming: the `pdu-sessions` resource (H-SMF and
  V-SMF). Design in ADR 0019. Built in steps:
  - [x] H-SMF: create and release (`nf/smf/src/home.rs`): `POST
    /pdu-sessions` through the same checks and setup as `sm-contexts`,
    the anchor's downlink to `vcnTunnelInfo`, `PduSessionCreatedData`
    with the accept, `PduSessionCreateError` with the reject; `/release`;
    a status notification to `vsmfPduSessionUri` when the V-SMF cannot
    be reached for a release. A DNN with secondary authentication rejects
    home-routed sessions (`NW_REQ_PDU_SES_AUTH` is not done).
  - [x] H-SMF: modification, both ways. `/modify` from the V-SMF: the
    UE's 5GSM messages (handled as through the AMF, the answer in
    `HsmfUpdatedData`), a new `vcnTunnelInfo` (the downlink moves, with
    an end marker), a new access, flows the access network released.
    To the V-SMF's `/modify`: policy changes (`NW_REQ_PDU_SES_MOD` with
    the command, `sessionAmbr` and the flows to add, change or release)
    and releases (`NW_REQ_PDU_SES_REL`); the UE's answer in the V-SMF's
    answer ends the procedure. The V-SMF retransmits to the UE.
    `ueLocation` is not used yet.
  - [x] V-SMF (`nf/smf/src/visited.rs`): an `sm-contexts` create with
    `hSmfUri` sets up the V-UPF as an edge, creates the session at the
    H-SMF, points the V-UPF's uplink at `hcnTunnelInfo`, and sends the
    H-SMF's accept with N2 built from `qosFlowsSetupList`; the H-SMF's
    reject goes to the UE. The UE's 5GSM messages go to the H-SMF's
    `/modify`; its `/modify` callbacks (modification, release) go to the
    UE with N2 from the flows, answered with the UE's answer; its
    RELEASED notification and the AMF's release end the session at both.
    User plane deactivation and activation and path switches stay on the
    V-UPF. Not yet: a V-UPF change, flows the access network failed
    reported to the H-SMF, `ueLocation` to the H-SMF.
  - [x] The AMF's `hSmfUri` (`nf/amf/src/ue/sessions.rs`): H-SMFs are
    configured per home PLMN (`smf.home`), or discovered there through the
    home NRF and the SEPPs (ADR 0025, step 4;
    `nf/amf/tests/visited_network.rs`); a UE whose IMSI is of such a PLMN
    gets home-routed sessions, except emergency ones and DNNs its SMF
    selection data marks `lboRoamingAllowed`. `nf/amf/tests/roaming.rs`
    runs the AMF, a corus V-SMF and a corus H-SMF, each with a simulated
    UPF: set up with N9 both ways, a UE-requested release, and a release
    on deregistration.
- [x] **F7b** The rest of home-routed roaming's mobility (ADR 0019):
  - A V-UPF change: at an Xn or N2 handover to a tracking area the V-UPF
    does not serve, a new V-UPF there (its uplink to the H-UPF from the
    start), the H-SMF told its N9 tunnel (`PDU_SES_MOB`,
    `vcnTunnelInfo`), and the old V-UPF deleted a little later. If the
    H-SMF does not take it, the old V-UPF stays.
  - Flows the access network failed or released go to the H-SMF
    (`qosFlowsRelNotifyList`), which removes them and tells the UE; a
    failed default flow releases the session.
  - `ueLocation`: the V-SMF keeps the AMF's latest and sends it with
    every update to the H-SMF, which keeps the UE's tracking area.
- [x] **F8** Nsmf_EventExposure (TS 29.508), for the NEF and NWDAF:
  subscriptions created, read, replaced and deleted, for a UE (SUPI or
  GPSI) or any UE, narrowed by PDU session ID, DNN and S-NSSAI; the
  events PDU_SES_EST, PDU_SES_REL and UE_IP_CH, with immediate reports,
  `maxReportNbr`, `ONE_TIME` and `expiry`; the service in the NF profile.
- [x] **F8b** More SMF events: PLMN_CH, AC_TY_CH and RAT_TY_CH (the
  AMF's `servingNetwork`, `anType` and `ratType`, kept in the SM context;
  reported when an update changes them, and in immediate reports);
  QFI_ALLOC and QFI_DEALLOCATION (the default QoS flow at establishment
  and release, PCC rule flows as they come and go, flows the gNB or the
  UE refused); DDDS, `BUFFERED` when the UPF reports downlink data for a
  UE in CM-IDLE and `TRANSMITTED` once its user plane is back, narrowed
  by `dddStati`.
- [x] **F8c** More SMF events and group subscriptions:
  - COMM_FAIL: the gNB's NGAP cause (`commFailure.ranReleaseCode`) when
    it releases the UE (the AMF now passes `ngApCause` when it deactivates
    the user plane), releases the session's resources, or cannot set them
    up.
  - DDDS: `DISCARDED` when paging gets no answer (the SMF gives
    `n1n2FailureTxfNotifURI`; the AMF now notifies `UE_NOT_RESPONDING`
    when paging ends unanswered, and answers 202 with the transfer's
    Location) or the session is released while data is buffered; the UPF
    drops what it buffered and buffers anew. Each report has the `qfi`
    of the data (from the PDR the UPF reported) and, for a PCC rule's
    flow, a `dddTraDescriptor` (its downlink filter's remote address and
    port); `dddTraDescriptors` narrow a subscription.
  - UP_STATUS_INFO: the user plane activated or deactivated
    (`pduSessInfos`), also in immediate reports.
  - UPF_INFO: the UPF serving the session (`upfInfo`, by its N4
    address) at establishment, at a V-UPF change, and in immediate
    reports.
  - Group subscriptions (`groupId`): sessions of UEs whose session
    management data has the internal group ID.
- [x] **F8d** The SMF events that needed more design:
  - [x] QOS_MON (ADR 0008; the UPF side is UPF F5). The PCF's QoS
    monitoring data (`qosMonDecs`, a PCC rule's `refQosMon`) becomes
    SRR 1 at the UPF: one control per data in use, on the QoS flows of
    the rules that refer to it. It is created at establishment and
    updated or removed when a policy update changes it. Each UPF
    measurement goes to the data's `notifyUri` (with its
    `notifyCorreId`), or else to the PCF (`qosMonReports`, if it asked
    for QOS_MONITORING), with only what the data asked for. QOS_MON
    subscribers get all of it. Data the SMF cannot use (no supported
    parameter or frequency, periodic without `repPeriod`) is logged and
    left out; its rules stay in force, unmonitored. Not built:
    `directNotifInd` (the UPF reporting itself, UPF DRQOS),
    `qosMonParamType`, the averaging window and the available bitrate
    thresholds, and reports as `qosMonDatRateReps`.
  - [x] Early UP_PATH_CH and the AF's acknowledgement (ADR 0016). A
    subscription's `dnaiChgType` (EARLY, LATE, EARLY_LATE; LATE by
    default) chooses when it hears. A PCC rule's traffic control data
    can ask for an AF (`upPathChgEvent`): the SMF notifies its
    `notificationUri` with its `notifCorreId`. With `afAckInd`, the
    early notification carries an `ackUri`, and the SMF waits for the
    AF's `AckOfNotify` (up to `up-path-ack-wait`, 2 s by default)
    before it moves the path. An answer other than SUCCESS keeps the
    path, and the PCF hears the rules are not routed
    (DNAI_STEERING_ERROR); no answer in time, the path moves. There is
    no early notification at establishment, nor for a handover, which
    moves the path as it happens. Not built: acknowledgement of late
    notifications, and what an acknowledgement can carry beyond its
    status (`upBuffInd`, `trafficRoute`, `easIpReplaceInfos`).
  - [x] TRAFF_ROUTE_REQ_OUTCOME (ADR 0016). Each time the SMF steers
    the session's traffic, the PCC rules routed to DNAIs
    (`routeToLocs`) give an outcome (`traffRouteReqOutcome`): their IP
    flows routed (`succTrafficFlows`) and those not
    (`failedTrafficFlows`, the rules reported DNAI_STEERING_ERROR).
    It goes to subscribers, and to the AF a rule's traffic control
    data names (`outcomeEvent`) for its rules, only when it changed
    since last reported. Ethernet flows (`succEthTrafficFlows`,
    `failedEthTrafficFlows`) are not reported: Ethernet rules are not
    routed to DNAIs.
  - [x] QOS_FLOW_CHANGE. When a PCC rule's traffic goes on another
    QoS flow (a rule added moves it off the default flow, a rule
    removed moves it back, a rule rebound to other QoS data moves it),
    subscribers hear the new `qfi` with the rule's `appId` and IP
    `flowDescs`. A subscription's `appIds` or `flowDescs` narrow it to
    that traffic; flow descriptions compare as the SMF writes them.
    Ethernet flows (`ethFlowDescs`) are not reported.
  - [x] SIM_CONN_FAIL (ADR 0018). An SSC mode 3 session told to move
    keeps its successor once the UE establishes a session naming it
    (`oldPduSessionId`). If it goes without one, at the end of its
    address lifetime or released before, the UE never had both
    anchors: subscribers hear it, with the old session's DNN, S-NSSAI
    and address (`sourceUeIpv4Addr`, `sourceUeIpv6Prefix`), as does
    the AF a PCC rule's traffic control data names
    (`simConnFailEvent`). Simultaneous connectivity through a
    branching point or UL CL (TS 23.548 EAS relocation) is not built
    (F5b).
  - [x] SIGNALLING_INFO. Each 5GSM message the SMF has from the UE for
    a session (`smNasFromUe`: its TS 24.501 name as `smNasType`, and
    when it came), with the session's `dnns` and `snssais`. The PDU
    SESSION ESTABLISHMENT REQUEST is reported once the session is
    established, at the V-SMF too for a home-routed one. Not reported:
    messages before there is a session (a rejected request, DN-AAA
    authentication), and `smNasFromSmf`, which is for messages SM
    congestion control applied to (SMCC_EXP's prerequisite).

  - [x] DISPERSION. Reported each period (`notifMethod` PERIODIC with
    `repPeriod`; a DISPERSION subscription without them is refused),
    one report per PDU session that did something in it. Each report
    has the traffic the UPFs reported (`dataVolInfoData`: uplink and
    downlink octets in the period, with `upfIds`). With
    `transacDispInd`, it also has the session management transactions
    (`transacInfos`, by `TransactionMetric`): establishment,
    establishment with DN-AAA authentication, modification (counted
    at the UE's answer to the command) and release; `transacMetrics`
    narrow them. A session released in the period is still reported.
    Traffic counts when a UPF reports it, so a period holds the
    reports that came in it (`usage-report-period`). Not built: `tws`,
    `targetPeriod`, `networkArea`, `appIds` and the gNB (`gNBId`).

  SMCC_EXP moved to F8e: it needs SM congestion control first.
- [ ] **F8e** SMF events that wait on what the core lacks: RED_TRANS_EXP
  (redundant transmission measurements from the UPF, UPF F11);
  UPF_EVENT (events the UPF exposes itself, which no UPF item covers
  yet); WLAN_INFO (trusted WLAN access); SATB_CH (satellite backhaul);
  TRAFFIC_CORRELATION; ENERGY_USAGE_DATA; SMCC_EXP (SM congestion
  control experience, with `smNasFromSmf` in SIGNALLING_INFO: the SMF
  has no SM congestion control, no back-off timers, to report on).
- [x] **F9** LADN sessions (TS 23.501 §5.6.5): a DNN configured as an
  LADN is served only where the AMF says the UE is in its service area
  (`presenceInLadn`), else #46; the SMF subscribes at the AMF to the UE
  leaving the area (`PRESENCE_IN_AOI_REPORT` with the LADN as the area of
  interest, which the AMF now reports) and releases the session with #46
  when it does; a user plane is not activated out of the area. The AMF
  sends the UE its LADN Information (AMF S6).
- [x] **F9b** Emergency PDU sessions (TS 23.501 §5.16.4): an
  `INITIAL_EMERGENCY_REQUEST` (the AMF's for the UE's request type 3) goes
  to the SMF's emergency DNN, without the subscription; the SMF registers
  at the UDM with `emergencyServices` (not for an unauthenticated SUPI)
  and does not subscribe to the subscription data; the emergency DNN
  serves no other session (#27). Emergency registration and the AMF's
  Emergency Configuration Data are AMF F2; a session without a SUPI (an
  unauthenticated UE, AMF F2b) is an emergency session by its PEI, with
  the DNN's configured policy, no PCF, CHF or UDM.
- [x] **F10** Secondary authentication with a DN-AAA (TS 23.502 §4.3.2.3,
  TS 29.561 over RADIUS): for a DNN with a `dn-aaa`, the AMF's create is
  answered at once and, before the session is set up, EAP is relayed
  between the UE (PDU SESSION AUTHENTICATION COMMAND and COMPLETE) and the
  DN-AAA (Access-Request, Challenge, Accept, Reject, with
  Message-Authenticator and State). On Access-Accept the session is set
  up, with the EAP-Success in the accept and the DN-AAA's
  Framed-IP-Address as the UE's; on Access-Reject (or no answer) it is
  rejected (#29, #38) with the EAP-Failure and released at the AMF.
- [x] **F10b** More of secondary authentication: T3590 (the command sent
  again, four times at most, then the session rejected with #29); the SM
  PDU DN request container's DN-specific identity standing for the UE's
  EAP identity; RADIUS accounting (RFC 2866) Start and Stop, with the
  traffic and session time, to a DN-AAA with an accounting address; the
  DN-AAA's release of a session by a Disconnect-Request (RFC 5176) at
  `radius-disconnect`, naming its Acct-Session-Id, Framed-IP-Address or
  User-Name: ACK and the session released (#29), NAK with Error-Cause 503,
  or ignored if it does not authenticate.
- [ ] **F10c** Re-authentication of an established session (with PDU
  SESSION AUTHENTICATION RESULT), interim accounting, and the DN-AAA over
  Diameter (TS 29.561).
- [ ] **F11** EPS interworking (SMF+PGW-C) and I-SMF.
- [x] **F12** MA PDU sessions (ATSSS-LL and PMF, ADR 0014) and redundant
  transmission on N3 (ADR 0013), from main. Redundant PDU sessions (two
  sessions, dual connectivity) are not done.
- [x] **F13** SM contexts kept in the UDSF (a Record per context in the
  realm `smf-{nfInstanceId}`, written after each change, deleted with the
  context) and restored when the SMF starts again with the same NF
  instance ID: addresses, SEIDs, TEIDs and timers taken up, and the UPF
  asked to keep the PFCP sessions (PFCP Session Retention Information;
  UPF N8). A command the UE had not answered is not kept.
