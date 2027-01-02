# Network functions still to build

corus has working NRF, AMF, SMF, UPF, AUSF, UDM and UDR. This is the list of
the other 5GC network functions (TS 23.501 §4.2, §6.2), in the order we
intend to build them, one at a time. Each entry names its main services and
what it changes in the NFs corus already has.

When an NF lands, move it to "Done" with the commit, and update
[ARCHITECTURE.md](ARCHITECTURE.md).

## Order

| # | NF | Specs | Status |
|---|----|-------|--------|
| 1 | PCF | TS 23.503, 29.512, 29.507, 29.525, 29.519 | Done |
| 2 | NSSF | TS 29.531 | Done |
| 3 | CHF | TS 32.290, 32.291, 29.594 | Done |
| 4 | SMSF | TS 23.502 §4.13, 29.540 | Done |
| 5 | 5G-EIR | TS 29.511 | Done |
| 6 | BSF | TS 29.521 | Done |
| 7 | UDSF | TS 29.598 | Done |
| 8 | SCP | TS 23.501 §6.2.19, 29.500 | Done |
| 9 | NEF | TS 23.502 §4.15, 29.522, 29.591 | Started |
| 10 | NSACF | TS 29.536 | |
| 11 | NSSAAF | TS 29.526 | |
| 12 | UCMF | TS 29.673, 29.675 | |
| 13 | NWDAF | TS 23.288, 29.520 | |
| 14 | DCCF, MFAF, ADRF | TS 23.288, 29.574, 29.576, 29.575 | |
| 15 | LMF | TS 23.273, 29.572 | |
| 16 | GMLC | TS 23.273, 29.515 | |
| 17 | SEPP | TS 29.573, 33.501 §13 | Started |
| 18 | N3IWF | TS 23.502 §4.12, 24.502 | |
| 19 | TNGF, TWIF | TS 23.502 §4.12a, 4.12b | |
| 20 | W-AGF | TS 23.316 | |
| 21 | AAnF | TS 33.535, 29.535 | Started |
| 22 | EASDF | TS 23.548, 29.556 | |
| 23 | MB-SMF, MB-UPF | TS 23.247, 29.532 | |
| 24 | TSCTSF | TS 23.501 §5.27, 29.565 | |
| 25 | ProSe NFs (5G DDNMF and others) | TS 23.304 | |

## Policy, slicing and charging

### 1. PCF: Policy Control Function

- **Services:** Npcf_SMPolicyControl (SM policy for each PDU session: the
  authorised Session-AMBR, default QoS and PCC rules) and
  Npcf_AMPolicyControl (access and mobility policy: service area
  restrictions, RFSP) and Npcf_UEPolicyControl (URSP).
- **Data:** policy data from the UDR (Nudr_DR policy-data, TS 29.519).
- **Changes elsewhere:** the SMF asks the PCF for each session's policy
  instead of using the subscription as is; the AMF opens an AM policy
  association at registration. Both find the PCF through the NRF.
- **Done:** Npcf_SMPolicyControl and Npcf_AMPolicyControl, deciding from
  the subscribed values the SMF and AMF pass in and the operator's rules in
  the PCF's configuration (`[[sm-policies]]`, `[[am-policies]]`). The SMF
  and AMF use it when there is one, and fall back to the subscription.
  Per-UE policy data: the UDR serves the UE's AM and SM policy data
  (`policy-data/ues/{ueId}/am-data`, `sm-data`), provisioned with the CLI
  and the console, and the PCF's rules match its subscriber categories.
  Policy updates: the PCF subscribes to the UE's policy data at the UDR
  (`policy-data/subs-to-notify`; the UDR follows the store's change feed,
  so provisioning tools' writes count), decides again on a change, and
  notifies the AMF (new RFSP and UE-AMBR, to the gNB in UE CONTEXT
  MODIFICATION) and the SMF (new Session-AMBR and default QoS, to the UPF
  and, by network-requested PDU session modification, to the UE and gNB).
  PCC rules: `[[pcc-rules]]` (flow descriptions, precedence, 5QI, ARP, and
  MBR/GBR for GBR 5QIs) matched by subscriber category, DNN and slice, in
  the decision as `pccRules` and `qosDecs`. The SMF makes a QoS flow of
  each (NAS QoS rules and flow descriptions, N2 QoS flows, PFCP SDF-filter
  PDRs and QERs) and adds and removes them on policy updates; the UPF
  marks downlink packets with their flow's QFI and polices flow MBRs.
  UE policy: the AMF opens a UE policy association at registration; the
  PCF sends the UE its `[[ursp-rules]]` (traffic by DNN, application or
  flow, routed to a slice, DNN, SSC mode and PDU session type) in one UE
  policy section, in a MANAGE UE POLICY COMMAND through the AMF (N1N2
  transfer of class UPDP, held for an idle UE until it is back), and takes
  the UE's answer from the AMF (N1 message notification). The rules follow
  the subscriber categories in the UE's UE policy set in the UDR.
  Npcf_PolicyAuthorization for IMS (ADR 0021): a media component without
  a QoS reference gets its QoS from the media itself (TS 29.513 §7.3.3,
  `[media]` in the PCF): 5QI 1 for audio and 2 for video, GBR from the
  requested bandwidths with RTCP's share, 5 for AF signalling. The flow
  status gates the rule (traffic control data), a removed component
  loses its rule, and an AF that subscribes hears when its resources are
  allocated or fail (`SUCC_RES_ALLO`, rule reports). AF flows (TS 29.214:
  `in` uplink, `out` downlink) become PCC flows with a direction.
- **Limits:** flow descriptions with one remote address (or any), a
  protocol and one remote port; GBR is not guaranteed. The UDR keeps policy data
  subscriptions in memory. A UE policy command the UE does not answer is
  not resent (only changed rules are). UERANSIM ignores UE policy and PDU
  session modification, so those are tested in process.

### 2. NSSF: Network Slice Selection Function

- **Services:** Nnssf_NSSelection (Allowed NSSAI and the AMF set for a
  UE's requested slices) and Nnssf_NSSAIAvailability (which slices each TA
  supports).
- **Changes elsewhere:** the AMF asks the NSSF during registration instead
  of using its own slice config.
- **Done:** Nnssf_NSSelection: for a registration, the Allowed NSSAI (the
  requested S-NSSAIs that are subscribed and offered in the UE's TA, or
  else the default subscribed ones), the rejected ones (in the PLMN, or in
  the TA) and the Configured NSSAI; for a PDU session, whether its S-NSSAI
  is offered there. Nnssf_NSSAIAvailability: AMFs report (PUT) and
  withdraw (DELETE) the S-NSSAIs they support per TA. What a TA offers is
  the configured `[[slices]]` (with their TACs) narrowed to what its AMFs
  support. The AMF reports its slices at start, asks the NSSF at every
  registration (initial, mobility and periodic), and sends the UE a
  Rejected NSSAI; without an NSSF it selects slices itself.
- **Limits:** one PLMN, no AMF re-allocation (`targetAmfSet`,
  `candidateAmfList`), no NSI selection beyond the one NRF, no NSSAI
  availability subscriptions or PATCH, and the AMF does not ask the NSSF
  for PDU sessions.

### 3. CHF: Charging Function

- **Services:** Nchf_ConvergedCharging (charging data from the SMF: the
  usage the UPF reports), Nchf_SpendingLimitControl (for the PCF).
- **Changes elsewhere:** the SMF opens a charging session per PDU session
  and sends its usage reports.
- **Done:** Nchf_ConvergedCharging for PDU sessions. Offline, the CHF
  records the usage the SMF reports (the UPF's periodic and final usage
  reports); online (`[online]`), it grants volume from each subscriber's
  balance. The SMF opens charging before the PFCP session, puts the grant
  on URR 1 as a volume quota, and when the UPF reports the quota used up
  (it drops the session's traffic meanwhile), asks for more: a new quota,
  or, with the balance spent, a network-requested release of the session.
  A session the CHF refuses at the start is rejected. Each closed charging
  session leaves a charging record in the CDR file (one JSON object a
  line, the file-based transfer of TS 32.297).
  Nchf_SpendingLimitControl (TS 29.594): policy counters
  (`[[policy-counters]]`) of each subscriber's charged usage, `normal`
  until a limit and `exceeded` from it; the PCF subscribes, for each SM
  policy association, to the counters its `[[sm-policies]]` and
  `[[pcc-rules]]` use (`policy-counter`, `counter-status`), and decides
  again when the CHF notifies a change, as for a data cap that lowers the
  Session-AMBR.
- **Limits:** one rating group per session, volume quotas only (no time
  quotas), balances and counters in memory (counters never reset), quota
  checked by the UPF once a second, no CHF notifications to the SMF
  (re-authorisation, abort), and policy counters for SM policy only (not
  AM policy).

### 4. SMSF: SMS Function

- **Services:** Nsmsf_SMService (SMS over NAS).
- **Changes elsewhere:** the AMF activates SMS at registration and carries
  SMS payload containers in UL/DL NAS transport; the UDM serves SMS
  subscription data.
- **Done:** a UE that asks for SMS at registration (5GS update type) and is
  subscribed (the UDM's `sms-data`, from an MSISDN provisioned with
  `--msisdn` or in the console) gets an SMS context at the SMSF
  (Activate), and the registration accept allows SMS over NAS. The AMF
  passes the UE's SMS to the SMSF (UplinkSMS) and sends the SMSF's (N1N2
  transfers of class SMS, held for an idle UE as UE policy is). The SMSF
  handles CP and RP (TS 24.011) and is the service centre itself: an
  SMS-SUBMIT to an MSISDN registered for SMS becomes an SMS-DELIVER to that
  UE (TS 23.040); for any other number it is kept and delivered when the
  number registers. MO and MT are allowed by the UDM's `sms-mng-data`.
  While a UE's SMS is active the SMSF is registered for it at the UDM
  (UDM D10 in [UDM-COMPLIANCE.md](UDM-COMPLIANCE.md)).
- **Limits:** no external SMS-SC or interworking (SGd, E), no status
  reports or concatenation handling beyond passing the user data through,
  kept messages in memory, no retransmission timers (TC1M). UERANSIM sends no SMS: tested in
  process.

### 5. 5G-EIR: Equipment Identity Register

- **Services:** N5g-eir_EquipmentIdentityCheck.
- **Changes elsewhere:** the AMF checks the UE's PEI (IMEI/IMEISV, from
  security mode complete) at registration.
- **Done:** N5g-eir_EquipmentIdentityCheck (`GET /equipment-status`):
  whitelisted, blacklisted or greylisted, from the EIR's configured
  equipment (`[[equipment]]`, by IMEI or type allocation code), else
  ERROR_EQUIPMENT_UNKNOWN or a configured status. The AMF keeps the IMEISV
  from SECURITY MODE COMPLETE (or asks for the IMEI), checks it at initial
  registration when there is a 5G-EIR, refuses blacklisted equipment (and,
  with `reject-unknown`, unknown) with 5GMM cause #5, and passes the PEI
  to the SMF.

### 6. BSF: Binding Support Function

- **Services:** Nbsf_Management (which PCF holds a PDU session's policy,
  for AFs and NEF).
- **Done:** Nbsf_Management for PDU sessions (`/pcfBindings`): register
  (a binding for the same UE address replaces the older), discover by UE
  address (IPv4, IPv6 prefix, MAC), SUPI or GPSI, narrowed by DNN, S-NSSAI
  and IP domain, update (merge patch) and deregister. Bindings are kept
  in memory. The SMF gives the PCF the UE's IPv4 address, and the PCF
  binds each session at the BSF when there is one (`[bsf]`, or the NRF)
  and unbinds it when the association ends. Not yet: binding
  subscriptions, and the per-UE and MBS bindings.

### 10. NSACF: Network Slice Admission Control Function

- **Services:** Nnsacf_NSAC (the number of UEs and PDU sessions a slice
  admits).
- **Changes elsewhere:** the AMF and SMF ask it before admitting.

### 11. NSSAAF: Network Slice-Specific Authentication and Authorisation

- **Services:** Nnssaaf_NSSAA (EAP with an external AAA server for slices
  that need it).
- **Changes elsewhere:** the AMF side is done (AMF-COMPLIANCE F5): it
  relays EAP to Nnssaaf_NSSAA and takes its re-authentication and
  revocation notifications.
- **Design:** [ADR 0028](adr/0028-nssaaf.md).

## Services and exposure

### 7. UDSF: Unstructured Data Storage Function

- **Services:** Nudsf_DataRepository (shared storage of NF context), so
  NFs such as the AMF and SMF can keep state outside the process and scale.
- **Done:** Nudsf_DataRepository Records (`multipart/mixed`: meta, then
  Blocks) in Realms and Storages: get, create or replace and delete,
  conditional on ETags, with `get-previous`; meta get and JSON Patch;
  Blocks list, get, put and delete; search by tags (AND, OR, NOT of
  EQ/NEQ/GT/GTE/LT/LTE comparisons, or Record IDs) with counts,
  references or the Records, and bulk delete; TTL expiry with the
  `recordExpired` callback. Records are kept in PostgreSQL (schema
  `udsf`, beside the UDR's data; UDSF instances can share it: conditional
  writes are serialized per Record, and expired Records are taken by one
  instance) or in memory. Not yet: Record PATCH, notification
  subscriptions, meta schemas, Nudsf_Timer, and NFs (the AMF, SMF)
  keeping their state here.

### 9. NEF: Network Exposure Function

- **Services:** Nnef_EventExposure, Nnef_PFDManagement, Nnef_TrafficInfluence
  and others: northbound APIs for application functions.
- **Changes elsewhere:** events from the AMF, SMF and UDM; AF requests to
  the PCF.
- **Done:** monitoring events for AFs (TS 23.502 §4.15.3.2.3) through the
  T8 MonitoringEvent API (TS 29.122): `LOCATION_REPORTING` (one-time,
  answered 200 with the report, or continuous), `UE_REACHABILITY` for
  data and `LOSS_OF_CONNECTIVITY` (on deregistration, or when the mobile
  reachable timer expires), for one UE by MSISDN or external ID; changed
  with PUT or a JSON Patch. The NEF subscribes at the UDM
  (Nudm_EE), which keeps the subscription in the UDR (`context-data/
  ee-subscriptions`, with its AMF subscriptions) and takes it to the AMF
  serving the UE, and again to the AMF the UE registers with later. The
  AMF registers with the UDM as the UE's AMF (Nudm_UECM, kept in the UDR as
  `context-data/amf-3gpp-access`) and offers Namf_EventExposure: location
  (TAI and NR cell), reachability, connectivity and registration state,
  with immediate reports. The UDR resolves a GPSI to its SUPI
  (`identity-data`). And QoS for an AF's flows through the T8
  AsSessionWithQoS API: the NEF finds the PCF of the UE's PDU session at
  the BSF and creates an application session context there
  (Npcf_PolicyAuthorization, TS 29.514, new in the PCF), whose QoS
  reference (`[[qos-references]]` in the PCF) and flows become a PCC rule
  for the SMF; the AF changes it with PUT or a merge patch (PATCH of the
  application session at the PCF), and is told when the PDU session ends.
  AFs reach the T8 APIs through CAPIF (TS 23.222, TS 29.222, TS 33.122):
  corus-capif, the CAPIF core function, takes API provider registrations,
  published APIs, invoker onboarding (with an operator-issued onboarding
  credential), discovery, and OAuth security contexts, and issues ES256
  access tokens (client credentials: invoker ID and onboarding secret).
  The NEF registers as an API exposing and publishing function, publishes
  both APIs, and checks each request's token (signature with the CCF's
  public key, expiry, issuer, and its AEF and the API in the scope).
  Not yet: Nnef_EventExposure (TS 29.591), PFD management and traffic
  influence, IPv6 UE addresses (once the SMF has IPv6 sessions) and MAC
  addresses, alternative QoS and QoS monitoring, other monitoring types
  (roaming status, …), groups of UEs (the UDM's side: UDM D15–D17 in
  [UDM-COMPLIANCE.md](UDM-COMPLIANCE.md)), acting on the UDM's deregistration
  notifications in the AMF; and in CAPIF, TLS and certificates (so the
  TLS-PSK and PKI methods), events, logging, auditing, and keeping its
  state across restarts.

### 12. UCMF: UE radio Capability Management Function

- **Services:** Nucmf_Provisioning, Nucmf_UECapabilityManagement (UE radio
  capability IDs).

## Signalling and roaming

### 8. SCP: Service Communication Proxy

- **Role:** routes SBI requests between NFs (indirect communication),
  with discovery on their behalf.
- **Changes elsewhere:** the SBI client can send through an SCP.
- **Done:** corus-scp forwards SBI requests: to the producer the consumer
  names (`3gpp-Sbi-Target-apiRoot`, Model C), or to one it discovers at the
  NRF from `3gpp-Sbi-Discovery-*` headers (Model D: by priority, in turn,
  the next if one cannot be reached; `3gpp-Sbi-Producer-Id` in the answer).
  It adds itself to `Via` and passes the rest, and the answer, through; an
  unreachable producer is 504 TARGET_NF_NOT_REACHABLE. Every NF's SBI
  client sends through the SCP named in its `[nrf]` table (Model C); the
  NRF is reached directly. The lab routes all NFs through it. In Model D
  it uses complete profiles (TS 29.510 §5.3.2.1): kept by the query's
  filters, each consumer authorized by the SCP itself, and kept current by
  subscriptions to the producers' status at the NRF. Nscp_EventExposure
  (TS 29.570): NWDAFs and DCCFs subscribe to its signalling statistics
  per producer and consumer (requests, answers and failures by cause,
  reselections, connection status, average response time), filtered and
  thresholded, reported every period; kept in memory, lost on restart.
  Not yet: Model D from the NFs' own clients; the event's time window and
  NF set targets; overload control information.

### 17. SEPP: Security Edge Protection Proxy

- **Role:** protects SBI between home and visited networks (N32), needed
  for roaming.
- **Changes elsewhere:** NFs, the SCP and the NRF send what is for another
  PLMN to it; roaming UEs at the AMF, AUSF, UDM and SMF.
- **Design:** [ADR 0025](adr/0025-sepp.md), in steps.
- **Done (step 1):** corus-sepp negotiates N32 with partners' SEPPs over
  mutual TLS (N32-c, TS 29.573), trusting each partner's CA for its own
  PLMN IDs only, and forwards NFs' requests both ways (N32-f over TLS).
  It checks where they are from and for, their purpose, their token's
  PLMN, the service and the partner's rate. Tested between two SEPPs.
- **Done (step 2):** NFs and the SCP send what is for another PLMN's
  FQDN to the SEPP that the NRF says reaches it.
- **Done (step 3):** NFs discover another PLMN's NFs, and get access
  tokens for them, through both PLMNs' NRFs.
- **Done (step 4, first part):** a roaming UE registers with a visited
  AMF, authenticated and authorized by its home AUSF and UDM, which notify
  the AMF through the SEPPs.
- **Done (step 4, second part):** its PDU sessions are home-routed through
  an H-SMF discovered in the home network, or break out in the visited one
  where its subscription allows it.
- **Done (step 5):** its VNF package, and in the Kubernetes test a second
  PLMN whose subscriber roams in the first, home-routed.
- **Done (step 6, telescopic FQDNs):** NFs that do not use
  `3gpp-Sbi-Target-apiRoot` reach partners' NFs by names under the SEPP's
  (`nsepp-telescopic`).
- **Done (step 6, topology hiding):** partners see the PLMN's NFs by
  hidden names only, and none of its addresses and proxies.
- **Done (step 6, PRINS):** N32-f through roaming intermediaries, which
  may change what they are allowed to and read what is not encrypted
  (ADR 0026, `withIPX`).
- **Done (step 6, SNPNs, first part):** the SEPP of a stand-alone
  non-public network, and N32 between one and a credentials holder (a PLMN
  or another SNPN).
- **Done (step 6, SNPNs, second part):** the NRF of an SNPN, and discovery
  and access tokens between it and its credentials holder's.
- **Done (step 6, SNPNs, third part):** the AMF, AUSF, UDM and SMF in an
  SNPN: its own subscribers register and have sessions.
- **Done (step 6, SNPNs, fourth part):** a credentials holder's UE in an
  SNPN, authenticated through both SEPPs, with its sessions in the SNPN
  (ADR 0027).

## Analytics

### 13. NWDAF: Network Data Analytics Function

- **Services:** Nnwdaf_AnalyticsInfo, Nnwdaf_EventsSubscription.
- **Changes elsewhere:** event exposure from the AMF, SMF and others.

### 14. DCCF, MFAF and ADRF

- **Role:** data collection coordination, messaging and storage for
  analytics.

## Location

### 15. LMF: Location Management Function

- **Services:** Nlmf_Location (positioning, with the AMF and NG-RAN).

### 16. GMLC: Gateway Mobile Location Centre

- **Services:** Ngmlc_Location (location requests from outside the
  network).

## Other access types

### 18. N3IWF: Non-3GPP InterWorking Function

- **Role:** untrusted non-3GPP access (for example Wi-Fi) over IPsec, with
  N2 and N3 to the core.

### 19. TNGF and TWIF

- **Role:** trusted non-3GPP access.

### 20. W-AGF: Wireline Access Gateway Function

- **Role:** fixed (wireline) access.

## Specialised features

### 21. AAnF: AKMA Anchor Function

- **Role:** AKMA, letting applications reuse the UE's network
  authentication.
- **Started** (ADR 0023), for the MMTel AS's Ut: `nf/aanf` serves
  `Naanf_AKMA` (anchor key registration, application keys, context
  removal). The UDM gives the AKMA indication and routing indicator, and
  the AUSF derives K_AKMA and the A-KID and registers them. Not yet: GPSI,
  roaming status, service disabling notifications, the NEF's AKMA API
  for external AFs.

### 22. EASDF: Edge Application Server Discovery Function

- **Role:** DNS handling for edge application server discovery.

### 23. MB-SMF and MB-UPF

- **Role:** multicast and broadcast services.

### 24. TSCTSF: Time Sensitive Communication and Time Synchronisation Function

- **Role:** time-sensitive communication and time synchronisation.

### 25. ProSe NFs

- **Role:** 5G DDNMF and the other ProSe functions, for direct
  device-to-device services.

## Done

- **PCF** (#1): SM, AM and UE policy control, policy data from the UDR,
  update notifications, PCC rules and URSP. See its section above.
- **NSSF** (#2): slice selection at registration and NSSAI availability.
  See its section above.
- **CHF** (#3): converged charging with volume quotas, charging records,
  and spending limits for the PCF. See its section above.
- **SMSF** (#4): SMS over NAS between corus subscribers. See its section
  above.
