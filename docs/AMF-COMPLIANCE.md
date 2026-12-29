# AMF compliance work

What the AMF (`nf/amf`) lacks or gets wrong against TS 23.502, TS 38.413
(NGAP), TS 24.501 (5GMM), TS 33.501, TS 29.518 (Namf), TS 29.503 (UDM),
TS 29.509 (AUSF) and TS 29.510 (NRF), from an audit on 2026-12-15 of the
`smf-compliance` branch (which carries the AMF changes the SMF work needed).
Items are in the order we intend to do them. Tick an item when it lands,
with the commit.

Items that need the SMF, the UPF or the AUSF too name the item in
[SMF-COMPLIANCE.md](SMF-COMPLIANCE.md),
[UPF-COMPLIANCE.md](UPF-COMPLIANCE.md) or
[AUSF-COMPLIANCE.md](AUSF-COMPLIANCE.md) (as "SMF U4", "UPF R6", "AUSF A3").

## P1: NGAP with real gNBs (TS 38.413)

Today the AMF answers only the procedures its own tests drive. A real gNB
also sends the ones below, and the unknown ones are dropped with a debug
log, so the gNB waits for an answer that never comes.

- [x] **N1** NG Reset (§8.7.4), from the gNB: release the UE-associated
  connections it names (by AMF or RAN UE NGAP ID, or all of the gNB's),
  each UE to CM-IDLE as after an AN release (its sessions' user plane
  deactivated at the SMF), and answer NG RESET ACKNOWLEDGE with the list
  it gave. (The AMF does not send NG Reset itself: with its UE contexts
  in the UDSF, a restarted AMF does not lose them.)
- [x] **N2** RAN Configuration Update (§8.7.2): check the gNB's new
  Supported TA List as NG Setup does and answer RAN CONFIGURATION UPDATE
  ACKNOWLEDGE, or FAILURE (unknown PLMN or SNPN) if it no longer serves
  any of the AMF's TAs; a new Global RAN Node ID is taken for handover.
  Keeping the TA list and Default Paging DRX is N7.
- [x] **N3** Unknown and unhandled procedures (§10.3.4.1): an initiating
  message of a procedure the AMF does not implement gets ERROR INDICATION
  with cause "abstract syntax error (reject)" or "(ignore and notify)" and
  Criticality Diagnostics, as its procedure criticality asks, and nothing
  when it is ignore. An ERROR INDICATION from the gNB is logged and never
  answered (not even before NG Setup); one naming a UE with cause unknown
  local or inconsistent remote UE NGAP ID ends the UE's N2 connection at
  the AMF too (CM-IDLE). Unexpected successful and unsuccessful outcomes
  are still only logged.
- [x] **N4** UE Radio Capability Info Indication (§8.14.1, TS 23.502
  §5.4.4.1): the AMF keeps the UE's radio capability and its NR and
  E-UTRA capability for paging in the UE context (and the UDSF Record),
  and sends them in INITIAL CONTEXT SETUP REQUEST and the paging one in
  PAGING. A registration update with NG-RAN-RCU (TS 24.501 §9.11.3.9A)
  drops it; an initial registration starts without one. (HANDOVER REQUEST
  has no such IE: the capability travels in the source gNB's container.)
- [x] **N5** NAS Non Delivery Indication (§8.6.3, TS 24.501 §5.4.5.3.3):
  a DL NAS TRANSPORT the gNB could not deliver because of a handover (Xn
  or NG handover triggered) is held and sent again, protected afresh,
  once, when the handover ends with the UE connected (path switched, or
  N2 handover completed, failed or cancelled); dropped if the UE goes to
  CM-IDLE. Other undelivered messages are not resent by the AMF: 5GMM
  procedures retransmit on T3550, T3560 and the like, and the SMF resends
  5GSM on T3591 and T3592 (so the audit's idea of a failure notification
  to the SMF is not needed; TS 29.518 has one only for paging).
- [x] **N6** Paging (TS 23.502 §4.2.3.3, TS 38.413 §8.5.1): page only the
  gNBs that serve a TA of the UE's registration area (its TAI list), with
  those TAIs, not every TAC the AMF serves; a gNB whose TAs are not known
  is paged as before. Paging
  Priority from the ARP priority level of the N1N2 transfer (`arp`), for
  the levels `paging-priority-arp` names (default none). The gNB's Default
  Paging DRX is its own, not sent in PAGING; the UE-specific Paging DRX
  waits on the negotiated DRX (M5).
- [x] **N7** NG Setup and RAN Configuration Update (§8.7.1, §8.7.2): each
  gNB's TACs in the AMF's PLMN and Default Paging DRX are kept, with its
  Global RAN Node ID. Not done: Time to Wait in NG SETUP FAILURE, which
  has a use only with overload (F4); the slices per TA, for the NSSF.

## P2: 5GMM and NAS security (TS 24.501, TS 33.501)

- [x] **M1** 5G-GUTI reallocation (TS 33.501 §6.12.3, TS 24.501
  §5.5.1.3.4): a new 5G-GUTI in the REGISTRATION ACCEPT of each mobility
  and periodic registration update (from CM-IDLE or CM-CONNECTED), with
  REGISTRATION COMPLETE awaited under T3550 (before the connection is
  released, when nothing else is pending); after a SERVICE REQUEST that
  answers paging, a new 5G-GUTI by CONFIGURATION UPDATE COMMAND (M2).
  Until the UE confirms it, by its COMPLETE or by an initial NAS message
  with the new 5G-GUTI, the old one reaches the UE too and is the one it
  is paged with; on the fifth expiry both stay valid. Not done: a UE
  context restored from the UDSF knows only the newest 5G-GUTI.
- [x] **M2** Generic UE configuration update (TS 24.501 §5.4.4):
  CONFIGURATION UPDATE COMMAND with acknowledgement requested and
  CONFIGURATION UPDATE COMPLETE, sent again on T3555 expiry (`t3555`,
  default 6 s) and given up on the fifth, while the UE's other messages
  are served. It carries a new 5G-GUTI for now; the Allowed NSSAI after a
  subscription change (U2), NITZ and LADN Information (S6) come with the
  items that need them.
- [x] **M3** Network-initiated deregistration (TS 24.501 §5.5.2.3, TS
  23.502 §4.2.2.3.3), driven by the UDM's deregistration notification
  (`callback.rs`, 3GPP access only). `SUBSCRIPTION_WITHDRAWN` and
  `REREGISTRATION_REQUIRED`: a UE in CM-CONNECTED gets DEREGISTRATION
  REQUEST (UE terminated; re-registration required for the latter), sent
  again on each T3522 expiry (new `t3522`, default 6 s); its DEREGISTRATION
  ACCEPT, a collision with its own deregistration, or the fifth expiry ends
  it, then N2 release and the sessions, policy associations and SMS context
  go. A UE in CM-IDLE is deregistered implicitly, without paging; it finds
  out with #9 on its next Service Request. `UE_INITIAL_REGISTRATION`: local
  release, sessions released; `UE_REGISTRATION_AREA_CHANGE` and the
  5GS-to-EPS reasons: local release, sessions and SMS context left to the
  new serving node. Not yet: a 5GMM cause in the request (none is sent with
  re-registration not required) and deregistration from O&M. The purge
  at the UDM is U3.
- [x] **M4** 5GMM STATUS and unprotected messages (TS 24.501 §7,
  §4.4.4.3). A registered UE's unknown or unimplemented message type gets
  #97, a known one the state has no use for #98, and a message that
  verified but has an invalid mandatory (or unknown comprehension-required)
  IE #96; a too-short one is ignored. STATUS goes unprotected when there is
  no security context. Secure exchange of NAS messages is tracked per N1
  connection (established by the first message that passes the integrity
  check, reset by a new connection or security context): until then only
  REGISTRATION REQUEST, IDENTITY RESPONSE (SUCI), AUTHENTICATION RESPONSE
  and FAILURE, SECURITY MODE REJECT, DEREGISTRATION REQUEST and ACCEPT and
  SERVICE REQUEST are taken unprotected; after it, none. The other #111
  rejects (a Service Request that is not one, an initial registration from
  a registered UE) are unchanged.
- [x] **M5** REGISTRATION ACCEPT contents (TS 24.501 §5.5.1.2.4,
  §8.2.7). 5GS network feature support: IMS voice over PS over 3GPP
  access from the new `ims_voice_over_ps` setting (default off); no
  emergency services (F2), no N26 interworking (F6). The Configured NSSAI
  (subscribed slices the AMF serves) when the UE asked for none or for some
  it was not allowed. T3502 (new `t3502`, default 12 min; GPRS timer 2,
  `GprsTimer` in corus-nas). Negotiated DRX: the UE's requested DRX
  parameters accepted as asked ("not specified" leaves the gNB default),
  kept in the UDSF context and sent in PAGING as the UE-specific Paging
  DRX. MICO is not offered: the accept never carries the MICO indication,
  so the UE does not use MICO mode. The Service Area List moved to M7, with
  the mobility restrictions it depends on.
- [x] **M6** Authentication with EAP-AKA' (TS 33.501 §6.1.3.1, TS 29.509
  §5.2.2.2.3), end to end. The UDM picks the method from the
  subscription's `authenticationMethod` (provisioned with `eap_aka_prime`:
  UDR CLI `--eap-aka-prime`, console API `eap_aka_prime`) and returns an
  `EAP_AKA_PRIME` vector with CK' and IK' (Annex A.3). The AUSF is the EAP
  server (RFC 9048: PRF', AT_RAND, AT_AUTN, AT_KDF 1, AT_KDF_INPUT with the
  serving network name, AT_MAC; Identity in MK the SUPI's value, Annex
  F.3; K_AUSF the first 256 bits of EMSK) behind `eap-session`; it
  resynchronises at the UDM once on AKA'-Synchronization-Failure. The AMF
  relays EAP in AUTHENTICATION REQUEST/RESPONSE, puts EAP-Success in the
  SECURITY MODE COMMAND and EAP-Failure in AUTHENTICATION REJECT.
  `corus-crypto::eap_aka_prime` reproduces RFC 9048 test case 1. Not
  done: fast re-authentication, AT_BIDDING, AUTHENTICATION RESULT (EAP
  results always ride on SMC or REJECT).
  - [x] **M6a** MAC failure (#20) and non-5G authentication unacceptable
    (#26), TS 24.501 §5.4.1.3.7: when the AMF authenticated the SUPI it
    took from the 5G-GUTI, it asks for the SUCI and authenticates that
    once; a SUCI of another subscriber than the context's ends the
    procedure (the UE registers afresh). Otherwise, as before, the
    procedure ends.
- [x] **M7** Mobility restrictions (TS 23.501 §5.3.4.1, TS 24.501
  §5.3.5): from the subscription's `serviceAreaRestriction` (TACs; area
  codes, which need an operator mapping, are ignored), `forbiddenAreas`,
  `ratRestrictions` and `coreNetworkTypeRestrictions`, kept in the UE
  context (TS 29.518 `UeContext` attributes). The Service Area List
  (§9.11.3.49, up to 32 TACs) goes in REGISTRATION ACCEPT, and in
  CONFIGURATION UPDATE COMMAND when the restrictions change (U2; "all TAs
  allowed" once lifted). The Mobility Restriction List (RAT, forbidden TACs,
  up to 16 allowed or not allowed TACs) goes to the gNB in INITIAL CONTEXT
  SETUP REQUEST, HANDOVER REQUEST, and with that command in DOWNLINK NAS
  TRANSPORT. Registration is rejected in a forbidden TA (#12), with NR
  restricted (#15: no cause is mandated; it sends the UE to another RAT)
  or 5GC restricted (#27). Outside its allowed area, a SERVICE REQUEST is
  rejected with #28 unless it is for mobile terminated, emergency, high
  priority or elevated signalling services (§5.6.1.5), and a PDU session
  establishment (initial or existing) is returned with #28 (§5.4.5.2.5).
  A SERVICE REJECT after the request verified now goes protected
  (§4.4.4.2).
  Provisioning: `Profile` `allowed_tacs`, `not_allowed_tacs`,
  `forbidden_tacs`, `restricted_rats` (UDR CLI `--allowed-tac` etc.,
  console API). Not yet: `maxNumOfTAs`; acting on a change that puts a
  connected UE in a forbidden TA (it learns at its next registration);
  equivalent PLMNs in the list; the console GUI form.

## P3: UDM, AUSF and NRF

- [x] **U1** UECM registration in order (TS 23.502 §4.2.2.2.2 step 14a):
  Nudm_UECM_Registration after the equipment check and before the
  subscription is fetched and the REGISTRATION ACCEPT sent, no longer in
  the background after it. The UDM's refusal rejects the registration
  (`ROAMING_NOT_ALLOWED` #11, `ACCESS_NOT_ALLOWED` #27 and
  `RAT_NOT_ALLOWED` #15 as for the subscription's own restrictions (UDM
  D6), other 4xx #7), as does its failure (#111);
  without any UDM configured or discoverable the AMF carries on, as it
  does for the subscription. `initialRegistrationInd` only for an initial
  registration (not for a mobility update from a UE it has no context
  for). `noEeSubscriptionInd` always: the UDM's event subscriptions
  never come with a UE context from another AMF, so the UDM moves them
  here (UDM D9). A registration rejected after the UECM registration (no slice)
  is purged at the UDM (U3).
- [x] **U2** Nudm_SDM_Subscribe (TS 29.503 §5.2.2.3, TS 23.502
  §4.2.2.2.2 step 14c) to the UE's `am-data` and `smf-select-data` at
  initial registration (a failure is logged), unsubscribed when the UE's
  context goes; the subscription is kept in the UDSF context. On a
  `ModificationNotification` (`/namf-callback/v1/{supi}/sdm-change`) the
  UE's task fetches the data again (TS 23.502 §4.5.2): a new UE-AMBR goes
  to the gNB in UE CONTEXT MODIFICATION REQUEST; a new Allowed NSSAI
  releases the sessions in slices no longer allowed and goes to the UE in
  CONFIGURATION UPDATE COMMAND (Allowed and Configured NSSAI, M2) at once,
  or once it is back from CM-IDLE; with no slice left, the UE is
  deregistered, re-registration required (M3). Not yet: the UE context in
  SMF data (the UDM serves and notifies it since UDM D8; the AMF
  neither subscribes to it nor uses it); and those sessions are released by
  ReleaseSMContext, so the UE learns of it from the next PDU session status
  rather than a PDU SESSION RELEASE COMMAND (the SMF takes no release
  indication in UpdateSMContext).
- [x] **U3** UE context purge (TS 23.502 §4.5.3): when the UE's context
  goes (it deregisters, is implicitly deregistered, or its registration is
  rejected after the UECM registration), the AMF sets `purgeFlag` in its
  registration (`Amf3GppAccessRegistrationModification`, PATCH, TS 29.503
  §5.3.2.4.2), so that the UDM no longer takes it to serve the UE (event
  exposure); a failure is logged. Not when the UDM deregistered the UE
  itself, nor when the UE has registered afresh in another task. The corus
  UDM now serves that PATCH: only for the registered GUAMI (403
  `INVALID_GUAMI` otherwise), 404 `CONTEXT_NOT_FOUND` without a
  registration.
- [x] **U4** `amfInfo` in the AMF's NF profile (TS 29.510 §6.1.6.2.11):
  `amfSetId`, `amfRegionId`, `guamiList`, `taiList` (the configured TACs),
  `amfEvents` (the event types it reports), and `n2InterfaceAmfInfo` when
  N2 is bound to a specific address (in a pod it listens on all, so there
  is none to give; `amfName` is left out, as the model wants an FQDN).
  The corus NRF now evaluates the discovery parameters that use it (TS
  29.510 §6.2.3.2.3.1): `guami` (in `guamiList` or the backup lists),
  `amf-region-id`, `amf-set-id` (an NF without `amfInfo` does not match
  them), and `tai` (in the `taiList`/`taiRangeList` of AMF, SMF and UPF
  information; an NF that lists none serves any). The other half of the
  audit note, advertising only the Namf_Communication operations it serves,
  has no NF profile attribute to carry it: `NFService` lists versions and
  features, not operations, and the operations each NF type may use are
  the authorization policy's (`allowedOperationsPerNfType`), already set.
- [x] **U5** Nausf_UEAuthentication_Deregister (TS 29.509,
  `/ue-authentications/deregister`): when the UE's context goes (where
  U3 purges it at the UDM), the AMF tells the AUSF that authenticated the
  UE, which drops its K_AUSF; a failure is logged. AUSF side: AUSF A3.
  Done: not for a UE that moved to another AMF or registered
  unauthenticated for emergency; the AUSF is the configured or discovered
  one until U6.
- [x] **U6** AUSF selection (TS 23.501 §6.3.4): discover the AUSF by the
  SUCI's routing indicator (`routing-indicator`), or by the SUPI for a UE
  known by its 5G-GUTI, not the first `nausf-auth`; a configured AUSF
  still overrides it. Needs AUSF A6 (the AUSF's `ausfInfo` and the NRF
  matching it).
  Done, for authentication and Deregister (U5); the parameters come from
  `corus_sbi::nrf::subscriber_params`, which the AUSF uses for the UDM.

## P4: Session management relay (TS 23.502 §4.3, TS 29.502)

- [x] **S1** SMF selection (TS 23.501 §6.3.2, TS 29.510): the AMF
  discovers the SMF by `snssais` (the session's S-NSSAI), `dnn` (none for
  an emergency session), `target-plmn-list` (the serving PLMN) and `tai`
  (the UE's), not the first `nsmf-pdusession` the NRF gives; a configured
  SMF still overrides it, and a new session for an SSC mode 3 move goes to
  the old session's SMF. With none found, the request comes back to the UE
  with #91 if an SMF serves the slice but not the DNN in it, else #90 (TS
  24.501 §5.4.5.2.5): a DNN no SMF serves no longer reaches an SMF for its
  5GSM reject. The corus NRF now matches `snssais` against the S-NSSAIs
  of SMF and UPF information as well as `sNssais`, and `dnn` only within
  the requested S-NSSAIs (it took the profile's `sNssais` alone, which the
  SMF does not set, so every SMF matched). (SMF side: SMF U4, which put
  `smfInfo` in the SMF's profile and noted this as an AMF item.) Not yet:
  the SMF's load or locality among several that match (the first is
  taken), and the H-SMF of a home-routed session, still configured (ADR
  0019).
- [x] **S2** N1N2 transfers for a UE in CM-IDLE (TS 23.502 §4.2.3.3 step
  3a, 4): held while the UE is paged (and while its context is set up
  again), no longer an N1 message dropped. The UE's answer (Service
  Request, or a registration update) sets up the user plane of the
  sessions the SMFs sent N2 setup information for, activated at their
  SMFs, and of those it has uplink data for: not every session because it
  was paged (a mobile terminated Service Request without uplink data
  status no longer counts as asking for all). Once connected, the held N1
  messages (and other N2 information) are delivered. A paged UE's
  registration update keeps the connection (TS 24.501 §5.5.1.3.4). Held
  transfers go when paging gets no answer (the SMFs are told, as before)
  or the UE does not get connected. Not yet: held transfers are not kept
  in the UDSF context, so another AMF of the set restoring the UE does
  not have them. (SMF side: SMF C8, C12; UPF side: UPF R6 buffering, UPF G4.)
- [x] **S3** PDU session ID already in use (TS 24.501 §5.4.5.2.5, TS 23.502
  §4.3.2.2.1 step 1): an initial (or initial emergency) request for a PSI
  the AMF has a session for releases the old SM context at its own SMF
  first (ReleaseSMContext, cause `REL_DUE_TO_DUPLICATE_SESSION_ID`), then
  the new session is selected and created as any other; a failed release
  is logged. A context at another SMF no longer leaks. Not yet: the old
  session's resources at the gNB are not released by the AMF (it does not
  track which sessions have a user plane there); the new session's setup
  for the same PSI takes their place. (SMF side: SMF C7, which covers the
  same SMF only.)
- [x] **S4** S-NSSAI and DNN checks at the AMF (TS 24.501 §5.4.5.2.5, TS
  23.502 §4.3.2.2.1): with no S-NSSAI from the UE, the subscription's
  default S-NSSAI in the Allowed NSSAI (today the first configured
  slice); an S-NSSAI not in the Allowed NSSAI, or a DNN not subscribed in
  the slice (with no wildcard), is returned to the UE with its 5GMM cause
  (#90 or #91) without asking an SMF.
  Done: the default S-NSSAI is the first default subscribed one in the
  Allowed NSSAI; the checks skip emergency requests, and the DNN check
  applies only when the UDM gave SMF selection data.
- [x] **S5** The UE's location to the SMF on change (TS 29.502 §5.2.2.3):
  `ueLocation` (and `ueTimeZone`) in UpdateSMContext for a service
  request and a mobility registration update, not only at creation and
  in handover. (SMF side: SMF F9 LADN and policy triggers use it.)
  Done: `ueLocation` and `ueTimeZone` (the new `time-zone` setting) at
  creation, with each user-plane activation, in path switch, and, after
  a mobility registration update, a location-only update for each session
  not activated. Gap: a tracking area change in CM-CONNECTED reaches the
  SMFs only while location reporting runs for an event subscription
  (F1), and the SMF does not yet act on `ueLocation` outside handover and
  visited sessions.
- [x] **S6** LADN Information (TS 24.501 §5.5.1.2.4, TS 23.501 §5.6.5):
  in the REGISTRATION ACCEPT (and through M2 on a change) for the LADN
  DNNs the UE asked for or is subscribed to. (SMF side: SMF F9, which
  noted this as an AMF item.)
  Done (`nf/amf/src/ue/ladn.rs`): the LADNs subscribed in an allowed
  slice (or by wildcard), narrowed to those the UE's LADN indication
  names, each service area cut to the registration area (an LADN outside
  it left out); in every REGISTRATION ACCEPT, and in the CONFIGURATION
  UPDATE COMMAND when a subscription change alters them (empty to delete).
  Gap: the Extended LADN information (S-NSSAI per LADN, Rel-17) is not
  sent.
- [x] **S7** Secondary RAT Data Usage Report (TS 38.413 §8.17.1, TS 23.502
  §4.21): forward the gNB's report to the session's SMF (UpdateSMContext,
  `SECONDARY_RAT_USAGE`) for charging. (SMF side: SMF H7.)
  Done: each session's transfer goes to its SMF in the background, in
  whatever state the UE is (the report comes during release and
  handover); a session the AMF does not have is dropped. The SMF accepts
  it and logs the volumes; charging them is SMF H7.

## P5: Features

- [x] **F1** Location reporting (TS 38.413 §8.12, TS 23.502 §4.10): LOCATION
  REPORTING CONTROL and LOCATION REPORT for UEs in CM-CONNECTED, so that
  `LOCATION_REPORT` and `PRESENCE_IN_AOI_REPORT` follow cell changes
  without a handover; areas of interest beyond LADNs.
  Done: while a subscription (for the UE, or any UE) wants
  `LOCATION_REPORT` or `PRESENCE_IN_AOI_REPORT`, the UE's gNB is asked to
  report changes of serving cell, and told to stop when none does
  (subscribe and unsubscribe wake the UE's task; a new gNB after a
  reconnection or N2 handover is asked again). A LOCATION REPORT updates
  the UE's location for event exposure, and the SMFs hear a new tracking
  area. Areas of interest: LADNs, or `presenceInfo` with
  `trackingAreaList` and `ncgiList` (a `praId` alone is refused: no PRA
  lookup). Gap: the AMF computes presence itself from cell reports rather
  than asking the gNB for area-of-interest reporting, and a subscription's
  expiry stops reporting only at the UE's next event.
- [x] **F2** Emergency registration and emergency services (TS 23.502
  §4.2.2.2, TS 24.501 §5.5.1.2, TS 23.501 §5.16.4): registration type
  emergency, without authentication where the operator allows it, the IMEI
  as identity, and the emergency SMF from Emergency Configuration Data.
  (SMF side: SMF F9b, which noted both as AMF items.)
  Done for authenticated UEs: `[emergency]` (`supported`, and Emergency
  Configuration Data: `slice`, `dnn`, `smf`); EMC 01 in the 5GS network
  feature support; registration type emergency accepted where supported
  (else #111, as TS 24.501 names no cause), without mobility, slice or
  subscription restrictions, with the Emergency registered bit and the
  emergency S-NSSAI as Allowed NSSAI if none other; such a UE has only
  emergency PDU sessions (others returned with #90); an emergency session
  goes in the emergency S-NSSAI to the configured SMF or one serving the
  emergency DNN. An emergency registration with an IMEI is rejected (#5).
- [x] **F2b** Unauthenticated emergency services (TS 33.501 §10.2.2, TS
  23.501 §5.16.4.3): a UE known by its IMEI, or one whose authentication
  fails, registered with NEA0/NIA0 where the operator allows it; no SUPI
  at the AMF (PEI as identity) or the SMF (CreateSMContext without
  `supi`, with `pei`).
  Done: `[emergency] unauthenticated`. An emergency registration by IMEI
  (IMEISV), or one whose authentication fails (no AUTHENTICATION REJECT,
  TS 24.501 §5.4.1.3.5), gets SECURITY MODE COMMAND with NIA0/NEA0 and a
  random K_AMF; its PEI (from the IMEISV in SECURITY MODE COMPLETE) is its
  identity, also for the SMF's callbacks; no UDM, PCF or SMS. Its
  emergency session goes to the SMF without `supi`, with `pei`; the SMF
  takes the PEI as the session's identity, with the DNN's configured
  policy, no CHF and no UDM registration. An emergency registered UE has
  a mobile reachable timer of T3512 and is deregistered locally at its
  expiry (TS 24.501 §5.3.7). Gaps: an authenticated SUPI that fails a
  later check is not kept as `unauthenticatedSupi`; such a UE's context
  is not kept in the UDSF (no SUPI to key it).
- [x] **F3** AMF change (TS 23.502 §4.2.2.2.2 steps 4 and 5, §4.9.1.3.3):
  Namf_Communication UEContextTransfer and RegistrationStatusUpdate for a
  UE that comes with another AMF's 5G-GUTI, and CreateUEContext for an N2
  handover to another AMF. Today such a UE is asked for its SUCI and
  authenticated anew, and a handover to another AMF's gNB fails. Decided in
  [ADR 0022](adr/0022-amf-change.md), delivered as F3a (same AMF Set,
  through the UDSF), F3b (UEContextTransfer) and F3c (CreateUEContext).
  - [x] **F3a** Within the AMF Set: a GUTI or 5G-S-TMSI of the set with
    another AMF Pointer is looked up in the UDSF by (AMF Pointer, 5G-TMSI)
    (`stmsi` tag) and the UE taken over (`ue/takeover.rs`): UDM
    re-registration, the SDM subscription and AM/UE policy associations
    made anew, each SMF told the new `servingNfId`, and a 5G-GUTI of this
    AMF's (registration accept, or a CONFIGURATION UPDATE COMMAND after a
    service request). The Record names its saving AMF (`pointer`). An old AMF that still
    has a task for the UE leaves it be at its mobile reachable expiry if
    the Record is another AMF's. A 5G-S-TMSI of another set is no longer
    matched by its 5G-TMSI alone (#9). Gaps: the corus UDM sends no
    deregistration notification to the old AMF on re-registration yet (TS
    29.503 §5.3.2.2.2; UDM D4, which F3d is ready for), hence the check at
    expiry; event exposure
    subscriptions and N1 message subscriptions live in the old AMF's
    memory and are not moved.
  - [x] **F3b** UEContextTransfer and RegistrationStatusUpdate (ADR 0022
    §2, `ue/transfer.rs`, `comm.rs`). New AMF: a REGISTRATION REQUEST with
    another AMF's 5G-GUTI finds that AMF through the NRF by GUAMI and asks
    for the context with the request as sent; with it, no identity
    request, authentication or SMC: the NAS security context (K_AMF kept,
    no horizontal derivation) and PDU sessions are taken, each SMF told the
    new `servingNfId`, the sessions the UE no longer lists released (all
    of them for an initial registration), and the accept carries the kept
    sessions' PDU session status. The new AMF makes its own UDM
    registration, SDM subscription and policy associations, and reports
    `TRANSFERRED` or `NOT_TRANSFERRED` with `pcfReselectedInd`. Old AMF:
    `POST …/transfer` checks the request's integrity in the UE's task (403
    `INTEGRITY_CHECK_FAIL` otherwise, and without `regRequest`), answers
    with the `UeContext` it keeps in the UDSF; `POST …/transfer-update`
    with `TRANSFERRED` drops the UE (Record, SDM subscription, policy
    associations; sessions stay; no purge). Gaps: only a UE in CM-IDLE at
    the old AMF is transferred; no guard timer for a status that never
    comes (the old AMF keeps the UE as it was); event exposure
    subscriptions are not transferred; `MOBI_REG_UE_VALIDATED` is
    refused.
  - [x] **F3c** CreateUEContext for an inter-AMF N2 handover (ADR 0022
    §3, `ue/relocation.rs`). Source AMF: HANDOVER REQUIRED for a target the AMF
    does not serve finds another AMF serving the target TAI through the NRF
    and sends `PUT …/ue-contexts/{supi}` with the UE context, target,
    Source to Target container and Handover Required Transfers; the
    answer's Handover Command Transfers and Target to Source container go
    in HANDOVER COMMAND; N2InfoNotify `HANDOVER_COMPLETED` (at
    `/namf-callback/v1/n2-notify/{supi}`) releases the source gNB's
    context and drops the UE as after a transfer; HANDOVER CANCEL or
    TNGRELOCoverall sends `…/cancel-relocate`. Target AMF: PREPARING and
    PREPARED with the SMFs, HANDOVER REQUEST and its acknowledge, 201
    `UeContextCreatedData` (403 `HANDOVER_FAILURE` otherwise); on HANDOVER
    NOTIFY it notifies the source, completes with the SMFs, becomes the
    serving AMF (SMFs, UDM, SDM, policies) and sends a CONFIGURATION
    UPDATE COMMAND with its own 5G-GUTI. Gaps: no RAN status transfer
    between the AMFs (N2InfoNotify of the PDCP status, §4.9.1.3.3 step
    2a/c); no `ReleaseUEContext` (only cancel-relocate); the target AMF
    does not re-derive K_AMF (horizontal derivation); sessions the target
    did not admit are cancelled and deactivated rather than sent
    HANDOVER_RES_ALLOC_FAIL.
  - [x] **F3d** The UDM's deregistration notification after an AMF
    change (TS 29.503 §5.3.2.3.2, TS 23.502 §4.2.2.2.2 step 14d; for UDM D4
    in [UDM-COMPLIANCE.md](UDM-COMPLIANCE.md)). On
    `UE_REGISTRATION_AREA_CHANGE` or `UE_INITIAL_REGISTRATION` the AMF asks
    the UDM which AMF is registered (Nudm_UECM_Get). If it is this one, the
    UE is kept: the notification may reach another AMF of the set than it
    was meant for, the new one included (TS 29.500 §6.12.4), or the UE came
    back. Otherwise the AMF drops only what is its own:
    - new AMF in another set: the Record, SDM subscription, policy
      associations and N2 connection go; the PDU sessions too for an initial
      registration, else they stay;
    - new AMF in the same set: the Record is left to it, and after an area
      change also the SDM subscription and policy associations.

    The AUSF and the SMSF are not told, the UE is not purged at the UDM, and
    event exposure reports no loss. A UE without a task here is not restored
    for the notification: if it left the set, its Record is dropped directly
    (also for `5GS_TO_EPS_MOBILITY`), else nothing is done. While a new AMF
    that was given the context has yet to send RegistrationStatusUpdate, the
    notification waits for it, 30 s at most. The expiry check of F3a stays
    as a fallback. Gaps: if the UDM cannot be asked, the UE is kept until
    its mobile reachable timer expires; a UE that registers afresh with its
    SUCI at another AMF of the set, after its old AMF is gone, leaves its
    old sessions, SDM subscription and policy associations behind.
- [x] **F4** AMF overload and AMF status (TS 38.413 §8.7.6, §8.7.5, TS
  23.501 §5.19): OVERLOAD START/STOP to the gNBs and AMF STATUS INDICATION
  (unavailable GUAMIs) when the AMF stops; NAS back-off (T3346).
  Done: `overload` in the configuration (and its VsData) sets a limit on
  the UEs registered with the AMF. At the limit the AMF sends OVERLOAD
  START (the configured overload action, and the traffic load reduction
  indication if set) to its gNBs, and to any that sets up meanwhile.
  Below `stop_percent` of the limit it sends OVERLOAD STOP. Meanwhile
  REGISTRATION REQUEST (other than emergency) gets REGISTRATION REJECT #22,
  and a SERVICE REQUEST that is neither mobile terminated, emergency nor
  high priority gets SERVICE REJECT #22. Both carry T3346 (TS 24.501
  §5.3.9). When the AMF stops, it sends AMF STATUS
  INDICATION with its GUAMI to its gNBs. Not done: load is measured only
  as registered UEs per AMF, not by signalling rate or across the
  set; no exemption by high priority access identity (TS 24.501
  §5.3.9); no GUAMI list or S-NSSAI list in OVERLOAD START; no Time to
  Wait in NG SETUP FAILURE; AMF STATUS INDICATION carries no Timer
  Approach for GUAMI Removal or backup AMF name.
- [x] **F5** Network slice-specific authentication (TS 23.502 §4.2.9):
  with an NSSAAF (NF roadmap 11).
  Done, the AMF side (`ue/nssaa.rs`): the subscription's S-NSSAIs with
  `requiredAuthnAuthz` (`AdditionalSnssaiData`; `Profile` `nssaa_slices`,
  UDR CLI `--nssaa-slice`, console API) stay out of the Allowed NSSAI
  until NSSAA succeeds. REGISTRATION ACCEPT lists them as the Pending
  NSSAI, with the NSSAA to be performed indicator when nothing else is
  allowed; the UE then gets no INITIAL CONTEXT SETUP until a slice is
  allowed (TS 24.501 §5.5.1.2.4). Once the UE is registered, and on each
  later connection while any is pending, the AMF runs NSSAA one S-NSSAI at
  a time. It sends EAP-Request/Identity in NETWORK SLICE-SPECIFIC
  AUTHENTICATION COMMAND (T3575, five tries), creates the NSSAAF's slice
  authentication context with the UE's identity and the GPSI, relays EAP
  until the NSSAAF's result, and sends RESULT (§5.4.7). Then a
  CONFIGURATION UPDATE COMMAND gives the new Allowed NSSAI, with failures
  rejected #3; with nothing allowed, the UE is deregistered #62 with its
  Rejected NSSAI. The NSSAAF's re-authentication and revocation
  notifications (TS 29.526 `reauthNotifUri`, `revocNotifUri`) run NSSAA
  again or reject the S-NSSAI, whose PDU sessions are released. Outcomes are kept in the UDSF context. The
  NSSAAF is configured (`nssaaf.api-root`) or discovered. Not done:
  corus has no NSSAAF yet (NF roadmap 11), so tests use a stand-in. No
  GPSI, an unreachable NSSAAF, or no answer from the UE fails the S-NSSAI
  rather than leaving it pending. A UE in CM-IDLE is not paged for
  re-authentication or revocation: it is handled at the UE's next
  connection. Outcomes do not go to another AMF set in a UE context
  transfer. No NSSAA for non-3GPP access.
- [ ] **F6** EPS interworking over N26 (TS 23.502 §4.11): EBI allocation
  (Namf_Communication EBIAssignment) and the AMF side of mobility to and
  from EPS. Waits on SMF F11.
- [x] **F7** Namf_MT (TS 29.518 §5.4: EnableUEReachability,
  ProvideDomainSelectionInfo) for the SMSF and UDM, and Namf_Location
  (TS 29.518 §5.5) for an LMF/GMLC. Delivered as F7a (Namf_MT), F7b
  (Namf_Location) and F7c (LPP and NRPPa transport).
  - [x] **F7a** Namf_MT. EnableUEReachability (`PUT
    /ue-contexts/{ueContextId}/ue-reachind`) answers `REACHABLE` at once
    for a UE in CM-CONNECTED; a UE in CM-IDLE is paged, and the answer
    waits until it is connected again, or is 504 `UE_NOT_REACHABLE` if
    paging gets no answer. ProvideDomainSelectionInfo (`GET
    /ue-contexts/{ueContextId}`, `info-class` `TADS`) gives
    `supportVoPS` (the configured IMS voice over PS), the access and RAT
    type, and for a UE in CM-IDLE `lastActTime`. The AMF advertises
    `namf-mt` in its NF profile. Not done: `REGULATORY_ONLY`
    reachability and 403 `UE_IN_NON_ALLOWED_AREA` for a UE outside its
    allowed area; 409 for a higher priority request under way;
    EnableGroupReachability (MBS); VoPS per tracking area or for
    non-3GPP access.
    The user state for the UDM's Nudm_MT is an event of
    Namf_EventExposure, `5GS_USER_STATE_REPORT` (UDM D18): a registered UE
    is `CONNECTED_REACHABLE_FOR_PAGING`, as the AMF has no MICO mode.
  - [x] **F7b** Namf_Location. ProvideLocationInfo gives the last known
    location (with its age and timestamp), the RAT type and the
    configured time zone. With `reqCurrentLoc`, a UE in CM-IDLE is paged
    and located from the INITIAL UE MESSAGE of its answer; a connected
    UE's gNB is asked for a direct LOCATION REPORT. If neither comes, the
    answer is the last known location with `currentLoc` false.
    ProvidePositioningInfo pages a UE in CM-IDLE, then asks an LMF
    (`lmf.api-root`, or discovered) to determine the location
    (Nlmf_Location DetermineLocation, TS 29.572), with the UE's
    identities and serving cell, and answers with the LMF's estimate. If
    paging gets no answer: 504 `UE_NOT_REACHABLE`, or for
    `CURRENT_OR_LAST_KNOWN_LOCATION` the last known cell. Without an LMF,
    or if it fails: 500 `POSITIONING_FAILED`. A deferred request
    (periodic, area or motion event) goes to the LMF, which is
    remembered by LDR reference for CancelLocation. The AMF advertises
    `namf-loc`. Not done: corus has no LMF or GMLC yet (tests use a
    stand-in LMF); deferred location for UE availability (`UE_AVAILABLE`,
    refused with 403) and Namf_Location EventNotify (to the GMLC on
    handover or deregistration during deferred location); LCS privacy
    checks against the UE's LCS subscription; LMF selection by QoS or
    serving cell; the LDR references do not survive a restart or move
    with the UE.
  - [x] **F7c** LPP and NRPPa transport (TS 23.273 §6.11). An LMF's
    N1N2MessageTransfer with N1 message class LPP goes to the UE in DL
    NAS TRANSPORT (payload container type LPP), with the LMF's routing
    information (its NF instance ID) in Additional information; a UE in
    CM-IDLE is paged first. The UE's LPP in UL NAS TRANSPORT goes to the
    LMF its routing information names (N1MessageNotify, with the LCS
    correlation ID); for no LMF the AMF knows it is returned (#90). N2
    information class NRPPa goes to the UE's gNB in DOWNLINK UE
    ASSOCIATED NRPPA TRANSPORT with the LMF as Routing ID, and the gNB's
    UPLINK UE ASSOCIATED NRPPA TRANSPORT to that LMF (N2InfoNotify).
    NonUeN2MessageTransfer sends NRPPa to the gNBs of
    `globalRanNodeList` (DOWNLINK NON UE ASSOCIATED NRPPA TRANSPORT):
    `PARTIAL_N2_INFO_TRANSFER` with the gNBs it could not reach
    (`NG_RAN_NODE_UNKNOWN`), or 400 if none; UPLINK NON UE ASSOCIATED
    NRPPA TRANSPORT goes to the LMF with the gNB's ID. The LMF is
    notified at its subscription (per UE: N1N2 message subscriptions now
    take `LPP` and `NRPPa`; NonUeN2InfoSubscribe and UnSubscribe for
    `NRPPa`), or else at the default notification subscription in its
    NF profile at the NRF. Not done: non-UE NRPPa reaches only the gNBs
    of the AMF that takes the request, and not by `taiList`;
    per-UE LPP and NRPPa subscriptions and LCS correlation IDs are not
    kept in the UDSF or moved to another AMF (as for UPDP); a change of
    serving LMF (`servingLmfIdentification`, `newLmfIdentification`);
    UE-initiated location requests (payload container type location
    services message container); PWS warnings over
    NonUeN2MessageTransfer.
- [x] **F8** Steering of roaming (TS 23.122 Annex C, TS 24.501
  §5.5.1.2.4, TS 33.501 §6.14): the SoR transparent container from the
  UDM in REGISTRATION ACCEPT (and DL NAS TRANSPORT for SoR after
  registration), and the UE's acknowledgement in REGISTRATION COMPLETE
  to the UDM (Nudm_SDM_Info `sorAckInfo`). Needs the UDM's SoR and AUSF
  A8.
  Done (`nf/amf/src/ue/ue_update.rs`): the AMF codes the UDM's `sorInfo`
  (steering list or secured packet, or 'no change'; `ackInd`, SoR-MAC-IAUSF,
  CounterSoR) as the container (`corus_nas::ue_update`, which the AUSF's
  MAC input shares), puts it in the REGISTRATION ACCEPT, and passes the
  UE's SOR-MAC-IUE from REGISTRATION COMPLETE to `PUT am-data/sor-ack`;
  SoR that comes with a change of the data goes in DL NAS TRANSPORT
  (payload container type 4), its acknowledgement from UL NAS TRANSPORT.
  UDM side (`nf/udm/src/ue_update.rs`): SoR from the provisioned
  `sorInfo` for a UE in a VPLMN, 'no change' when it expects SoR
  (`sorInfoExpectInd`), protected by the AUSF that authenticated the UE;
  the expected MAC in the UDR's `ue-update-confirmation-data/sor-data`,
  checked on `sor-ack`; `POST am-data/update-sor`. Gaps: SOR-CMCI and the
  SNPN parts (SOR-SNPN-SI); no SOR-AF; the AMF reads the data at every
  initial registration, so it never needs `update-sor`; the
  `sorTransparentSupport` feature is not negotiated; what is due or
  awaits an acknowledgement is not kept in the UDSF or moved to another
  AMF; no `ueNotReachable` indication.
- [x] **F9** UE parameters update (TS 24.501 §5.4.5.3, TS 33.501 §6.15):
  the UDM's UPU transparent container in DL NAS TRANSPORT (payload
  container type UE parameters update), and the UE's acknowledgement to
  the UDM (`upuAck`). Needs the UDM's UPU and AUSF A9.
  Done: the UDM's `upuInfo` (routing indicator, default configured NSSAI,
  disaster roaming information, secured packet; ACK and REG) coded as the
  container and sent in DL NAS TRANSPORT (payload container type 6) once
  the UE is registered and connected; the UE's UPU-MAC-IUE from UL NAS
  TRANSPORT to `PUT am-data/upu-ack`. The UDM sends the provisioned
  `upuInfo` until the UE acknowledges it (or once, without ACK), with the
  expected MAC in `ue-update-confirmation-data/upu-data`. Gaps as F8
  (not kept in the UDSF; no `upuTransparentSupport`); the AMF does not
  act on REG (the UE re-registers by itself).
