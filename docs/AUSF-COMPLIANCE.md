# AUSF compliance work

What the AUSF (`nf/ausf`) lacks or gets wrong against TS 33.501 (primary
authentication, SoR, UPU), TS 29.509 (Nausf_UEAuthentication,
Nausf_SoRProtection, Nausf_UPUProtection), TS 29.503 (UDM), TS 29.510 (NRF)
and TS 33.535 (AKMA), from an audit on 2026-12-17 of the `amf-compliance`
branch (which added EAP-AKA' to the AUSF, AMF M6). Items are in the order
we intend to do them. Tick an item when it lands, with the commit.

Items that need the AMF too name the item in
[AMF-COMPLIANCE.md](AMF-COMPLIANCE.md) (as "AMF U5"). No AUSF item needs the
SMF ([SMF-COMPLIANCE.md](SMF-COMPLIANCE.md)) or the UPF
([UPF-COMPLIANCE.md](UPF-COMPLIANCE.md)).

What the AUSF does today: Nausf_UEAuthentication for 5G-AKA (5G SE AV,
RES* check, K_SEAF) and EAP-AKA' (the AUSF is the EAP server, with one
resynchronisation), the result recorded at the UDM and withdrawn on a
DELETE from the SEAF. Contexts live in memory for 5 minutes. The UDM is
configured or the first `nudm-ueau` the NRF gives. (As audited; see
the items for what changed.)

## P1: Primary authentication (TS 33.501 §6.1)

- [x] **A1** Serving network authorization (TS 33.501 §6.1.2, TS 29.509
  `SERVING_NETWORK_NOT_AUTHORIZED`): the AUSF checks that the SEAF may use
  the serving network name it sent. Today any name is taken. The name's
  PLMN must be one the AUSF serves (`plmnInfoList`), since there is no
  SEPP for visited networks yet; and when the request carries
  `3gpp-Sbi-Originating-Network-Id` (TS 29.500), its PLMN must
  match the name's. Otherwise: 403 `SERVING_NETWORK_NOT_AUTHORIZED`, and
  the UDM is not asked for a vector. Roaming partners: A13.
  Done: the PLMNs are `plmnInfoList` (`plmn-list` in TOML); with none
  configured any name is taken, with a warning at start.
- [x] **A2** Keep K_AUSF (TS 33.501 §6.14, §6.15; TS 33.535 §6.1): after a
  successful authentication (5G-AKA or EAP-AKA') the AUSF keeps the
  SUPI's latest K_AUSF, replacing the one before, with the SoR and UPU
  counters reset. Today K_AUSF goes with the context after 5 minutes, so
  nothing that needs it (A8, A9, A12) can work. A failed authentication
  leaves the kept K_AUSF unchanged.
  Done: a SEAF's DELETE of a result drops the
  K_AUSF it gave.
- [x] **A3** Nausf_UEAuthentication_Deregister (TS 29.509,
  `POST /ue-authentications/deregister` with `DeregistrationInfo`): the
  AUSF drops the SUPI's K_AUSF and its authentication contexts; 204, or
  404 `CONTEXT_NOT_FOUND` with nothing to drop. Today the path is
  unrouted (404 without a cause). AMF side: AMF U5 (done with it). UDM
  side: UDM D3, after a success through an AUSF of another group.
- [x] **A4** Error causes (TS 29.509 §6.1.7, TS 29.500 Table 5.2.7.2-1,
  TS 29.524 for the AUSF's causes towards the AMF): a UDM that cannot be
  reached or answers with a server error gives 504 `UPSTREAM_SERVER_ERROR`
  (it was 500 `SYSTEM_FAILURE`); its refusals (4xx) still go to the SEAF
  as they are. An answer after the authentication's lifetime (new
  `auth-context-lifetime`, default 300 s) is a failure, recorded at the
  UDM (TS 33.501 §6.1.3.2 step 11 lets the AUSF count it as one; it was
  404). Done, but not checked against TS 29.509 Table 6.1.7.3-1, which
  we could not get: 404 `CONTEXT_NOT_FOUND` for an unknown or answered
  `authCtxId` and for Deregister with nothing kept (was 404 without a
  cause). Still open: a method the AUSF does not support (EAP-TLS,
  `NONE`) is a bare 501; take its cause from that table.

## P2: NF selection and state

- [x] **A5** UDM selection (TS 23.501 §6.3.8, TS 29.510 §6.2.3.2.3.1):
  discover the UDM by the SUCI's routing indicator (`routing-indicator`),
  the `udmGroupId` the AMF passed (`group-id-list`), or the SUPI (`supi`),
  in the home PLMN (`target-plmn-list`), not the first `nudm-ueau`. The
  corus NRF evaluates none of these yet: it matches them against
  `udmInfo` (`routingIndicators`, `groupId`, `supiRanges`), and the UDM
  advertises its `udmInfo` (from its managed objects). A UDM without
  `udmInfo` serves any.
  Done: the NRF evaluates `supi` (`supiRanges`: `start`/`end` IMSI
  digits, or `pattern`), `routing-indicator` and `group-id-list` against
  the UDM, AUSF, UDR, PCF, CHF, HSS and NSSAAF information; an NF that
  lists none of one serves any. The UDM's `udmInfo` comes from
  `UdmFunction.udmInfo` (TS 28.541). The AUSF asks by the routing
  indicator the AMF gave or the SUCI's, or the SUPI, and the AMF's
  `udmGroupId`; the UDM it got the vector from gets the result and any
  resynchronisation. SUCIs of type NAI too (UDM D20). For a roaming UE,
  this AUSF is in the home PLMN, and finds its own UDM (A13).
- [x] **A6** AUSF selection (TS 23.501 §6.3.4, TS 29.510 `AusfInfo`): the
  AUSF advertises `ausfInfo` (`groupId`, `supiRanges`, `routingIndicators`)
  and the NRF matches `routing-indicator`, `group-id-list` and `supi`
  against it. AMF side: AMF U6 (discover by the SUCI's routing indicator;
  the 5G-GUTI case by the SUPI).
  Done: `ausfInfo` from `AusfFunction.ausfInfo` (its `nFSrvGroupId` as
  `groupId`), matched as in A5.
- [x] **A7** Authentication contexts and K_AUSF in the UDSF (TS 29.598),
  as the AMF keeps its UE contexts, so that a restarted AUSF still has
  K_AUSF and the AUSFs of an NF Set share it. Today a confirmation that
  lands on another AUSF of the set is 404.
  Done: a UDSF configured (vendor data `udsf.api-root`) or found through
  the NRF keeps both as Records in the Realm `ausf` (`ausf-<groupId>`
  with an `ausfInfo` group): `auth-contexts` by `authCtxId` (TTL twice
  the authentication lifetime) and `kausf` by SUPI (no TTL: until
  replaced, withdrawn or Deregister), tagged with the SUPI. The single
  answer to an authentication and the counters are written conditionally
  on the Record's ETag. The EAP state keeps K_aut and K_AUSF only. With no
  UDSF, the AUSF's memory as before. Each AUSF instance is one worker;
  it scales by NF Set. K_AUSF is stored as it is: the UDSF's store has to be protected
  as the AMF's UE contexts (which hold K_AMF) are.

## P3: SoR and UPU protection (needs A2)

- [x] **A8** Nausf_SoRProtection (TS 33.501 §6.14, Annex A; TS 29.509
  §5.3, `POST /nausf-sorprotection/v1/{supi}/ue-sor`): from the UDM's
  `SorInfo` (steering container or `sorTransparentInfo`, `sorHeader`,
  `ackInd`), SoR-MAC-I_AUSF with the SUPI's K_AUSF and CounterSoR (kept
  and incremented with K_AUSF), and SoR-XMAC-I_UE when an
  acknowledgement is asked; 404 without a K_AUSF. The service in the NF
  profile, `nausf-sorprotection` for the UDM in the authorization policy.
  UDM and AMF side: AMF F8 (the UDM uses it since acf4220).
  Done, from TS 33.501 V18.6.0 (Annex A.17, A.18, §6.14.2.1), TS 24.501
  V18.7.0 (§9.11.3.51) and TS 31.102 V17.10.0 (§4.2.5): CounterSoR starts
  at 1 with each K_AUSF (0 is never used) and steps with each MAC. P2 is
  `sorTransparentInfo` as given (with the UDM's `sorHeader`, then
  required), else the secured packet, else the PLMN ID and access
  technology list (up to 16) the AUSF encodes; the SOR header is the
  UDM's or built from `ackInd` and the container (list indication, list
  type, ACK). 404 `CONTEXT_NOT_FOUND` without a K_AUSF. Before the
  counter wraps around (at 0xFFFF) the service is suspended for the UE
  until it authenticates again: 403 without a cause, as TS 29.509's
  cause for it (TS 33.501 calls it `counter_wrap`) is not known to us.
- [x] **A9** Nausf_UPUProtection (TS 33.501 §6.15, Annex A; TS 29.509
  §5.4, `POST /nausf-upuprotection/v1/{supi}/ue-upu`): UPU-MAC-I_AUSF and
  UPU-XMAC-I_UE from `UpuInfo` with K_AUSF and CounterUPU, as A8. UDM
  and AMF side: AMF F9.
  Done, from TS 33.501 Annex A.19, A.20, §6.15.2.1 and TS 24.501
  §9.11.3.53A: P0 is `upuTransparentInfo` as given, else the UE
  parameters update list the AUSF encodes from `upuDataList`: secured
  packet (type 0001), default configured NSSAI (0010), disaster roaming
  information (`drei`, `aol`: 0011) and routing indicator (`routingId`,
  as the ME routing indicator: 0100). `dreiEps` and `disasterCondPlmnIds`
  have no data set type there and get 501; the UDM sends those in
  `upuTransparentInfo`. Counters and errors as A8.

## P4: Smaller gaps

- [x] **A10** Pass to the UDM what the AMF sent in `AuthenticationInfo`
  that Nudm_UEAU takes (`cellCagInfo`, `n5gcInd`, `disasterRoamingInd`,
  `aun3Ind`, TS 29.503 `AuthenticationInfoRequest`); `supportedFeatures`
  negotiated on both services.
  Done for the four indications and CAG IDs (sent when given and set).
  Not done: `supportedFeatures`; none of the features TS 29.509 and TS
  29.503 define is supported yet, so there is nothing to negotiate.
- [x] **A11** EAP-AKA' details (TS 33.501 §6.1.3.1, RFC 9048, RFC 4187
  §6): AKA'-Authentication-Reject and AKA'-Client-Error from the UE end
  the authentication with EAP-Failure and a failure at the UDM (they do
  now, as a failed check; log why); a response with a different
  identifier is ignored rather than failing the authentication;
  AT_KDF negotiation (a UE asking for another KDF) answered with a
  new challenge only for KDFs the AUSF has (KDF 1 alone today).
  Done: a response that does not answer the outstanding request (another
  identifier, or not a readable EAP-AKA' packet) is discarded and the
  request sent again (`AUTHENTICATION_ONGOING`, RFC 3748 §4.1), while the
  context lasts; the AUSF keeps the request it sent for that. A failure
  is logged with its reason: the UE's Authentication-Reject, its
  Client-Error with AT_CLIENT_ERROR_CODE, a KDF other than 1 asked for
  (RFC 9048 §3.2: the AUSF offers only KDF 1, so it cannot follow the
  negotiation and fails it), a failed AT_MAC or AT_RES check, a second
  synchronization failure, or expiry. Each still ends with EAP-Failure
  and the failure reported to the UDM.

## P5: Blocked or out of scope

- [x] **A12** AKMA (TS 33.535 §6.1, Annex A): K_AKMA and A-KID from
  K_AUSF when the UDM says `akmaInd` (with `routingId`), registered at the
  AAnF (Naanf_AKMA_AnchorKey_Register).
  Done by the AKMA work for the MMTel AS (6e4bdac, ADR 0023): the AAnF,
  the UDM's `akmaInd`, and the AUSF's registration after a successful
  5G-AKA or EAP-AKA' authentication (configured or discovered AAnF).
- [x] **A13** Roaming (step 4 of the SEPP, ADR 0025): visited serving
  networks in A1.
  Done: the AUSF takes a visited PLMN's serving network name from a
  request that comes from that PLMN (`3gpp-Sbi-Originating-Network-Id`)
  by way of a SEPP; with `roaming-partners` (vendor data), only of those
  PLMNs. A visited network's deregistration drops only what was
  authenticated for it. UDM discovery needs no `target-plmn-list`: the
  AUSF is in the UE's home PLMN, as its UDM is.
- Not planned until their NFs exist: 5G-RG and FN-RG authentication
  (`/rg-authentications`, W-AGF, NF roadmap #20); ProSe authentication
  (`/prose-authentications`, #25); NSWO (`nswoInd`, MSK); EAP-TLS and
  EAP-TTLS (TS 33.501 Annex B, U, for SNPN and onboarding).
