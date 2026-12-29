# UDM compliance work

What the UDM (`nf/udm`) lacks or gets wrong against TS 29.503 (Nudm),
TS 23.502, TS 33.501 (authentication, SUCI) and TS 29.505 (the UDR data it
reads), from an audit on 2026-12-23 of `main` (3acf820), against the
Release 19 OpenAPI in `specs/5g-apis/TS29503_*.yaml` and TS 29.503
V18.7.0 and TS 33.501 V18.6.0 for the procedures. Items are in the order
we intend to do them. Tick an item when it lands, with the commit.

Items that need another NF too name its item in that NF's compliance
document: [AMF-COMPLIANCE.md](AMF-COMPLIANCE.md),
[SMF-COMPLIANCE.md](SMF-COMPLIANCE.md) and
[AUSF-COMPLIANCE.md](AUSF-COMPLIANCE.md), as "AMF F3d", "SMF U5",
"AUSF A3". NFs without one point at [NF-ROADMAP.md](NF-ROADMAP.md).

## What the UDM does today

- **Nudm_UEAU:** 5G HE AVs and EAP-AKA' AVs (MILENAGE, TUAK) with SQN claims
  in the UDR by conditional JSON Patch, resynchronisation from AUTS, the
  AKMA indication, IMS AKA vectors for the HSS (GetHssAv), and
  authentication results kept as the UDR's `authentication-status`. SUCIs
  of IMSIs and NAIs, with the null scheme and ECIES Profiles A and B.
- **Nudm_SDM:** `am-data`, `smf-select-data`, `sm-data` (filtered by
  slice and DNN), `sms-data`, `sms-mng-data`, read per serving PLMN;
  Subscribe and Unsubscribe, held as UDR `subs-to-notify` subscriptions
  and passed on as `ModificationNotification`s.
- **Nudm_UECM:** the AMF's 3GPP access registration (PUT, PATCH with
  `purgeFlag` and the GUAMI check, GET); SMF registrations per PDU
  session (PUT, GET, DELETE, GET all); P-CSCF restoration.
- **Nudm_EE:** create and delete subscriptions to four AMF events, taken
  to the serving AMF and moved with the UE when it registers elsewhere.

Also done by the AUSF compliance work (and not repeated below): steering
of roaming and UE parameters update in `am-data` with `sor-ack`,
`upu-ack` and `update-sor` (acf4220,
AUSF A8, A9, AMF F8, F9), and `udmInfo` in the NF profile (AUSF A5).

## P1: Authentication (TS 33.501 §6.1, Annex C)

- [x] **D1** AMF separation bit (TS 33.501 §6.1.3.1 step 1, §6.1.3.2
  step 1, TS 33.102 Annex H): 5G-AKA and EAP-AKA' vectors are generated
  with bit 0 of the AMF field set to 1, whatever the subscription's
  `authenticationManagementField` says; a UE rejects an AUTN without it
  (§6.1.3.2 step 7). Today the provisioned AMF is used as is (default
  8000, so only a provisioned value with the bit clear fails). IMS AKA
  vectors keep the bit clear, as now. With it, the UEAU causes of TS
  29.503 Table 6.3.7.3-1: an authentication method or algorithm the UDM
  does not have is 501 `UNSUPPORTED_AUTHENTICATION_METHOD` (today 501
  without a cause).
  Done: both, with an `amf_separation_bit` test (a provisioned `0000`).
- [x] **D2** SUCI de-concealment with ECIES Profile A (X25519) and
  Profile B (P-256) (TS 33.501 Annex C.3, C.4; TS 23.003 §2.2B). Real
  USIMs conceal the SUPI with one of them; the UDM now answers 501
  `UNSUPPORTED_PROTECTION_SCHEME`. The home network private keys, by
  Home Network Public Key Identifier and scheme, come from the UDM's
  vendor data (a file each, so a Kubernetes Secret, not the ConfigMap);
  the MAC tag is checked before the MSIN is used. Causes (TS 29.503
  Table 6.3.7.3-1): 403 `INVALID_HN_PUBLIC_KEY_IDENTIFIER` for a key the
  UDM does not have, 403 `INVALID_SCHEME_OUTPUT` for an output that does
  not decrypt or verify, 501 `UNSUPPORTED_PROTECTION_SCHEME` for other
  schemes.
  Done: `corus_crypto::suci` (ECIES of Annex C.3.4, checked against the
  test data of Annex C.4: Profile A for IMSI and NAI, Profile B; a
  Profile B key must be a compressed point, X25519 shared secrets of
  low-order points are refused), and `[[suci]]` in the configuration
  (`suci` in the vendor data): `id`, `scheme` and `private-key-file`
  (32 octets in hex), read at start. NAI-format SUPIs: D20.
- [x] **D2b** The UDM's keys in Kubernetes: its chart mounts a Secret of
  the operator's (`secrets.keys.secretName`) with the SUCI private keys
  and the keys that protect subscribers' keys (D19), which the vendor
  data names by file (deploy/README.md). In the Kubernetes test both UEs
  conceal their SUPIs with Profile A, and the first subscriber's K and
  OPc are encrypted in the UDR's store. Packages declare such Secrets
  with `[[secret]]` in `package.toml`. A key changed in the Secret is
  read at the UDM's next start, or change of its managed objects.
- [x] **D3** Authentication results per AUSF (TS 33.501 §6.1.4.1,
  TS 29.503 §5.4.2.3–4): when a success comes from another AUSF instance
  than the stored one, ask the old AUSF to drop K_AUSF and its counters
  (Nausf_UEAuthentication_Deregister, AUSF A3); keep the `authEventId`
  with the status, so that a removal (`authRemovalInd`) for an older event
  does not delete a newer result (404 `DATA_NOT_FOUND` for an unknown
  one), and give it in Location.
  Done: the `authEventId` is a digest of the stored result (AUSF
  instance, time stamp, serving network, method), so every UDM instance
  names it the same without keeping it; PUT checks it against the stored
  status. The old AUSF is found through the NRF and asked only if the two
  do not share their state: not the same `nfSetId` in the events, and
  not the same `ausfInfo.groupId` (none for both counts as the same, as
  the AUSFs keep K_AUSF per group) nor a common NF set in their profiles.
  Not done: one status per serving network (the UDR has
  `authentication-status/{servingNetworkName}`); the UE-wide one is the
  latest.

## P2: Registrations (TS 29.503 §5.3, TS 23.502 §4.2.2)

- [x] **D4** Deregistration notification to the old AMF (TS 29.503
  §5.3.2.2.2 step 2a, §5.3.2.3.2; TS 23.502 §4.2.2.2.2 step 14d): when
  an AMF registers for the UE's 3GPP access and another AMF instance is
  registered (not purged), POST `DeregistrationData` to its
  `deregCallbackUri`: `UE_INITIAL_REGISTRATION` with
  `initialRegistrationInd`, else `UE_REGISTRATION_AREA_CHANGE`. None when
  the `amfInstanceId` is the same. It is sent also when both AMFs are of
  one AMF Set (§5.3.2.3.2 says so explicitly). **AMF F3d**, which this
  waited for, is done: the old AMF asks for the registration
  (Nudm_UECM_Get) when it is notified, so notify only once the new one is
  stored. Delivery to another instance of the set when the old one is gone
  is ADR 0024 S2/S3 (binding indications), done in that work; that instance
  may be the new AMF itself, which then keeps the UE.
  Done. The new AMF's registration does not wait for the old AMF, and a
  notification that fails is logged and not sent again: the old AMF then
  keeps the UE until its own checks (AMF F3a). Gap: the UDM stores
  `initialRegistrationInd` and returns it to a GET, for which the spec has
  it not applicable (Table 6.2.6.2.2-1).
- [x] **D5** Subscription withdrawal (TS 23.502 §4.2.2.3.3 step 1,
  TS 29.503 §5.3.2.3.2): when the UE's subscription is removed from the
  store (its `am-data` or the whole subscriber, by the provisioning
  system), `SUBSCRIPTION_WITHDRAWN` to the registered AMF (AMF M3
  handles it) and the UE's registrations removed. The UDM keeps no state:
  a UDR subscription per AMF registration (`subs-to-notify` on
  `am-data`, its callback the UDM's), dropped at purge or
  re-registration.
  Done: `nf/udm/src/withdrawal.rs`. The UDM finds its own subscriptions
  among the UE's with the UDR's QuerySubsToNotify (`GET
  subs-to-notify?ue-id=`, new in the UDR), by their callback. A removal
  is claimed by deleting the UDR subscription, so the AMF hears it once
  (the UDR may notify one removal twice). The registration is marked
  purged (`purgeFlag`), as TS 29.505 has no DELETE of
  `amf-3gpp-access`. As with SDM subscriptions, the UDR keeps the
  subscriptions in memory: a UDR restart loses them. The UDM's callback
  names the AMF and its AMF Set (from the GUAMI), so the notice goes to
  another AMF of the set if that one is unreachable (ADR 0024 S3b).

- [x] **D6** AMF registration checks (TS 29.503 §5.3.2.2.2 step 2c,
  Table 6.2.7.3-1): 403 `UNKNOWN_5GS_SUBSCRIPTION` without `am-data`;
  `ROAMING_NOT_ALLOWED` for a serving PLMN the subscription does not
  allow; `RAT_NOT_ALLOWED` for a `ratType` in `ratRestrictions`;
  `ACCESS_NOT_ALLOWED` for a 5GC `coreNetworkTypeRestrictions`; and,
  as operator policy (TS 33.501 §6.1.4.2), `REAUTHENTICATION_REQUIRED`
  when the latest authentication status is not a success for that
  serving network. Today only an unknown user is refused. The AMF maps
  these already (AMF U1).
  Done: the subscription's restrictions always; the operator's policy in
  `[uecm]` (vendor data `uecm`), off unless set: `roaming-partners` (the
  visited PLMNs allowed; home is the SUPI's own MCC and MNC) and
  `require-authentication` (the latest authentication status must be a
  success for the serving network the GUAMI's PLMN names). A subscriber
  without `am-data` but with an authentication subscription is
  `UNKNOWN_5GS_SUBSCRIPTION`; with neither, 404 `USER_NOT_FOUND`. The
  AMF maps `ACCESS_NOT_ALLOWED` to #27 and `RAT_NOT_ALLOWED` to #15, as
  for the restrictions it applies itself. Not done: `NO_PS_SUBSCRIPTION`,
  `SNPN_NOT_ALLOWED`, CAG-only UEs; and the AMF answers
  `REAUTHENTICATION_REQUIRED` with #7 rather than authenticating again.

- [x] **D7** SMF registrations (TS 29.503 §5.3.2.2.4, §5.3.2.3.2,
  §5.3.2.4.3): a registration for a PDU session ID another SMF holds
  sends that SMF a deregistration notification (`SMF_CONTEXT_TRANSFERRED`
  with that `registrationReason`, `DUPLICATE_PDU_SESSION` otherwise);
  `Update` (PATCH) of an SMF registration. Needs **SMF U5** (the SMF
  gives a `deregCallbackUri` and releases the session on it, without an
  SM context status notification; done).
  Done: also `DUPLICATE_PDU_SESSION_EPDG` with `epdgInd`; none within an
  SMF Set (§5.3.2.2.4 step 2b), and for an SMF of a set that does not
  answer, another of the set is told. The new registration does not wait
  for the old SMF. `Update` takes `pgwFqdn` from the SMF registered, or
  from another of its set, which then is registered; 422
  `UNPROCESSABLE_REQUEST` from others. A deregistration with
  `smf-instance-id` or `smf-set-id` does not delete another SMF's
  registration (422); the corus SMF does not send them yet, so a release
  that crosses the other SMF's registration still can. Not done:
  `PDU_SESSION_REACTIVATION_REQUIRED` (nothing asks the UDM for it).
- [x] **D8** UE context in SMF data (TS 29.503 §5.2.2.2.7, `GET
  /{supi}/ue-context-in-smf-data`, `UeContextInSmfData`): the PDU
  sessions from the SMF registrations, and monitorable through
  Subscribe, so that the AMF learns of sessions (AMF U2's gap: "the UDM
  cannot monitor it"). Done: emergency sessions are the `emergencyInfo`,
  sessions with a `pgwFqdn` are in `pgwInfo` too. An SDM subscription to
  it is a UDR `subs-to-notify` on `context-data/smf-registrations` (the
  UDR notifies each changed registration), and is notified of the whole
  UE context, as it is now, with `ueConSmfDataSubFilter` applied. The AMF
  does not subscribe to it yet (AMF U2).
- [x] **D9** Smaller UECM operations: `pei-update` (and EE
  `CHANGE_OF_SUPI_PEI_ASSOCIATION`, D15), `dereg-amf` (AMF-initiated
  deregistration, §5.3.2.4.x), `GET /{ueId}/registrations` (all of a
  UE's registrations, by SUPI or GPSI), and `ueReachableInd` (no
  reachability report triggered for an unreachable UE, §5.3.2.2.2 step
  2a). Event subscriptions are moved to a new AMF only when it says it
  has none (today: always). Done: `pei-update` sets the registration's
  PEI; `dereg-amf` sends the registered AMF a `DeregistrationData` with
  the reason given (within its AMF Set) and purges the registration;
  `GetRegistrations` serves `AMF_3GPP` and `SMF_PDU_SESSIONS` (filtered
  by `single-nssai` and `dnn`), the other data sets not being kept (D10
  for the SMSF). EE subscriptions move to the AMF only with
  `noEeSubscriptionInd` true, which the corus AMF always sends (it takes
  none in a context transfer); with `ueReachableInd` `NOT_REACHABLE` the
  new AMF is asked for no immediate reachability report. The EE
  `CHANGE_OF_SUPI_PEI_ASSOCIATION` event stays with D15.
- [x] **D10** SMSF registration for 3GPP access (TS 29.503 §5.3.2.2.5,
  `registrations/smsf-3gpp-access` PUT, GET, PATCH, DELETE; UDR
  `context-data/smsf-3gpp-access`) and `ue-context-in-smsf-data`. Needs
  the SMSF to register (NF-ROADMAP §4 "no UECM registration of the SMSF
  at the UDM"); MT SMS routing (`send-routing-info-sm`) follows from it.
  Done: the SMSF registers at each activation (a refusal or failure fails
  the activation) and deregisters at deactivation, with `If-Match` on the
  registration's `ETag`, so that it never removes the registration of an
  SMSF that replaced it. The registration is in `GetRegistrations`, and
  `ue-context-in-smsf-data` can be monitored as D8's can. Not yet:
  `send-routing-info-sm`; `ueMemoryAvailableInd` is taken and has no
  effect; non-3GPP access.

## P3: Subscriber data management (TS 29.503 §5.2)

- [x] **D11** The remaining data sets the AMF may ask for: `GET
  /{supi}/nssai` (`Nssai`, with `plmn-id`), `GET /{supi}` with
  `dataset-names` (several data sets at once, TS 23.502 §4.2.2.2.2
  step 14b), and `ue-context-in-amf-data`. Done: the NSSAI is that of
  the UE's `am-data`; the UE context in AMF data is the AMF's 3GPP access
  registration, until it is purged; `dataset-names` takes `AM`,
  `SMF_SEL`, `SM` (with `single-nssai` and `dnn`), `SMS_SUB`, `SMS_MNG`,
  `UEC_AMF`, `UEC_SMF` and `UEC_SMSF`, and leaves out what the UDM does
  not keep. The corus AMF still reads its data sets one by one.
- [x] **D12** SDM subscriptions (§5.2.2.3, §5.2.2.5, `SdmSubscription`):
  `expires` honoured and answered (the UDM's choice), `Modify` (PATCH)
  to extend it, `immediateReport` (the current data in the 201's
  `report`), `implicitUnsubscribe`, `uniqueSubscription`; a GPSI as
  `ueId`; the user checked before the resources; `nssai` and
  `ue-context-in-amf-data` monitored. Done: `expires` is taken as asked
  (400 if past), and the UDR ends the subscription then (`expiry`, with
  PATCH and the removal by UE and NF of `subs-to-notify`);
  `uniqueSubscription` replaces the subscriber's other subscriptions for
  the UE; one with `implicitUnsubscribe` ends when its NF's registration
  for the UE does (the AMF's purged or replaced, the SMF's last PDU
  session, the SMSF's), and goes with the UE to another NF of the set. A
  subscription can be changed or deleted only under its own UE. An
  `nssai` subscriber is notified of every `am-data` change, whether or
  not the NSSAI changed. Not done: `nfChangeFilter` is taken and has no
  effect; the UDR keeps subscriptions in memory, so a restart loses them.
- [x] **D13** Shared data (§5.2.2.2.15, §5.2.2.3.3): `GET /shared-data`
  and `/shared-data/{id}`, shared data subscriptions, and
  `sharedDataIds` in `am-data`/`sm-data`. Needs shared data in the store
  (TS 29.505 `shared-data`).
  Done: `nf/udm/src/shared.rs`. A consumer with the `SharedData` feature
  in `supported-features` (or in its `SdmSubscription`) gets the
  references, and `sharedDataList` when it says what it has
  (`shared-data-ids`). For any other the UDM combines the shared data
  with the subscriber's own, which takes precedence unless
  `treatmentInstructions` say otherwise, in every read, immediate report
  and notification; its subscriptions follow the shared data the UE's
  data refers to. The UDM's own checks (AMF registration, steering of
  roaming, `nssai`) see the combined data. Combined: access and mobility,
  SMF selection, DNN configurations (with shared ECS addresses), SMS and
  trace data. Shared data is written with `corus-udr shared-data`, and
  referred to from a subscriber's documents.
  Not done: `sharedSmSubsDataIds` (whole session management data,
  `ExtendedSmSubsData`: the store keeps the list form only) and shared VN
  group data (dropped when combining); the console has no page for shared
  data, and its consistency check does not see slices and DNNs that come
  from it. The corus AMF, SMF and SMSF do not support the feature, so
  they get combined data. A subscription without the feature costs one
  more UDR read for each data set it monitors, and a change of shared
  data is notified to each such subscriber.
- [x] **D14** `supportedFeatures` negotiation on each service, the
  conditional GET of TS 29.500 §5.2.x (ETag, `If-None-Match`), and
  `trace-data` (TS 32.422 signalling-based trace activation).
  Done: the features the UDM supports, and those it does not, are in
  `nf/udm/src/features.rs`; they are in its NF profile, and what a
  consumer and the UDM have in common is in each answer. What a consumer
  does not support is withheld from its data sets, reports and
  notifications: slices subject to slice-specific authentication
  (`Nssaa`), NSSRG and NSAC data, CAG data and so on. A partly applied
  PATCH is answered with `PatchResult` for `PatchReport` only. A UE
  allowed on CAG cells only is refused at an AMF without the CAG feature
  (403 `ACCESS_NOT_ALLOWED`). Immediate EE reports of the AMF are in the
  answer for `IERSR`, otherwise notified. **The AMF now declares `Nssaa`:
  upgrade it with or before the UDM, as an older one no longer gets the
  slices to authenticate.**
  Provisioned data of the UDM and UDR has an `ETag` made of its content,
  and `Cache-Control: max-age` (`sdm.cache-max-age` in the UDM,
  `cache-max-age` in the UDR; 0, always ask again, by default). Access
  and mobility data with steering of roaming or UE parameters update
  containers is `no-store`: their counters are for one use.
  Trace data is a data set of its own (`trace-data`, `TRACE`) and part of
  the access and mobility, session management and SMS management data;
  `corus-udr subscriber trace` writes it to all of them, or a reference
  to shared data. It goes to NFs of the home PLMN only.
  Not done: `Last-Modified` (an ETag is preferred); `Nssaa` for the
  slices of `sm-data`; the CAG check when the subscription changes after
  the registration; equivalent PLMNs in the check for trace data;
  withholding the attributes of `PCPDEIVID`; `PatchReport` in the UDR,
  which applies a patch whole or not at all. The AMF, SMF and SMSF do not
  act on trace data yet, and documents written by the console do not keep
  it the same in all the data sets.

## P4: Exposure (for the NEF; NF-ROADMAP §11)

- [x] **D15** Nudm_EE completeness for one UE (§5.5): `Modify` (PATCH),
  `expiry` and `maxNumOfReports`, and events the UDM detects itself.
  Done: `nf/udm/src/ee.rs` and `ee_events.rs`. The UDM reports
  `ROAMING_STATUS`, `CHANGE_OF_SUPI_PEI_ASSOCIATION` (the PEI and the times
  of its changes are kept in the UDR's `pei-info`), `CN_TYPE_CHANGE`,
  `UE_REACHABILITY_FOR_SMS` (over NAS and over IP), `UE_REACHABILITY_FOR_DATA`
  with `INDIRECT_REPORT`, and `UE_MEMORY_AVAILABLE_FOR_SMS`; from the AMF,
  `REGISTRATION_STATE_REPORT` was added. For reachability, the AMF reports
  the UE's activity to the UDM. Reports are counted per monitoring
  configuration, and the count is kept with the subscription at the UDR
  (`contextInfo`). Who may monitor what is in the UE's `ee-profile-data`,
  which the console can write. Each configuration has an AMF subscription
  of its own, with its `refId` in the AMF's reports.
  Corrected: 501, not 403, for unsupported events; events the AMF detects
  need `maxNumOfReports` or `expiry`; only reachable UEs are reported for
  reachability; the UE's GPSI is no longer in the answer. In the AMF, a
  subscription to loss of connectivity with one report no longer ends at
  once without it.
  Not done: periodic reports; `monitoringSuspension`; revocation
  notifications (`secondCallbackRef`) when the profile changes; events the
  SMF detects (`PDN_CONNECTIVITY_STATUS` and others) and the EPC. How many
  reports an AMF sent is not known to the UDM, so a subscription starts its
  count anew at the next AMF. `CN_TYPE_CHANGE` to 5G is taken from a
  registration that is not an initial one for a UE without an AMF. The UE's
  first registration is reported for both the registration and the
  activity. The NEF does not offer the new events to AFs yet.
- [x] **D15b** Event exposure for groups (`extgroupid-…`) and any UE
  (`anyUE`), with `GROUP_MEMBER_LIST_CHANGE` and changes of the members
  (`DGEM`).
  Done: `nf/udm/src/ee_groups.rs`. A group is its external and internal
  IDs in the store; its members are the UEs whose subscription data has the
  internal one (`internalGroupIds`, in the access and mobility data for the
  AMF and the session management data for the SMF), so there is one list of
  them. `corus-udr group` manages both. The UDR serves
  `group-data/group-identifiers`, and `ee-subscriptions` and
  `ee-profile-data` of a group or any UE, and notifies changes of a group's
  members. The UDM translates group IDs for others (`group-data/
  group-identifiers` of Nudm_SDM, §5.2.2.2.14; for an AF only the members
  and GPSIs it may have). A subscription is taken to each AMF of the NRF
  once, by the internal group ID, and to an AMF that comes later when a UE
  registers there. Reports name the UE by its GPSI, and `maxNumOfReports`
  is of each UE, in the AMF too (it was of all UEs together there, for any
  UE). With `DGEM`, members are left out and included again by PATCH, and a
  member that leaves the group is told of at `secondCallbackRef`.
  Limits: a UE without a GPSI is not reported by the UDM; there are no
  immediate reports, which are for one UE; `guardTime` and `samplingRatio`
  are ignored; a member's reports start their count anew at another AMF,
  and after a change of who is left out; the first event of the first UE at
  a new AMF can be missed; for reachability for SMS of any UE, the
  subscription keeps an entry for each UE reported. An unknown group is 404
  `USER_NOT_FOUND`, as Table 6.4.7.3-1 has no cause for it. The NEF does
  not offer groups to AFs yet. No Nudm_PP data for groups (501).
- [x] **D16** `id-translation-result` (§5.2.2.2.10): GPSI to SUPI and
  back for the NEF, from the UDR's identity data.
  Done: `nf/udm/src/identifiers.rs`, with `multiple-identifiers`
  (§5.2.2.2.25, and its feature `MultiSupiToGpsiTranslation`) for several
  UEs at once. Which AFs may have a UE's identity translated, and the GPSI
  a particular AF, application port or MTC provider knows it by, are in the
  UE's `identity-data`, which the console can write; a UE is found by such
  a GPSI too, wherever the UDM takes one. An AF that is not listed is refused
  (403 `AF_NOT_ALLOWED`); without a list any AF may ask. **An AF gets a
  UE's MSISDN only if it is listed** (or the MSISDN is provisioned for it):
  the operator's policy and the user's consent of §6.1.6.2.18. An AF never
  gets the UE's other GPSIs.
  Not done: GPSIs generated for an AF (TS 23.501 §5.20); a subscription to
  changes of the translation; the UDR's `app-port-id` filter (it returns
  all); the NEF does not use the translation yet, as Nudm_EE takes a GPSI.
- [x] **D17** Nudm_PP (§5.6): `pp-data` (expected UE behaviour,
  communication patterns), passed to the AMF by an `am-data` change; 5G
  VN groups (`5g-vn-groups`) later.
  Done for one UE: `nf/udm/src/pp.rs`, `pp-data` and
  `pp-data-store/{afInstanceId}`, kept at the UDR apart from the operator's
  data and merged into `am-data` and `sm-data` when they are read. Expected
  UE behaviour (also with confidence and accuracy levels, feature
  `ExpectedBehaviourMap`) goes to the AMF, and by DNN to the SMF. The
  lowest maximum latency of all AFs is the subscribed periodic registration
  timer, the highest maximum response time the active time (TS 23.502
  §4.15.6.3a). Subscribers to `am-data` and `sm-data` are notified of
  changes, and when parameters expire (`validityTime`). Who may provision
  what is in the UE's `pp-profile-data`, which the console can write;
  without it, any AF the NEF lets through may.
  Limits: a UDM restarted before a `validityTime` stops counting the
  parameter then, but notifies nobody until the next change; an SMF is
  notified of a change that is only for the AMF, and the reverse.
  Not done, and reported to a consumer with `PatchReport`: the other parts
  of `PpData` (enhanced coverage, ACS, STN-SR, LCS and ranging privacy, SoR
  information, 5MBS, slice usage control, CAG, static IP addresses,
  behaviour by application); 501 for those of `PpDataEntry` (ECS
  addresses, …). Also: 5G VN and MBS groups, `anyUE`, thresholds for
  confidence and accuracy, `Nhss_PP`.
  **The AMF and SMF do not act on the parameters yet** (the AMF's T3512 is
  configured), and the NEF has no `CpProvisioning` API (TS 29.122) for AFs.
- [x] **D18** Nudm_MT (§5.8, §6.7), for the HSS (TS 23.632 §5.4), and IMS
  terminating domain selection through it (ADR 0020, ADR 0021).
  ProvideUeInfo, by `fields`: `tadsInfo` from the serving AMF's Namf_MT
  (AMF F7a); `userState` from a one-time subscription to the AMF's
  `5GS_USER_STATE_REPORT`, which the AMF now has (`DEREGISTERED` without
  an AMF registration, `NOT_PROVIDED_FROM_AMF` if the AMF does not tell);
  `5gSrvccInfo` from the AMF's registration and the subscription's
  `stnSr` and `cMsisdn`. What is not available is left out, 404
  `DATA_NOT_FOUND` if that is all. ProvideLocationInfo: the serving PLMN,
  AMF and SMSF, and from the AMF's Namf_Location (AMF F7b) the location,
  RAT type and time zone; for the current location the UDM waits up to
  30 s for the AMF to page the UE, and takes the last known one if there
  is no answer. Should the AMF be gone, another of its set is asked.
  Limits: 3GPP access only; an SCP does not wait as long as paging can
  take, so through one the last known location may be given; the AMF does
  not report the UE's 5G SRVCC capability, so it is false.
  **The HSS does not call it yet.**

## P5: Smaller gaps

- [x] **D19** Keys at rest (TS 33.501 §6.1.2, TS 29.505
  `AuthenticationSubscription.protectionParameterId`): K and OPc are
  stored encrypted, and only the UDM decrypts them (ADR 0005). 3GPP
  leaves the algorithm open: here AES-256-GCM
  (`corus_crypto::protection`), bound to the subscriber and the
  attribute, with the key that `protectionParameterId` names. The UDM
  has its keys from files (`[[key-protection]]` in the configuration,
  `key-protection` in the vendor data: `id` and `key-file`, 32 octets in
  hex), read at start; several, for a change of key. `corus-udr
  subscriber add --protection-key ID=FILE` and the console
  (`[key-protection]`) encrypt as they write; `subscriber protect-keys`
  does so for the subscribers in the store, and moves them from an old
  key to a new one. The UDR itself has no key. Keys in the clear still
  work, and without a protection key provisioning warns and stores them
  so. In Kubernetes the key is in the UDM's Secret (D2b).
- [x] **D20** SUCIs of NAI-format SUPIs (SUPI type 1) and
  `encTopcKey`; TUAK (TS 35.231) as an algorithm (501 before).
  Done, SUCIs: `suci-1-<realm>-…` (TS 29.503 Annex C) with the null
  scheme and Profiles A and B, checked against TS 33.501 Annex C.4.2.2,
  C.4.3.2 and C.4.4.2, gives `nai-<user name>@<realm>`; an anonymous one
  gives the realm's anonymous SUPI, which needs a subscription as any
  other. A `-` may be in the realm and the user name
  (`corus_sbi::suci`); as SUPIs are in URIs, characters that would need
  encoding there are refused. The AMF reads the UE's SUCI in NAI format
  (TS 24.501 §9.11.3.4) and re-encodes it, AUSFs and UDMs are discovered
  by its routing indicator, and the AMF and the AUSF derive K_AMF and the
  AKMA keys from the NAI (TS 33.501 Annex A.7.0). With
  `uecm.roaming-partners`, an NAI is at home in the PLMN that its realm
  names (`….mnc<MNC>.mcc<MCC>.3gppnetwork.org`); for other realms the
  home PLMN has to be among the partners.
  Done, TUAK: `corus_crypto::tuak`, checked against the six test sets of
  TS 35.233; K of 128 or 256 bits, `encTopcKey` in the clear or protected
  (D19), for 5G-AKA, EAP-AKA' and IMS AKA. `algorithmId` is `tuak` (RES
  of 64 bits, one Keccak permutation) or names a `[[tuak]]` of the
  configuration (`tuak` in the vendor data): `id`, `res-bits` (32, 64,
  128), `keccak-iterations`. `corus-udr subscriber add --topc` and the
  console's API (`topc`, `algorithmId`) provision it; both take NAIs.
  Not done: SUCIs of GCIs and GLIs (SUPI types 2 and 3; no W-AGF); SUPI
  ranges of NAIs only by `pattern`; TOPc in the console's form for a new
  subscriber (its editor of `authentication-subscription` has
  `encTopcKey`).

## P6: Blocked or out of scope

- Non-3GPP access (`amf-non-3gpp-access`, `smsf-non-3gpp-access`): no
  N3IWF.
- NWDAF registrations: no NWDAF. `registrations/location`, LCS data
  (`lcs-*`): no GMLC. V2X, ProSe, 5MBS, ranging, A2X, time sync data, UC
  data: their NFs do not exist.
- GBA, ProSe and 5G-RG security information (`gba-security-information`,
  `prose-security-information`, `security-information-rg`): no BSF for
  GBA, no W-AGF, no ProSe.
- Nudm_UEID deconceal, Nudm_SSAU, Nudm_NIDDAU, Nudm_RSDS, IP-SM-GW
  registration: no NF needs them yet.
- EPS interworking (PGW-C+SMF info, `drFlag`, `eps5GsMobilityWoN26`):
  waits on AMF F6 and SMF F11.
- Roaming (serving PLMN checks against roaming partners, SEPP): AUSF A13.
- CAG and `subscribed-snssais-ack`, `cag-ack`, disaster roaming, SNPN
  credentials holders.
