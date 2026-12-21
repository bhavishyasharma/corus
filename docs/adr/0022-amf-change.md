# ADR 0022: AMF change

- Status: accepted
- Date: 2026-12-15

## Context

A UE moves between AMFs in three ways (TS 23.502):

- **Registration with another AMF's 5G-GUTI** (§4.2.2.2.2, steps 4–5 and
  17): the new AMF asks the old AMF for the UE context
  (Namf_Communication_UEContextTransfer). It then tells the old AMF whether
  it took the UE (Namf_Communication_RegistrationStatusUpdate).
- **N2 handover to a gNB that another AMF serves** (§4.9.1.3): the source
  AMF selects a target AMF and hands it the UE context
  (Namf_Communication_CreateUEContext). The target AMF prepares the target
  gNB, and the source AMF learns the outcome in the response.
- **Within an AMF Set** (TS 23.501 §5.21): every AMF of the set may serve
  the UE. They share its context through the UDSF, so no transfer is needed.

How corus does this today:

- An AMF has one GUAMI. Its workers share UE contexts in the UDSF, in
  the realm `amf-set-{region}-{set}`. A worker finds a kept context by
  5G-TMSI or SUPI (`ue_by_tmsi_or_kept`, `ue_by_supi_or_kept`). It restores
  that context, or forwards N2 to the worker serving the UE.
- `gnb.rs::returning()` accepts only a GUTI with the AMF's own GUAMI,
  pointer included. Any other GUTI starts a new UE task: identity request
  (SUCI), a fresh authentication, a fresh UDM registration. This applies
  to an AMF of the same set with another pointer too.
  - The old AMF learns about it only from the UDM's deregistration
    notification (`UE_INITIAL_REGISTRATION`). It then drops the context
    locally.
  - The UE's PDU sessions are lost. The new AMF knows no SM contexts, so
    the UE sees them as released (PDU session status), and the SMFs keep
    the old AMF as serving NF until it releases them.
- N2 HANDOVER REQUIRED for a target the AMF has no NGAP association with
  gets HANDOVER PREPARATION FAILURE (unknown target ID).

## Decision

### 1. Same AMF Set: the UDSF, not Namf_Communication

A GUTI is "ours" when its PLMN, AMF Region and AMF Set match ours. The
pointer may differ. TS 23.501 §5.21.2 lets any AMF of the set take over a
UE whose context is in the UDSF.

- `returning()` and `ue_by_tmsi_or_kept` look up the 5G-TMSI in the set's
  realm, as they already do for our own pointer.
- The record names the serving AMF instance. If that instance is still
  up, the context is forwarded or redirected as between workers today.
  Otherwise the context is restored here, and the new AMF:
  - updates the UDM registration (`amfInstanceId`, with the same
    `deregCallbackUri` shape);
  - updates each SMF (step 3 below);
  - assigns a new 5G-GUTI with its own pointer.
- Two AMFs of a set allocate 5G-TMSIs independently, so a 5G-TMSI alone
  is not unique in the realm. (AMF Pointer, 5G-TMSI), which is what the
  5G-S-TMSI carries, is unique. The UDSF records and the lookup key on
  both.

### 2. Another AMF Set: UEContextTransfer and RegistrationStatusUpdate

A REGISTRATION REQUEST (mobility or periodic update, or initial with a
5G-GUTI) whose GUTI is not ours:

1. **Find the old AMF.** Discover it through the NRF:
   `target-nf-type=AMF&guami={plmn, amfId}`, falling back to
   `amf-region-id` + `amf-set-id`. This is the same query that U4 made
   our own profile answer.
   - No NRF, or no answer: fall back to today's path (identity request).
2. **Transfer.** `POST {apiRoot}/namf-comm/v1/ue-contexts/{5g-guti-…}/transfer`
   (TS 29.518 §5.2.2.2.1), with:
   - `reason: INIT_REG` or `MOBI_REG`;
   - `accessType: 3GPP_ACCESS`;
   - `regRequest`: the whole REGISTRATION REQUEST, as received (N1 message
     container, `n1MessageClass: 5GMM`).

   The old AMF checks the request's integrity with the UE's NAS security
   context (TS 33.501 §6.9.3). If the check passes, it returns a
   `UeContext` (TS 29.518 §6.1.6.2.25) with:
   - `supi` and `pei`;
   - `seafData`: K_AMF, ngKsi, keyAmfType, NAS COUNTs (§6.1.6.2.41);
   - the chosen algorithms (`nasSecurityMode`);
   - `mmContextList`: allowed NSSAI and UE security capability;
   - `sessionContextList`: PDU session ID, S-NSSAI, DNN, SMF instance
     and `smContextRef`;
   - `amPolicyReqTriggerList` and the PCF ID (`pcfId`), when there is an
     AM policy;
   - `eventSubscriptionList`: the UE's own Namf_EventExposure
     subscriptions. Group and any-UE subscriptions stay with each AMF.

   The old AMF marks the context *transferred, pending status* and keeps
   it until step 4 or a guard timer.

   The new AMF responds based on the result:
   - Integrity failure (403 `INTEGRITY_CHECK_FAIL`), or 404: identity
     request and authentication as today.
   - Success: the new AMF derives K_AMF' when the policy says so (TS
     33.501 §6.9.3, horizontal derivation via `keyAmfHDerivationInd`).
     Otherwise it reuses K_AMF.
3. **Take over.** The new AMF runs the rest of registration with the
   transferred context:
   - optional re-authentication (local policy; default off when the
     integrity check passed);
   - SMC if the key or algorithms change;
   - Nudm_UECM_Registration. The UDM notifies the old AMF with
     `UE_REGISTRATION_AREA_CHANGE`, which `Deregistration::for_reason`
     already treats as a local deregistration;
   - Nudm_SDM get and subscribe;
   - the AM policy with the same PCF ID if it is reachable, else a new
     one;
   - for each transferred session, `POST {smContextRef}/modify` with:
     - the new `servingNfId`;
     - `servingNetwork`;
     - `anType`;
     - the AMF's own `smContextStatusUri`;
     - `ueLocation`.

   Sessions the UE does not list as active in PDU session status are
   released, as §4.2.2.2.2 step 18 requires.
4. **Status.** `POST {apiRoot}/namf-comm/v1/ue-contexts/{ueContextId}/transfer-update`
   (RegistrationStatusUpdate, §5.2.2.2.2), with:
   - `transferStatus: TRANSFERRED` after REGISTRATION ACCEPT;
   - `NOT_TRANSFERRED` when the new AMF rejects the UE;
   - `pcfReselectedInd` when step 3 chose a new PCF.

   The old AMF then responds:
   - On `TRANSFERRED`: drops the context, stops the UE's timers, removes
     its UDSF record, ends its AM policy association if the PCF was
     reselected, and releases any N2 association it still holds for the
     UE (UE CONTEXT RELEASE COMMAND).
   - On `NOT_TRANSFERRED`: resumes serving the UE.

### 3. Inter-AMF N2 handover: CreateUEContext

HANDOVER REQUIRED with a target that no worker of this AMF serves:

1. **Find the target AMF.** Discover it by the target TAI
   (`target-nf-type=AMF&tai=…`). A configured static map is not used, in
   keeping with the NRF-first rule for the other NFs. No answer means
   HANDOVER PREPARATION FAILURE (unknown target ID), as today.
2. **The SMFs are the target AMF's to ask** (§4.9.1.3.2 steps 3 and 9).
   The source AMF passes on each session's Handover Required Transfer as
   the gNB sent it.
   (Amended during F3c: this ADR first had the source AMF ask the SMFs.)
3. **Create.** `PUT {apiRoot}/namf-comm/v1/ue-contexts/{supi}`
   (CreateUEContext, §5.2.2.2.3), multipart, with:
   - `UeContextCreateData`: the `UeContext` as in 2.2, `targetId`,
     `sourceToTargetData` (the Source to Target Transparent Container),
     `pduSessionList` (each session's Handover Required Transfer, binary
     part), `n2NotifyUri` and `ngapCause`.

   The target AMF then:
   - takes the UE as its own;
   - updates each SMF with `hoState: PREPARING` (Handover Required
     Transfer in, Handover Request Transfer out);
   - sends HANDOVER REQUEST to the target gNB;
   - on HANDOVER REQUEST ACKNOWLEDGE, updates each SMF with `hoState:
     PREPARED` (Handover Command Transfer out);
   - returns `UeContextCreatedData` (201) with:
     - `targetToSourceData`;
     - `pduSessionList` (admitted);
     - `failedSessionList`.

   An error response becomes HANDOVER PREPARATION FAILURE at the source.
4. **Command.** The source AMF sends HANDOVER COMMAND to the source gNB,
   as intra-AMF.
5. **Notify.** On HANDOVER NOTIFY, the target AMF:
   - tells the source through the `n2NotifyUri`
     (`Namf_Communication_N2InfoNotify`, `notifyReason: HANDOVER_COMPLETED`);
   - completes the handover with the SMFs (`hoState: COMPLETED`), and
     makes itself the serving AMF as in §1 (SMFs, UDM, SDM, policies);
   - gives the UE a 5G-GUTI of its own (CONFIGURATION UPDATE COMMAND).

   The source AMF releases the source gNB's UE context and drops the UE.
6. **Cancel.** A HANDOVER CANCEL after HANDOVER COMMAND, or
   TNGRELOCoverall expiry at the source, sends
   `POST …/ue-contexts/{supi}/cancel-relocate` (§5.2.2.2.4) to the target
   AMF.

### 4. What the old/source AMF serves

The AMF adds these Namf_Communication operations, on the existing
`namf-comm` service:

| Operation | Method and resource | Role |
| --- | --- | --- |
| UEContextTransfer | `POST /ue-contexts/{ueContextId}/transfer` | old AMF |
| RegistrationStatusUpdate | `POST /ue-contexts/{ueContextId}/transfer-update` | old AMF |
| CreateUEContext | `PUT /ue-contexts/{ueContextId}` | target AMF |
| ReleaseUEContext / CancelRelocateUEContext | `POST /ue-contexts/{ueContextId}/release`, `…/cancel-relocate` | target AMF |
| N2InfoNotify | callback at `n2NotifyUri` | source AMF |

`ueContextId` is either `5g-guti-{…}` or the SUPI (TS 29.518 §6.1.3.2.2).
These are spec resources only, consistent with the NF-API rule. Calls
between AMFs use the same SBI client and access tokens as the other
NF-to-NF calls.

### 5. Out of scope

- **EPS (N26).** Interworking stays with F6, after SMF F11.
- **Non-3GPP access.** Only 3GPP is in scope, and only `3GPP_ACCESS`
  contexts are transferred.
- **Xn handover between gNBs of different AMF Sets.** Xn handover needs
  no AMF change (TS 23.502 §4.9.1.2), so it is not part of this ADR. A
  PATH SWITCH REQUEST for a UE this AMF does not know is refused, as
  today. The UE's next mobility registration reaches its new AMF through
  section 2.
- **Emergency-registered UEs without a SUPI.** The context is not
  transferred. A new AMF re-registers them as emergency.
- **AMF re-allocation during registration (§4.2.2.2.3, NSSF-driven).**
  This is a separate item, after F5.

## Consequences

- A UE keeps its PDU sessions, its security context and (usually) its
  authentication across AMF Sets. Within a set it already keeps them, and
  now also across pointers.
- An AMF now trusts another AMF's NAS keys. Transfer requires the old AMF
  to have checked the forwarded registration's integrity. The new AMF
  never transfers into a context whose integrity check failed, and it
  falls back to full authentication on any doubt.
- Tests:
  - Two `Core` AMFs, in different sets, sharing one NRF, UDM and SMF.
  - Register at A. Register at B with A's GUTI: no IDENTITY REQUEST, no
    AUTHENTICATION REQUEST, sessions kept, and A drops the UE.
  - Registration with a forged MAC: B asks for identity.
  - N2 handover from A's gNB to B's gNB: sessions moved, and A releases
    the source gNB.
  - Two AMFs of one set with different pointers, sharing the UDSF.
- Delivery order:
  1. Section 1 (smallest; only lookup and TMSI changes).
  2. Section 2.
  3. Section 3, which reuses section 2's `UeContext` encoding and decoding.
