# ADR 0024: AMF Sets

- Status: accepted
- Date: 2026-12-23

## Context

ADR 0006 §6 runs one worker per NF instance and leaves scale and
resilience to NF Sets: "NF instances that share resource contexts,
typically through the UDSF, so that any of them can serve a request"
(Open questions: "how an AMF Set maps to `ManagedElement`s and VNF
instances … and registering resources bound to the set, with the set's
`recoveryTime`").

The AMF already does its part on N2 and NAS:

- each UE's context is a Record in the UDSF, in the realm of its AMF Set
  (`amf-set-<region>-<set>`, ADR 0006 §6);
- an AMF restores a UE that another AMF of its set served, when the UE
  comes back with that AMF's 5G-S-TMSI or 5G-GUTI (a Service Request, a
  registration update) or a request names its SUPI. It gives the UE a
  5G-GUTI of its own and tells the UDM and the SMF that it now serves it
  (`another_amf_of_the_set_takes_the_ue_over`,
  `a_service_request_to_another_amf_of_the_set`).

What is missing is everything outside the AMF. TS 23.501 §5.21.2.3, on an
AMF that fails:

- 5G-AN: "the 5G-AN should select a different AMF … from the same AMF set
  when the subsequent N2 message needs to be sent";
- peer NFs: "when the peer CP NF needs to initiate a transaction towards
  the AMF, … CP NF should select another AMF from the same AMF set and
  forward the transaction together with the old GUAMI";
- "For deployments with UDSF, any AMF from the same AMF set can be
  selected", and "the newly selected AMF retrieves the UE context from
  the UDSF using SUPI, 5G-GUTI or AMF UE NGAP ID".

Today every NF that calls the AMF looks it up by its NF Instance ID: the
SMF for N1N2 message transfers and event subscriptions, the PCF for UE
policy, the SMSF for SMS. The UDM, the PCF and the UDSF send notifications
to the callback URIs the AMF gave them. When that AMF is gone, all of
these fail, though another AMF of the set could serve the request.
Downlink data for an idle UE pages nobody.

The specifications give two ways to find the other AMFs:

- **The GUAMI and the AMF Set.** TS 29.500 §6.5.2.2–6.5.2.3: "the NF
  service producer shall select an AMF within the AMF set", found through
  NRF discovery (`amf-set-id`, `amf-region-id`), then "replace the
  authority part … of the Notification URI with new AMF information", or
  "exchange the apiRoot of resource URIs with new AMF's apiRoot".
- **Binding indications** (TS 29.500 §6.12). The AMF names the set in a
  `3gpp-Sbi-Binding` header (`bl=nf-instance; nfinst=…; nfset=…`) when it
  creates a resource at a peer, or subscribes there. The peer stores it,
  and sends it back as `3gpp-Sbi-Routing-Binding` on later requests to
  the AMF. "The NF Service Consumer or the SCP shall use this information
  for selecting or reselecting an NF Service Producer which has access to
  the NF Service Resource context, for direct or indirect communication
  respectively." Order: the URI first; if it is unreachable, "select an
  equivalent NF service instance in another NF instance of the NF Set".
  With indirect communication "The SCP shall remove the Routing Binding
  Indication if it forwards the request to the target NF."

The NF Set ID is a string (TS 23.003 §28.12): for an AMF Set,
`set<AMF Set ID>-region<AMF Region ID>.amfset.5gc.mnc<MNC>.mcc<MCC>`, for
example `set001-region48.amfset.5gc.mnc012.mcc345`. It goes in the
profile's `nfSetIdList` (TS 29.510), and the NRF discovers by it
(`target-nf-set-id`).

## Decision

**An AMF Set is several AMF VNF instances.** Each AMF instance stays its
own VNF instance (ADR 0006 §6): its own package instantiation, namespace,
certificate, NF Instance ID, `ManagedElement` and ConfigMap. The EM puts
instances in one set by giving them the same AMF Region ID and AMF Set ID
and different AMF Pointers (`amfIdentifier` of `AMFFunction`, TS 28.541).
They share the set's realm in the UDSF. No new VNF or package.

**Only the AMF has a set that shares contexts.** Other NFs keep their
contexts in memory (the SMF's sessions, the PCF's associations), so for
them more instances are only more capacity, as ADR 0006 says. An NF may
still name its sets (`nfSetIdList` in `managedNFProfile`, TS 28.541), and
registers them, so that peers can discover by set.

**The set in the NRF.** The AMF registers its set in `nfSetIdList`,
derived from its GUAMI. Any NF registers the `nfSetIdList` of its
`managedNFProfile`. Each registers `nfSetRecoveryTimeList` (TS 29.510)
for its sets. For the AMF Set the set's recovery time is when the set's
realm was first used: it does not change when one AMF restarts, because
the UE contexts outlive it. The NRF discovers by `target-nf-set-id`.

**Binding indications, sent by the AMF.** The AMF sends a
`3gpp-Sbi-Binding` (`bl=nf-instance`, `nfinst`, `nfset`, the set's
`recoverytime`) where TS 29.500 §6.12 lets it:

- in requests that create a resource at a peer, with `scope=other-service`
  and `scope=callback` (§6.12.3, §6.12.5): the SM context at the SMF, the
  AM and UE policy associations at the PCF, the SMS context at the SMSF;
- in requests that subscribe or register (§6.12.4): the UDM's UECM
  registration and SDM subscription, and the Record in the UDSF, whose
  expiry the UDSF notifies.

**Reselection, in the consumer or in the SCP.** In `corus-sbi`, a request
to a resource or callback that came with a binding indication carries it:

- **Direct:** the client sends to the stored URI. If it is unreachable
  (connection refused or timed out), the client discovers the other
  instances of the binding's set through the NRF (`target-nf-set-id`,
  with the service name), replaces the apiRoot or the URI's authority
  (TS 29.500 §6.5.2.2 bullet 6), and tries each in turn. It tells the
  caller which instance answered, so the caller stores the new URI.
- **Indirect** (an SCP configured): the client sends the request with
  `3gpp-Sbi-Target-apiRoot` and `3gpp-Sbi-Routing-Binding`. The SCP
  forwards to the target. If it is unreachable, the SCP discovers the
  set's other instances and tries them, counts the reselection (its event
  exposure already reports `reselectionCount`), and names the instance
  that answered in `3gpp-Sbi-Producer-Id`. It removes
  `3gpp-Sbi-Routing-Binding` from what it forwards to an NF.

The peers that keep a binding and use it: the SMF (N1N2 message transfer,
AMF event subscriptions, SM context status notifications), the PCF (UE
policy N1N2 transfer, policy update notifications), the SMSF (N1N2), the
UDM (SDM change and deregistration notifications) and the UDSF (Record
expiry notifications).

**Planned removal** (TS 23.501 §5.21.2.2.1). An AMF that is stopped
(SIGTERM) sends AMF STATUS INDICATION with its GUAMI unavailable, closes
its N2 associations and, once they have closed, deregisters from the NRF.
gNBs then send new UEs to the others. The NRF comes last: an NF that finds
the AMF gone there turns to another of the set, which pages the UE, and a
gNB still associated with the first would send it the UE's answer. It names
no backup AMF: the backup AMF name is per GUAMI and configured
(TS 23.501 §5.21.2.3), and the AMF's managed objects have no attribute
for it; the gNB selects another AMF of the set by the GUAMI's set.

**The Kubernetes test.** Two AMF VNF instances of one set (pointers 0
and 1), both in UERANSIM's gNB configuration. The UEs register with the
first; in CM-IDLE, its VNF instance is terminated. Then:

- downlink data to a UE: the SMF's N1N2 message transfer is reselected to
  the second AMF, by the SMF (which finds the first gone at the NRF) or by
  the SCP (which finds it unreachable); the second AMF restores the UE
  from the UDSF and pages it;
- the UE's Service Request goes to the second AMF, which takes it over;
  the ping passes. (The UE's periodic registration update may reach the
  second AMF first, which takes it over then.)
- a request through the SCP to the gone AMF, with its routing binding, is
  answered by the second AMF, which the SCP names in
  `3gpp-Sbi-Producer-Id`; the second AMF's log shows the restore.

UERANSIM v3.2.7's gNB picks an AMF by slice alone; with corus's earlier
patch, among connected AMFs only. A further patch makes it select as
TS 23.501 §6.3.5 has the 5G-AN do: the AMF the UE's 5G-S-TMSI names,
else another AMF of its set; without one, the first configured AMF.

**Build order:**

1. **S1, the set in the NRF:** `nfSetIdList` and `nfSetRecoveryTimeList`
   in profiles (the AMF's from its GUAMI, others' from
   `managedNFProfile`); NRF discovery by `target-nf-set-id`.
2. **S2, binding indications:** the header's codec in `corus-sbi`
   (TS 29.500 §5.2.3.2.5–6); the AMF sends them; peers store them with
   the resource or subscription.
3. **S3, reselection in the client:** direct communication, with the URI
   rewritten and the answering instance returned; the SMF, PCF, SMSF, UDM
   and UDSF use it.
4. **S4, reselection in the SCP:** `3gpp-Sbi-Routing-Binding`, removed
   towards the NF; `3gpp-Sbi-Producer-Id`; the reselection counted.
5. **S5, planned removal:** AMF STATUS INDICATION and NRF deregistration
   on SIGTERM.
6. **S6, the Kubernetes test:** two AMF instances in one set, the
   UERANSIM patch, the failure above.
7. **S7, documents:** ADR 0006's open question closed; ARCHITECTURE.md;
   deploy/README.md.

## Consequences

- An AMF that fails or is removed no longer strands its UEs: the set's
  other AMFs serve them, and peers reach those AMFs on their own or
  through the SCP.
- Every NF that calls the AMF stores a binding indication with the
  resource or subscription, a little more state per UE or session.
- The NRF answers discovery by set; any NF can be put in a set, though
  only the AMF's members share contexts.
- Not covered:
  - sets for other NF types that share contexts (the SMF's sessions in
    the UDSF), and NF Service Sets;
  - a backup AMF without a UDSF (GUAMI-based backup, TS 23.501
    §5.21.2.3): corus AMF Sets need the UDSF;
  - UEs in CM-CONNECTED on an AMF that fails: their N2 connection goes
    with it (UE-TNLA rebinding, TS 23.501 §5.21.1.2, is left for later);
  - binding indications for groups of contexts (`group`, `groupid`).
