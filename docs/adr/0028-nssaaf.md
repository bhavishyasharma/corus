# ADR 0028: The NSSAAF

- Status: accepted
- Date: 2027-01-02

## Context

Some slices need more than the operator's own authentication: an enterprise's
AAA server decides, by EAP, which UEs may use its slice (NSSAA, TS 23.501
§5.15.10, TS 33.501 §16). The NSSAAF stands between the core and that server
(TS 29.526). It has two services:

- **Nnssaaf_NSSAA**, for the AMF: NSSAA, and the server's revocation or
  repetition of it.
- **Nnssaaf_AIW**, for the AUSF of an SNPN: *primary* authentication by a
  credentials holder that has a AAA server and no 5G core (TS 33.501
  §I.2.2.2). ADR 0027 left this out for want of an NSSAAF.

The AMF's side of NSSAA exists (`nf/amf/src/ue/nssaa.rs`), tested with a
stand-in. The AUSF and the UDM have nothing for AIW.

Towards the server, TS 29.561 has RADIUS (§16) and Diameter (§17). They are
equals but for one thing: in RADIUS, the server cannot ask for
re-authentication (§16.1.2, "not supported" in this release), only revoke.

## Decision

A new NF, `nf/nssaaf`, run from an `NssaafFunction` (TS 28.541), registered
with the NRF as `NSSAAF`.

### RADIUS first, Diameter as a step of its own

RADIUS is what enterprises' servers speak (FreeRADIUS, NPS, ISE), and it is the
smaller protocol. Diameter brings a peer state machine and its own
application, and for corus would serve re-authentication alone. So it is the
last step, asked for before it starts.

A crate, `crates/radius`, has the protocol and no 3GPP procedures: packets
(RFC 2865), EAP (RFC 3579), Disconnect (RFC 5176), the MSK (RFC 2548), and
3GPP's vendor attributes. It is written here: the cryptography is HMAC-MD5
and MD5, which the workspace has, and the rest is attributes.

- **UDP**, with a shared secret for each server. Every packet has a
  `Message-Authenticator`, and an answer without a valid one is dropped; RFC
  3579 demands it, and it stops response forgery by MD5 collisions
  (CVE-2024-3596).
- **TLS** (RFC 6614), with certificates both ways. RADIUS over UDP encrypts
  almost nothing, so TLS is for servers outside the operator's network, and
  the recommendation for AIW, whose answers carry keys.

### NSSAA

- The server is configured by S-NSSAI, with a list of addresses: the next one
  is tried for a new authentication if one does not answer. An AAA proxy is
  configured as the server; it needs nothing else.
- The Access-Request has the EAP message, `User-Name` (the EAP identity), the
  GPSI (`Calling-Station-Id`), the S-NSSAI (`3GPP-S-NSSAI`) and the NSSAAF's
  `NAS-Identifier`. Without an EAP identity from the AMF, the NSSAAF sends
  EAP-Start.
- The slice may be given to a third party under another name, the ENSI
  (TS 33.501 §16.3): configured with the server, as an S-NSSAI of the
  third party's.
- Answers: a challenge is an EAP message for the UE; Accept and Reject with
  an EAP message end with `EAP_SUCCESS` and `EAP_FAILURE`. Otherwise
  `SLICE_AUTH_REJECTED` (403), `TIMED_OUT_REQUEST` or `UPSTREAM_SERVER_ERROR`
  (504), `CONTEXT_NOT_FOUND` (404).
- A success needs both the Accept and an EAP-Success in it. Where they
  disagree, the UE is refused.

Contexts are in memory, for the seconds that an authentication takes. After a
restart the AMF gets `CONTEXT_NOT_FOUND` and begins again. Nothing else is
kept, so there is nothing to put in the UDSF.

### Revocation

A Disconnect-Request (UDP port 3799, or the TLS connection) names the UE by
its GPSI.

1. It must come from an address of a server configured for the slice, with
   that server's secret and a fresh `Event-Timestamp`; else it is dropped, or
   refused with a Disconnect-NAK.
2. TS 29.561 has no S-NSSAI in it. If it has one, that is the slice;
   otherwise it is the one slice of that server. If the server has several,
   the NSSAAF refuses (NAK, `Missing-Attribute`) rather than guess.
3. The UE's AMF comes from the UDM, by GPSI (Nudm_UECM), and the address to
   notify from that AMF's profile at the NRF (default notification
   subscription, TS 29.526 §5.2.2.4). The URI the AMF gave with the
   authentication is not used: the UE may have another AMF by then, and the
   NSSAAF would have to keep it.

### Changes in the AMF

- It gives default notification subscriptions for both notifications, whose
  callback takes the SUPI from the body.
- No answer (504, or no NSSAAF) leaves the S-NSSAI **pending**, tried again a
  few times and then at the UE's next activity (TS 29.526 §5.2.2.2.1). Today it
  counts as a failure, so a server that is down rejects the slice.
- For a roaming UE, the NSSAAF is the home PLMN's, through the SEPPs, which
  let `nnssaaf-nssaa` through by default.

### AIW: an SNPN's credentials holder with a AAA server

- The UDM is configured with the realms that a AAA server authenticates, and
  says so to the AUSF (`authAaa`, TS 29.503). The subscribers are still provisioned in the SNPN's
  UDM: TS 33.501 §I.2.2.2 has it check the subscription.
- The AUSF relays EAP between the AMF and the NSSAAF. K_AUSF is the first 256
  bits of the MSK, which the server gives with its Accept
  (`MS-MPPE-Recv-Key`, `MS-MPPE-Send-Key`).
- The NSSAAF picks the server by the SUPI's realm. The SUPI of the result is
  the server's (`User-Name`), as the UE's first identity may be anonymous; the
  AUSF has the UDM confirm that one.
- Only for SUPIs that are NAIs, and only in an SNPN.

### Managed objects and secrets

`NssaafFunction` has nothing about servers, so they are vendor data
(`corus-nssaaf`): each with its S-NSSAIs or realms, addresses, transport and
ENSI. Shared secrets are not in the tree, which is a ConfigMap: it names a file
of a Secret, as it does for TLS keys.

## Steps

Each with its tests, and green before the next:

1. **RADIUS.** `crates/radius`, with the RFCs' examples, and a client over UDP
   and TLS: retransmission, duplicates, forged answers.
2. **The NSSAAF and NSSAA.** The NF, managed objects, NRF registration; a test
   with a AAA server of the test's own.
3. **Revocation, and the AMF's changes.** The AMF's tests with the real
   NSSAAF in place of the stand-in, and a roaming UE through both SEPPs.
4. **The VNF package and the Kubernetes test.** UERANSIM does not know NSSAA
   (it has no NETWORK SLICE-SPECIFIC AUTHENTICATION COMMAND), so there the
   NSSAAF is deployed with a AAA server and asked by a test client. A UE's
   NSSAA is tested in-process only.
5. **AIW.** NSSAAF, AUSF and UDM: an SNPN's UE authenticated by a credentials
   holder's AAA server.
6. **Diameter**, with re-authentication by the server. Asked for before it
   starts.

## Not done

- EAP-TTLS with its inner method at the server (`ttlsInnerMethodContainer`,
  TS 33.501 Annex U): the AUSF would have to be the TTLS server.
- Onboarding (`pvsInfo`), which ADR 0027 leaves out, too.
- NSSAA over non-3GPP access: there is no N3IWF, so a UE has one AMF.
- Selection of an NSSAAF by SUPI or group: one NSSAAF has all.
- Finding a realm's server by DNS (RFC 7585).

## Consequences

- corus gets its first interface to a third party's server at the core.
  What comes in there is from outside, so the packet parser checks every
  length, and is tested with truncated and altered packets.
- Two AMF behaviours change for the better without the NSSAAF, too: a server
  that is down no longer costs the UE its slice, and a revocation finds the
  UE after a change of AMF.
