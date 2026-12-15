# ADR 0018: SSC modes 2 and 3

- Status: accepted
- Date: 2026-12-13

## Context

The SMF gave every PDU session SSC mode 1 and rejected the others with
cause #68. With SSC mode 1 the session keeps its anchor UPF (PSA) for its
whole life. When the UE moves out of the anchor's area, an intermediate
UPF is put in front of it (ADR 0016).

SSC modes 2 and 3 (TS 23.501 §5.6.9) let the network move the session to
another anchor instead. The UE gets a new address from the new anchor.

- In SSC mode 2 the old session is released first (break before make).
  The UE is asked to establish a new one.
- In SSC mode 3 the UE establishes the new session first, naming the old
  one, while the old one goes on for a while (make before break).

The SMF selects UPFs by DNN, slice and tracking area (F4). This is the
signal that a better anchor exists.

## Decision

### Selecting the SSC mode

The SMF selects the mode when the session is established.

- **Emergency sessions** always get SSC mode 1.
- **Requested and allowed:** if the UE asks for a mode that the
  subscription allows (`sscModes`), the UE gets it.
- **Otherwise:** the session gets the subscription's default mode. The SMF
  modifies the request rather than rejecting it, so #68 is no longer sent.
- **Without a subscription:** the requested mode, or SSC mode 1.
- **Values 4 to 6** of the SSC mode IE are taken as modes 1 to 3, as the
  network reads them.

The PDU SESSION ESTABLISHMENT ACCEPT carries the selected mode. So do the
CHF's PDU session information and the event exposure.

### When the anchor moves

The SMF checks for a move after a mobility event that gives it the UE's
tracking area: an Xn path switch or an N2 handover completing.

A session in SSC mode 2 or 3 is relocated when both of these hold:

- its anchor does not serve the new area;
- another UPF serving the DNN and slice there is associated.

Until the relocation completes, the session keeps working as an SSC mode 1
session would, with an intermediate UPF if one is needed. Each session is
relocated at most once.

### SSC mode 2

A network-requested PDU session release, with cause #39 "reactivation
requested" (TS 23.502 §4.3.5.1). It follows the existing release path:
with the user plane down, the command goes with the skip indicator. The
UE then establishes a new session, and UPF selection by tracking area
gives it the new anchor.

### SSC mode 3

A PDU SESSION MODIFICATION COMMAND with cause #39 and the PDU session
address lifetime (TS 23.502 §4.3.5.2). The lifetime goes in the extended
PCO, container 001EH: two octets, in seconds. It is
`ssc-mode-3-lifetime`, 60 s by default.

When the lifetime ends, the SMF releases the old session (cause #36,
regular deactivation) if the UE has not released it first. The deadline
is kept with the context, so a restarted SMF still keeps it.

The UE establishes the new session with the Old PDU session ID in UL NAS
TRANSPORT. The AMF passes it on as `oldPduSessionId` in the create
request, to the same SMF (corus's AMF uses one). The SMF then avoids the
old session's anchor when it selects one, if another serves.

The old session keeps the new one's ID once it is established. If the
old session goes without one, when its lifetime ends or when it is
released before, the UE never had both sessions at once. The SMF
reports SIM_CONN_FAIL to event subscribers and to the AFs whose traffic
control data asks (`simConnFailEvent`) (SMF compliance F8d).

## Not done

- SSC mode 3 with IPv6 multi-homing (one session, two anchors). It needs
  a branching point (F5b).
- Relocation on a tracking area change that no mobility event reports to
  the SMF (an idle UE's registration update).

## Consequences

- A UE that asks for SSC mode 2 or 3 is no longer rejected.
- A UE in SSC mode 2 or 3 that moves far enough gets a new address from a
  nearer anchor, instead of an intermediate UPF for the rest of its
  session.
