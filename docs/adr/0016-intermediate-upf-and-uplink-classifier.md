# ADR 0016: Intermediate UPFs and uplink classifiers in the SMF

- Status: accepted (built)
- Date: 2026-12-13

## Context

TS 23.501 §5.6.4 lets one PDU session use more than one UPF:

- An **intermediate UPF** (I-UPF) terminates N3 and sends everything to the
  PDU session anchor (PSA) over N9. It is inserted when the UE is somewhere
  the PSA cannot serve directly, for example after a handover out of the
  PSA's service area. It is relocated or removed when the UE moves again.
- An **uplink classifier** (UL CL) sends some of the session's uplink flows
  to a second, local PSA and everything else to the first. This is local
  breakout to an edge data network. The SMF inserts it when the PCF's
  traffic control data asks for the traffic to go to a DNAI (`routeToLocs`,
  TS 29.512 `TrafficControlData`; AF influence on traffic routing,
  TS 23.501 §5.6.7). It removes it when no PCC rule needs that DNAI any
  more. When the user plane path changes, the SMF reports UP_PATH_CH to
  its subscribers (TS 29.508).
- An **IPv6 branching point** does the same for a multi-homed IPv6
  session by source prefix.

The UPF already does its part (UPF F3, ADR 0004):

- It re-encapsulates G-PDUs between N3 and N9 in XDP.
- On a TEID whose default goes on to a remote PSA, its flow PDRs send their
  packets out to N6 locally.
- On a TEID whose default goes out locally, its flow PDRs send their
  packets on to the remote PSA.
- It allows one remote PSA per TEID.

This is a UL CL with the local PSA in the same UPF. The UPF has no IPv6
branching point.

The SMF does none of this today:

- A PDU session has one N4 session, on one UPF. That UPF is chosen at
  establishment from those serving the DNN, the slice and the UE's
  tracking area (F4).
- A handover only moves the downlink to the new gNB, whatever the new
  tracking area.
- Traffic control data with `routeToLocs` is reported to the PCF as not
  enforced.
- UPFs have no DNAIs.

## Decision

### Session model

A PDU session keeps its PSA as it has it now:

- `SmContext.upf`, `upf_seid`, the UE's addresses and their pool.
- The PSA's N4 session keeps its PDRs, QERs, URRs and FARs.
- Charging and usage reporting stay on the PSA. It sees all the
  session's traffic except what breaks out locally; see Usage below.

A session may also have an **edge**: one more UPF in front of the PSA,
with an N4 session of its own. The edge holds:

- its UPF index, its local and remote SEIDs;
- its N3 F-TEID, which the gNB uses instead of the PSA's;
- its N9 F-TEID for the downlink from the PSA;
- the PSA's N9 F-TEID for the uplink;
- for a UL CL, the DNAI it breaks out to and the PCC rules routed there.

There is at most one edge, so a session has at most two UPFs. The
edge is an I-UPF when nothing breaks out locally, and a UL CL with a local
PSA when something does. This is the UPF's model: one remote PSA per TEID,
the local PSA in the classifier's UPF.

Each N4 session is built with the PFCP rules TS 29.244 gives these roles:

- On the edge:
  - An uplink PDR on its N3 F-TEID (Source Interface Access), whose FAR
    forwards to the PSA over N9: Destination Interface Core, Outer Header
    Creation to the PSA's N9 F-TEID.
  - For a UL CL, a flow PDR per locally routed PCC rule on the same TEID,
    whose FAR forwards out to N6 (Destination Interface Core, Network
    Instance of the DNN, no outer header).
  - A downlink PDR on its N9 F-TEID (Source Interface Core), whose FAR
    tunnels to the gNB.
  - For a UL CL, a downlink PDR for the UE's address from N6, to the gNB
    too.
  - The QFIs go with the packets (the UPF keeps them when it
    re-encapsulates), so a plain I-UPF needs no QERs. The edge's FAR 2 and
    its indirect forwarding (PDR 3, FAR 3) have the PSA's numbers, so
    what moves the downlink between gNBs (setting it, buffering it, an End
    Marker, forwarding at a handover) is done on whichever UPF is on the
    gNB's side.
- On the PSA:
  - Its uplink PDRs keep their F-TEID, which the edge now tunnels to. FAR
    2 tunnels to the edge's N9 F-TEID, not to the gNB, and keeps
    forwarding there while the UE is in CM-IDLE: the edge buffers. Nothing
    else changes, so the PSA cannot tell an I-UPF from a gNB. Its PDRs
    still say interface type N3.
  - When the edge goes, the PSA gets its N3 F-TEID back, or a new one,
    and its downlink FARs point at the gNB again.

The N2 SM information always names the UPF the gNB talks to: the edge if
there is one, else the PSA.

### When an edge is inserted, relocated or removed

1. **I-UPF for the UE's location.** A UPF's `tacs` are where it can serve
   N3.
   - At establishment: if no UPF serving the DNN and slice serves the UE's
     tracking area, the PSA is chosen without regard to the tracking area,
     and an I-UPF serving the tracking area and the slice is put in front
     of it.
   - At a handover (Xn path switch, N2 handover), the SMF compares the new
     tracking area (`ueLocation`) with the gNB-side UPF's `tacs`:
     - Still served: nothing changes.
     - The PSA serves the new area: the edge is removed.
     - Neither serves it: an I-UPF serving it is inserted or relocated to,
       and the old edge's N4 session is deleted after the switch.
   - If no UPF serves the new area, the handover goes on with the current
     UPFs, as now.
2. **UL CL for a DNAI.** A UPF gets `dnais`, the DNAIs it has local access
   to (as `upfInfo`'s `dnaiList` per DNN, TS 29.510).
   - A PCC rule whose traffic control data has `routeToLocs` with a DNAI
     served by a UPF in the UE's tracking area makes that UPF the edge as a
     UL CL. The rule's flows break out there.
   - The traffic goes out through the UPF's own N6 routing. A route of
     its own (`routeInfo`) cannot be followed: such traffic control data
     is refused with DNAI_STEERING_ERROR. `routeProfId` is ignored.
   - When no PCC rule asks for the DNAI any more, the edge becomes a plain
     I-UPF if the location needs one, or goes.
   - A `routeToLocs` DNAI that no suitable UPF serves is reported as not
     enforced, as now.
   - UP_PATH_CH (F8c) is reported to event subscribers when the DNAI
     changes, with the source and target DNAI. Early notification, and
     notification of an AF through the PCF with its acknowledgement,
     came later (F8d; see below).
3. **A lost UPF.**
   - A lost PSA releases its sessions, as now.
   - A lost edge releases its sessions too: there is no other path to the
     UE. It does not fall back to the PSA, which may not serve the
     tracking area.

### Usage, charging, QoS

Usage is measured at the PSA, and locally broken-out traffic never reaches
it. So an uplink classifier gets URR 1 of its own, on all its breakout
PDRs. Its reports (periodic, as the PSA's) go in the session's usage and
are charged as the PSA's are. Its count is taken with the PSA's when the
SMF asks for the usage so far. Its last count comes with the removal of
its URR or the deletion of its N4 session. Quotas are enforced at the PSA
only: what breaks out counts toward them once reported, but the classifier
does not stop at a quota. Charging per rating group is H5.

The classifier enforces QoS for what breaks out:
- QER 1: the Session-AMBR, with the default QFI. Updated when the AMBR
  changes.
- One QER per QoS flow of the routed rules: its QFI, MBR and GBR.
- Each routed rule's downlink from N6 has its own PDR with the rule's
  filters and its flow's QER, so it reaches the gNB in its QoS flow. The
  rest of the downlink from N6 goes in the default QoS flow.
- A gated rule (`flowStatus` not ENABLED) is not broken out; it stays at
  the PSA, which gates it.

### Keeping contexts (F13)

The edge is part of the kept SM context. At restart:
- the edge's SEIDs and TEIDs are claimed as the PSA's are;
- the edge's UPF is asked to keep its PFCP session (Session Retention
  Information).

### What is left out

- IPv6 multi-homing and the branching point (the UPF has none).
- Several edges, an I-UPF in front of a UL CL, or a UL CL with a remote
  local PSA.
- Behind an edge: redundant transmission, MA PDU sessions and additional
  downlink tunnels per QoS flow (dual connectivity), which need N3
  tunnels the edge would have to relay per flow. Sessions that need an
  edge do without them.
- SSC mode 3's change of PSA (F3).
- I-SMF (F11).
- The PCF's side: producing `routeToLocs` from AF requests
  (Npcf_PolicyAuthorization `afRoutReq`, or traffic influence data in the
  UDR via the NEF). The SMF's tests use a PCF that gives it.

## Steps

1. **Edge model and I-UPF at establishment.**
   - `SmContext.edge`, PFCP rules for an I-UPF, and the PSA's N9 F-TEID.
   - Selection when no PSA serves the tracking area.
   - Release deletes both N4 sessions; restore claims both.
   - A lost edge releases its sessions.
2. **I-UPF at Xn handover.** Insert, relocate and remove on a path switch,
   from `ueLocation` (the AMF passes the PATH SWITCH REQUEST's user
   location). The new edge's downlink goes to the target gNB, then the
   PSA's downlink is switched to it with an End Marker down the old path.
   The old edge's N4 session is deleted after the forwarding hold (2 s),
   so packets in flight drain. If the new edge can't be set up, the switch
   goes on with the current UPFs. Multi-access and redundant sessions keep
   their UPFs.
3. **I-UPF at N2 handover.** As step 2, from the target's TAI in the
   HANDOVER REQUIRED (the AMF passes `targetId` with `hoState`
   PREPARING). In preparation, the new edge is set up and the target gets
   its uplink tunnel; the target's acknowledge sets its downlink.
   Indirect forwarding goes through the source's gNB-side UPF. When the UE
   arrives, the PSA's downlink moves to the new edge (or the target). The
   old edge goes after the forwarding hold. A cancelled handover deletes
   the prepared edge.
4. **UL CL for DNAIs.** UPF `dnais`; `routeToLocs` inserts, changes and
   removes the classifier. Built:
   - The DNAI is the most preferred one, reachable from where the UE is,
     of the routed rule with the highest precedence. Rules routed to
     another DNAI, or to none reachable, are reported with
     DNAI_STEERING_ERROR; their traffic goes through the PSA. A DNAI the
     PSA has is already served there.
   - At the edge, per routed rule: an uplink PDR on its N3 F-TEID with
     the rule's filters and precedence, to a FAR out to N6. One downlink
     PDR from N6 for the UE's addresses, to FAR 2.
   - If the edge is already at the DNAI's UPF, its rules change in
     place. Otherwise a classifier is set up there and replaces the edge
     (or comes in front of the PSA). With the user plane up, the gNB gets
     the new uplink tunnel in a PDU SESSION RESOURCE MODIFY REQUEST
     (UL NG-U UP TNL Modify List), and the old edge goes after the
     forwarding hold. With it down, the classifier buffers, and the next
     setup names it.
   - At establishment, the setup request names the classifier from the
     start.
   - With no routed rule left, the classifier drops its breakout rules
     if the UE's tracking area needs an intermediate UPF. Otherwise it
     goes, and the gNB is told the PSA's tunnel.
   - After a handover, the breakout is set again where the UE is now.
   - UP_PATH_CH (`LATE`) with the source and target DNAIs, when the
     breakout starts, moves or ends.
   - As built in F8d: `EARLY` too, before the path changes, for
     subscriptions whose `dnaiChgType` asks. The traffic control data's
     `upPathChgEvent` has the SMF notify the AF at its
     `notificationUri`. With `afAckInd`, the SMF waits for the AF's
     acknowledgement before the change (up to `up-path-ack-wait`), and
     keeps the old path if the AF refuses. The rules are then reported
     to the PCF as not routed.
   - TRAFF_ROUTE_REQ_OUTCOME (F8d): after each steering, the IP flows
     of the rules with `routeToLocs`, routed or not. It goes to
     subscribers and to the AF of the traffic control data's
     `outcomeEvent`, when it changed.
   - Usage and QoS at the classifier, as above.

## Consequences

- Most of the work is the SMF's N4 bookkeeping. It is a pure function from
  the session (PSA, edge, flows) to two sets of PFCP rules, so most of it
  is tested without UPFs.
- A UE's location now decides UPFs after establishment, so wrong `tacs`
  show up as extra N9 hops rather than as failed sessions.
- UPF configuration gets `dnais`. The NRM's `EP_N4` vendor data for each
  UPF carries them, as it carries `tacs`.
