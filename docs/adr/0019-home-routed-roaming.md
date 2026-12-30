# ADR 0019: Home-routed roaming in the SMF

- Status: accepted
- Date: 2026-12-13

## Context

A UE roaming in a visited network (VPLMN) gets its PDU sessions to a DNN
either through a breakout in the VPLMN (local breakout) or through its
home network (home-routed, TS 23.502 §4.3.2.2.2).

In a home-routed session the session has two SMFs:

- **The V-SMF**, in the VPLMN, serves the AMF and controls a UPF there
  (the V-UPF), which terminates N3.
- **The H-SMF**, in the HPLMN, owns the session. It uses the subscription,
  the H-PCF, the CHF, the UE's address and the anchor UPF (the H-UPF).

V-UPF and H-UPF are joined over N9. The SMFs talk Nsmf_PDUSession's
`pdu-sessions` resource (TS 29.502):

- The V-SMF creates the session at the H-SMF (`POST /pdu-sessions`, with
  the UE's N1 SM message and its V-UPF's N9 tunnel). It updates it
  (`/modify`, with `HsmfUpdateData`) and releases it (`/release`).
- The H-SMF calls back at the V-SMF's `vsmfPduSessionUri`. It uses
  `/modify` (`VsmfUpdateData`) for network-requested modification and
  release. It posts a status notification when the session is gone.

The H-SMF writes every N1 SM message to the UE; the V-SMF relays them. The
V-SMF writes the N2 SM information, from the QoS flows the H-SMF gives it
(`qosFlowsSetupList`, `qosFlowsAddModRequestList`, `QosFlowProfile`, the
Session-AMBR).

The corus SMF plays neither role. It serves only `sm-contexts`, and every
session's N1 and N2 go to the AMF. The corus AMF has no roaming UEs either:
it serves its own PLMN's subscribers, and there is no SEPP (NF roadmap
17) to reach another network's NFs over N32.

What corus has that this needs:

- **Edges (ADR 0016).** An edge is a UPF in front of the anchor: its N3
  for the gNB, N9 to the anchor's tunnel, downlink from the anchor on its
  own N9 tunnel. The anchor cannot tell an edge from a gNB. A V-UPF is
  this edge, with the anchor in another network.
- **N1 and N2 messages built from `SessionQos`.** Accept, modification and
  release commands, and NGAP transfers.

## Decision

Both roles go in the corus SMF. One instance can be a V-SMF for some
sessions and an H-SMF for others.

### H-SMF

`POST /nsmf-pdusession/v1/pdu-sessions` (`PduSessionCreateData`, the UE's
N1 SM message as a part) creates a **home-routed session**: an SM context
whose UE side is a V-SMF, not an AMF.

- **Establishment** follows the existing path from the subscription on:
  - the UDM, the PCF, the CHF, the DN-AAA;
  - the UE's addresses;
  - the anchor's PFCP session.

  `servingNetwork` and `hplmnSnssai` (the slice in the HPLMN) go where
  the AMF's values go now. The anchor's uplink F-TEID becomes
  `hcnTunnelInfo`. Its downlink FAR tunnels to `vcnTunnelInfo`, the
  V-UPF, as it would to an edge (interface type N9 for roaming, TS 29.244).
- **The answer** is `PduSessionCreatedData`:
  - `pduSessionType`, `sscMode`, `hcnTunnelInfo`, `sessionAmbr`;
  - `qosFlowsSetupList`: the default flow and the PCC rules' flows, each
    with its QoS rules, flow description and `QosFlowProfile`;
  - `hSmfInstanceId`, `ueIpv4Address` / `ueIpv6Prefix`;
  - `n1SmInfoToUe`: the PDU SESSION ESTABLISHMENT ACCEPT, as a part;
  - `alwaysOnGranted`, `upSecurity`.

  A rejection is `PduSessionCreateError` with the N1 reject as a part.
- **The SM context's UE side** says where N1 and N2 go:
  - to the AMF (N1N2MessageTransfer), as now;
  - or to the V-SMF (`vsmfPduSessionUri`).

  Everything that now calls the AMF asks the context's UE side instead.
  For a V-SMF, what would be N2 SM information goes as the QoS flow items
  it is built from. A PCF decision, a CHF limit or an SSC mode 2
  relocation goes to `{vsmfPduSessionUri}/modify` as `VsmfUpdateData`,
  with `requestIndication` NW_REQ_PDU_SES_MOD or NW_REQ_PDU_SES_REL:
  - `sessionAmbr`, `qosFlowsAddModRequestList`, `qosFlowsRelRequestList`;
  - `n1SmInfoToUe` (the MODIFICATION or RELEASE COMMAND).

  The V-SMF answers once the UE has (`VsmfUpdatedData`: the UE's N1 SM
  answer, and the QoS flows the access network set up or failed). The
  answer is handled as the UE's and the gNB's answers are now.
- **From the V-SMF:**
  - `/modify` with UE_REQ_PDU_SES_MOD or UE_REQ_PDU_SES_REL carries the
    UE's request (`n1SmInfoFromUe`); the answer carries the command
    (`HsmfUpdatedData`).
  - `/modify` with a new `vcnTunnelInfo` moves the anchor's downlink: a
    V-UPF change.
  - `ueLocation` updates the location, for the PCF and events.
  - `/release` (`ReleaseData`) releases the session. The anchor's last
    usage goes to the CHF, as at any release.
- **When the H-SMF releases the session itself** (the UE's answer to its
  release command, a lost anchor), it posts a status notification
  (`StatusNotification`, RELEASED) to `vsmfPduSessionUri`.
- `/retrieve` and `transfer-mo-data` answer 501 (`/retrieve` with F11).

### V-SMF

An `sm-contexts` create whose `SmContextCreateData` names the H-SMF
(`hSmfUri`, `hSmfId`) makes a **visited session**.

- **The V-SMF does not:**
  - ask the UDM for the subscription;
  - ask the PCF;
  - ask the CHF;
  - allocate addresses.
- **The V-UPF.** The V-SMF selects a UPF by slice and tracking area (as an
  edge, `serves_access`). It sets up its N4 session as an edge whose anchor
  is the H-UPF:
  - N3 uplink on to `hcnTunnelInfo`;
  - downlink from its own N9 F-TEID, which becomes `vcnTunnelInfo`;
  - FARs 2 and 3 as an edge has them.

  The QFIs go with the packets, as through an I-UPF.
- **The H-SMF.** The V-SMF creates the session there:
  - `vsmfId` and `vsmfPduSessionUri` (its own callback, per SM context);
  - `vcnTunnelInfo`, the UE's N1 SM message;
  - `servingNetwork` (the AMF's PLMN), `anType`, `ratType`, `ueLocation`;
  - the slice in both networks.

  With the answer it sets the V-UPF's uplink to `hcnTunnelInfo`. It
  answers the AMF as for any session: the H-SMF's accept, and N2 SM
  information it builds from `qosFlowsSetupList` and `sessionAmbr`. A
  `PduSessionCreateError` becomes the AMF's error, with the H-SMF's
  reject.
- **N1 from the UE** for the session goes to the H-SMF, except what the
  V-SMF answers itself:
  - an establishment for an existing PDU session ID;
  - 5GSM STATUS.

  Modification and release requests go as UE_REQ_PDU_SES_MOD and
  UE_REQ_PDU_SES_REL, and the commands in the answers go to the UE.
- **The H-SMF's callbacks** (`/modify`) become N1N2 transfers to the AMF:
  - the command as N1;
  - a PDU SESSION RESOURCE MODIFY or RELEASE command built from the QoS
    flow items as N2.

  The answer waits for the UE's and the gNB's answers, or the V-SMF's
  timer. A status notification RELEASED releases the V-UPF and the SM
  context; the AMF is told as for any release.
- **The UE's mobility stays in the VPLMN.**
  - Handovers, path switches, the user plane going down and up: as for an
    edge, on the V-UPF alone.
  - A V-UPF change (relocation, ADR 0016's rules) tells the H-SMF the new
    `vcnTunnelInfo`.
  - The H-SMF hears `ueLocation` at the next update.

### The AMF

The AMF passes `hSmfUri` and `hSmfId` for a home-routed session: for a UE whose home PLMN is not the AMF's, and a DNN
its subscription does not allow local breakout for
(`lboRoamingAllowed` in the access and mobility data's `DnnInfo`).

The H-SMF would be found through the home network's NRF, over a SEPP.
Neither exists yet, so the AMF takes home SMFs from its configuration, per
home PLMN, as the SMF takes its peers now. This stands in for the
discovery until the SEPP (NF 17). (Since then the AMF discovers it, for a
home PLMN not configured: ADR 0025, step 4.)

Serving roaming UEs themselves is not part of F7: registration and
authentication through the home network's AUSF and UDM. Tests drive a
V-SMF with an AMF configured to treat a DNN as home-routed for its own
subscribers.

## Steps

Each lands with its tests and passes CI before the next:

1. **H-SMF: create and release.**
   - The SM context's UE side.
   - `POST /pdu-sessions` with its answer and errors.
   - The anchor's N9 to the V-UPF.
   - `/release`, and the status notification.
   - A fake V-SMF in the tests.
2. **H-SMF: modification.**
   - `/modify` from the V-SMF: UE-requested modification and release,
     `vcnTunnelInfo`, `ueLocation`.
   - Network-requested modification and release to the V-SMF's `/modify`,
     and its answers.
3. **V-SMF.**
   - Visited sessions: the V-UPF, the create at the H-SMF, N2 from QoS
     flow items, N1 relaying, the callbacks.
   - Mobility on the V-UPF.
   - A fake H-SMF in the tests.
4. **The AMF, and both together.**
   - `hSmfUri` for home-routed DNNs.
   - An end-to-end test: AMF, a corus V-SMF and a corus H-SMF, with a
     UPF each.

## Step 1 as built

- `home.rs` turns `PduSessionCreateData` into the `SmContextCreateData` the
  establishment uses, so both resources share the checks and the setup.
  The SM context's `home` holds the V-SMF's URI and ID and the V-UPF's
  tunnel; N1N2 transfers for such a context fail at once.
- The anchor is chosen without the tracking area, and with no
  intermediate UPF, ATSSS, redundant tunnels, LADN or local breakout.
- Secondary authentication needs `NW_REQ_PDU_SES_AUTH`, which is not
  done, so a DNN with a DN-AAA rejects home-routed sessions.
- `/retrieve` and `transfer-mo-data` answer 501.

## Step 2 as built

- `/modify` from the V-SMF passes the UE's 5GSM message to the same
  handler as `sm-contexts` updates (`ue_message`). The answer's N1 goes
  back as `n1SmInfoToUe`; the V-SMF builds any N2 itself.
- A changed `vcnTunnelInfo` moves the anchor's downlink with an end
  marker. `anType`, `ratType` and `servingNetwork` update the session's
  access for events. Flows in `qosFlowsRelNotifyList` are removed.
  `ueLocation` is not used yet.
- A policy change for a home-routed session goes to
  `{vsmfPduSessionUri}/modify` as `NW_REQ_PDU_SES_MOD`:
  - the MODIFICATION COMMAND;
  - `sessionAmbr` if it changed;
  - `qosFlowsAddModRequestList` (QoS rules, flow description and
    `QosFlowProfile` per flow);
  - `qosFlowsRelRequestList`.

  The UE's answer in `VsmfUpdatedData` is handled as the UE's. Flows in
  `qosFlowsFailedtoAddModList` are removed. No answer from the UE
  aborts the modification.
- A release the H-SMF starts goes as `NW_REQ_PDU_SES_REL` with the
  RELEASE COMMAND and `n1smCause`. The session is released when the
  V-SMF answers, with no status notification. If the V-SMF cannot be
  reached, the session is released here and the V-SMF is notified.
- The V-SMF retransmits commands to the UE (T3591, T3592); the H-SMF
  does not.
- A UE-requested QoS change the PCF refuses gets its MODIFICATION REJECT
  through `NW_REQ_PDU_SES_MOD`, as N1 alone.

## Step 3 as built

- An `sm-contexts` create with `hSmfUri` goes to `visited.rs`.
  - `hSmfUri` is taken as the H-SMF's Nsmf_PDUSession API URI; an API
    root works too.
  - The V-UPF is chosen by slice and tracking area (`select_access`).
    Its edge session starts with the uplink dropped. Once the H-SMF
    answers, FAR 1 is pointed at `hcnTunnelInfo`.
  - `PduSessionCreateData` is the AMF's `SmContextCreateData` without its
    AMF-only IEs, plus `vsmfId`, `vsmfPduSessionUri`
    (`/nsmf-callback/v1/vsmf/{ref}`), `vcnTunnelInfo` and the UE's
    request as `n1SmInfoFromUe`.
- The SM context is an ordinary one whose UPF is the V-UPF. `visited`
  holds the H-SMF's session URI, the H-UPF's and the V-UPF's N9 tunnels,
  and the H-SMF's QoS flows. The Session-AMBR and the default flow's QoS
  go in the context's policy, so N2 is built as for any session.
  - The UE's address is shown but not the V-SMF's to give back.
  - No UDM, PCF or CHF.
- **5GSM from the UE:**
  - The UE's answer to a command the H-SMF is waiting on goes to that
    waiting `/modify` callback.
  - An answer to the V-SMF's own release command is handled locally.
  - Anything else goes to the H-SMF's `/modify`. If the H-SMF can't be
    reached, the V-SMF answers it itself.
- **The H-SMF's `/modify`:**
  - It sends the command to the AMF, with a PDU Session Resource Modify
    or Release Command built from the flows when the user plane is up.
  - It waits for the UE's answer, retransmitting on T3591 or T3592.
- **Releases:**
  - A release by the AMF, or one the V-SMF starts (its V-UPF lost), is
    also sent to the H-SMF's `/release`.
- **Mobility:** path switches and user plane changes stay on the V-UPF.
  Not yet:
  - a V-UPF change;
  - telling the H-SMF about flows the access network failed;
  - `ueLocation` updates.

## Step 4 as built

- The AMF's `smf.home` lists H-SMFs by home PLMN (MCC, MNC, apiRoot,
  optional NF Instance ID). A SUPI whose IMSI starts with a listed PLMN
  has that H-SMF.
- `CreateSMContext` then carries `hSmfUri` (the apiRoot with
  `/nsmf-pdusession/v1`), `hSmfId` if configured, and `hplmnSnssai` (the
  requested S-NSSAI; there is no mapping yet). Emergency sessions and
  DNNs with `lboRoamingAllowed` in the SMF selection data stay local.
- The AMF keeps the subscription's LBO DNNs with the rest of the UE
  context, so a context read back from the UDSF decides the same way.
- `nf/amf/tests/roaming.rs` runs the AMF, its SMF as the V-SMF and a
  second SMF as the H-SMF, each with a simulated UPF. The H-SMF reads the
  same UDM and is not registered at the NRF, so the AMF finds only the
  V-SMF. The tests check the accept from the H-SMF's pool, the gNB's
  uplink to the V-UPF's N3, N9 in both directions, the gNB's tunnel at
  the V-UPF only, a UE-requested release relayed through both SMFs, and
  a release on deregistration.
- The rest of the mobility gaps from step 3 are F7b in the compliance
  list.

## F7b as built

- **A V-UPF change.**
  - At an Xn handover (path switch) or an N2 handover, a visited
    session whose V-UPF does not serve the new tracking area gets a new
    one that does. Its uplink goes to the H-UPF from the start.
  - Once the target's tunnel is set there, the V-SMF sends `PDU_SES_MOB`
    with the new `vcnTunnelInfo` to the H-SMF's `/modify`. The H-SMF
    moves the H-UPF's downlink, with an End Marker down the old path.
  - The new V-UPF then becomes the session's. The old one is deleted
    after the same hold as an old intermediate UPF.
  - If the H-SMF does not answer, the new V-UPF goes and the session
    stays where it was.
- **Failed flows.** Flows the access network could not set up, or
  released, are dropped from the visited session and sent to the H-SMF in
  `qosFlowsRelNotifyList` (`NW_REQ_PDU_SES_MOD`). The H-SMF handles them
  as its own failed flows, so the UE hears through its `/modify`. A
  failed default flow releases the session, at both SMFs.
- **`ueLocation`.** The V-SMF keeps the latest `ueLocation` the AMF gave.
  Every `HsmfUpdateData` carries it. The H-SMF keeps the tracking area
  from it.
- `nf/amf/tests/visited.rs` covers the V-UPF change at a path switch and
  the failed flows against a fake H-SMF. `nf/amf/tests/roaming.rs` covers
  an Xn handover to another V-UPF through the AMF and both corus SMFs.
  The N2 handover goes through the same change but has no test of its
  own yet.

## Not done

- **The SEPP and N32:** the SMFs talk directly, or through the SCP.
- **Roaming UEs at the AMF:** registration through the home network.
- **V-SMF charging:** the roaming charging profile and a visited CHF.
- **The V-PCF:** `vplmnQos`.
- **HR session breakout** (`hrsboInfo`, local breakout in a home-routed
  session).
- **V-SMF change, I-SMF, and EPS interworking in home-routed sessions**
  (F11).

## Consequences

- An SM context no longer always has an AMF behind it. N1 and N2 go
  through one place that knows which.
- A home-routed session's QoS is enforced at the H-UPF, as now; the V-UPF
  passes QFIs through. A visited network's own limits (`vplmnQos`) come
  later.
- The V-SMF holds little: the V-UPF, the H-SMF's URI, and what the gNB
  and the UE were last told.
