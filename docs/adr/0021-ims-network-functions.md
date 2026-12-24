# ADR 0021: IMS network functions

- Status: accepted
- Date: 2026-12-17

## Context

corus gets an IMS for voice over NR and Wi-Fi, built to work with the 5GC
from the start rather than as a SIP server adapted to it. ADR 0020 covers
the HSS and where IMS subscriber data lives. This ADR covers the rest: which
IMS functions corus builds, how they are split into NFs, and how media is
handled.

The functional entities are those of TS 23.002 §4a.7 and TS 23.228 §4.
Since Rel-17 the IMS nodes reach the 5GC and the HSS over SBI (TS 23.228
Annex AA): N5 to the PCF, N70 and N71 to the HSS, and the NRF for discovery.
SIP stays the protocol between the UE and the IMS (Gm) and inside the IMS
(Mw, ISC, Mi, Mx and others).

Media control between a controller and its media function is H.248: Iq
(P-CSCF to IMS-AGW), Ix (IBCF to TrGW), Mp (MRFC to MRFP), Mn (MGCF to
IMS-MGW). The only SBI for media, `Nmf_MRM` (TS 29.176), covers IMS Data
Channel media. Audio and video on the MF are being studied for Rel-20
(TR 23.801-04).

The UEs do the encoding and decoding (TS 26.114): AMR, AMR-WB and EVS for
speech, H.264 and H.265 for video. They agree on codecs end to end through
SDP offer/answer. Network functions decode media only to mix, to play
announcements, or to transcode when two endpoints have no common codec
(TS 23.228 §5.4.13, Annex I.3.3, Annex P). AMR-WB and EVS are covered by
patent licences, and those licences are per product.

## Decision

### Functions and NFs

The SIP functions are built as separate NFs. Each one registers with the
NRF under its own NF type:

| NF | Role | Interfaces |
|---|---|---|
| `ims/nf/pcscf` | P-CSCF | Gm, Mw; N5 (`Npcf_PolicyAuthorization`), BSF discovery; NRF (`PcscfInfo`) |
| `ims/nf/icscf` | I-CSCF | Mw; N70 (`Nhss_imsUECM`) |
| `ims/nf/scscf` | S-CSCF | Mw, ISC; N70 (`Nhss_imsUEAU`, `Nhss_imsUECM`, `Nhss_imsSDM`); `Nchf` |
| `nf/hss` | HSS | ADR 0020 |
| `ims/nf/mmtel-as` | MMTel AS (TAS) | ISC; N71 (`Nhss_imsSDM`); Ut |
| later: `ims/nf/ecscf`, `ims/nf/lrf`, `ims/nf/bgcf`, `ims/nf/ibcf`, `ims/nf/mrf` | Emergency, breakout, interconnect, media resources | TS 23.167, TS 23.228 §4.6.4, §4.14, §4.7 |

There is no SLF: the NRF and `Nudr_GroupIDmap` locate the HSS (TS 23.228
AA.3). There is no MGCF or IMS-MGW: corus reaches other networks over SIP
through the IBCF. SCC AS, ATCF and ATGW are left out because corus has no
CS domain, and EPS fallback does not need them.

The CSCF roles share a SIP stack and a proxy core, but each also has a
large body of code that the others do not use:

- the P-CSCF has the IPsec security agreement, NAT handling, N5 and
  restoration;
- the S-CSCF has the registrar, the registration event package, IMS-AKA
  and iFC.

Separate NFs follow the NRF's NF types and corus's one-package-per-NF
release. They also keep the UE-facing P-CSCF out of the other CSCFs'
images, and let each role scale on its own.

### Layout

The IMS lives in the corus repository and workspace, under `ims/`:
`ims/crates/` for its shared crates and `ims/nf/` for its NFs. It reuses
the core's crates (`corus-sbi`, `corus-sbi-models`, `corus-config`,
`corus-telemetry`, `corus-mns`) and its packaging, and its first steps
change core NFs too (ADR 0020, the 5GC hooks below), so one repository
keeps each step in one change. The `ims/` boundary lets it move to a
repository of its own later, should it need its own releases.

The HSS stays at `nf/hss`, with the other subscriber data NFs: an EPC
would use it as well.

Each IMS NF is packaged like the others: one binary, one container image,
one VNF package (`deploy/vnf/<nf>`), configured through its provisioning
MnS. The P-CSCF needs `NET_ADMIN` for the IPsec security associations
with UEs (TS 33.203): it puts them in Linux XFRM with `ip xfrm`
(iproute2 in its image), behind a small kernel interface that a netlink
implementation can take over; its protected ports are extra UDP sockets
of the SIP endpoint. SA5's 5GC NRM (TS 28.541) has no IMS classes, so
the IMS NFs are configured from the IMS NRM (TS 28.705): `HSSFunction`,
`PCSCFFunction`, `ICSCFFunction`, `SCSFFunction` (the S-CSCF, so spelled in
§4.3.13) and so on, under the `ManagedElement`. 3GPP publishes their
solution set only as XML (TS 28.706), so corus-mns models them by hand
(`ims_nrm`). Each takes, besides its TS 28.705 attributes (`linkList`
only), what TS 28.541 gives a 5GC function to be an SBI NF:
`managedNFProfile` and contained `ManagedNFService`s. TS 28.705 has no
endpoint classes, so a CSCF's SIP name and listening address are in its
vendor data (`corus-pcscf`, `corus-icscf`, `corus-scscf`), with the
listening port checked against the VNF descriptor's `sip` port.

### Deployment

The IMS NFs' VNF packages (`deploy/vnf/hss`, `icscf`, `scscf`, `pcscf`)
follow ADR 0006: one worker and its ConfigMap (the managed objects), a
Service per interface, the managed addresses the Services', the NF
listening on all the pod's. The CSCFs keep runtime state in their workers
(registrations, security associations, dialogs); like every NF, each
scales by more NF instances, not more workers. What is particular to the
IMS:

- **SIP over UDP and TCP.** A CSCF's `sip` interface is one port over
  both (RFC 3261 §18.1.1: TCP for requests too large for UDP): a package
  interface may name several protocols, which become a container and
  Service port each (`sip`, `sip-tcp`) and a `portData` each in the VNFD.
- **The P-CSCF's Gm is on a secondary network.** UEs in the IMS DNN reach
  it through the UPF's N6, and must see its own address: its IPsec
  security associations name it (TS 33.203 §7), so a Service will not do.
  Gm is a VduCp, attached through Multus as the UPF's N3 and N6 are (ADR
  0006); Mw (the `sip` Service) and its SBI are Services. The P-CSCF
  listens for SIP on all the pod's addresses. The managed `sip.bind`
  address is the gm interface's: the NRF publishes it as its Gm address
  (`PcscfInfo`, which the SMF gives UEs), and the P-CSCF takes Routes that
  name it as its own.
- **The Gm network delivers filled-in checksums.** The UPF's XDP tunnels
  packets as they come. A NIC fills in TCP/UDP checksums as it sends; a
  veth leaves them to be filled in later (checksum offload), and UEs drop
  what arrives unfilled. On a bridge network of veths, as in the
  Kubernetes test and the lab, the offload is turned off on the sending
  interface.
- **N5 notifications are the P-CSCF's SBI.** The PCF's notifications
  (TS 29.514) come to the P-CSCF's `sbi` interface, over TLS with its SBI
  certificate; its callback URI names the scheme its server serves. Its
  NRF profile has its SBI address, its Gm address only in `PcscfInfo`.
- **The I-CSCF is an SBI client only.** It serves no SBI but registers
  with the NRF and asks the HSS, both over mutually authenticated TLS: its
  package (`sbi-client`) has the SBI certificate, its identity, without a
  Service to name.
- **Ud credentials are deployment settings.** TS 29.335 §6.1.1 has front
  ends bind with LDAP simple authentication, and no NRM attribute holds
  the credentials, which are secrets anyway. The UDR's `udFrontEnds` and
  the HSS's `udPassword` are deployment settings of the two VNFs, which
  the operator sets alike; the bind name is managed data (vendor data
  `corus-hss`). The HSS refuses an empty password, and the UDR admits no
  one until it has one.
- **An HSS needs the UDM's IMS AKA vectors.** Where the UDM restricts
  `nudm-ueau` by NF type (`allowedOperationsPerNfType`, TS 29.510), it
  must allow the HSS `nudm-ueau:hss-security-information:generate-av:invoke`.

The Kubernetes test runs the IMS through the core from the VNF packages
(`deploy/test/k8s/run.sh`), with `corus-test-ims-ue` as the UEs' SIP
client (UERANSIM has none) and every SBI exchange over mutually
authenticated TLS. (Until 2026-12-23 the lab, `lab/run.sh`, ran it too.)
Two UEs open "ims" sessions, register with IMS AKA through the P-CSCF and one calls
the other, the P-CSCF asking the PCF over N5 for the call's QoS. The
`ims-ipsec` CI job tests the P-CSCF's IPsec with UEs, which the two do
not use.

### Shared crates

- **`ims/crates/sip` (`corus-sip`).** The SIP stack:
  - messages: parse, serialise, typed header access (RFC 3261 §7, §20, §25);
  - transactions (§17) and transports (UDP, TCP, TLS);
  - RFC 3263 server location;
  - the IMS extensions of TS 24.229: Path, Service-Route, P-headers,
    security agreement.
- **`ims/crates/cscf` (`corus-cscf`).** What every CSCF shares:
  - stateful proxying (RFC 3261 §16) and routing;
  - trust-domain handling of the P-headers (P-Asserted-Identity,
    P-Charging-Vector, P-Charging-Function-Addresses,
    P-Visited-Network-ID);
  - charging hooks;
  - overload control;
  - NF registration with the NRF.

### Media

corus builds its own media plane. It does not use rtpengine, for two
reasons:

- rtpengine is GPL-licensed, and ADR 0003 accepts only dependencies that
  allow proprietary use.
- It is controlled over its own `ng` protocol, which no 3GPP interface
  defines.

The media plane follows the order below:

1. **First VoNR calls: none.** Media goes UE, UPF, N6, UPF, UE. The
   P-CSCF does not anchor it, and N5 still gives the voice QoS flows.
2. **`ims/crates/media`.** A relay with an eBPF fast path in the style of the
   UPF (ADR 0004), and SRTP, ICE, DTMF and RTCP in userspace. It serves
   the IMS-AGW role inside the P-CSCF, when NAT traversal, IPv4–IPv6
   interworking or WebRTC calls for it. Later it serves as the TrGW behind
   the IBCF, and as the MRFP with mixing and playback. Its userspace half
   (RTP, RTCP, codecs, mixing, playback) comes first, for the MRF (build
   order step 7); the relay waits for the IMS-AGW.
3. **Control.** A controller and its media function start out collocated
   in one NF, so no H.248 crosses the network. An H.248 codec comes later,
   if they have to be separated or work with other vendors' equipment. If
   the MF and `Nmf_MRM` are extended to audio and video, they are the SBI
   alternative.
4. **Codecs.** The built-in codecs are G.711 and Opus. AMR, AMR-WB and EVS
   are shared libraries loaded at run time, from a configured path, and
   are supplied and licensed by whoever deploys them. A media function
   without them relays those codecs but cannot mix or transcode them.
   corus never distributes patent-encumbered codec code, so AGPL-3.0 §11
   does not come into play.

### Build order

Steps 1 to 7 are done (2026-12-23), with the packages and tests above;
step 8 is later work.

1. **`ims/crates/sip`:** messages, then transactions and transports.
2. **`nf/hss`, with Ud on the UDR (ADR 0020):**
   - UDM: GetHssAv for `IMS_AKA`.
   - NRF: HSS profiles.
   - UDR: `Nudr_GroupIDmap` for IMS identities.
3. **`ims/crates/cscf`, `ims/nf/scscf`, `ims/nf/icscf`, `ims/nf/pcscf`:** registration
   with IMS-AKA, then calls.
4. **5GC hooks:**
   - P-CSCF discovery through the NRF and P-CSCF addresses in PCO (SMF);
   - IMS VoPS indication (AMF);
   - N5 to the PCF, and BSF lookup;
   - paging policy differentiation (UPF, SMF, AMF);
   - P-CSCF restoration.
5. **`ims/nf/mmtel-as`:** supplementary services, T-ADS, Ut. First the
   S-CSCF's side of ISC (done 2026-12-22):
   - iFCs (TS 29.228 Annex B, C) from the profile and from shared iFC sets
     that the S-CSCF holds in its vendor data (`ifc-sets`);
   - requests to the AS with a Route back that carries a token (`odi`),
     and P-Served-User;
   - diversion by an AS (`ORIGINATING_CDIV`), default handling of an AS
     that does not answer, and unregistered users' requests;
   - third-party registration.

   Then the HSS's side of N71 (done 2026-12-22): `Nhss_imsSDM`
   repository data, shared by an implicit registration set, with Sh's
   sequence numbers, and subscriptions to changes of it and of the
   registration status. `Nhss_imsEE` carries only data channel events
   (for the DCSF, N72), so an AS learns of registrations from
   third-party registration and from those subscriptions.

   Then the NF (done 2026-12-22): an `ASFunction` (TS 28.705) that
   registers with the NRF as `IMS_AS`. It proxies ISC requests back to
   the S-CSCF and stays on the path. It knows the registered users from
   third-party registration, and their TS 24.623 simservs settings from
   repository data, kept current by a subscription.

   Then the first services (done 2026-12-22):
   - OIP and OIR (TS 24.607): the callee's AS strips P-Asserted-Identity
     when OIP is off; the caller's adds `Privacy: id` when OIR restricts
     by default;
   - CDIV (TS 24.604): unconditional, not logged in, busy, no reply
     (with the no-reply timer) and not reachable, recorded in
     History-Info, with a limit on diversions;
   - ICB and OCB (TS 24.611): rules on the other party's identity,
     anonymous callers, international calls (from a home country code
     in the AS's vendor data) and media;
   - communication waiting is read but left to the UE.

   Rule conditions the AS does not support never match, so an unknown
   condition cannot bar or divert a call.

   Ut authenticates the UE with AKMA (ADR 0023). First AKMA itself (done
   2026-12-22): the AAnF NF, the UDM's AKMA indication, and the AUSF
   deriving K_AKMA and registering it.

   Then Ut (done 2026-12-22): XCAP (RFC 4825) on the users' simservs
   documents at the AS, which keeps them in the HSS as repository data.
   - Whole documents and their elements: GET, PUT, DELETE, with the
     sequence number as entity tag.
   - HTTP digest with AKMA: the A-KID is the username, and K_AF from the
     AAnF is the password.
   - A user manages the documents of its own public identities only.
   - HTTPS with a certificate, cleartext without one.

   Then packaging (done 2026-12-22): VNF packages for the MMTel AS and the
   AAnF, both in the lab and in the Kubernetes test. The S-CSCF's iFCs
   route the registrations and both sides of the call through the AS, and
   the AUSF registers AKMA keys with the AAnF, with access tokens.
   - T-ADS (TS 23.292) waits for a CS domain, which corus does not have.
   - Ut has a certificate of its own in the VNFD, from a CA the UEs trust,
     so it serves HTTPS there.
6. **Interconnect: BGCF and IBCF** (TS 24.229 §5.6, §5.10), for SIP
   trunks and other IMS networks. Neither has an NF type in TS 29.510, so
   neither registers with the NRF: the CSCFs name them by SIP URI in
   their vendor data. Media goes between the UE and the other network
   directly; the TrGW behind the IBCF waits for `ims/crates/media`.
   TS 28.705 has a `BGCFFunction` (§4.3.2) but no IBCF class: the IBCF
   is its own NF all the same, under a class corus defines in the shape
   of TS 28.705's, and says so.
   - I1, the BGCF NF (done 2026-12-22): a proxy that routes by its own
     routes: numbers (tel URIs, SIP URIs with `user=phone`) by longest
     prefix, other SIP URIs by domain, to an IBCF, another network's
     BGCF or I-CSCF, or an MGCF, with the Request-URI unchanged. A local
     number goes only where a route for local numbers says, and
     `P-Served-User` only to another BGCF (§5.6.2). Not supported:
     number portability, carrier selection, roaming loopback, `iotl` and
     overlap signalling.
   - I2, routing into the BGCF (done 2026-12-22), with the Request-URI
     unchanged. The I-CSCF sends a tel URI the HSS does not know there,
     if its vendor data names a BGCF (§5.3.2.1: the HSS is the
     translation that failed); otherwise 404. The S-CSCF sends local
     tel URIs there, which are no user's identity, and international
     ones when it has no I-CSCF to ask the HSS (§5.4.3.2 step 10).
     ENUM comes later.
   - I3, the IBCF NF (done 2026-12-22), as exit and entry point
     (§5.10.2, §5.10.3). A request from the home network's addresses
     leaves to the peer that takes its number or domain; one from a
     peer's addresses comes in to the I-CSCF; others are refused. From
     an untrusted peer, `orig` is refused, and so are Routes into the
     network; the charging headers and Feature-Caps go. The trust domain
     headers are removed both ways, responses included, and each peer's
     screening list (§5.10.6.2, never the authentication or registration
     headers). It Record-Routes, so the border holds for later requests
     in the dialog. Not supported: REGISTER through it (roaming), the
     media plane, Ms, private networks.
   - I4, topology hiding in the IBCF (done 2026-12-22, §5.10.4). The
     home network's entries in Via, Record-Route and Route leave as
     tokens: each run of consecutive entries is sealed with AES-256-GCM
     into one hostname under the network's name, with `tokenized-by`,
     after the IBCF's own entry; what comes back has them opened again,
     requests, responses, ACKs for 2xx and retransmitted 2xx alike. The
     tokens carry what they hide, so the IBCF keeps no state, and every
     IBCF with the network's key opens them. An entry is the home
     network's by its address (`home`) or domain. The key is a secret,
     so it is in the bootstrap's `[deployment.thig]` (inline or a
     file), not in the managed objects. Path and Service-Route, and the
     504's P-Asserted-Identity, wait for REGISTER through the IBCF.
   - I5, VNF packages, a test peer network in the lab and the
     Kubernetes test, calls both ways (done 2026-12-23). The BGCF's and
     the IBCF's packages, each one worker and its ConfigMap; the IBCF's
     topology hiding key is a deployment setting of its VNF (`thigKey`),
     in its bootstrap Secret. The other network is
     `corus-test-sip-peer` (`ims/crates/ims-test`): in the lab at
     127.0.0.5, on Kubernetes a pod of its own. A UE calls a number of
     it, which goes I-CSCF, BGCF, IBCF; it calls the other UE through
     the IBCF; and it fails if a Via, Record-Route or Route it gets
     names any of the IMS's hosts. On Kubernetes its pod is inside the
     cluster's pod prefix, which is the home network's too, so the IBCF
     tells sides apart by the longest prefix that holds an address.
7. **MRF** (TS 23.228 §4.7): announcements first, then conferencing.
   The MRFC and the MRFP are one NF (§Media, point 3), `ims/nf/mrf`,
   which registers with the NRF as `MRF` (TS 29.510 has the NF type).
   G.711 is its codec until the operator's codec libraries can be loaded
   (§Media, point 4): real VoNR UEs offer AMR-WB or EVS, so announcements
   to them wait for those. corus ships generated tones, never recordings.
   - R1, `ims/crates/media`, userspace (done 2026-12-23): RTP and RTCP
     (RFC 3550) with sender and receiver reports and the receiver's
     statistics, RTCP on the RTP port or its own (RFC 5761); G.711
     µ-law and A-law; DTMF as telephone events (RFC 4733), each press
     reported once; a tone generator and a tone detector (Goertzel);
     WAV files, mono 8000 Hz, linear or G.711; a jitter buffer; a mixer
     where each participant hears everyone else; the SDP answer (RFC
     3264) that picks PCMU or PCMA from an offer, or declines it (SRTP
     included), and the offer that names them; sessions over UDP, split
     into a sender that plays at the packet rate and a receiver.
   - R2, the MRF NF (done 2026-12-23): a SIP endpoint for the S-CSCF
     and the ASs, with its services named by RFC 4240 URIs.
     - An announcement (`sip:annc@<mrf>;play=<name>`, with `repeat`,
       `delay` and `duration`) is answered `sendonly`, played once the
       ACK has come, and hung up with a BYE. `play` names one of the
       MRF's own announcements (WAV files or tones in its vendor data),
       never a URI it would fetch.
     - A conference (`sip:conf=<id>@<mrf>`) opens with its first call
       and closes with its last; each member hears the mix of the
       others, through a jitter buffer.
     - It answers the offer in the INVITE in G.711, and refuses one
       without an offer, or with no stream it can take (488). A
       re-INVITE gets the first answer again.
     - Its class is TS 28.705's `MRFCFunction`; the MRFP has no MOI of
       its own, its media address and ports being the MRFC's vendor
       data. It registers with the NRF as `MRF`, with no services.
   - R3, announcements from the MMTel AS (done 2026-12-23): a barred
     call hears why before it is refused, and is never answered, so
     never charged.
     - An MRF announcement can refuse the call (`reject`, such as 603,
       in its vendor data): the MRF then sends a 183 with its answer,
       plays the announcement as early media, and refuses the call with
       that status (487 if the caller cancels first). RFC 4240 has no
       such mode, so it is the catalogue's, not a URI parameter.
     - The MMTel AS's `services.barred-announcement` names such an
       announcement. The AS sends a barred INVITE (ICB or OCB, TS
       24.611) straight to it (Mr') instead of answering 603 itself,
       and the MRF's 603 comes back through it. Other requests, or no
       announcement, still get 603.
     - The MRF answers an unknown service with 488 (RFC 4240 §2), and
       uses RFC 4240's reason phrases for a missing `play` (400) and an
       unknown announcement (404).
   - R4, conferencing (TS 24.605, done 2026-12-23): the MMTel AS is
     the focus, a back-to-back UA between each participant and the MRF,
     which mixes (`conference.mrf` in the AS's vendor data).
     - An INVITE to the conference factory URI,
       `sip:conference-factory@<AS>`, creates a conference, whose URI
       `sip:conf-<id>@<AS>` is the 200's Contact (`isfocus`); an INVITE
       to that URI joins it. Each participant's offer goes to the MRF
       (`sip:conf=<id>@<mrf>`) and the MRF's answer comes back.
     - The factory URI is a PSI at the AS's own host, reached by its
       host: the S-CSCF routes it there, after the originating iFCs. PSI
       routing through the HSS (TS 23.228 §5.7.4) is not done.
     - A REFER to the conference URI invites the user its Refer-To
       names (RFC 4579): an INVITE without an offer through
       `conference.outbound` (the I-CSCF), the offer of its 200 to the
       MRF, and the MRF's answer in the ACK. `method=BYE` takes a
       participant out. The REFER's subscription hears how it went in
       `message/sipfrag`.
     - A SUBSCRIBE for the `conference` event (RFC 4575) gets the full
       state at once and at each change: who is in, connected or being
       invited. The conference ends with its last participant.
     - For this, a CSCF keeps a Request-URI at its host with a user and
       without `lr` (a conference), instead of taking it for a strict
       router's Record-Route, and the S-CSCF passes on an in-dialog
       request whose last Route was its own to the remote target (the
       focus).
   - R5, the MRF's VNF package and the Kubernetes test (2026-12-23).
     - The package (`deploy/vnf/mrf`): SIP as a Service, and its media
       as the pod's interface on a secondary network (`media`), which
       the IMS DNN's UEs reach through the UPF's N6, as the P-CSCF's Gm.
       It registers with the NRF as `MRF`.
     - The test UE (`corus-test-ims-ue`) has G.711 audio: it says a tone
       and checks the tone it hears (Goertzel). `barred` calls a barred
       number and hears the announcement before the 603; `conference`
       creates a conference, brings others in with a REFER, takes them
       out with `method=BYE`, and leaves; `answer` takes the focus's
       offerless INVITE.
     - The Kubernetes test gives the first UE outgoing barring of
       international calls, in the HSS's repository data (TS 29.562) as
       the AS keeps it for Ut, whose AKMA digest the test UE does not
       do. The UE calls abroad and hears the MRF's announcement, then a
       conference of the two UEs, each hearing the other's tone.
     - The P-CSCF does not yet authorise media (N5) for an offer in a
       2xx answered in the ACK: the invited participant's audio rides
       its session's default QoS flow.

   Not in this step: prompting and collecting digits over Cr, transcoding,
   video, and the MRFP as an NF of its own.
8. **The relay and the IMS-AGW, then E-CSCF and LRF**, in steps:
   - G1, the relay's user-space path in `ims/crates/media` (2026-12-24).
     - One media stream between two sides, each with an RTP port and
       the next for RTCP from a pool on its own address, so one side may
       be IPv4 and the other IPv6.
     - A side sends to its SDP's address, or latches (symmetric RTP,
       RFC 4961): to where its media comes from, taken only from its
       signalling address at any port, or from the first source. That
       gets media through a NAT, and follows it to a new port.
     - A gate for each direction for RTP, as direction attributes call
       for; RTCP always passes, multiplexed (RFC 5761) or not on either
       side. Counters and the time of the last media for each side.
     - The SDP a side is given names the relay: `c=` and port, without
       ICE's attributes or `a=rtcp`.
   - G2, the P-CSCF as IMS-AGW (2026-12-24), configured as `media`.
     - Which sessions: `anchor` none, those that need it (G3), or all;
       decided at the initial INVITE.
     - Each RTP stream over UDP gets a relay, side A towards the UE and
       side B towards the network. Every SDP the P-CSCF passes on the
       session, in requests, responses and ACKs, is rewritten: what the
       UE sends names side B, what it receives side A. The UE's side
       latches on its signalling address when it is behind a NAT.
     - N5 sees the UE's side: its media components describe the flows
       between the UE and side A.
     - The relays go at a BYE, a failed initial INVITE, or the end of
       the UE's registration. The relay binds on its own address or
       every address, giving UEs the P-CSCF's Gm address then; the
       network's side may have another.
     - Not yet: one relay per stream for a session forked to several
       early dialogs, and relays kept for a session that never sees its
       BYE until the UE's registration ends.
   - G3, IPv4–IPv6 interworking through the P-CSCF (2026-12-24).
     - The relay has an address of each IP version it serves on each
       side, `media.access` towards UEs and `media.core` towards the
       network (the access ones if none). The UE's side takes the UE's
       version; the network's side the version of the network's offer
       when it offers first, else the first network address's.
     - A session needs the relay if its UE is behind a NAT (the contact
       it registered is not the address its requests come from), or if
       the UE's IP version is not the network's.
   - G4, the relay's fast path in the kernel (2026-12-24).
     - A TC ingress program (`ims/crates/media-ebpf`) on the relay's
       interfaces forwards a settled stream's RTP: where its media comes
       from known or latched, where it goes known, its gate open, both
       sides of one IP version. It rewrites the addresses, ports and
       checksums, and redirects the packet out of the other side's
       interface, the kernel filling in the next hop
       (`bpf_redirect_neigh`). TC rather than XDP, because XDP would need
       `bpf_fib_lookup` for the next hop, a GPL-only helper.
     - RTCP, media from another source (a NAT moving the UE, which the
       relay latches again) and streams between IP versions stay in
       user space. The relay keeps the program's rules in step with
       every change, and its counters include the kernel's.
     - The P-CSCF loads it with `media.fast-path` on the interfaces its
       media addresses name. CI's `upf` job runs RTP through it between
       network namespaces, as root.
   - G5, SRTP with SDES keys between the UE and the IMS-AGW
     (2026-12-24): media security with the access edge (e2ae,
     TS 33.328).
     - `corus_media::srtp`: SRTP and SRTCP (RFC 3711) with
       `AES_CM_128_HMAC_SHA1_80` and `_32`, a key derivation rate of 0,
       the roll-over counter and a 64-packet replay window, checked
       against the RFC's test vectors. `corus_media::sdes`: `a=crypto`
       (RFC 4568), without MKIs or session parameters.
     - The relay keys a side with its key and the relay's own: what the
       side sends is authenticated (before it may latch) and decrypted,
       what it is sent encrypted. Such streams stay off the fast path.
     - The P-CSCF anchors a session whose UE offers `RTP/SAVP` with SDES
       keys and `a=3ge2ae:requested`. The network is given plain
       `RTP/AVP`; the UE, in what comes back, the IMS-AGW's key under the
       tag it offered and `a=3ge2ae:applied`.
     - Not yet: e2ae on a session the network offers first (the UE's
       support for it is not taken from its registration).
   - G6, the P-CSCF's media interface in its VNF package, and a call
     anchored at the P-CSCF in the Kubernetes test (2026-12-24).
     - The P-CSCF's image (`--target pcscf`) holds the fast path's
       program; its VNF admits `BPF` and `PERFMON` beside `NET_ADMIN`.
       The media goes on Gm, at the gm interface's address.
     - The relay installs no fast-path rule towards its own addresses: a
       call whose both ends one P-CSCF anchors goes between its relays by
       loopback, where the program cannot send.
     - The test's client offers SRTP to the IMS-AGW (`--srtp`). The
       Kubernetes test anchors every call; the conference's first UE uses
       SRTP, in user space, and the second plain RTP, which the test sees
       forwarded in the kernel. The MMTel AS's media test runs the same
       on loopback.
   - Then E-CSCF and LRF. WebRTC (ICE, DTLS-SRTP) is not in this step.

## Consequences

- IMS nodes use no Diameter: no Cx, Sh or Rx. An IMS node from another
  vendor must support the SBI variants. TR 23.801-01 §6.12.3 rules out new
  Diameter reference points for 6G.
- SIP is a second protocol stack beside the SBI. It is the largest new
  piece of work, and every IMS NF depends on it.
- Calls between corus subscribers need no media plane at first. Calls
  that need NAT traversal, interconnect, conferencing or announcements
  wait for `ims/crates/media`.
- Transcoding AMR-WB or EVS, and conferencing in those codecs, needs a
  codec library that the operator supplies and licenses.
