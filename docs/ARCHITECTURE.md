# corus architecture

corus is an open source 5G Standalone (SA) core network written in Rust. This
document records the architecture and repository layout, and the decisions
behind them. Change it in the same PR as any change that departs from it.

## Goals

- **Standards first.** Target 3GPP Release 19. Every interface cites the TS
  and version it implements, and codecs are tested against vectors from the
  specs. The exact spec versions are pinned in `specs/README.md`.
- **One NF, one crate.** Each network function (NF) is an independent library
  crate with a clear boundary. NFs talk to each other only over the standard
  interfaces, never through shared Rust state.
- **One binary per NF.** Each NF builds its own binary (`corus-amf`,
  `corus-smf`, ...) and ships as its own container image, so NFs scale,
  restart and upgrade independently.
- **Interoperable.** corus must work with third-party RANs and UE simulators
  (UERANSIM, srsRAN, OAI) and with other cores' NFs (Open5GS, free5GC) over SBI.

### Non-goals for the first milestone

4G/EPC interworking (N26, SMF+PGW-C), roaming (SEPP), charging (CHF), NEF,
network slicing beyond static NSSF config, and hardware-accelerated user plane.

## Milestone 1: a UE gets an IP address and pings

The first milestone uses UERANSIM as the gNB and UE. It covers:

1. NG Setup between the gNB and AMF
2. UE registration with 5G-AKA and SUCI (null scheme and Profile A)
3. PDU session establishment for IPv4
4. User traffic over GTP-U through the UPF to the data network
5. Deregistration, and release of the session

NFs in scope: **NRF, AMF, SMF, UPF, AUSF, UDM, UDR, PCF** (static policy) and
**NSSF** (static config).

Since milestone 1, the NSSF (TS 29.531) selects each UE's slices: the AMF
reports the S-NSSAIs it supports in its tracking areas, and at each
registration asks the NSSF for the Allowed NSSAI (the requested and
subscribed S-NSSAIs offered in the UE's TA, or else its default ones) and
the S-NSSAIs to reject, which the UE gets in the Rejected NSSAI; without an
NSSF the AMF selects them itself. Also: subscription data from the UDM (allowed NSSAI, UE-AMBR,
default DNN, Session-AMBR and default QoS), subscriber provisioning through
`corus-console`, and CM-IDLE: AN release keeps the UE's context and
sessions, a Service Request brings the user plane back (TS 23.502 §4.2.6,
§4.2.3.2; in CM-CONNECTED too, for sessions whose user plane is down), and downlink data for an idle UE has the UPF report it, the SMF
ask the AMF to reach the UE, and the AMF page it (§4.2.3.3), the UPF
holding the packets until the UE is back. Mobility and periodic
registration updates (TS 23.502 §4.2.2.2.2) go to the UE's existing
context, keeping its sessions, and a UE whose request does not verify is
authenticated again in place; a UE that does not update before its mobile
reachable timer runs out is implicitly deregistered. Handover in
CM-CONNECTED, within the AMF and UPF: over Xn (the target's PATH SWITCH
REQUEST, TS 23.502 §4.9.1.2) and over N2 (HANDOVER REQUIRED to HANDOVER
NOTIFY, §4.9.1.3), the SMF moving the downlink with an End Marker to the
source and the AMF giving the target a fresh {NH, NCC} (TS 33.501
§6.9.2.3). In N2 handover the source forwards downlink data to the target
directly, or through the UPF (indirect forwarding). The PCF (TS 29.512,
TS 29.507) authorises each PDU session's Session-AMBR and default QoS and
each UE's UE-AMBR and RFSP index, from the subscription within the
operator's rules, which can match the subscriber categories in the UE's
policy data (TS 29.519, read from the UDR). The PCF subscribes to that
data, and when the operator changes it, notifies the AMF (which updates
the gNB with UE CONTEXT MODIFICATION) and the SMF (which updates the UPF
and, by network-requested PDU session modification, the UE and gNB; TS
23.502 §4.3.3.2, §4.16). PCC rules (TS 23.503 §6.3) give service data
flows QoS of their own: the SMF binds each rule's QoS data to a QoS flow
and gives the UE QoS rules with packet filters, the gNB the flow (with its
GBR information), and the UPF PDRs with SDF filters and a QER per flow;
rules added or removed by a policy update follow the same modification.
Converged charging (TS 32.290, 32.291): the SMF opens a charging session
at the CHF with each PDU session and reports the usage the UPF measures;
online, the CHF's grants become the UPF's volume quotas, renewed as they
are used up, and a session is released when the balance is spent. The
CHF writes a charging record of each session to its CDR file. It also
keeps policy counters of each subscriber's charged usage, which the PCF
follows (spending limits, TS 29.594): a counter that changes status, such
as a data cap reached, makes the PCF decide the session's policy again.
SMS over NAS (TS 23.502 §4.13.3): a UE that asks for it at registration
and is subscribed gets an SMS context at the SMSF; its SMS goes through the
AMF to the SMSF, which acts as the service centre and delivers to other
corus subscribers by MSISDN.
The ME identity check (TS 23.502 §4.2.2.2.2): at registration the AMF
asks the 5G-EIR (TS 29.511) about the IMEISV the UE gave in its SECURITY
MODE COMPLETE, and refuses blacklisted equipment (5GMM cause #5); the
EIR's equipment lists, by IMEI or type allocation code, are its
configuration.
Session binding (TS 23.501 §6.3.7.1): the PCF registers each PDU session
it serves at the BSF (TS 29.521), by the UE's address, DNN and slice, so
that AFs and the NEF can find the session's PCF; it deregisters when the
SM policy association ends.
The UDSF (TS 29.598) stores NFs' state as Records in PostgreSQL: tagged
meta and Blocks of any media type, found by tag searches and removed
(with a callback) when their TTL passes. No NF keeps its state there yet.
The PCF also sends each UE its URSP rules (TS 23.503 §6.6.2), which
route its traffic to slices and DNNs: a MANAGE UE POLICY COMMAND (TS
24.501 Annex D) carried by the AMF, whose answer the AMF passes back. Without a PCF the SMF and AMF apply the
subscription as is. The UPF reports each session's
traffic to the SMF (a volume URR, periodically and when the session ends)
and enforces its Session-AMBR (the QER's MBR).

The IMS (ADR 0020, ADR 0021) runs beside the core, over the SBI alone: the
HSS (`nf/hss`), whose subscribers are in the UDR over Ud, and the I-CSCF,
S-CSCF and P-CSCF (`ims/`). A UE opens a PDU session to the IMS DNN, for
which the SMF finds a P-CSCF through the NRF and gives the UE its address;
the UE registers with IMS AKA (the HSS getting its vectors from the UDM),
optionally with IPsec to the P-CSCF, and makes calls, whose QoS the P-CSCF
asks the PCF for over N5. The Kubernetes test runs two UEs that
register and call (with `corus-test-ims-ue` as their SIP client).

## System view

```mermaid
flowchart LR
  UE["UE"] -- "N1 (NAS, via gNB)" --> AMF
  gNB["gNB"] -- "N2 NGAP/SCTP" --> AMF
  gNB -- "N3 GTP-U/UDP" --> UPF
  UPF -- "N6 IP" --> DN["Data network"]
  SMF -- "N4 PFCP/UDP" --> UPF

  subgraph SBI["Service-based interface: HTTP/2 + JSON"]
    AMF
    SMF
    AUSF
    UDM
    UDR
    PCF
    NSSF
    EIR["5G-EIR"]
    BSF
    UDSF
    SCP
    NEF
    NRF
  end
  AF["AF"] -- "T8 (TS 29.122)" --> NEF
  AF -- "CAPIF-1/2 (TS 29.222)" --> CCF["CAPIF core function"]
  NEF -- "CAPIF-3/4" --> CCF
```

All control-plane NFs register with the NRF and discover each other through it.
With an SCP (`scp` in an NF's `[nrf]` table), the NF's requests to other NFs
go through it (indirect communication, TS 23.501 §7.1.1): the NF still
discovers its peers at the NRF and names the one it wants in
`3gpp-Sbi-Target-apiRoot` (Model C). The SCP also takes requests with
`3gpp-Sbi-Discovery-*` headers instead, discovers the producer itself and
picks one in turn (Model D), from complete profiles it keeps current by
subscribing to the producers' status. NFs reach the NRF directly. The NRF also
notifies subscribers of NFs registering, changing and deregistering
(NFStatusSubscribe and NFStatusNotify, TS 29.510 §5.2.2.5–§5.2.2.7).
Every NF subscribes to the status of the NF types it discovers, so that
what it discovered follows the NFs rather than only expiring
(`corus_sbi::nfstatus`). The SCP exposes the statistics of what it
forwards to NWDAFs and DCCFs (Nscp_EventExposure, TS 29.570); it keeps the
subscriptions and their counts in memory.

Another PLMN is reached through the SEPP (`nf/sepp`, ADR 0025): it takes
requests with `3gpp-Sbi-Target-apiRoot` for a partner PLMN's FQDN, and
forwards them to the partner's SEPP over N32 (TS 29.573), which it has
negotiated over mutual TLS; and the partner's requests to this PLMN's NFs,
for the services partners may use. NFs, or the SCP for them, find the SEPP
at the NRF when a target's FQDN names another PLMN, and say which PLMN
they are of (`3gpp-Sbi-Originating-Network-Id`); their profiles carry an
`interPlmnFqdn`. For NFs of another PLMN, and access tokens to use them, an
NF asks its own NRF, which asks the other PLMN's.

AFs reach the core through the NEF (T8, TS 29.122). For monitoring events,
the NEF subscribes at the UDM (Nudm_EE); the UDM takes the subscription to
the AMF the UE is registered with (from Nudm_UECM), and the AMF reports to
the NEF, which notifies the AF. For QoS on an AF's flows (AsSessionWithQoS),
the NEF finds the session's PCF at the BSF and asks it through
Npcf_PolicyAuthorization; the PCF gives the SMF a PCC rule for the flows.
With CAPIF (corus-capif), an AF onboards at the CAPIF core function and
gets access tokens there; the NEF registers with it, publishes its APIs and
accepts only requests with a token for them.

## Interfaces and protocol crates

| Interface | Protocol | Spec | Crate | Notes |
|-----------|----------|------|-------|-------|
| SBI | HTTP/2 + JSON (OpenAPI) | TS 29.500, 29.501, 29.5xx | `corus-sbi`, `corus-sbi-models` | Models generated from the 3GPP OpenAPI YAML |
| N1 | NAS-5GS | TS 24.501 | `corus-nas` | Hand-written codec; the TLV layout does not suit generators |
| N2 | NGAP over SCTP | TS 38.413, 38.412 | `corus-ngap` | ASN.1 APER, generated from the spec ASN.1 |
| N4 | PFCP over UDP | TS 29.244 | `corus-pfcp` | Hand-written TLV codec |
| N3, N9 | GTP-U over UDP | TS 29.281 | `corus-gtpu` | Header and extension codec, used by the UPF and tests |
| Security | 5G-AKA, EAP-AKA', NAS security, SUCI | TS 33.501, 35.205–208, 35.231 | `corus-crypto` | Milenage, TUAK, KDFs, NEA/NIA 1–3, ECIES profiles A and B |

Codec crates have no I/O and no async. They take bytes and return typed
messages, and the reverse. This keeps them fuzzable and reusable by other
projects.

## Inside a network function

Every NF crate follows the same shape:

```
nf/amf/src/
  lib.rs          pub async fn run(config, shutdown) -> Result<()>
  config.rs       the NF's runtime configuration
  managed.rs      how it is derived from the NF's managed objects (ADR 0006)
  context/        state: UE contexts, sessions, gNB associations
  procedures/     3GPP procedures as explicit state machines
  sbi/            HTTP handlers (server) and typed consumers (client)
  n2/, n1/, n4/   transport adapters for the NF's non-SBI interfaces
```

- **Runtime.** Tokio, multi-threaded.
- **Concurrency model.** Stateful entities (a UE in the AMF, a PDU session in
  the SMF) are actors: one Tokio task with a mailbox per entity. Procedures for
  one UE run in order without locks, and different UEs run in parallel. Shared
  indexes (SUPI to UE, TEID to session) are concurrent maps that hold actor
  handles, never state.
- **Procedures** are written as state machines with explicit timers (T3550,
  T3560 and so on), so retransmission and timeout paths are testable without a
  network.
- **State storage.** NF state is in memory for milestone 1. Subscriber data
  lives in the UDR's `SubscriberStore`: PostgreSQL in production and an
  in-memory store for tests and labs. Each resource is stored as the JSON of
  its TS 29.505 (subscription data) or TS 29.519 (policy data) data type,
  checked against the generated model on every write, so the 3GPP models
  are the schema. Every write is announced on a change feed (PostgreSQL
  `NOTIFY` from a trigger), which the UDR follows to notify subscribed NFs
  of changes, whoever made them. The store is the
  `corus-subscriber-store` crate, shared by the UDR and the provisioning
  tools.
- **Spec-defined APIs only.** An NF that 3GPP defines exposes only the APIs
  its specifications define. Anything else, such as subscriber
  provisioning, lives outside the NFs.

## User plane (UPF)

The UPF forwards packets in the kernel with eBPF from the start. There is no
userspace datapath.

- **Control side (`nf/upf`):** the PFCP server (N4) and the session table. It
  turns PDRs, FARs and QERs into entries in eBPF maps, resolves the next hop
  to each gNB, and loads and attaches the programs with `aya`. See
  [ADR 0004](adr/0004-upf-datapath.md).
- **Datapath (`nf/upf/ebpf`):** XDP programs written in Rust with `aya-ebpf`.
  - Uplink: on the N3 interface, a G-PDU whose TEID has a rule loses its outer
    IPv4/UDP/GTP-U headers (the inner source must be the UE's address) and
    goes on to the kernel, which routes it to N6.
  - Downlink: on the N6 interface, a packet to a UE gets outer IPv4/UDP/GTP-U
    headers with a PDU session container (the QFI) and is redirected out of
    the N3 interface to the gNB.
  - QoS flows (from PCC rules): a downlink packet is matched to its flow by
    source address, protocol and source port (of the filters it matches,
    the PDR with the lowest precedence wins) for its QFI. An uplink packet
    the gNB marks with a flow's QFI must match that flow's uplink filters.
    Each flow with an MBR is held to it; closed gates drop; GBR flows are
    not held to the Session-AMBR. GBRs are not guaranteed: XDP does not
    schedule.
  - Maps: uplink rules keyed by TEID, downlink rules keyed by UE address,
    QoS flow keys and policers, rate limits (the Session-AMBR), usage
    counts, and per-CPU counters.
- **Slow path:** GTP-U messages the programs do not forward reach userspace
  on the N3 address (`nf/upf/src/n3.rs`): Echo Requests are answered, G-PDUs
  on unknown TEIDs get an Error Indication (rate limited), Error
  Indications from gNBs are reported to the SMF (ERIR), and End Markers and
  G-PDUs too long to re-encapsulate in XDP are relayed down their tunnels
  (N9, indirect forwarding). Buffered downlink
  packets (FAR action BUFF) come up through a ring buffer.
- **Requirements:** Linux with XDP (generic XDP works for labs and CI, with
  lower throughput). Building the eBPF programs needs a pinned nightly
  toolchain and `bpf-linker`; the `ebpf` crate is outside the main workspace
  because it builds for the `bpfel-unknown-none` target (`bench/build.sh`, CI).
- **Testing:** the control side is tested against the SMF's N4 client with an
  in-memory datapath. `nf/upf/tests/datapath.sh` loads the programs and runs
  crafted GTP-U through veth pairs in network namespaces (in CI), and
  the Kubernetes test (`deploy/test/k8s/run.sh`) runs UERANSIM's UEs
  through the whole core to a ping.

The UPF and the SCTP transport for N2 are Linux-only. Everything else builds
and runs its unit tests on macOS.

## Management and configuration

corus NFs are provisioned as an operator does it, through 3GPP SA5 management
services (SBMA, TS 28.533), not through config files
([ADR 0006](adr/0006-management-architecture.md)):

- **Bootstrap only.** An NF starts with a bootstrap file and nothing else:
  - the address of its provisioning MnS;
  - where it keeps its managed objects;
  - its own `[deployment]` settings, such as the UDR's store;
  - optionally the NRF's address.

  It then serves only its provisioning MnS, with an empty NRM root
  (TS 32.158 §4.4.4).
- **The EM configures it.**
  - The operator's EM creates the NF's `ManagedElement` and function MOI
    (e.g. `AmfFunction`) through the provisioning MnS (TS 28.532, RESTful
    HTTP solution set, `/ProvMnS/v19`).
  - The NF derives its whole runtime configuration from those managed
    objects, then starts serving.
  - Changes are applied live, or refused if the NF cannot apply them while
    running.
  - Deleting the function MOI stops the NF.
- **Models.**
  - The standard attributes of the 5GC NRM (TS 28.541) and the generic NRM
    (TS 28.622, 28.623) carry what they define:
    - PLMNs and slices, the AMF's GUAMI and tracking areas;
    - SBI service access points (`ManagedNFService.sAP`) and endpoints
      (`EP_N2`, `EP_N3`, `EP_N4`);
    - the SMF's DNNs.
  - The rest is vendor data in one `VsDataContainer` per NF (`corus-<nf>`,
    TS 28.622 §4.3.9).
  - The NF Instance ID is assigned once, kept, and reported read-only in
    `managedNFProfile.nfInstanceID`.
- **The NRF.** NFs find it by self-constructing its PLMN-level FQDN from
  their PLMN (`nrf.5gc.mnc<MNC>.mcc<MCC>.3gppnetwork.org`, TS 23.003
  §28.3.2.3), unless one is provisioned.
- **Persistence.** Every committed change is stored, so an NF that
  restarts comes back with its managed objects, in the NF's own
  Kubernetes ConfigMap (ADR 0006 §6). The UDR's and the UDSF's PostgreSQL
  store holds only the data of the services they provide. Notification
  subscriptions (`NtfSubscriptionControl`, with heartbeats) are managed
  objects too. Nothing else survives a restart: each NF registers with
  the NRF with the `recoveryTime` of its start (TS 23.527 §6.2.3).
- **`corus-mns`.** One crate implements all of this for every NF: the
  producer, the store, notifications, the host that runs an NF from its
  managed objects, and `corus-test-em`, a stand-in EM for labs and tests.
- **Consumers are out of scope:** corus produces management services. The
  operator brings the EM and OSS.
- **Packaging.** NFs ship as ETSI VNF packages (`deploy/`, ADR 0006 §2):
  - each package is a signed CSAR with a SOL 001 VNFD, the NF's Helm chart
    and its images;
  - one worker per NF instance, its managed objects in its ConfigMap; the
    UDR and the UDSF keep their services' data in a store VNFC, with a
    persistent volume;
    an NF scales by more NF instances, NF Sets (TS 23.501 §5.21.3): an
    AMF Set is several AMF VNF instances sharing the set's realm in the
    UDSF, whose peers reselect within the set (ADR 0024);
  - in a pod, an NF listens on all addresses at its managed ports and
    advertises the managed addresses, which are its Services'.

  `cargo xtask package` builds a package and `cargo xtask check-package`
  checks one. Every NF has a package but `corus-capif`, which has no NRM
  class. The UPF's N3 and N6 are its pod's interfaces on secondary networks
  (Multus), found from the managed `EP_N3` and `EP_N6` addresses.
- **Subscribers** are not managed objects of any NRM. They are provisioned
  by `corus-console`, which is not an NF: it writes the subscriber store in
  the TS 29.505 models and serves an API and the web GUI for operators
  ([ADR 0005](adr/0005-subscriber-provisioning.md)).
- **Exceptions and not yet:**
  - `corus-capif` keeps a TOML file, because no NRM has a class for the
    CAPIF core function.
  - Fault and performance management (TS 28.111, 28.550, 28.552), and TLS on
    the SBI and MnS, come later.

## Cross-cutting concerns

- **Configuration:** managed objects through the provisioning MnS (see
  above); a bootstrap TOML file per NF, loaded with `serde`.
- **Observability:** `tracing` for structured logs and spans, with a SUPI or
  session ID on every span. OpenTelemetry export for traces, and a Prometheus
  endpoint for metrics.
- **Errors:** `thiserror` in libraries and `anyhow` only at the binary edge.
  SBI errors map to `ProblemDetails` (TS 29.571), and NAS and NGAP failures map
  to their spec cause codes.
- **Security:** rustls for SBI TLS, and OAuth2 client credentials through the
  NRF (TS 33.501 §13.4). Both are optional outside a VNF (tests).
- **Unsafe code:** forbidden by default (`#![forbid(unsafe_code)]`). Only the
  UPF eBPF programs and the SCTP crate may opt out, with a comment that justifies each use.

## Repository layout

```
corus/
├── Cargo.toml              workspace root: members, shared deps, lints
├── rust-toolchain.toml     pinned stable toolchain
├── crates/                 shared libraries
│   ├── types/              corus-types: PLMN, SUPI, SUCI, GUTI, TAI, S-NSSAI, DNN
│   ├── crypto/             corus-crypto
│   ├── nas/                corus-nas
│   ├── ngap/               corus-ngap
│   ├── pfcp/               corus-pfcp
│   ├── gtpu/               corus-gtpu
│   ├── sbi-models/         corus-sbi-models (generated)
│   ├── sbi/                corus-sbi: HTTP/2 server and client, NRF client, OAuth2
│   ├── mns/                corus-mns: the provisioning MnS every NF produces, and corus-test-em
│   ├── subscriber-store/   corus-subscriber-store: TS 29.505 data in PostgreSQL, provisioning
│   ├── ud/                 corus-ud: Ud (TS 29.335) LDAP, directory layout, client
│   ├── config/             corus-config
│   └── telemetry/          corus-telemetry
├── nf/                     one crate and one binary per network function
│   │                       (nf/upf/ebpf: the UPF's eBPF programs, outside the workspace)
│   ├── nrf/  amf/  smf/  upf/  ausf/
│   └── udm/  udr/  pcf/  nssf/  chf/  smsf/  eir/  bsf/  udsf/  scp/  nef/  capif/  hss/  aanf/  sepp/
├── ims/                    the IMS (ADR 0021), in the same workspace
│   │                       (crates/media-ebpf: the relay's TC program, outside the workspace)
│   ├── crates/sip/         corus-sip: SIP (RFC 3261), the IMS headers, Digest AKA
│   ├── crates/cscf/        corus-cscf: the stateful proxy core every CSCF shares
│   ├── crates/media/       corus-media: the media plane in user space: RTP, RTCP, G.711, mixing, the relay
│   ├── crates/media-common/ corus-media-common: map layouts of the relay's fast path (no_std)
│   ├── crates/media-fastpath/ corus-media-fastpath: the relay's fast path in the kernel (Linux, aya)
│   ├── crates/ims-test/    corus-ims-test: an HSS stack and a test UE, for IMS tests
│   ├── nf/icscf/           corus-icscf: the I-CSCF (ICSCFFunction)
│   ├── nf/pcscf/           corus-pcscf: the P-CSCF and IMS-AGW (PCSCFFunction)
│   ├── nf/scscf/           corus-scscf: the S-CSCF: registrar, session control, reg event (SCSFFunction)
│   ├── nf/mmtel-as/        corus-mmtel-as: the MMTel AS: supplementary services, Ut (ASFunction)
│   ├── nf/bgcf/            corus-bgcf: the BGCF: routes requests for other networks (BGCFFunction)
│   ├── nf/ibcf/            corus-ibcf: the IBCF: the border with other networks (IBCFFunction, corus's)
│   └── nf/mrf/             corus-mrf: the MRF: announcements and conferences (MRFCFunction)
├── console/                corus-console: subscriber provisioning API and web GUI (not an NF)
│   ├── form/               corus-console-form: JSON Schemas read as form shapes, for the GUI
│   └── gui/                the web GUI: gpui-kit on WebAssembly (nightly, outside the workspace)
├── xtask/                  dev tasks: `cargo xtask codegen`, `package`, `check-package`
├── specs/                  vendored 3GPP OpenAPI YAML and ASN.1, ETSI SOL 001 types, with versions
├── config/                 example configs (e.g. `corus.example.toml`)
├── deploy/                 VNF packages: the NF image, Helm charts, VNFDs, the Kubernetes test
├── tests/                  end-to-end tests against UERANSIM
└── docs/                   architecture, ADRs, procedure notes
```

Crate packages are named `corus-<dir>`, for example `nf/amf` is `corus-amf`.
Each NF crate has a `lib.rs` with `run(config, shutdown)`, which tests call
directly, and a thin `main.rs` that builds the `corus-<nf>` binary.

Generated code (SBI models, NGAP) is produced by `cargo xtask codegen` and
checked in. This keeps normal builds fast and lets reviewers see what changed
when the specs are updated.

## Testing strategy

| Layer | How |
|-------|-----|
| Codecs | Round-trip tests, spec test vectors (TS 35.208 for Milenage, TS 33.501 Annex C for SUCI), pcap fixtures from real gNBs, and `cargo-fuzz` targets |
| Procedures | State-machine tests with a mock clock and mock peers |
| NF | SBI contract tests against the OpenAPI schemas |
| System | Docker compose with UERANSIM in CI: register, establish a session, ping |
| Interop | Swap single NFs with Open5GS or free5GC equivalents |

## Decisions

| Topic | Decision |
|-------|----------|
| License | AGPL-3.0-only, plus commercial licences; contributors accept a CLA ([ADR 0003](adr/0003-licensing.md)) |
| 3GPP release | Release 19 |
| Packaging | One binary and container image per NF |
| Subscriber store | PostgreSQL |
| UPF datapath | eBPF (XDP) with `aya`, no userspace datapath |
| Management | SA5 NRMs and provisioning MnS (TS 28.532), served by each NF |
| NF APIs | Only what the 3GPP specifications define |
| IMS | Its own NFs over the SBI, no Diameter; the HSS's data in the UDR over Ud ([ADR 0020](adr/0020-hss-and-ims-subscriber-data.md), [ADR 0021](adr/0021-ims-network-functions.md)) |
| Subscriber provisioning | `corus-console`, writing the store in TS 29.505 models ([ADR 0005](adr/0005-subscriber-provisioning.md)) |
| SBI and management models | Generated with `typify` ([ADR 0002](adr/0002-sbi-and-management-models.md)) |
| NGAP codec | Generated with `hampi` ([ADR 0001](adr/0001-ngap-codec.md)) |

## Open decisions

These need an owner and an ADR in `docs/adr/` before work on them starts:

1. **Minimum supported Rust version** and release cadence.
