# ADR 0006: Management and deployment of corus NFs

- Status: proposed
- Date: 2026-12-01

## Context

A customer wants the corus AMF as an ETSI- and 3GPP-compliant VNF package.
They supply everything around it:

- NFVO, VNFM, CISM or VIM;
- EM and NM;
- certificate authority;
- DNS;
- other vendors' NFs, such as the NRF.

All we may assume about these is that they comply with the ETSI and 3GPP
specifications. We may not expect anything from them that a specification
does not define. That includes formats or conventions that corus documents
itself.

Today every corus NF reads a TOML file at start and has no management
interface.

This ADR fixes:

- how a corus NF is packaged and deployed;
- how it gets its identity, credentials and configuration;
- how it finds the NRF;
- how it is reconfigured;
- what happens on restart and heal.

The AMF is the first NF. The same pattern applies to the others.

**Rules:**

- An NF exposes only APIs that its specifications define.
- Management follows SBMA (TS 28.533) only.
- corus does not ship an SMO, NFVO, VNFM or EM.
- **Every interaction with an external entity is defined by a
  specification.** Where a specification leaves a choice to the operator,
  the choice is listed under [Gaps](#gaps-left-by-the-specifications)
  with how we handle it.

Quotes are verbatim.

### Specifications read

- **3GPP:**
  - TS 23.003 V19.8.0
  - TS 23.501 V18.6.0
  - TS 23.527 V19.5.0
  - TS 28.314 V19.2.0, TS 28.315 V19.0.0, TS 28.316 V19.1.0
  - TS 28.319 V20.0.0
  - TS 28.500 V19.0.0, TS 28.511 V19.0.0, TS 28.526 V19.0.0, TS 28.531 V19.2.0
  - TS 28.532 V19.4.0, TS 28.533 V20.1.0, TS 28.537 V20.2.0
  - TS 28.541 V19.8.0, TS 28.622 V19.8.0
  - TS 32.158 V20.1.0
  - TS 33.310 V19.5.0, TS 33.501 V19.7.0
- **ETSI:**
  - GS NFV-IFA 008 V5.3.1, IFA 011 V5.4.1, IFA 026 V5.4.1, IFA 040 V5.2.1
  - GS NFV-SOL 001 V5.4.1, SOL 002 V5.4.1, SOL 003 V5.4.1, SOL 004 V5.1.1,
    SOL 018 V5.4.1
  - GR NFV-EVE 022 V5.1.1, GR NFV-IFA 046 V5.2.1
- **O-RAN**, read from a third-party Markdown mirror, not the official PDFs:
  - WG6 O2dms ETSI NFV profile R004-v09.00
  - WG6 O2dms Kubernetes profile R004-v06.00
  - WG6 orchestration use cases R004-v14.00
  - WG6 O2 GA&P R004-v09.00
  - WG6 ASD R004-v02.00
  - WG10 O1 (ETSI TS 104 043 V11.0.0)

## Decision

### 1. Roles

| Spec role | Supplied by |
|---|---|
| NM, EM: the 3GPP management system (TS 28.500 §6.1) | customer |
| NFVO, VNFM, CISM or VIM: NFV-MANO | customer |
| CMF and CA: certificate management (IFA026; TS 33.310) | customer |
| NRF and the other NFs | customer, or another vendor |
| VNF: the AMF, with an embedded MnS producer | corus |
| VNF package | corus |

TS 28.500 §6.1 says "Application-specific aspects of both VNFs and PNFs …
shall be managed by 3GPP management system". Virtualisation is managed by
NFV-MANO.

The AMF embeds a management function that produces the provisioning MnS for
its own subtree (TS 28.533 §4.5, Annex A.4).

### 2. The VNF package

The package is a CSAR (SOL004 §4.2) containing:

- **`TOSCA-Metadata/TOSCA.meta` and the main VNFD** (SOL001, TOSCA).
- **A manifest** with the mandatory metadata (SOL004 §4.3.2) and a SHA-256
  digest for every file.
- **`ChangeLog.txt`** (mandatory, §4.3.3), plus `Licenses/` (§4.3.5) and
  `Tests/` (§4.3.4).
- **A signature and certificate** (SOL004 §5, option 1 or 2).
- **The AMF's Helm chart** as an MCIOP (`tosca.artifacts.nfv.HelmChart`,
  SOL001 §6.3.3).
- **The container image** (`tosca.artifacts.nfv.SwImage`, SOL001 §6.3.1).

The VNFD declares:

- **The VNF and its VNFCs:** `tosca.nodes.nfv.VNF` with one deployment
  flavour and two VNFCs, each a `Vdu.OsContainerDeployableUnit` with its
  `Vdu.OsContainer`s, deployed from the `Mciop`:
  - **AMF workers**, stateless, with one or more replicas;
  - **the store**, the VNF's only stateful VNFC (§6).
- **External connection points.** Each is a `VnfExtCp` backed by a
  `VirtualCp`, i.e. a Kubernetes Service:
  - N2 (SCTP)
  - SBI (HTTP/2)
  - MnS (the 3GPP management interface)
- **Persistent storage, attached only to the store VNFC** (§6): a
  `Vdu.VirtualBlockStorage`, which SOL018 §6.2.4 maps to a
  PersistentVolumeClaim.
- **An internal virtual link** (`VnfVirtualLink`) between the workers and
  the store. It is internal to the VNF, so no customer entity uses it.
- **Certificates** (IFA011 §7.1.19; SOL001 `tosca.nodes.nfv.Certificate`),
  in **delegation mode** (§3), required by the worker VDU:
  - `sbi_certificate`, a `VNFCI_CERT` for SBI TLS (§5), on every NF with
    an SBI. N2 has none: NDS/IP protects it (TS 33.501 §9.2), which is the
    operator's;
  - `oam_certificate`, a `VNFOAM_CERT` for the MnS (§7).
  The chart value `certificates` names their Secrets.
- **No configurable properties** beyond the standard ones.
- **No VNF indicators and no LCM coordination actions.** The optional
  SOL002 interfaces therefore stay optional (§8).

**How the package is built** (`cargo xtask package`, deploy/README.md):

- **Structure:** a CSAR with a `TOSCA-Metadata` directory (SOL004 §4.1.2).
  The VNFD is written to SOL001 V5.4.1 (TOSCA Simple Profile YAML 1.3), and
  the package bundles the ETSI type files it imports, so onboarding needs
  no network.
- **Integrity and authenticity: option 1** (SOL004 §5.1):
  - the manifest holds a SHA-256 digest of every file;
  - the manifest is signed with CMS, appended in PEM (§5.3);
  - every artifact has its own detached CMS signature beside it (§5.4);
  - the provider's certificate is in the package (`ETSI-Entry-Certificate`).
  The customer's NFVO validates against our root, installed out of band
  (§5.1).
- **Images: our registry by default.** Each image is referenced at the
  corus registry and pinned by digest:
  - in the VNFD, a `SwImage` whose `file` is the image's OCI manifest URI;
  - in the manifest, an external artifact with that digest and its
    signature file (SOL004 §5.4);
  - in the chart's values, `<registry>/<name>:<tag>@sha256:<digest>`.
- **A customer's own registry: a separate release.** When a customer asks,
  we build the package for their registry and sign it separately:
  - the images are carried in the package, for their NFVO to push to the
    CIR (IFA040 §5.2.5);
  - the chart names their registry;
  - the digests are unchanged, because a pushed archive keeps them;
  - each release has its own `descriptor_id`.
- **Every NF's VNF has the same shape,** described once per NF in
  `deploy/vnf/<nf>/package.toml`. The xtask generates both the VNFD and the
  values of one shared chart from that description, so they cannot
  disagree:
  - a worker VDU, a Deployment, with the NF's own volumes if it keeps
    data itself (the CHF's charging records). It has one replica, or up
    to `max-instances` for an NF that keeps no runtime state in its
    workers (§6);
  - a store VDU, the PostgreSQL StatefulSet holding the managed objects;
    the UDR and the UDSF also keep their data there;
  - a VirtualCp, i.e. a Service, per interface, and one for the MnS.
- **Names and ports are fixed:**
  - Kubernetes objects are named `corus-<nf>…`, so the VDUs'
    `mcio_identification_data` can name them. The VNFM gives each VNF
    instance its own namespace.
  - The VirtualCps declare their ports with `portConfigurable: false`:
    SBI 80 for every NF (http's default port: the NRF's self-constructed
    URI has no port, §5), MnS 8080, the AMF's N2 38412/SCTP, the SMF's N4
    8805/UDP.
  - The pods allow binding ports below 1024 unprivileged, with the
    namespaced sysctl `net.ipv4.ip_unprivileged_port_start`, which
    Kubernetes counts as safe.
- **The managed addresses are the Services' addresses.** The EM writes the
  addresses it learns from `extCpInfo` into the managed objects, so they
  are not the pod's own:
  - the NF listens on all addresses, at the managed ports;
  - it advertises the managed addresses;
  - it refuses a managed port the VNFD does not declare.
- **The UPF's N3 and N6 are on secondary networks.** Its XDP programs
  need the interfaces that carry GTP-U and the data network's traffic, so
  a Service will not do:
  - IFA011 §7.1.6.4 NOTE 7: a CP of OS containers on a "secondary container
    cluster external network" shall be described. In the VNFD, N3 and N6
    are VduCps of the UPF's VDU, exposed as the VNF's external CPs. N4 is a
    Service like other NFs' interfaces.
  - SOL018 table 6.2.2.1-3: the pod is attached to them through Multus
    NetworkAttachmentDefinitions, by a pod annotation. SOL018 writes it
    `k8s.cni.cncf.io/networks`; the Network Plumbing Working Group's
    specification, which Multus implements, names it
    `k8s.v1.cni.cncf.io/networks`, and the chart uses that.
    The VNFM gets the NADs' identifiers from the `extVirtualLinks` of the
    instantiate request. The pod names the interfaces `n3` and `n6`.
  - The UPF finds them from the managed objects: the interface with
    `EP_N3`'s `localAddress`, and the one with `EP_N6`'s (TS 28.541
    §5.3.20, §5.3.23). Uplink goes to `EP_N6`'s `remoteAddress`, the data
    network's gateway, by a policy route for packets from N3. Interface
    names in vendor data remain only for hosts where no interface has the
    managed address (the lab's network namespaces).
  - Where the eBPF object is and how it attaches belong to the image and
    the node, so they are in the bootstrap, not the managed objects.
- **The P-CSCF's Gm is on a secondary network too.** UEs in the IMS DNN
  reach it through the UPF's N6 and must see its own address, which its
  IPsec security associations name (TS 33.203 §7). In the VNFD, Gm is a
  VduCp of the P-CSCF's VDU, attached as the UPF's N3 and N6 are; Mw (SIP
  with the other CSCFs) and its SBI, where the PCF's N5 notifications
  come, are Services. It listens for SIP on all the
  pod's addresses; the managed `sip.bind` address is the gm interface's,
  which the NRF publishes as its Gm address (TS 29.510 `PcscfInfo`).
- **`vnfm_info`:** `etsivnfm:v5.4.1`, the version we built against. A
  customer release can name another (Open question 3).

### 3. Day 0: identity and credentials only, by delegation-mode certificate management

**Nothing else is needed at day 0.** The AMF needs no configuration file,
and no address of any management entity:

- The EM always initiates: it creates the managed objects and the
  subscriptions.
- The notification target travels in each subscription
  (`notificationRecipientAddress`, TS 28.532).
- The NRF is found as in §5.

So the only day-0 inputs are the AMF's certificates.

**Delegation mode.** IFA026 §5.2.3.3 describes it:

> "VNFM acts as a delegate for certificate management operations on behalf
> of VNFI(s)/VNFCI(s) by … generating VNFI(s)/VNFCI(s)'s public and private
> key pair(s); … initiating CSR request toward CMF …; and installing the
> certificates and certificate chains to VNFI(s)/VNFCI(s) by VNF LCM via
> VIM/CISM".

Support is mandatory on the customer side (IFA026 §5.2.3.1): "VNFM … shall
support both in the context of a generic VNFM. NFVO, VIM and CISM shall
support both of the two modes". A VNF "shall support one of the two modes";
ours supports delegation mode.

**How certificates reach the container.** SOL018 §6.2 maps a Kubernetes
Secret's `data`, "In delegation-mode", to "certificate data (set of
'privateKey' generated by VNFM and 'certificateFile' that VNFM obtained from
CMF or 'keystoreFile' generated by VNFM)". The chart mounts that Secret as
files.

**The NF Instance ID comes from the certificate.**

- TS 33.310 §6.1.3c.3: SBA certificates "subjectAltName shall … contain a
  URI-ID with the URI for the NF Instance ID as an URN".
- IFA011 §7.1.19.4 lets the certificate's `subjectAltName` "be overridden
  at run-time".
- IFA008 Ve-Vnfm-em.VnfLcm.028: certificate configuration data is provided
  when the VNF instance identifier is created.
- The AMF takes its NF Instance ID from the URN in its own certificate.
  `managedNFProfile.nfInstanceID` is read-only in the NRM (TS 28.541), so
  the AMF reports this value there.
- The operator assigns the identity, and the certificate proves it.

**Why not direct mode.** TS 33.310 §10.2 has the NF enrol itself with
CMPv2, but its initial trust and the CA's address "shall have been
configured by OAM". How that reaches the NF is not specified: "The fetching
procedure of this certificate by the NF is left to implementation".
Delegation mode has no such step.

**Renewal.** The VNFM renews the certificate and updates the Secret through
Modify VNF Info (SOL018 §6.2 maps Secret `data` from
`VnfInfoModificationRequest`). The AMF reloads mounted certificates live.
Volume-mounted Secrets update in place in a running pod, which is
Kubernetes behaviour, not a specification. The chart therefore mounts them
as volumes, never as environment variables.

### 4. Application configuration: the NRM, created by the EM

**Start.** The AMF starts with an empty provisioning MnS. It serves only the
NRM root `{MnSRoot}/ProvMnS/v19`:

- TS 32.158 §4.6.2: the version segment is "letter 'v' and the 1st field of
  the version of the MnS definition file".
- TS 32.158 §4.4.4: the NRM root is "the target resource … for requests to
  create objects in case there are no managed object instances yet".

It serves no N2 or SBI traffic yet.

**First configuration:**

1. The EM learns of the instance from the VNFM's
   `VnfLcmOperationOccurrenceNotification` (TS 28.526 §4.2.2.1; TS 28.511
   §4.4.1 step 1).
2. The EM finds the MnS address with `QueryVnf`: `extCpInfo[]` →
   `cpProtocolInfo` → `virtualCpAddress` (TS 28.526 §4.2.2.4; SOL003
   §5.5.3.17).
3. The EM creates the managed objects (TS 28.511 §4.4.1 step 2; TS 28.531
   §7.10 steps 5 and 6), by `createMOI` against the AMF's NRM root:
   - `ManagedElement`, with `vnfParametersList`;
   - `AMFFunction`: `pLMNInfoList`, `amfIdentifier`, `managedNFProfile`;
   - `ManagedNFService`, with `administrativeState`;
   - `EP_N2`.
4. The EM creates `NtfSubscriptionControl` and `HeartbeatControl` in the
   AMF (TS 28.623; TS 28.537 §4).
5. The AMF applies the configuration and opens each service whose
   `ManagedNFService` is `UNLOCKED`.

**Runtime changes.**

- The EM sends `modifyMOIAttributes`, by PATCH or PUT (TS 28.532 §11.1.1;
  TS 32.158 §6.3–6.4; TS 28.511 §4.2).
- The AMF applies the change live and reports it with
  `notifyMOIAttributeValueChanges`.
- It refuses any change it cannot apply live. It never accepts a change and
  then ignores it.

**Solution set.** The TS 28.532 RESTful HTTP solution set (§12.1.1). See
Gaps.

**Configuration without an NRM attribute.** Each NF reads the rest of its
configuration from one `VsDataContainer` (TS 28.622 §4.3.9, "a container
for vendor specific data") under its function MOI. Examples:

- AMF: timers and the registration-area policy;
- SMF: UE address pools, DNS servers and Session-AMBR per DNN;
- PCF: policy rules;
- CHF: quotas;
- 5G-EIR: the equipment list.

The container is standard; its content is ours:

- `vsDataType` is `corus-<nf>`;
- `vsDataFormatVersion` is `corus-<nf>/1`;
- `vsData` holds the NF's settings.

The EM writes it like any other MOI.

**Deployment settings.** The few settings that are neither managed objects
nor day-0 sit in the bootstrap's `[deployment]` table. They are internal
to the VNF:

- where the UDR, UDSF or CHF keep their own data (§6);
- where the CHF writes charging records.

### 5. The NRF and the other NFs

**Finding the NRF.** TS 23.003 §28.3.2.3.1:

> "The IP address of the PLMN level NRF can be provisioned into the NF, or
> the NF can be pre-configured with the FQDN of the PLMN level NRF. If the
> PLMN level NRF addresses and FDQN are not provisioned into the NF, the NF
> self-constructs the PLMN level NRF FQDN as per the format specified in
> clause 28.3.2.3.2."

- The NRM has no NRF address to provision. So the AMF constructs
  `nrf.5gc.mnc<MNC>.mcc<MCC>.3gppnetwork.org` from the PLMN in its
  `pLMNInfoList`.
- It uses the "https" scheme on the default port, with no API prefix, as
  TS 23.003 §28.3.2.3.3 specifies for an NRF URI. The NRF's API root is a
  TS 29.501 API root.
- The operator's DNS resolves the name. TS 23.501 §6.3.26 also allows the
  NRF bootstrapping service, which the AMF uses once it reaches the NRF.

**Talking to the NRF and peers.**

- Nnrf NFManagement, NFDiscovery and AccessToken (TS 29.510).
- Mutual TLS with the `VNFCI_CERT`. TS 33.501 §13.1.0: "All network
  functions shall support mutually authenticated TLS … TLS client and server
  certificates shall be compliant with the SBA certificate profile".
- The certificate carries the NF Instance ID and NF type (TS 33.310
  §6.1.3c; RFC 9310). Issuing certificates in that profile is the operator
  CA's duty under TS 33.310.
- Authentication with the NRF follows TS 33.501 §13.3.1.
- OAuth 2.0 access tokens come from the NRF (TS 33.501 §13.4.1).
- This holds whoever built the NRF.

**Communication model.**

- By default the AMF uses direct communication with NRF discovery (TS
  23.501 Annex E, models A and B).
- TS 23.501 §6.3.16 says "An NF is configured with its serving SCP(s)", but
  defines no attribute for it. A serving SCP is therefore set in the NF's
  vendor data (`scp`). See Gaps.
- The SCP's own NRF:
  - `ScpFunction` has no PLMN to construct the NRF FQDN from.
  - So the NRF is provisioned into it, as TS 23.003 §28.3.2.3.1 allows: in
    the bootstrap, or in vendor data (`nrf-api-root`).

**TLS on the SBI** (`corus-sbi`, `tls.rs`):

- The bootstrap's `[tls.sbi]` names the certificate (chain), its private
  key and the trust anchors, as PEM files mounted from the Secret (§3).
- Servers require a client certificate that chains to the trust anchors;
  clients present the certificate and check the server's against the same
  anchors and the address or name they reached. TLS 1.2 or 1.3 (TS 33.210
  §6.2), HTTP/2 by ALPN.
- The files are read again every 10 s. A renewed certificate, or new
  trust anchors, apply to new connections without a restart.
- With the certificate installed, the NF advertises "https" in its
  profile, builds its own URIs with it, and reaches the self-constructed
  NRF FQDN over "https" on 443 (TS 23.003 §28.3.2.3.3).
- The NF Instance ID is the certificate's URN. A worker without a
  certificate URN assigns one as before.
- Without `[tls.sbi]` (the lab, most tests) the SBI stays h2c, and the NRF
  FQDN is reached over "http" on port 80.
- A server knows the client by its certificate: the NF Instance ID and
  the NF types of its `nfTypes` extension (RFC 9310), which TS 33.310
  §6.1.3c.3 requires of an NF's certificate.
- The NRF authorizes by them (TS 33.501 §13.3.1.3). An NF registers,
  updates and deregisters only the NF instance and type its certificate
  names, and discovers only as one of its types; otherwise 403, with no
  cause, since TS 29.500 has none for this. An SCP's requests pass: they
  may be other NFs' it forwards, which only hop-by-hop authentication
  covers (§13.3.1.2 NOTE 2). In cleartext nothing is checked.
- The NEF's SBI also serves AFs (T8). Its `[tls.sbi]` may add
  `client-trust-anchors`, the AFs' CAs, whose PKI TS 33.501 §12.2 leaves
  to the operator. AFs with certificates from them reach the T8 APIs, and
  the NEF reaches their notification receivers with its certificate,
  checking theirs against those CAs. With CAPIF, `optional-client-
  certificate` lets an AF come with only an access token (TLS with OAuth
  token, TS 33.122 §6.5.2.3); without CAPIF, an AF needs a certificate.
  Only an NF (a certificate with `nfTypes`) reaches the NEF's callbacks, so
  an AF cannot forge an NF's notification.
- **Static authorization** (§13.3.0) at every producer, by the
  operator's local policy (`corus-sbi`, `authz.rs`), which the EM sets in
  the function's `managedNFProfile` (TS 28.541). A service's consumers
  are:
  1. its own `allowedNfTypes`, in `nfServiceList`;
  2. else the NF's `allowedNfTypes`;
  3. else the NF types TS 23.502 §5.2 names as its known or example
     consumers (the CHF's converged charging: the NFs TS 32.254 to 32.274
     charge).
  A type that is not a TS 29.510 `NFType` is refused. A change applies
  at once, without restarting the NF, and the NF registers its profile
  again.
  - A request to a service from a client whose certificate names none of
    them gets 403; an SCP's pass, as at the NRF.
  - The NF profile lists them: each service's `allowedNfTypes`, or the
    NF's when the policy is the NF's. So the NRF lets only them discover
    it.
  - The UDSF's service ("Any NF"), callbacks, the NRF's services and the
    NEF's T8 APIs have no such restriction.
- **Token-based authorization** (§13.4.1; TS 29.500 §6.7.3), where the
  EM sets a service's `oauth2Required` in `nfServiceList`; its profile
  then says so:
  - The NRF is the authorization server (`Nnrf_AccessToken`, TS 29.510
    §5.4). It issues a token to a consumer whose request names the client
    certificate's NF Instance ID and type, for services a registered
    producer of the target type offers that type. A token is a JWS
    (ES256) signed with the NRF's SBI certificate key, naming that
    certificate by thumbprint (`x5t#S256`, TS 33.210 §6.3.3.4), and lasts
    an hour.
  - A producer checks any token it gets, and requires one where
    `oauth2Required`: the certificate the thumbprint names, retrieved
    from the NRF (`Nnrf_AccessToken_RetrieveKey`, §14.3.3) and kept, must
    chain to the trust anchors and be the issuing NRF's; then the
    signature, `exp`, `aud`, `scope`, and `sub` (the client certificate's,
    unless an SCP relays the request). Refusals are 401 or 403 with a
    `Bearer` challenge. With a valid token, static authorization does not
    apply.
  - A consumer sends a token from the start to a service whose profile
    requires one, and when a producer challenges it gets a new one and
    sends the request again, as TS 29.500 §6.7.3 allows. The SBI client
    follows redirects itself, keeping the token (the AMF's to the worker
    serving a UE).
  - Additional scopes (resource and operation level, TS 29.501 §6.7.3):
    the EM may restrict a service's operations per consumer NF type or
    instance (`allowedOperationsPerNfType`, `allowedOperationsPerNfInstance`
    in `nfServiceList`, naming the service's scopes; TS 28.541 types them
    as strings, so each holds its map's JSON). The profile carries them as
    TS 29.510's maps.
    The NRF grants a consumer the additional scopes every producer the
    token is for allows it: those it asks for, or, asking for the service
    alone, all of them. The producer then serves an operation with
    additional scopes (from the APIs' OpenAPI, generated by `cargo xtask
    codegen`) only if the token has them; else 403 `insufficient_scope`
    naming them, and the consumer tries once with a new token. Without
    the restriction a token for the service is enough, as the OpenAPI
    allows. An API-wide additional scope widens an operation rather than
    being required by one: unrestricted, the NRF grants it to an SCP only.
  - Discovery results carry no authorization attributes (the `allowedXXX`
    of profiles and services, TS 29.510 §6.2.6.2.2). An SCP may ask for
    the complete profiles (`complete-profile`), which also come, as
    `completeNfInstances`, matched without the requester's authorization,
    if its token has `nnrf-disc:nf-instances:read-complete-profile`, or,
    without a token, by local policy: its certificate is an SCP's (in
    cleartext, anyone's). Subscriptions to NF status likewise: one with
    `completeProfileSubscription`, by an SCP so authorized (its token's
    `nnrf-nfm:subscriptions:subs-complete-profile`, or by local policy),
    is notified of every NF its condition matches, with the profile as
    `completeNfProfile`; others are notified only of NFs that allow the
    subscriber, without their authorization attributes. Corus's SCP asks
    for complete profiles in delegated discovery, keeps them by the query's
    filters, authorizes each consumer itself (`allowedNfTypes`, against a
    `requester-nf-type` the consumer's certificate names), and subscribes
    to the status of those NF types, each worker at its own address, so
    a change reaches it at once.
  - The NRF's own services (`Nnrf_NFManagement`, `Nnrf_NFDiscovery`) take
    tokens the same way, under the NRF's own `managedNFProfile`: the NRF
    is then the producer as well as the issuer, checking its tokens with
    its own certificate. A consumer gets a token for them from the NRF
    when challenged, before it is registered too. `Nnrf_AccessToken`
    itself takes none.
  - Not yet: roaming (tokens from the home NRF via the visited one,
    TS 33.501 §13.4.1.2).
- **FQDNs.** Over "https" the NFs reach each other by FQDN, not IP
  literal (TS 33.310 §6.1.3c.3 NOTE 2):
  - An NF's FQDN is its `sBIFqdn` (the SCP's: its `address`, when that is
    an FQDN), TS 28.541. The EM provisions it; one that is not an FQDN is
    refused. Its certificate names it.
  - The NF's profile has it at NF and service level, with the addresses
    as before (TS 29.510 §6.1.6.2). Consumers build an "https" target URI
    with it.
  - They connect at the address the profile gives with it (its
    `ipEndPoints`), and look up names they have not learned so in DNS: the
    NRF's, an SCP's, the targets an SCP is asked to reach.
  - An NF's own URIs (its callbacks, Locations) name it too. Without an
    FQDN, or in cleartext, the addresses as before.

### 6. Restart and heal: the AMF keeps its managed objects

**The heal post-condition.** TS 28.500 §5.4.1.1 defines healing as
"corrective actions performed by the NFV-MANO … toward virtualised
resources". Its post-condition is "The faulty virtualization-specific
aspect of the VNF is recovered".

- No specification has the EM re-create the application configuration after
  a heal or restart.
- TS 28.532 §11.0.2 restarts a notification subscription's `sequenceNo` at
  zero "when the producer is started/restarted". So subscriptions outlive a
  restart.
- TS 28.532 §11.1.1.13 has the consumer "synchronize his copy of the data
  node tree on the MnS producer". So the producer's tree is the reference.

**So the VNF must keep its managed objects across restarts and heals**,
while its AMF workers stay stateless.

**What "stateless" means in 3GPP.** It concerns UE contexts, not
configuration:

- TS 23.501 §4.2.5: "any NF to create/read/update/delete its unstructured
  data in a UDSF (e.g. UE contexts) … any of the NF instance within this NF
  set may read/update/delete the unstructured data that was created by this
  NF".
- Annex C: "It is up to the Network Function implementation to determine
  whether the Storage entity is used as a Primary Storage … or … a
  Secondary Storage".
- No specification has an NF without configuration of its own.

**Split of state inside the VNF:**

| VNFC | Holds | On restart or heal |
|---|---|---|
| AMF workers (N2, SBI, MnS) | nothing persistent | replaced freely, any replica |
| Store | the managed-object tree, including subscriptions; later, AMF Set data shared by the workers | its storage survives |
| UDSF (the customer's, or ours) | UE contexts, as TS 23.501 §5.21 intends | outside the VNF |

**The store:**

- Its storage is the VNF's only `Vdu.VirtualBlockStorage`, realised by the
  CISM as a PersistentVolumeClaim (SOL018 §6.2.4). The claim belongs to the
  VNF instance and survives pod re-creation.
- It runs PostgreSQL, in line with the corus storage rule.
- How the workers use it is internal to the VNF. No customer entity sees
  it, so it is not an external interaction.

**Writes.** A worker commits each change to the tree in the store before it
answers the EM. A crash leaves either the old version or the new one. The
other workers apply the committed change.

**Several workers on one store** (`corus-mns`, `store.rs`):

- **One writer at a time.** A write takes a PostgreSQL advisory lock on
  the NF's key, and first takes up any newer commit. Each commit gets the
  next version.
- **Every worker applies every commit.** A commit is announced with
  `NOTIFY`. The other workers load it and apply it, as they would an EM's
  change, without notifying again. They also look every 30 s, in case an
  announcement was missed.
- **One notifier.** A commit's notifications go into an outbox in the same
  transaction. One worker delivers the outbox and sends the heartbeats; it
  holds an advisory lock, which another worker takes over if it goes. A
  consumer so sees one producer, with `sequenceNo` in order (TS 28.532
  §11.0.2), restarting from 0 when the notifier changes, as for a
  restarted producer.
- **One NF instance.** The worker that commits the function assigns
  `managedNFProfile.nfInstanceID` in the same commit, so all workers
  register as the same NF instance.
- **Leaving.** Each worker holds a shared advisory lock while it serves. A
  worker that stops while others hold theirs leaves the NF registered with
  the NRF; the last one deregisters it.

Whether an NF can run more than one worker depends on its runtime state,
not its managed objects. See Open questions.

**The AMF's UE contexts in the UDSF** (`corus-amf`, `ue/context.rs`). A
registered UE's context outlives the worker serving it (TS 23.501 §5.21.2):

- **The Record.** One per UE, `{SUPI}` in the storage `ue-contexts` of the
  AMF Set's realm (`amf-set-<region>-<set>`), tagged with the SUPI and the
  5G-TMSI. Its Blocks:
  - `ueContext`, a TS 29.518 `UeContext`: identities, the NAS security
    context, the PDU sessions, the policy associations;
  - `amf`, what `UeContext` has no field for: the 5G-GUTI, the location,
    the subscription and slice selection as the AMF uses them, the SMS
    context.
- **Saving.** The UE's task saves its context after each change, in the
  background and the latest only. The Record's TTL is the mobile reachable
  timer, which a save in CM-CONNECTED renews.
- **Restoring.** A worker restores a UE it has no task for when the UE
  comes back with its 5G-TMSI (a Service Request, a registration update)
  or a request names its SUPI (an N1N2 message transfer, a policy update).
  The restored UE is in CM-IDLE. If it was last saved in CM-CONNECTED, its
  N2 connection went with the old worker, so its user plane is deactivated.
  Its downlink NAS COUNT moves on by 16, past messages sent after the last
  save.
- **Expiry.** A Record nobody restores expires at the UDSF, which sends it
  to the AMF's callback. The AMF then implicitly deregisters the UE: it
  releases the sessions, policy associations and SMS context.
- **Without a UDSF** (none configured or discovered), contexts live in the
  worker, as before.

**The AMF's workers** (`corus-amf`, `workers.rs`). Each worker has its
own TNL association with each gNB (TS 38.412 §7), and serves the UEs
whose signalling the gNBs send on it. What they share goes through the
store (`corus-mns`, `peers.rs`), inside the VNF:

- **Slots.** Each worker holds a slot, a number no other live worker
  holds, as an advisory lock on its own store connection: it goes with a
  worker that dies. The slot is in the AMF UE NGAP IDs and 5G-TMSIs the
  worker assigns, so none is assigned twice and a UE-associated message
  names the worker that serves the UE.
- **Addresses.** Each worker publishes its own N2 and SBI address: its
  pod's (`CORUS_WORKER_ADDRESS`, from the downward API). The others see the
  live workers as they come and go.
- **Telling the gNBs.** A gNB connects to the N2 Service and makes NG
  Setup with whichever worker it reaches. That worker records the gNB in
  the store, then names the other workers in AMF CONFIGURATION UPDATE (AMF
  TNL Association to Add List, TS 38.413 §8.7.3). The gNB connects to each
  without NG Setup (TS 38.413 §8.7.1 is once per NG-C interface); a worker
  that finds the gNB recorded serves it as set up. As workers come and
  go, every worker sends its gNBs the additions and removals. A gNB may so
  be told of a worker more than once.
- **Forwarding.** A message for a UE another worker serves goes to that
  worker as mail through the store: a UE-associated message, by the slot
  in its AMF UE NGAP ID; an INITIAL UE MESSAGE, by the worker the UE's
  context names. That worker handles it as if it came on its own
  association with the gNB, and answers there, so the gNB binds the UE to
  it (UE-TNLA-binding, TS 38.412 §7).
- **SBI requests** about a UE another worker serves are redirected there
  (307 with its own apiRoot, TS 29.500 §6.10.9). The NF profile keeps the
  Service's address. The apiRoot names the worker rather than its address:
  the workers share one SBI certificate, issued before their pods have
  addresses, which covers each worker's name in the headless Service
  `corus-amf-workers` (`*.corus-amf-workers.<namespace>.svc`).
- **A worker that goes** takes its N2 associations with it. Its UEs'
  contexts name it, so the worker each comes back to restores it.

N2 on a secondary network would need each worker's address on that
network; the pod's address is on the cluster network.

**Scaling the workers.** An NF whose workers keep nothing but the managed
objects and caches (the 5G-EIR, the SCP), or share the rest (the AMF),
declares `max-instances` above 1 in its package description. Its VNFD then
has:

- the worker VDU's `max_number_of_instances` at that number;
- a `ScalingAspects` policy with the aspect `workers`, one worker a step,
  up to `max-instances - 1` steps, with its `VduInitialDelta` (one) and
  `VduScalingAspectDeltas`;
- the default instantiation level at scale level 0, i.e. one worker.

The VNFM scales by setting the chart value `workers` (1 + the scale
level); the chart refuses more than the VNFD allows. Onboarding checks
that the initial delta plus every step equals the VDU's maximum. A worker
stopped by scale-in leaves the NRF registration to the others. Every
other NF has one worker, replaced with `Recreate` so that two never run at
once.

**When a worker starts:**

- **Tree in the store** (restart, heal or scale-out): it loads the tree and
  serves. If contexts were lost, the VNF advances `recoveryTime` in its NRF
  profile (TS 23.527 §6.2.3).
- **Store unreachable or tree unreadable:** it serves nothing. Once the
  store is back, it raises `notifyPotentialFaultyDataNodeTree` and then
  `notifyDataNodeTreeSyncRecommended` (TS 28.532 §11.1.1.12–13).
- **No tree:** this is a new instance, configured as in §4.

**Faults and healing.** On the O2dms ETSI profile (Annex A.3.1), the DMS
reports container faults as alarms and heals. A healed worker loads the
tree from the store, and a healed store comes back with its volume.

**Scale, terminate and upgrade:**

- VNF lifecycle management by the VNFM, with the EM updating the managed
  objects (TS 28.511 §4.3, §4.5).
- Change of VNF package (TS 28.526 §4.2.8).
- Without LCM coordination (§8), a removed AMF pod drops its N2
  connections. Its UEs' contexts stay in the UDSF and are restored by the
  worker each UE comes back to. A UE in CM-CONNECTED on it loses its N2
  connection.

### 7. Management-plane access

**Transport.** HTTPS with mutual TLS (TS 28.532 SS; TS 33.210):

- the AMF presents its `VNFOAM_CERT`;
- it accepts clients whose certificates chain to the trust anchor delivered
  with that certificate;
- IFA026 §5.2.4.1: the VNF OAM certificate is "used for securing the
  connection between VNFCI and NFV-MANO/EM".
- In `corus-mns`: the bootstrap's `[tls.mns]` names the certificate, key
  and trust anchors, reloaded as `[tls.sbi]` is (§5). The MnS then
  refuses clients without a certificate from those anchors, and its
  notifications present the certificate to "https" recipients and check
  theirs against the same anchors. `href` uses "https". Without
  `[tls.mns]` the MnS is cleartext.

**Authorisation.**

- TS 28.533 Annex D allows the explicit model (access tokens) or the
  implicit model ("MnS Producer enforces access control using local
  policies").
- TS 28.319 models identities, roles and access rules. Its classes "are not
  meant to be provisioned and managed like the NRM classes" and have no name
  containment.
- See Gaps.

### 8. Optional SOL002 interfaces: none in the first version

| Interface | Status | Why not yet | When |
|---|---|---|---|
| VNF Configuration (§9) | optional | Delegated certificates reach the container through the CISM Secret (§3), and the AMF has no other configurable properties. | Not needed. |
| VNF Indicator (§8) | mandatory only if the VNFD declares VNF-sourced indicators | Indicators drive VNFM scaling, which needs AMF Sets first. Load KPIs go to the EM as TS 28.552 measurements. | With AMF scaling. |
| VNF LCM Coordination (§10) | optional, declared in the VNFD | Needs AMF planned removal (TS 23.501 §5.21.2.2) and AMF Sets to have anything to coordinate. | **Planned**: the only standard way to drain UEs before heal, scale-in, upgrade or termination. |

### 9. What corus builds

1. **`corus-mns`**, a shared crate:
   - a TS 28.532 RESTful provisioning MnS producer (`/ProvMnS/v19`):
     create, get (scope, filter, attributes, fields), modify (merge patch
     and JSON Patch, plain and 3GPP variants), delete;
   - notification subscriptions and heartbeat;
   - validation against the generated NRM models;
   - the managed-object tree held in the store VNFC, with recovery and
     propagation of committed changes to all workers;
   - mutual TLS with live certificate reload.
2. **The AMF's NRM mapping:**
   - configure from the subtree, apply changes live or refuse them, report
     state through notifications;
   - the NF Instance ID from the certificate;
   - the NRF from TS 23.003.
3. **One Helm chart for every NF** (`deploy/chart`):
   - the workers as a Deployment: one replica, or as many as the VNFM
     scales them to where the NF's runtime state allows it (§6);
   - the store (PostgreSQL) as a StatefulSet with the volume claim, reached
     only by the workers;
   - certificate Secrets mounted as volumes, which the workers wait for;
   - a Service per interface and for the MnS, plus an internal Service for
     the store.
4. **A packaging xtask:**
   - `cargo xtask package <nf>` generates the VNFD and the chart's values
     from the NF's description, references the images, then builds and
     signs the CSAR;
   - `cargo xtask check-package` checks a CSAR as an NFVO onboards it:
     SOL004 structure, digests, signatures against a trust root, and the
     VNFD against the SOL001 types.
5. **Test-only stand-ins** for the customer's side (§10). These are not
   product components.

### 10. Verification

The package is tested as a customer would deploy it, in CI, with UERANSIM.

**Infrastructure:**

- A Kubernetes cluster (kind or k3s) on the GitHub runner, with SCTP loaded.
  CI already runs `modprobe sctp`.
- A DNS entry for `nrf.5gc.mnc<MNC>.mcc<MCC>.3gppnetwork.org` pointing at
  the test NRF.
- A test CA.

**Stand-ins for the customer's VNFM, CISM and CMF:**

- unpack and check the CSAR (digests, metadata, signature);
- issue delegation-mode certificates with the NF Instance ID URN;
- `helm install` (SOL018 §7);
- report the MnS Service address as `extCpInfo` would.

**Stand-in for the customer's EM:**

- create the managed objects;
- subscribe to notifications and heartbeat;
- modify attributes and check the AMF applies them.

**The rest of the core** runs as pods: the NRF and the others, configured as
today until they have packages, and the UPF privileged for XDP.

**UERANSIM:**

- gNB and UE pods (the UE needs `/dev/net/tun`) register, open a PDU session
  and ping.
- **Restart tests:**
  - Kill a worker pod. It must come back with the tree from the store and
    serve without the EM doing anything. The UE then registers again.
  - Kill the store pod. It must come back with its volume, and the workers
    must resume.
- **Certificate test:** renew the certificate. The AMF reloads it without
  restarting.

**Limits:**

- The harness proves our reading of the specifications, not
  interoperability with an independent VNFM.
- A periodic job against an open-source ETSI VNFM that handles Helm-based
  container VNFs, such as OpenStack Tacker, would add that.
- This job runs on `main` and on demand, not on every pull request.

## Gaps left by the specifications

These are the only points where the specifications leave a choice to the
operator or implementation. None of them requires the customer's entities
to do anything a specification does not define.

| Gap | What the specs say | How corus handles it |
|---|---|---|
| Management solution set | TS 28.532 defines RESTful HTTP (§12.1.1) and YANG/NETCONF (§12.1.3); neither is mandatory. | REST first. The customer's EM must speak one of the two, and which one is a contract item. NETCONF may be needed per customer. |
| Management authorisation policy | TS 28.533 Annex D: "local policies"; TS 28.319 classes are not provisionable through the NRM. | Mutual TLS against the VNF OAM certificate's trust anchor. Any client certificate from that chain may manage the AMF. This needs nothing non-standard from the customer. Finer roles wait for a standard way to provision them. |
| Indirect communication (SCP) | TS 23.501 §6.3.16: "An NF is configured with its serving SCP(s)", with no attribute defined. | Direct communication with NRF discovery by default, which is spec-complete. A serving SCP is set in the NF's `VsDataContainer` (TS 28.622 §4.3.9): the container is standard, its content is ours. |
| Configuration the NRM has no attribute for | TS 28.622 §4.3.9: `VsDataContainer`, "a container for vendor specific data", e.g. "parameters for … a timer". | One container per NF (`corus-<nf>`, `corus-<nf>/1`). Its content is documented by corus. |
| The CAPIF core function | No SA5 NRM has a class for it. TS 28.541 has only the NEF's `isCAPIFSup`. | `corus-capif` keeps its TOML configuration. It cannot be provisioned through ProvMnS until an NRM class exists. |
| Certificate mode | IFA026: a VNF supports one mode; generic MANO supports both. | Delegation mode. Direct mode would need OAM-provided initial trust and CA address, whose delivery TS 33.310 §10.2 leaves to implementation. |
| An image in another registry | SOL018 table 6.2.2.1-5: the VNFM builds a container's image reference from the Grant's `cirConnectionInfo` and the `SwImage` name and version. SOL018 §6.2.1.3: run-time inputs reach a Helm chart as `values.yaml` overrides, under keys the chart defines. No specification names the key, and the `HelmParamMappingScript` (SOL001 §6.3.4) does not see the Grant. | The chart's image references default to our registry, pinned by digest, so a VNFM needs to set nothing. A customer who wants their own registry gets a release built and signed for it. A VNFM that rewrites the image anyway can set `image` and `store.image`. |
| The UPF's and the P-CSCF's secondary networks in the chart | SOL018 table 6.2.2.1-3 maps the pod's `k8s.cni.cncf.io/networks` to the `resourceId` of the instantiate request's external virtual links. As for images, the `values.yaml` key a Helm-based VNFM writes it to is not specified. | The chart builds the annotation from `networks.n3.name` and `networks.n6.name`, the P-CSCF's from `networks.gm.name` (and optionally their namespace and static addresses), and refuses to install without them. Which keys the customer's VNFM sets is agreed at onboarding. |
| What the UPF needs of the cluster | Nothing in SOL001 or SOL018 describes a container's privileges or kernel settings. | The UPF's pod runs as root with only `BPF`, `NET_ADMIN`, `PERFMON` and `SYS_RESOURCE`, and sets `net.ipv4.ip_forward`, which Kubernetes counts as unsafe. The cluster must provide Multus, admit those capabilities, and allow the sysctl (kubelet `--allowed-unsafe-sysctls`). Contract items. The P-CSCF's pod likewise runs as root with only `NET_ADMIN`, for its IPsec security associations. |
| Ud credentials between the HSS and the UDR | TS 29.335 §6.1.1: front ends bind with LDAP simple authentication; no NRM attribute holds the credentials, which are secrets anyway. | Deployment settings of the two releases (`udPassword`, `udFrontEnds`), which the operator sets alike. The bind name is managed data (vendor data `corus-hss`). |
| The MnS's own address | The VNF learns no `extCpInfo`. Every notification identifies its object (TS 28.532 §11.0.2); in the RESTful solution set, `href` is the object's URI. | `href` uses the MnS Service's cluster DNS name. An EM outside the cluster identifies objects by `systemDN`, which is exact. |

## Alternatives considered

- **No persistence; the EM re-creates the configuration after every
  restart.** Rejected:
  - no specification has the EM do this;
  - the heal post-condition (TS 28.500 §5.4.1.1) and subscription
    semantics (TS 28.532 §11.0.2) assume the VNF keeps its application
    state.
- **Persisting in the UDSF.** Rejected: the UDSF is for unstructured data
  (TS 23.501 §6.2.12, NOTE 1), and an NRM tree is structured.
- **A day-0 management-entity property** (`mgmt_entity_interface_info`,
  IFA011 §7.1.12). Rejected:
  - the AMF never initiates contact with the EM, so it needs no address;
  - the property's keys would be ours to define, which the customer could
    not be expected to fill.
- **The NRF URI in `commModelConfiguration`** (TS 28.541 §5.3.69). Rejected:
  - the attribute is a free-form string;
  - TS 23.003 defines a complete NRF-finding procedure instead.
- **Direct-mode certificates** (TS 33.310 §10). Rejected for now: the
  delivery of initial trust and the CA address is left to implementation.
- **Self-announcement through the MnS Registry** (TS 28.537 §5) **or O-RAN
  Cloudified NF Registration** (O1 §6.10). Rejected: in the NFV path, the EM
  learns of instances from VNF lifecycle notifications.
- **The SOL002 VNF Configuration interface.** Rejected: there is nothing
  left for it to carry (§8).
- **The AMF creates its own managed objects with defaults.** Rejected:
  management creates them (TS 28.511 §4.4.1; TS 28.531 §7.10).

## Consequences

- **The AMF VNF has two VNFCs.** Its workers are stateless. Its store VNFC
  holds the VNF's only persistent volume. UE contexts belong in the UDSF.
- **The AMF needs delegation-mode certificates.**
- **AMF start-up changes:** in the product path it serves nothing until the
  EM has configured it. TOML stays only for development and lab runs.
- **ARCHITECTURE.md must be updated** to describe the embedded MnS producer,
  the VNF package, certificates and this lifecycle.
- **Every NF needs an NRM mapping.** Each NF follows with its own package,
  one at a time.
- **CI gains a Kubernetes end-to-end job** for the package.

## Open questions

**For the customer:**

1. The management solution set: RESTful HTTP or YANG/NETCONF.
2. Management services beyond provisioning: fault supervision, performance
   (TS 28.552), file or streaming reporting.
3. VNFD form and versions: SOL001 or SOL006, and the SOL001/SOL004
   versions their NFVO accepts. We build to SOL001 V5.4.1 and SOL004
   V5.1.1 (`vnfm_info` `etsivnfm:v5.4.1`).
4. `vnfm_info`: a generic ETSI VNFM, or their own.
5. Container images: from our registry (the default), or a release for
   theirs.
6. Package signing: we use option 1. Their NFVO needs our root
   certificate, delivered out of band.
7. Whether they expect graceful drain (LCM coordination) on heal, scale-in
   and upgrade.

**For corus:**

- NF Sets and replicas: how the AMF Set maps to `ManagedElement`s and VNF
  instances. Needs the TS 28.541 set IOCs.
- More than one worker for the other NFs: the 5G-EIR, the SCP and the AMF
  scale (§6). The others need their sessions or subscriptions shared.
- AMF state that is not yet kept or shared: event exposure subscriptions,
  and UE policy N1 message subscriptions. Each worker holds those made
  through it.
- The AMF's N2 on a secondary network: each worker's address there, for
  its TNL associations.
- UEs in CM-CONNECTED on an AMF worker that is scaled in: move them first
  (AMF-initiated UE-TNLA rebinding, or LCM coordination).
- The O-RAN texts were read from an unofficial mirror. Check them against
  the official specifications.
