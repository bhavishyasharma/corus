# Deploying corus as VNFs

corus NFs are delivered as ETSI NFV VNF packages, deployed by the customer's
NFV-MANO and configured by their EM through each NF's provisioning MnS
([ADR 0006](../docs/adr/0006-management-architecture.md)).

Every NF has a package but `corus-capif`, which has no NRM class to be
configured through.

| Path | What |
|---|---|
| `Containerfile` | The container image of any NF (`--target nf --build-arg NF=amf`): a static musl binary on Alpine. The UPF's (`--target upf`) also holds its XDP programs; the P-CSCF's (`--target pcscf`) its media relay's eBPF program. |
| `build-image.sh` | Builds an NF's image with Apple `container` and saves it as an OCI archive. |
| `chart/` | The Helm chart every NF's package carries (its MCIOP), with the NF's values generated from its description. |
| `vnf/<nf>/package.toml` | The NF's VNF: product name, NRM class, interfaces and ports, resources, the store (the UDR's and the UDSF's), deployment settings, volumes. |
| `vnf/<nf>/ChangeLog.txt` | The package's change history. |
| `test/k8s/` | An end-to-end test of the packages on Kubernetes, with test stand-ins for the customer's NFVO, VNFM and EM. |

## A VNF package

A CSAR (ETSI GS NFV-SOL 004 V5.1.1), e.g. the AMF's:

```
TOSCA-Metadata/TOSCA.meta
Definitions/corus_amf.yaml                 the VNFD (SOL 001 V5.4.1)
Definitions/etsi_nfv_sol001_*_types.yaml   the ETSI types it imports
Artifacts/Charts/corus-amf-<v>.tgz         the Helm chart, and its .sig.cms
Artifacts/Images/…                         image signatures; the images too in a customer release
Files/ChangeLog.txt, Files/Tests/, Files/Licenses/
Files/corus_amf.cert                       the provider's certificate (chain)
corus_amf.mf                               the manifest: metadata, a digest of every file, its CMS signature
```

- **The worker,** a Deployment of one replica, replaced with `Recreate`:
  one worker per NF instance (ADR 0006 §6). It has its own volumes if the
  NF keeps data itself (the CHF's charging records). An NF scales by more
  NF instances, each its own VNF instance; the VNFDs have no scaling
  aspect.
- **The managed objects** survive restarts and heals:
  - in the ConfigMap `corus-<nf>-nrm`, which the chart creates empty and
    the worker writes through the Kubernetes API. The chart's
    ServiceAccount `corus-<nf>` and Role `corus-<nf>-nrm` let the worker
    get, watch, update and patch that ConfigMap and nothing else.
    Uninstalling the release removes it. The UDR and the UDSF have a
    second VNFC, their store: a PostgreSQL StatefulSet with a volume, for
    the data of the services they provide, not their managed objects.
- **External connection points,** which are Services:
  - SBI: 443 (https) for every NF but the UPF, the I-CSCF, the BGCF and
    the IBCF (the P-CSCF's takes the PCF's N5 notifications). The
    I-CSCF, a client of others' SBIs only, still has the SBI certificate
    (`sbi-client`); the BGCF and the IBCF, which have no NF type in TS
    29.510, use no SBI;
  - provisioning MnS: 8080 (https);
  - the AMF's N2: 38412/SCTP;
  - the SMF's and the UPF's N4: 8805/UDP;
  - the CSCFs' SIP (Mw) and the MMTel AS's (ISC), the BGCF's (Mi, Mx)
    and the IBCF's (Mx, Ici): 5060, over UDP and TCP, one Service port
    each (`sip`, `sip-tcp`);
  - the MMTel AS's Ut: 8443 (HTTPS, with the `ut` certificate);
  - the SEPP's N32: 8443 (https, with the `n32` certificate), for other
    PLMNs' SEPPs;
  - the UDR's Ud for the HSSs: 389 (LDAP).
- **The UPF's N3 and N6** are its pod's interfaces `n3` and `n6` on
  secondary networks:
  - The VNFM attaches them through Multus NetworkAttachmentDefinitions,
    named in the chart values `networks.n3.name` and `networks.n6.name`.
  - The UPF finds them by the managed `EP_N3` and `EP_N6` addresses.
  - It routes uplink to `EP_N6`'s `remoteAddress`.
  - The cluster must provide Multus, admit the capabilities `BPF`,
    `NET_ADMIN`, `PERFMON` and `SYS_RESOURCE`, and allow the sysctl
    `net.ipv4.ip_forward`.
- **The P-CSCF's Gm** is its pod's interface `gm` on a secondary network,
  which the IMS DNN's UEs reach through the UPF's N6:
  - UEs must see the P-CSCF's own address, which its IPsec security
    associations name (TS 33.203 §7), so a Service will not do.
  - The VNFM attaches it through the NetworkAttachmentDefinition named in
    `networks.gm.name`.
  - The P-CSCF listens for SIP on all the pod's addresses: Mw arrives at
    the sip Service, Gm at the gm interface. The managed `sip.bind`
    address is the gm interface's: the NRF publishes it as the P-CSCF's Gm
    address, which the SMF gives UEs. With IPsec, `ipsec.address` is the
    same address.
  - It installs the security associations with `ip xfrm`: the cluster
    must admit the capability `NET_ADMIN`.
  - As IMS-AGW (the managed `media`), it relays UEs' RTP on Gm too, at
    the `media.access` address (the gm interface's), and forwards settled
    streams in the kernel with the eBPF program in its image
    (`media.fast-path`, at the interface `media.access` names): the
    cluster must admit `BPF` and `PERFMON` as well.
  - The Gm network must deliver what the P-CSCF sends with its TCP/UDP
    checksums filled in, as a NIC does: the UPF's XDP tunnels packets as
    they come. On a veth (a bridge network, as in the Kubernetes test),
    checksum offload leaves them unfilled; the test turns it off on the
    pod's `gm` (`ethtool -K gm tx off`, so the node needs `ethtool`).
- **Ud between the HSS and the UDR** (TS 29.335): the HSS binds with the
  name its managed objects give and the password of the chart value
  `settings.udPassword`; the UDR admits the front ends of
  `settings.udFrontEnds`, a TOML array such as
  `[{ name = "cn=hss-1", password = "…" }]`. Passwords are secrets, not
  managed data: the operator sets the same one in both releases. Until
  then the HSS reports that it needs one, and the UDR admits no one.
- **The UDM's keys** are secrets too, in a Secret that the operator makes
  in the UDM's namespace and names in the chart value
  `secrets.keys.secretName`. The worker sees each as a file in
  `/etc/corus-keys`, 32 octets in hex, and the EM names them in the UDM's
  vendor data:

  ```sh
  kubectl -n vnf-udm create secret generic corus-udm-keys \
    --from-file=suci-1=suci-1.key --from-file=subscribers-1=subscribers-1.key
  ```
  ```json
  "suci": [{ "id": 1, "scheme": 1, "private-key-file": "/etc/corus-keys/suci-1" }],
  "key-protection": [{ "id": "subscribers-1", "key-file": "/etc/corus-keys/subscribers-1" }]
  ```

  - `suci`: the home network private keys that de-conceal SUPIs (TS 33.501
    Annex C), whose public keys are in the USIMs.
  - `key-protection`: the keys that subscribers' K, OPc and TOPc are encrypted
    with in the UDR's store. Whoever provisions subscribers has the key
    too; the UDR does not. Its command takes it from standard input:
    `kubectl -n vnf-udr exec -i deploy/corus-udr -- /usr/local/bin/corus-nf
    --config /etc/corus/bootstrap.toml subscriber add --protection-key
    subscribers-1=- … < subscribers-1.key`.
  - They are read when the UDM starts, and when its managed objects
    change. Without the Secret, SUPIs are in the clear over the air and
    subscribers' keys in the store.
- **Certificates** (ADR 0006 §5, §7), the VNFD's Certificate nodes in
  delegation mode: the VNFM obtains them from the operator's CAs and
  installs them as Secrets of type `kubernetes.io/tls`, with the CA's
  certificates as `ca.crt`, named in the chart values `certificates`:
  - `sbi` (VNFCI_CERT): the NF's certificate on the SBI, for mutually
    authenticated TLS with other NFs. Its subjectAltName has
    `urn:uuid:<NF Instance ID>`, which becomes the NF's ID (TS 33.310
    §6.1.3c), the NF's FQDN, which the EM provisions as its `sBIFqdn` and
    other NFs reach it by, and the sbi Service's IP address and FQDN; its `nfTypes`
    extension (RFC 9310) has the NF's type. The NRF lets an NF register,
    update and deregister only the NF instance and type its certificate
    names, and discover only as one of its types. The NRF's also
    has `nrf.5gc.mnc<MNC>.mcc<MCC>.3gppnetwork.org`.
  - For the NEF, whose SBI also serves AFs (T8): `certificates.sbi.
    clientTrustAnchorsSecret` names a Secret with the AFs' CAs as `ca.crt`
    (TS 33.501 §12.2). AFs with certificates from them reach the T8 APIs,
    and the NEF reaches their notification receivers presenting its
    certificate. With CAPIF, `optionalClientCertificate: true` lets AFs
    come with only its access tokens (TS 33.122 §6.5.2.3). Only NFs reach
    the NEF's callbacks.
  - `oam` (VNFOAM_CERT): the VNF's certificate on its MnS. Its trust
    anchors are the EM's CA: only an EM with a certificate from it may
    manage the VNF. The subjectAltName has the mns Service's IP address
    and FQDN.
  - `ut` (VNFCI_CERT), the MMTel AS's only: its certificate on Ut, for
    HTTPS with UEs, which authenticate with AKMA digest rather than
    certificates (TS 33.535 Annex B.1.2). Its issuer is a CA the UEs
    trust. The subjectAltName has the FQDN UEs use (the AS's vendor data
    `ut.fqdn`) and the ut Service's IP address and FQDN. A package
    declares such a certificate on its interface (`certificate` in
    `package.toml`).
  - `n32` (VNFCI_CERT), the SEPP's only: its inter-domain certificate, for
    mutually authenticated TLS with other PLMNs' SEPPs (TS 33.310
    §6.1.3c.5). Its issuer is a CA the partners trust for this PLMN, and
    its subjectAltName has the SEPP's FQDN. The partners' own CAs are the
    managed vendor data `trust-anchors`, each for its PLMN IDs only. The
    SEPP's FQDN is its name on N32 and on the SBI: the PLMN's DNS gives its
    NFs the sbi Service, and the partners reach the n32 Service, at the
    port and address in their `EP_N32`'s vendor data (`peers`). With
    telescopic FQDNs (vendor data `telescopic`), the SEPP's `sbi`
    certificate is also for `*.<the SEPP's FQDN>`, and the PLMN's DNS gives
    those names the sbi Service too. To hide the PLMN's NFs from partners,
    the VNF is given a key (its setting `hidingKey`, the same in all of the
    PLMN's SEPPs) and the EM sets vendor data `topology-hiding`, whose
    `visible` lists the NFs that partners are configured with.
  - The worker waits for every certificate's Secret. Renewed in place, a certificate
    takes effect within a minute or so, without a restart.
- **Configuration:**
  - The VNF needs no configuration from NFV-MANO.
  - Once it is instantiated, the EM creates its managed objects (TS 28.541)
    through the MnS, using the Services' addresses and ports.
  - The NRF is found at `nrf.5gc.mnc<MNC>.mcc<MCC>.3gppnetwork.org`.

### Build

```sh
# The image, as an OCI archive (one or more architectures).
deploy/build-image.sh amf 0.1.0 out/corus-amf.tar amd64 arm64

# The package: the image referenced at our registry, pinned by digest.
cargo xtask package amf --version 0.1.0 \
  --image corus-amf=out/corus-amf.tar \
  --key provider.key --cert provider.pem [--chain chain.pem]

# The UDR's and the UDSF's packages also have PostgreSQL's image, their store's.
container image pull --arch amd64 docker.io/library/postgres:17-alpine
container image save --arch amd64 -o out/postgres.tar docker.io/library/postgres:17-alpine
cargo xtask package udr --version 0.1.0 \
  --image corus-udr=out/corus-udr.tar --image postgres=out/postgres.tar \
  --key provider.key --cert provider.pem [--chain chain.pem]
```

**Publishing.** Images are pushed to the registry only for a release. They
must be pushed exactly as archived, so their digests are the ones the
package pins. For example:

```sh
skopeo copy oci-archive:out/corus-amf.tar docker://ghcr.io/bhavishyasharma/corus-amf:0.1.0
```

**A customer's own registry: a separate release.** Their release names their
registry and carries the images, for their NFVO to push to it:

```sh
cargo xtask package amf --version 0.1.0 --registry registry.customer.example/5gc --embed-images \
  --image corus-amf=out/corus-amf.tar \
  --key provider.key --cert provider.pem --out corus-amf-0.1.0-customer.csar
```

**Signing.**
- The package is signed with option 1 of SOL 004 §5.1: a signed manifest,
  plus a signature for each artifact.
- The provider key and certificate are never in this repository.
- The customer's NFVO needs our root certificate, delivered out of band.

`SOURCE_DATE_EPOCH` fixes the release date. Everything but the signatures
is then reproducible.

**The chart on its own,** for `helm lint` or `helm template`:

```sh
cargo xtask chart amf        # writes target/charts/corus-amf
```

### Check

```sh
cargo xtask check-package target/vnf/corus-amf-0.1.0.csar --trust root.pem
```

This checks the package as an NFVO onboards it:
- the SOL 004 structure and metadata;
- every digest;
- the manifest's and each artifact's signature, against `root.pem`;
- the VNFD against the SOL 001 types;
- that the chart references the images the VNFD declares.

### Test on Kubernetes

`test/k8s/build.sh` builds what the test needs:
- every NF's image, PostgreSQL's (for the UDR's and the UDSF's store), the test's UERANSIM (`test/k8s/ueransim`)
  and its IMS client (`corus-test-ims-ue`, the Containerfile's `ims-ue`);
- a throwaway CA and package signer;
- every NF's package.

`test/k8s/run.sh` then deploys the packages into k3s, either in a Lima VM
or on the machine itself (`local`, as CI does). The images are loaded into
the node under the names the packages reference, as if pulled from the
registry. Nothing is pushed. The test is also the operator's CAs: once a
VNF's Services have addresses, it issues the VNF's certificates and
creates their Secrets, as a VNFM would; the EM reaches each MnS with its
own certificate.

```sh
limactl start --name corus-k8s template:k3s
deploy/test/k8s/build.sh out/k8s            # this machine's architecture
deploy/test/k8s/run.sh corus-k8s out/k8s
```

On Linux without Apple `container`, the images are built with
`docker buildx` and saved with `skopeo`.

The test passes when all of these hold:
- every NF reports its NF Instance ID through its MnS, the one its SBI
  certificate names;
- every NF but the NRF and the UPF registers with the NRF at its SBI
  Service's address and by its FQDN, which the EM provisions and the
  cluster DNS names, standing in for the operator's (the I-CSCF, which
  serves no SBI, by its FQDN);
- the UPF attaches XDP to N3 and N6, routes uplink to N6's gateway, and
  is associated with the SMF;
- two AMFs of one AMF Set run, each its own VNF instance of the AMF's
  package (`vnf-amf` and `vnf-amf2`, AMF Pointers 0 and 1); UERANSIM's gNB
  connects to both and sends its UEs to the first;
- a UE attaches through the gNB (N3 on the N3 network), gets a PDU
  session, and pings the data network (the node, N6's gateway), which
  pings it back;
- both UEs conceal their SUPIs (SUCI Profile A), and the UDM de-conceals
  them with the key in its Secret; the first's K and OPc are encrypted in
  the UDR's store, with another key there, the second's are not;
- a second UE attaches too, and stays registered;
- the first UE, a "gold" subscriber, gets the PCF's AM and SM policies (a
  QoS flow of its own at the UPF) and a UE policy, the 5G-EIR's check of
  its equipment, and its session charged online by the CHF; an AF
  locates it through the NEF (without CAPIF), subscribes to its
  reachability and loss of connectivity, and gets QoS for a flow to it (a
  second QoS flow at the UPF), with notifications to a server on the node;
- the operator makes it "silver" in the UDR: the PCF's new policies reach
  the AMF, the gNB, the SMF and the UPF;
- it goes to CM-IDLE and comes back with a Service Request, is paged for
  the data network's ping, and makes a periodic registration update;
  then a second gNB in TA 2 comes up in the UERANSIM pod and the first
  goes away: the UE makes a mobility registration update, is pinged
  through the second gNB, and the AF locates it in TA 2;
- it deregisters: the SMF closes its charging session, the CHF writes a
  charging data record on its volume, the PCF's policy counters and the
  BSF's binding close, and the AF is told;
- with the IMS NFs, both UEs open their "ims" sessions,
  register with the IMS through the P-CSCF's Gm (on the N6 bridge, which
  the NRF publishes in its PcscfInfo), and one calls the other: the
  P-CSCF has the call's media authorised by the PCF over N5, and the HSS
  reaches the UDR over Ud with the password both VNFs were given; with
  the MMTel AS, the S-CSCF's iFCs route both sides of the call through it,
  and its Ut, over HTTPS with a certificate from a third CA (the UEs'),
  challenges for AKMA digest; with the BGCF and the IBCF, another network
  (`corus-test-sip-peer`, a pod of its own) borders on the IBCF: the
  first UE calls a number of it, which the I-CSCF sends to the BGCF and
  the BGCF to the IBCF, and it calls the second UE through the IBCF; it
  sees none of the IMS's hosts, which the IBCF hides with the topology
  hiding key the VNF was given (`thigKey`); with the MRF, a barred call
  hears its announcement, and the first UE creates a conference and
  brings the second in, each hearing the other, their media relayed by
  the P-CSCF as IMS-AGW: the first UE's with SRTP (e2ae), the second's
  through the relay's fast path in the kernel;
- with the AAnF, the UEs are AKMA subscribers: the AUSF registers their
  AKMA anchor keys with the AAnF, with an access token from the NRF that
  allows the AUSF that operation only;
- the AMF, the AUSF and the SMF reach the AUSF's, the UDM's and the AMF's
  services that require OAuth 2.0 access tokens with tokens from the
  NRF, scoped to the operations their NF types are allowed; NFs register
  and discover with tokens for the NRF's own services; and the AMF, and
  the test's tool, reach the UDSF's records with tokens;
- a second PLMN, 001/02, of the NFs that roaming needs (`vnf-nrf-h`, and
  the UDR, UDM, AUSF, SMF, UPF and SEPP), with CAs of its own, is joined to
  the first by the two SEPPs' N32 alone, and by N9 between the UPFs (ADR
  0025): NFs of the first discover the second's through both NRFs; a
  request to its UDR is refused by its SEPP;
- a subscriber of the second PLMN roams in the first: its home AUSF and
  UDM authenticate it, with an access token of its home NRF for the
  visited AMF; its session is home-routed, with an address of the home
  SMF, and it and the data network ping each other through both UPFs; the
  home network knows the visited SMF by a hidden name only (`hidingKey`); it
  deregisters, and the home SMF releases the session;
- the NRF, its certificate renewed in its Secret, serves the new one
  without a restart;
- every NF has its managed objects in its ConfigMap, which its service
  account alone may use: not another ConfigMap, not the list, not another
  NF's;
- terminating the first AMF's VNF instance removes its ConfigMap; with the
  second UE idle, the data network pings it: the SMF or the SCP sends the
  SMF's request to the other AMF of the set, which restores the UE's
  context from the UDSF, pages it and takes it over (ADR 0024); a request
  through the SCP bound to the gone AMF is answered by the other;
- when the other AMF's pod is deleted, the replacement serves the same
  managed objects and ID without the EM, and registers with a later
  `recoveryTime`; the second UE's context outlives it in the UDSF;
- when the UDR's store's pod is deleted, the store comes back with its
  volume, and the UDR's subscribers with it.
