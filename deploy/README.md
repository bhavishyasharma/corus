# Deploying corus as VNFs

corus NFs are delivered as ETSI NFV VNF packages, deployed by the customer's
NFV-MANO and configured by their EM through each NF's provisioning MnS
([ADR 0006](../docs/adr/0006-management-architecture.md)). The AMF is the
first NF with a package.

| Path | What |
|---|---|
| `Containerfile` | The container image of any NF (`--build-arg NF=amf`). |
| `build-image.sh` | Builds an NF's image with Apple `container` and saves it as an OCI archive. |
| `charts/corus-amf/` | The AMF's Helm chart: the MCIOP of its package. |
| `vnf/amf/` | The rest of the AMF's package: the VNFD template, `package.toml`, the change log and the test description. |
| `test/k8s/` | An end-to-end test of the package on Kubernetes, with test stand-ins for the customer's NFVO, VNFM and EM. |

## The AMF's VNF package

A CSAR (ETSI GS NFV-SOL 004 V5.1.1) holding:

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

- **Two VNFCs:**
  - the AMF worker, a Deployment of one replica;
  - the store, a PostgreSQL StatefulSet with the VNF's only volume, which
    holds the AMF's managed objects.
- **Three external connection points,** which are Services:
  - N2: 38412/SCTP;
  - SBI: 8000;
  - provisioning MnS: 8080.
- **Configuration:**
  - The VNF needs no configuration from NFV-MANO.
  - Once it is instantiated, the EM creates its managed objects (TS 28.541
    `AmfFunction`) through the MnS, using the Services' addresses and
    ports.
  - The NRF is found at `nrf.5gc.mnc<MNC>.mcc<MCC>.3gppnetwork.org`.

### Build

```sh
# The images, as OCI archives (one or more architectures).
deploy/build-image.sh amf 0.1.0 out/corus-amf.tar amd64 arm64
container image pull --arch amd64 docker.io/library/postgres:17-alpine
container image save --arch amd64 -o out/postgres.tar docker.io/library/postgres:17-alpine

# The package: the images referenced at our registry, pinned by digest.
cargo xtask package amf --version 0.1.0 \
  --image corus-amf=out/corus-amf.tar --image postgres=out/postgres.tar \
  --key provider.key --cert provider.pem [--chain chain.pem]
```

The images must be pushed to the registry exactly as archived, so their
digests are the ones the package pins. For example:

```sh
skopeo copy oci-archive:out/corus-amf.tar docker://ghcr.io/bhavishyasharma/corus-amf:0.1.0
```

**A customer's own registry: a separate release.** Their release names their
registry and carries the images, for their NFVO to push to it:

```sh
cargo xtask package amf --version 0.1.0 --registry registry.customer.example/5gc --embed-images \
  --image corus-amf=out/corus-amf.tar --image postgres=out/postgres.tar \
  --key provider.key --cert provider.pem --out corus-amf-0.1.0-customer.csar
```

**Signing.**
- The package is signed with option 1 of SOL 004 §5.1: a signed manifest,
  plus a signature for each artifact.
- The provider key and certificate are never in this repository.
- The customer's NFVO needs our root certificate, delivered out of band.

`SOURCE_DATE_EPOCH` fixes the release date. Everything but the signatures
is then reproducible.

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

`test/k8s/run.sh` deploys a customer release (registry
`cir.test:5000/corus`, images embedded) into a k3s Lima VM:

```sh
limactl start --name corus-k8s template:k3s
deploy/build-image.sh nrf 0.1.0 out/corus-nrf.tar
deploy/test/k8s/run.sh corus-k8s corus-amf-test.csar root.pem out/corus-nrf.tar
```

The test passes when all of these hold:
- the AMF reports its NF Instance ID through the MnS;
- it registers with the NRF at its SBI Service's address;
- when its pod is deleted, the replacement serves the same managed objects
  and ID without the EM;
- when the store's pod is deleted, the store comes back with its volume.
