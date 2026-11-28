#!/bin/bash
# Create (once) and start the lab VM: Ubuntu 24.04 on Lima, with SCTP,
# PostgreSQL and UERANSIM. The VM sees only this lab directory.
set -euo pipefail
LAB=$(cd "$(dirname "$0")" && pwd)
NAME=${CORUS_LAB_VM:-corus}
UERANSIM_TAG=v3.2.7

if ! limactl list -q | grep -qx "$NAME"; then
  limactl create --name="$NAME" --cpus=2 --memory=2 --disk=20 --vm-type=vz \
    --mount-only "$LAB:w" --tty=false template:ubuntu-24.04
fi
limactl start "$NAME" --tty=false >/dev/null 2>&1 || true

limactl shell "$NAME" -- bash -eo pipefail -c "
  sudo modprobe sctp
  if ! command -v psql >/dev/null; then
    sudo DEBIAN_FRONTEND=noninteractive apt-get update -q
    sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -q \
      build-essential cmake git libsctp-dev lksctp-tools iproute2 postgresql
  fi
  sudo -u postgres psql -tAc \"SELECT 1 FROM pg_roles WHERE rolname='corus'\" | grep -q 1 ||
    sudo -u postgres psql -q -c \"CREATE ROLE corus LOGIN PASSWORD 'corus'\" -c 'CREATE DATABASE corus OWNER corus'
  if [ ! -x ~/UERANSIM/build/nr-ue ]; then
    rm -rf ~/UERANSIM
    git clone -q --depth 1 --branch $UERANSIM_TAG https://github.com/aligungr/UERANSIM ~/UERANSIM
    make -C ~/UERANSIM -j\$(nproc)
  fi
"
echo "VM $NAME ready"
