#!/bin/bash
# Create (once) and start the lab VM: Ubuntu 24.04 on Lima, with SCTP,
# PostgreSQL and UERANSIM (with lab/ueransim/*.patch). The VM sees only this
# lab directory.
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
  # Room for every NF's connections (run.sh checks).
  if [ \"\$(sudo -u postgres psql -tAc 'SHOW max_connections')\" -lt 300 ]; then
    sudo -u postgres psql -q -c 'ALTER SYSTEM SET max_connections = 300'
    sudo systemctl restart postgresql
  fi
  if [ ! -x ~/UERANSIM/build/nr-ue ]; then
    rm -rf ~/UERANSIM
    git clone -q --depth 1 --branch $UERANSIM_TAG https://github.com/aligungr/UERANSIM ~/UERANSIM
  fi
  # Lab patches (lab/ueransim/*.patch), applied once each.
  for p in $LAB/ueransim/*.patch; do
    if git -C ~/UERANSIM apply --check \"\$p\" 2>/dev/null; then
      git -C ~/UERANSIM apply \"\$p\" && rm -f ~/UERANSIM/build/nr-gnb
    fi
  done
  [ -x ~/UERANSIM/build/nr-ue ] && [ -x ~/UERANSIM/build/nr-gnb ] || make -C ~/UERANSIM -j\$(nproc)
"
echo "VM $NAME ready"
