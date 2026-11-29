#!/bin/bash
# Install Open5GS (from its PPA), MongoDB (its subscriber store) and iperf3
# in the lab VM, for the comparison benchmarks (lab/bench/README.md):
#   limactl shell corus -- sudo "$PWD/lab/bench/install-open5gs.sh"
# Open5GS's services are left stopped and disabled, so they never run beside
# the corus lab; lab/bench/run.sh starts them when it compares.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive

if ! command -v mongod >/dev/null; then
  curl -fsSL https://www.mongodb.org/static/pgp/server-8.0.asc | gpg --batch --yes --dearmor -o /usr/share/keyrings/mongodb-server-8.0.gpg
  echo "deb [ arch=amd64,arm64 signed-by=/usr/share/keyrings/mongodb-server-8.0.gpg ] https://repo.mongodb.org/apt/ubuntu noble/mongodb-org/8.0 multiverse" \
    > /etc/apt/sources.list.d/mongodb-org-8.0.list
fi
if ! command -v open5gs-amfd >/dev/null; then
  apt-get update -q
  apt-get install -y -q software-properties-common
  add-apt-repository -y ppa:open5gs/latest
fi
apt-get update -q
apt-get install -y -q mongodb-org open5gs iperf3 sysstat

systemctl enable --now mongod
for unit in $(systemctl list-unit-files 'open5gs-*' --no-legend | awk '{print $1}'); do
  systemctl disable --now "$unit" >/dev/null 2>&1 || true
done
dpkg -l open5gs mongodb-org iperf3 | awk '/^ii/ {print $2, $3}'
