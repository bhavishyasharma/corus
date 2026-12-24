#!/bin/sh
# The test's gNBs, in the UERANSIM pod's gnb container (run.sh): the first
# (TA 1) at once; the second (TA 2, its N3 at $GNB2_N3, its radio link at
# 127.0.0.2) when /tmp/gnb2 appears. The first's PID is in /tmp/gnb1.pid,
# for run.sh to stop it. run.sh sets AMF_N2, AMF2_N2, GNB_N3 and GNB2_N3; Kubernetes
# POD_IP.
set -eu
sed -e "s/@POD_IP@/$POD_IP/; s/@AMF_N2@/$AMF_N2/; s/@AMF2_N2@/$AMF2_N2/; s/@GNB_N3@/$GNB_N3/" /config/gnb.yaml > /tmp/gnb.yaml
sed -e "s/^nci: .*/nci: '0x000000020'/; s/^tac: 1$/tac: 2/; s/^linkIp: 127.0.0.1$/linkIp: 127.0.0.2/" \
    -e "s/^gtpIp: .*/gtpIp: $GNB2_N3/" /tmp/gnb.yaml > /tmp/gnb2.yaml
nr-gnb -c /tmp/gnb.yaml &
echo $! > /tmp/gnb1.pid
until [ -e /tmp/gnb2 ]; do sleep 1; done
ip addr add "$GNB2_N3/24" dev n3
nr-gnb -c /tmp/gnb2.yaml &
wait
