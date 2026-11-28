#!/bin/bash
# The lab's namespaces (run as root):
#   netns ran: the gNBs and UE, 10.200.0.2 and .3 on ran0 <-> veth-ran 10.200.0.1 (N2, N3)
#   netns dn:  a data network host, 10.201.0.2 on dn0 <-> veth-dn 10.201.0.1 (N6)
# UE addresses (10.45.0.0/16) route back through the UPF.
set -euo pipefail
case "${1:-up}" in
up)
  ip netns add ran
  ip link add veth-ran type veth peer name ran0 netns ran
  ip addr add 10.200.0.1/24 dev veth-ran && ip link set veth-ran up
  ip -n ran addr add 10.200.0.2/24 dev ran0 && ip -n ran addr add 10.200.0.3/24 dev ran0
  ip -n ran link set ran0 up && ip -n ran link set lo up
  ip netns add dn
  ip link add veth-dn type veth peer name dn0 netns dn
  ip addr add 10.201.0.1/24 dev veth-dn && ip link set veth-dn up
  ip -n dn addr add 10.201.0.2/24 dev dn0 && ip -n dn link set dn0 up && ip -n dn link set lo up
  ip -n dn route add 10.45.0.0/16 via 10.201.0.1
  sysctl -q -w net.ipv4.ip_forward=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.veth-ran.rp_filter=0
  # Uplink packets, once the UPF has removed GTP-U, are forwarded by the
  # kernel to N6. Allow that where the FORWARD policy drops (as Docker sets it).
  if command -v iptables >/dev/null; then
    iptables -I FORWARD -s 10.45.0.0/16 -o veth-dn -j ACCEPT
    iptables -I FORWARD -d 10.45.0.0/16 -i veth-dn -j ACCEPT
  fi
  # Generic XDP on veth needs GRO off to see packets one by one.
  ethtool -K veth-ran gro off >/dev/null 2>&1 || true
  ethtool -K veth-dn gro off >/dev/null 2>&1 || true
  ;;
down)
  if command -v iptables >/dev/null; then
    iptables -D FORWARD -s 10.45.0.0/16 -o veth-dn -j ACCEPT 2>/dev/null || true
    iptables -D FORWARD -d 10.45.0.0/16 -i veth-dn -j ACCEPT 2>/dev/null || true
  fi
  ip netns del ran 2>/dev/null || true
  ip netns del dn 2>/dev/null || true
  ;;
esac
