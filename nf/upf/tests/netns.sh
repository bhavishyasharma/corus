#!/bin/bash
# The network namespaces of the UPF's datapath test and the benchmark
# (run as root):
#   netns ran: the gNBs and UE, 10.200.0.2 and .3 on ran0 <-> veth-ran 10.200.0.1 (N2, N3),
#              and fd00:200::2 <-> fd00:200::1 (a dual-stack N3)
#   netns dn:  a data network host, 10.201.0.2 on dn0 <-> veth-dn 10.201.0.1 (N6),
#              and fd00:201::2 <-> fd00:201::1
#   netns sf:  a service function on an N6-LAN (traffic steering, ADR 0009),
#              10.203.0.2 on sf0 <-> veth-sf 10.203.0.1
#   netns lan: an Ethernet data network's host (Ethernet PDU sessions, ADR
#              0010), 10.205.0.2, fd00:205::2 and MAC 02:00:00:00:05:02 on lan0 <-> veth-lan,
#              a layer-2 interface of the UPF (no address, promiscuous)
# UE addresses (10.45.0.0/16, fd00:45::/48) route back through the UPF.
# A P-CSCF would listen on veth-dn's 10.201.0.1, which UEs' "ims"
# sessions reach through the UPF; its packets to them (10.45.128.0/17)
# go through dn, which sends them back into the UPF's N6 side, as the
# data network host's own packets go.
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
  ip route add 10.45.128.0/17 via 10.201.0.2
  ip netns exec dn sysctl -q -w net.ipv4.ip_forward=1 net.ipv4.conf.all.send_redirects=0 \
    net.ipv4.conf.dn0.send_redirects=0
  # IPv6 on N6 (IPv4v6 sessions, ADR 0007); no duplicate address detection,
  # so the addresses work at once.
  ip addr add fd00:201::1/64 dev veth-dn nodad
  ip -n dn addr add fd00:201::2/64 dev dn0 nodad
  ip -n dn route add fd00:45::/48 via fd00:201::1
  ip netns add sf
  ip link add veth-sf type veth peer name sf0 netns sf
  ip addr add 10.203.0.1/24 dev veth-sf && ip link set veth-sf up
  ip -n sf addr add 10.203.0.2/24 dev sf0 && ip -n sf link set sf0 up && ip -n sf link set lo up
  ip -n sf route add 10.45.0.0/16 via 10.203.0.1
  ip netns add lan
  ip link add veth-lan type veth peer name lan0 netns lan
  ip link set veth-lan promisc on && ip link set veth-lan up
  ip -n lan link set lan0 address 02:00:00:00:05:02
  ip -n lan addr add 10.205.0.2/24 dev lan0 && ip -n lan link set lan0 up && ip -n lan link set lo up
  ip -n lan addr add fd00:205::2/64 dev lan0 nodad
  ip addr add fd00:200::1/64 dev veth-ran nodad
  ip -n ran addr add fd00:200::2/64 dev ran0 nodad
  sysctl -q -w net.ipv4.ip_forward=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.veth-ran.rp_filter=0 \
    net.ipv4.conf.veth-sf.rp_filter=0
  sysctl -q -w net.ipv6.conf.all.forwarding=1
  # Uplink packets, once the UPF has removed GTP-U, are forwarded by the
  # kernel to N6. Allow that where the FORWARD policy drops (as Docker sets it).
  if command -v iptables >/dev/null; then
    iptables -I FORWARD -s 10.45.0.0/16 -o veth-dn -j ACCEPT
    iptables -I FORWARD -d 10.45.0.0/16 -i veth-dn -j ACCEPT
  fi
  if command -v ip6tables >/dev/null; then
    ip6tables -I FORWARD -s fd00:45::/48 -o veth-dn -j ACCEPT
    ip6tables -I FORWARD -d fd00:45::/48 -i veth-dn -j ACCEPT
  fi
  # Generic XDP on veth needs GRO off to see packets one by one.
  ethtool -K veth-ran gro off >/dev/null 2>&1 || true
  ethtool -K veth-dn gro off >/dev/null 2>&1 || true
  ethtool -K veth-sf gro off >/dev/null 2>&1 || true
  ethtool -K veth-lan gro off >/dev/null 2>&1 || true
  # Packets sent on a veth leave their TCP/UDP checksum to be filled in
  # later (checksum offload); the XDP UPF would tunnel them unfilled, and
  # the UE drop them. Fill them in when sent, as from a real NIC.
  ip netns exec dn ethtool -K dn0 tx off >/dev/null 2>&1 || true
  ip netns exec ran ethtool -K ran0 tx off >/dev/null 2>&1 || true
  ip netns exec sf ethtool -K sf0 tx off >/dev/null 2>&1 || true
  ip netns exec lan ethtool -K lan0 tx off >/dev/null 2>&1 || true
  ;;
down)
  if command -v iptables >/dev/null; then
    iptables -D FORWARD -s 10.45.0.0/16 -o veth-dn -j ACCEPT 2>/dev/null || true
    iptables -D FORWARD -d 10.45.0.0/16 -i veth-dn -j ACCEPT 2>/dev/null || true
  fi
  if command -v ip6tables >/dev/null; then
    ip6tables -D FORWARD -s fd00:45::/48 -o veth-dn -j ACCEPT 2>/dev/null || true
    ip6tables -D FORWARD -d fd00:45::/48 -i veth-dn -j ACCEPT 2>/dev/null || true
  fi
  ip netns del ran 2>/dev/null || true
  ip netns del dn 2>/dev/null || true
  ip netns del sf 2>/dev/null || true
  ip netns del lan 2>/dev/null || true
  # The veth pairs go once their namespaces have: wait, so that an "up"
  # right after does not find them still there.
  for _ in $(seq 50); do
    ip link show veth-ran >/dev/null 2>&1 || ip link show veth-dn >/dev/null 2>&1 \
      || ip link show veth-sf >/dev/null 2>&1 || ip link show veth-lan >/dev/null 2>&1 || break
    sleep 0.1
  done
  ip link del veth-ran 2>/dev/null || true
  ip link del veth-dn 2>/dev/null || true
  ip link del veth-sf 2>/dev/null || true
  ip link del veth-lan 2>/dev/null || true
  ;;
esac
