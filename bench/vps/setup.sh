#!/usr/bin/env bash
# Prepares the Debian VMs: rustyproxy-bench on each, an iperf3 server and a UDP echo
# next to the agent, and five links from edge to agent: direct, WireGuard, and
# WireGuard over phantun, rustytun and mimic.
# usage: setup.sh RUSTYPROXY_BENCH RUSTYTUN, static builds (see build.sh, and
#        rustytun's Dockerfile)
source "$(dirname "$0")/common.sh"
bench=${1:?usage: setup.sh RUSTYPROXY_BENCH RUSTYTUN} rustytun=${2:?}
phantun=https://github.com/dndx/phantun/releases/download/v0.8.1/phantun_x86_64-unknown-linux-musl.zip
phantun_sha256=0cf40f0ac48411f8ced94ce0afd617105c6b9a69ad8db137c3b1e4d184d6fcdb

# The tuning the README describes; forwarding for phantun.
sysctls='net.core.rmem_default = 8388608
net.core.wmem_default = 8388608
net.core.rmem_max = 33554432
net.core.wmem_max = 33554432
net.core.netdev_max_backlog = 5000
net.core.default_qdisc = fq_codel
net.ipv4.tcp_congestion_control = bbr
net.ipv4.tcp_fastopen = 3
net.ipv4.ip_forward = 1'

declare -A key
for host in "${HOSTS[@]}"; do
  on "$host" "apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -qq -y \
      iperf3 nftables python3 wireguard-tools >/dev/null
    mkdir -p $OPT && echo '$sysctls' > /etc/sysctl.d/90-rpbench.conf
    sysctl -q -p /etc/sysctl.d/90-rpbench.conf"
  scp -q "$bench" "root@$host:$OPT/rustyproxy-bench"
done
for host in "$EDGE" "$AGENT"; do
  on "$host" "cd $OPT && curl -sSfL -o phantun.zip $phantun
    echo '$phantun_sha256  phantun.zip' | sha256sum -c --quiet
    python3 -I -m zipfile -e phantun.zip . && chmod +x phantun_* && rm phantun.zip
    DEBIAN_FRONTEND=noninteractive apt-get install -qq -y linux-headers-\$(uname -r) \
      mimic mimic-dkms >/dev/null
    modprobe mimic"
  scp -q "$rustytun" "root@$host:$OPT/rustytun"
  key[$host]=$(on "$host" "umask 077 && wg genkey > $OPT/wg.key && wg pubkey < $OPT/wg.key")
done

# The edge: WireGuard on 51900; WireGuard for phantun on 51820 behind phantun's fake
# TCP on 4567, for rustytun on 51821 behind its fake TCP on 4568, for mimic on 51903;
# and echoes only for the players.
on "$EDGE" "set -e
  ext=\$(ip route get 1.1.1.1 | grep -oP 'dev \K\S+')
  ip link add rpwg type wireguard
  wg set rpwg listen-port 51900 private-key $OPT/wg.key \
    peer ${key[$AGENT]} endpoint $AGENT:51900 allowed-ips 10.199.0.2/32
  ip address add 10.199.0.1/24 dev rpwg && ip link set rpwg up
  ip link add rpph type wireguard
  wg set rpph listen-port 51820 private-key $OPT/wg.key \
    peer ${key[$AGENT]} allowed-ips 10.100.0.2/32
  ip address add 10.100.0.1/24 dev rpph && ip link set rpph mtu 1428 up
  systemd-run -q --unit rpbench-phantun $OPT/phantun_server --local 4567 \
    --remote 127.0.0.1:51820 --tun rpts --tun-local 192.168.201.1 \
    --tun-peer 192.168.201.2 --ipv4-only
  ip link add rprt type wireguard
  wg set rprt listen-port 51821 private-key $OPT/wg.key \
    peer ${key[$AGENT]} allowed-ips 10.102.0.2/32
  ip address add 10.102.0.1/24 dev rprt && ip link set rprt mtu 1428 up
  systemd-run -q --unit rpbench-rustytun $OPT/rustytun --listen 4568:51821
  ip link add rpmi type wireguard
  wg set rpmi listen-port 51903 private-key $OPT/wg.key \
    peer ${key[$AGENT]} allowed-ips 10.103.0.2/32
  ip address add 10.103.0.1/24 dev rpmi && ip link set rpmi mtu 1428 up
  nft -f - <<EOF
table inet rpbench {
  chain prerouting {
    type nat hook prerouting priority dstnat
    iifname \$ext tcp dport 4567 dnat ip to 192.168.201.2
  }
  chain input {
    type filter hook input priority filter
    udp dport 7600-7699 ip saddr != $PLAYERS drop
    meta nfproto ipv6 udp dport 7600-7699 drop
  }
}
EOF"

# The agent: its tunnel ports and iperf3 only for the edge, outside the links.
on "$AGENT" "set -e
  ext=\$(ip route get 1.1.1.1 | grep -oP 'dev \K\S+')
  ip link add rpwg type wireguard
  wg set rpwg listen-port 51900 private-key $OPT/wg.key \
    peer ${key[$EDGE]} endpoint $EDGE:51900 allowed-ips 10.199.0.1/32
  ip address add 10.199.0.2/24 dev rpwg && ip link set rpwg up
  ip link add rpph type wireguard
  wg set rpph private-key $OPT/wg.key peer ${key[$EDGE]} endpoint 127.0.0.1:4567 \
    allowed-ips 10.100.0.1/32 persistent-keepalive 25
  ip address add 10.100.0.2/24 dev rpph && ip link set rpph mtu 1428 up
  systemd-run -q --unit rpbench-phantun $OPT/phantun_client --local 127.0.0.1:4567 \
    --remote $EDGE:4567 --tun rptc --tun-local 192.168.200.1 \
    --tun-peer 192.168.200.2 --ipv4-only
  ip link add rprt type wireguard
  wg set rprt private-key $OPT/wg.key peer ${key[$EDGE]} endpoint $EDGE:4568 \
    allowed-ips 10.102.0.1/32 persistent-keepalive 25
  ip address add 10.102.0.2/24 dev rprt && ip link set rprt mtu 1428 up
  systemd-run -q --unit rpbench-rustytun $OPT/rustytun --remote $EDGE:4568
  ip link add rpmi type wireguard
  wg set rpmi private-key $OPT/wg.key peer ${key[$EDGE]} endpoint $EDGE:51903 \
    allowed-ips 10.103.0.1/32 persistent-keepalive 25
  ip address add 10.103.0.2/24 dev rpmi && ip link set rpmi mtu 1428 up
  systemd-run -q --unit rpbench-iperf iperf3 -s -p 5201
  systemd-run -q --unit rpbench-echo $AGENT_CPUS $OPT/rustyproxy-bench udp-echo \
    127.0.0.1:7000 --threads 2
  nft -f - <<EOF
table inet rpbench {
  chain postrouting {
    type nat hook postrouting priority srcnat
    ip saddr 192.168.200.2 oifname \$ext masquerade
  }
  chain input {
    type filter hook input priority filter
    iifname \$ext ip saddr != $EDGE th dport { 5201, 5700-5799 } drop
    iifname \$ext meta nfproto ipv6 th dport { 5201, 5700-5799 } drop
  }
}
EOF"

# What an iperf3 -J run received, read on the edge, which runs the clients.
on "$EDGE" "cat > $OPT/received.py" <<'EOF'
"""Prints what an iperf3 -J run on stdin received: for TCP, its Mbit/s; for UDP of
datagrams of the size given, Mbit/s, loss and jitter. Loss counts what arrived
against what was sent: iperf3's own count goes wrong with fragmented datagrams."""
import json, sys

run = json.load(sys.stdin)
end = run["end"]
if "error" in run or not end["sum_sent"].get("packets", 1):
    # Such as a server still busy with the run before.
    print(f"failed: {run.get('error', 'nothing sent')}")
elif sys.argv[1] == "tcp":
    print(round(end["sum_received"]["bits_per_second"] / 1e6))
else:
    received = end["sum_received"]
    got = received["packets"] - received["lost_packets"]
    mbps = got * int(sys.argv[1]) * 8 / received["seconds"] / 1e6
    loss = 100 * (1 - got / end["sum_sent"]["packets"])
    print(f"{mbps:6.0f} Mbit/s, loss {loss:5.1f} %, jitter {received['jitter_ms']:.2f} ms")
EOF

sleep 5
for link in "${!VIA[@]}"; do
  link_up "$link"
  echo "$link: $(on "$EDGE" "ping -q -c 5 -i 0.2 ${VIA[$link]} | tail -1")"
  link_down "$link"
done
