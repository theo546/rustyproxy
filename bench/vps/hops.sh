#!/usr/bin/env bash
# Where datagrams wait or get lost: one players.sh run through one version over one
# link, with each VM's packet counters before and after, and, halfway through, the
# UDP sockets holding more than 100 KB or having dropped any since they opened.
# usage: [PPS=66] [SIZE=300] hops.sh LINK PLAYERS NAME=BINARY[:LANES]
source "$(dirname "$0")/common.sh"
link=${1:?usage: hops.sh LINK PLAYERS NAME=BINARY[:LANES]} players=${2:?} spec=${3:?}
deploy "$spec"
trap 'link_down "$link"; undeploy' EXIT
link_up "$link"

# Packets through the NIC and the tunnel interfaces, UDP socket errors, NIC qdisc drops.
counters() {
  on "$1" 'ext=$(ip route get 1.1.1.1 | grep -oP "dev \K\S+")
    for dev in $ext rpwg rpph rprt rpmi; do
      [ -e /sys/class/net/$dev ] || continue
      for stat in rx_packets tx_packets rx_dropped tx_dropped; do
        echo "$dev.$stat $(cat /sys/class/net/$dev/statistics/$stat)"; done; done
    nstat -az UdpRcvbufErrors UdpSndbufErrors | awk "NR > 1 {print \$1, \$2}"
    echo "qdisc.dropped $(tc -s qdisc show dev $ext root | grep -oP "dropped \K[0-9]+")"'
}

declare -A before
for host in "${HOSTS[@]}"; do
  before[$host]=$(counters "$host")
done
on "$PLAYERS" "ulimit -n 65536; $PLAYERS_CPUS $OPT/rustyproxy-bench udp $EDGE:761${LINK[$link]} --secs 8 \
  --flows $players --pps ${PPS:-66} --size ${SIZE:-300} --threads 4" >"${TMPDIR:-/tmp}/rpbench-hops.$$" &
sleep 6
for host in "$EDGE" "$AGENT"; do
  echo "== $host, UDP sockets halfway through"
  on "$host" 'ss -uanmp | awk "/^UNCONN|^ESTAB/ {socket = \$4 \" \" \$NF; next}
    /skmem/ {s = \$0; sub(/.*skmem:\\(/, \"\", s); sub(/\\).*/, \"\", s); n = split(s, f, \",\")
      r = substr(f[1], 2) + 0; rb = substr(f[2], 3) + 0; d = substr(f[n], 2) + 0
      if (r > 102400 || d > 0)
        printf \"  %s: %d KB of %d KB queued, %d dropped since it opened\\n\", socket,
          r / 1024, rb / 1024, d}"'
done
wait
echo "== players: $(grep -oE 'sent=[0-9]+|received=[0-9]+|loss=[^ ]*' "${TMPDIR:-/tmp}/rpbench-hops.$$" | tr '\n' ' ')"
rm "${TMPDIR:-/tmp}/rpbench-hops.$$"
for host in "${HOSTS[@]}"; do
  echo "== $host, during the run"
  join <(sort <<<"${before[$host]}") <(counters "$host" | sort) |
    awk '{printf "  %s %d\n", $1, $3 - $2}'
done
