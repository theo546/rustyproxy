#!/usr/bin/env bash
# UDP from the agent's side to the edge's side, 5 flows of 1 Gbit/s for 30 s, over
# each of LINKS alone and through each version, in datagrams of each of SIZES bytes;
# then TCP through each version over each link, both ways. Also the CPU of rustyproxy
# on edge and agent, in % of a core, and of each whole VM, in cores: the fake TCP of
# rustytun and mimic runs in the kernel, for no process in particular.
# usage: [LINKS="direct wireguard phantun rustytun mimic"] [SIZES="1400 1200"]
#        [ROUNDS=2] iperf.sh NAME=BINARY[:LANES]...
source "$(dirname "$0")/common.sh"
deploy "$@"
trap undeploy EXIT
links=${LINKS:-direct wireguard phantun rustytun mimic}
edge_cores=$(on "$EDGE" nproc) agent_cores=$(on "$AGENT" nproc)

udp() { # label target port size [version link]
  local e0 a0 v0 w0 e1 a1 v1 w1 got
  e0=$(ticks "$EDGE" "rpbench-edge-${5:-}") a0=$(ticks "$AGENT" "rpbench-agent-${5:-}-${6:-}")
  v0=$(busy "$EDGE") w0=$(busy "$AGENT")
  got=$(on "$EDGE" "iperf3 -c $2 -p $3 -R -u -l $4 -b 1000m -t 30 -P 5 -J | python3 $OPT/received.py $4")
  e1=$(ticks "$EDGE" "rpbench-edge-${5:-}") a1=$(ticks "$AGENT" "rpbench-agent-${5:-}-${6:-}")
  v1=$(busy "$EDGE") w1=$(busy "$AGENT")
  printf '%-30s %s | rustyproxy: edge %s agent %s| VMs: edge %s, agent %s cores\n' \
    "$1" "$got" "$(percent "$e0" "$e1")" "$(percent "$a0" "$a1")" \
    "$(cores "$v0" "$v1" "$edge_cores")" "$(cores "$w0" "$w1" "$agent_cores")"
}

for _ in $(seq "${ROUNDS:-2}"); do
  for size in ${SIZES:-1400 1200}; do
    for link in $links; do
      link_up "$link"
      udp "$size $link alone" "${VIA[$link]}" 5201 "$size"
      v=0
      for spec in "$@"; do
        v=$((v + 1))
        udp "$size $link ${spec%%=*}" 127.0.0.1 "54$v${LINK[$link]}" "$size" \
          "${spec%%=*}" "$link"
      done
      link_down "$link"
    done
  done
done

echo "TCP, up / down, Mbit/s"
for link in $links; do
  link_up "$link"
  v=0
  for spec in "$@"; do
    v=$((v + 1))
    tcp=()
    for way in "" -R; do
      tcp+=("$(on "$EDGE" "iperf3 -c 127.0.0.1 -p 54$v${LINK[$link]} -t 10 $way -J \
        | python3 $OPT/received.py tcp")")
    done
    echo "$link ${spec%%=*}: ${tcp[0]} / ${tcp[1]}"
  done
  link_down "$link"
done
