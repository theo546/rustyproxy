#!/usr/bin/env bash
# UDP from the agent's side to the edge's side, 5 flows of 1 Gbit/s for 30 s, over
# each link alone and through each version, in datagrams of each of SIZES bytes;
# then TCP through each version over phantun, both ways. Also the CPU of rustyproxy
# and phantun on edge and agent, in % of a core.
# usage: [SIZES="1400 1200"] [ROUNDS=2] iperf.sh NAME=BINARY[:LANES]...
source "$(dirname "$0")/common.sh"
deploy "$@"
trap undeploy EXIT

udp() { # label target port size [version link]
  local edge=("rpbench-edge-${5:-}" rpbench-phantun) agent=("rpbench-agent-${5:-}-${6:-}" rpbench-phantun)
  local e0 a0 e1 a1 got
  e0=$(ticks "$EDGE" "${edge[@]}") a0=$(ticks "$AGENT" "${agent[@]}")
  got=$(on "$EDGE" "iperf3 -c $2 -p $3 -R -u -l $4 -b 1000m -t 30 -P 5 -J | python3 $OPT/received.py $4")
  e1=$(ticks "$EDGE" "${edge[@]}") a1=$(ticks "$AGENT" "${agent[@]}")
  printf '%-28s %s | edge: rustyproxy, phantun %s| agent: %s\n' \
    "$1" "$got" "$(percent "$e0" "$e1")" "$(percent "$a0" "$a1")"
}

for _ in $(seq "${ROUNDS:-2}"); do
  for size in ${SIZES:-1400 1200}; do
    for link in direct wireguard phantun; do
      udp "$size $link alone" "${VIA[$link]}" 5201 "$size"
      v=0
      for spec in "$@"; do
        v=$((v + 1))
        udp "$size $link ${spec%%=*}" 127.0.0.1 "54$v${LINK[$link]}" "$size" \
          "${spec%%=*}" "$link"
      done
    done
  done
done

echo "TCP over phantun, up / down, Mbit/s"
v=0
for spec in "$@"; do
  v=$((v + 1))
  tcp=()
  for way in "" -R; do
    tcp+=("$(on "$EDGE" "iperf3 -c 127.0.0.1 -p 54$v${LINK[phantun]} -t 10 $way -J \
      | python3 $OPT/received.py tcp")")
  done
  echo "${spec%%=*}: ${tcp[0]} / ${tcp[1]}"
done
