#!/usr/bin/env bash
# Players on the players VM, each sending SIZE bytes PPS times a second to an echo
# behind the agent, timing every round trip; through each version, over each of
# LINKS, with the edge on each of CPUS vCPU. Versions take turns, in reverse order
# on even rounds, as the VMs' performance drifts.
# usage: [LINKS=phantun] [COUNTS="500 1000"] [CPUS="4 2 1"] [ROUNDS=2] [PPS=66]
#        [SIZE=300] players.sh NAME=BINARY[:LANES]...
source "$(dirname "$0")/common.sh"
deploy "$@"
trap 'edge_cpus 1000; undeploy' EXIT

game() { # name v link players
  local e0 a0 e1 a1 out loss p50 p99
  e0=$(ticks "$EDGE" "rpbench-edge-$1") a0=$(ticks "$AGENT" "rpbench-agent-$1-$3")
  out=$(on "$PLAYERS" "ulimit -n 65536; $OPT/rustyproxy-bench udp $EDGE:76$2${LINK[$3]} \
    --secs 8 --flows $4 --pps ${PPS:-66} --size ${SIZE:-300} --threads 4")
  e1=$(ticks "$EDGE" "rpbench-edge-$1") a1=$(ticks "$AGENT" "rpbench-agent-$1-$3")
  read -r loss p50 p99 <<<"$(grep -oE 'loss=[^ ]*|p50_us=[0-9]+|p99_us=[0-9]+' <<<"$out" | tr '\n' ' ')"
  printf '%-8s %-9s %5s players: %-13s %-12s %-12s | edge %s agent %s\n' "$1" "$3" "$4" \
    "$loss" "$p50" "$p99" "$(percent "$e0" "$e1")" "$(percent "$a0" "$a1")"
}

versions=("$@")
for cpus in ${CPUS:-4 2 1}; do
  edge_cpus "$cpus"
  echo "=== edge on $cpus vCPU"
  for players in ${COUNTS:-500 1000}; do
    for round in $(seq "${ROUNDS:-2}"); do
      for link in ${LINKS:-phantun}; do
        order=$(seq ${#versions[@]})
        if ((round % 2 == 0)); then
          order=$(seq ${#versions[@]} -1 1)
        fi
        for v in $order; do
          spec=${versions[v - 1]}
          game "${spec%%=*}" "$v" "$link" "$players"
        done
      done
    done
  done
done
