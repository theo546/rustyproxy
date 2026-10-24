# shellcheck shell=bash
# Sourced by the scripts here: the three VMs, the links between edge and agent, and
# the rustyproxy versions under test.
set -euo pipefail

: "${EDGE:?set EDGE to the public IPv4 address of the edge VM}"
: "${AGENT:?set AGENT to the public IPv4 address of the agent VM}"
: "${PLAYERS:?set PLAYERS to the public IPv4 address of the players VM}"

# What setup.sh installs lives here; its units, interfaces and tables are rpbench too.
OPT=/opt/rpbench

on() { # host command
  local host=$1
  shift
  ssh -o BatchMode=yes "root@$host" "$@"
}

# The agent's address over each link, and the digit of the link in ports.
declare -A VIA=([direct]=$AGENT [wireguard]=10.199.0.2 [phantun]=10.100.0.2)
declare -A LINK=([direct]=1 [wireguard]=2 [phantun]=3)

# Starts each NAME=BINARY[:LANES] on edge and agent. Version v, numbered from 1 in
# order, has its agent for link l on port 57vl, and its edge forwards 127.0.0.1:54vl
# (iperf3, TCP and UDP) and [::]:76vl (UDP echo) over that link. LANES sets the
# edge's udp_threads, which versions before it do not know.
deploy() {
  undeploy
  local v=0 spec name binary lanes threads link l agents services
  for spec in "$@"; do
    v=$((v + 1))
    name=${spec%%=*} binary=${spec#*=} lanes=
    if [[ $binary == *:* ]]; then
      lanes=${binary##*:} binary=${binary%:*}
    fi
    for host in "$EDGE" "$AGENT"; do
      scp -q "$binary" "root@$host:$OPT/bin-$name"
    done
    agents='' services=''
    for link in "${!LINK[@]}"; do
      l=${LINK[$link]}
      on "$AGENT" "cat > $OPT/agent-$name-$link.json && systemd-run -q \
        --unit rpbench-agent-$name-$link -p LimitNOFILE=1048576 \
        $OPT/bin-$name $OPT/agent-$name-$link.json" <<EOF
{"role":"agent","tunnel":"${VIA[$link]}:57$v$l","services":[
  {"id":"iperf","protocol":"tcp","upstreams":[{"address":"127.0.0.1:5201"}]},
  {"id":"iperf","protocol":"udp","upstreams":[{"address":"127.0.0.1:5201"}]},
  {"id":"echo","protocol":"udp","upstreams":[{"address":"127.0.0.1:7000"}]}]}
EOF
      agents+="${agents:+,}\"$link\":\"${VIA[$link]}:57$v$l\""
      for protocol in tcp udp; do
        services+="${services:+,}{\"id\":\"iperf\",\"protocol\":\"$protocol\","
        services+="\"listen\":[\"127.0.0.1:54$v$l\"],\"agent\":\"$link\"}"
      done
      services+=",{\"id\":\"echo\",\"protocol\":\"udp\",\"listen\":[\"[::]:76$v$l\"],"
      services+="\"agent\":\"$link\"}"
    done
    threads=${lanes:+"\"udp_threads\":$lanes,"}
    on "$EDGE" "cat > $OPT/edge-$name.json && systemd-run -q --unit rpbench-edge-$name \
      -p LimitNOFILE=1048576 $OPT/bin-$name $OPT/edge-$name.json" <<EOF
{"role":"edge","agents":{$agents},$threads"services":[$services]}
EOF
  done
  sleep 1
}

undeploy() {
  for host in "$EDGE" "$AGENT"; do
    on "$host" 'for unit in $(systemctl list-units --all --plain --no-legend \
      "rpbench-edge-*" "rpbench-agent-*" | cut -d" " -f1); do
      systemctl stop "$unit"; systemctl reset-failed "$unit" 2>/dev/null; done; true'
  done
}

# Leaves the edge's first N CPUs online and restarts its units, which pick their
# threads from the CPUs they may run on.
edge_cpus() {
  on "$EDGE" "for cpu in /sys/devices/system/cpu/cpu[1-9]*; do
      echo \$(( \${cpu##*cpu} < $1 )) > \$cpu/online; done
    for unit in \$(systemctl list-units --plain --no-legend 'rpbench-edge-*' | cut -d' ' -f1); do
      systemctl restart \$unit; done"
  sleep 1
}

# CPU time of each unit given, then the uptime, all in ticks of 10 ms.
ticks() { # host unit...
  local host=$1
  shift
  on "$host" "for unit in $*; do
      pid=\$(systemctl show -p MainPID --value \$unit 2>/dev/null)
      if [ \"\${pid:-0}\" -gt 0 ]; then awk '{printf \"%d \", \$14 + \$15}' /proc/\$pid/stat
      else printf '0 '; fi
    done; awk '{print int(\$1 * 100)}' /proc/uptime"
}

# Between two ticks outputs, each unit's CPU in % of a core.
percent() { # before after
  local -a before after
  read -ra before <<<"$1"
  read -ra after <<<"$2"
  local last=$((${#before[@]} - 1)) i
  for ((i = 0; i < last; i++)); do
    printf '%3d%% ' $((100 * (after[i] - before[i]) / (after[last] - before[last])))
  done
}
