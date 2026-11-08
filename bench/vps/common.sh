# shellcheck shell=bash disable=SC2034 # what the scripts sourcing this use
# Sourced by the scripts here: the VMs, the links between edge and agent, and the
# rustyproxy versions under test.
set -euo pipefail

: "${EDGE:?set EDGE to the public IPv4 address of the edge VM}"
: "${AGENT:?set AGENT to the public IPv4 address of the agent VM}"
: "${PLAYERS:?set PLAYERS to the public IPv4 address of the players VM, which may be the agent VM}"
mapfile -t HOSTS < <(printf '%s\n' "$EDGE" "$AGENT" "$PLAYERS" | sort -u)

# What setup.sh installs lives here; its units, interfaces and tables are rpbench too.
OPT=/opt/rpbench

on() { # host command
  local host=$1
  shift
  ssh -o BatchMode=yes "root@$host" "$@"
}

# The agent's address over each link, and the digit of the link in ports.
declare -A VIA=([direct]=$AGENT [wireguard]=10.199.0.2 [phantun]=10.100.0.2
  [rustytun]=10.102.0.2 [mimic]=10.103.0.2)
declare -A LINK=([direct]=1 [wireguard]=2 [phantun]=3 [rustytun]=4 [mimic]=5)

# Players on the agent's VM get half its CPUs, the agent and the echo the other half.
AGENT_CPUS='' PLAYERS_CPUS=''
if [[ $PLAYERS == "$AGENT" ]]; then
  half=$(($(on "$AGENT" nproc) / 2))
  AGENT_CPUS="-p AllowedCPUs=0-$((half - 1))" PLAYERS_CPUS="taskset -c $half-$((half * 2 - 1))"
fi

# mimic runs only for its own link's measurements: its XDP program turns the edge's
# receive offloads off, for every link, and takes the place `:xdp` versions need.
link_up() { # link
  [[ $1 == mimic ]] || return 0
  on "$EDGE" "ext=\$(ip route get 1.1.1.1 | grep -oP 'dev \K\S+')
    if ip link show \$ext | grep -q ' xdp'; then
      echo \"mimic: an XDP program is on the edge's interface already\" >&2
      exit 1
    fi
    systemd-run -q --unit rpbench-mimic mimic run -f local=$EDGE:51903 \$ext"
  # Then waits for its connection: datagrams leave as plain UDP until then.
  on "$AGENT" "since=\$(date +%s.%N)
    systemd-run -q --unit rpbench-mimic mimic run -f remote=$EDGE:51903 \
      \$(ip route get 1.1.1.1 | grep -oP 'dev \K\S+')
    for _ in \$(seq 30); do
      ping -q -c 1 -W 1 10.103.0.1 >/dev/null
      journalctl -u rpbench-mimic --since @\$since -o cat | grep -q 'connection established' && exit
      sleep 1
    done
    echo 'mimic: no connection after 30 s' >&2
    exit 1"
}

link_down() { # link
  [[ $1 == mimic ]] || return 0
  for host in "$EDGE" "$AGENT"; do
    on "$host" "systemctl stop rpbench-mimic; systemctl reset-failed rpbench-mimic 2>/dev/null; true"
  done
}

# Starts each NAME=BINARY[:LANES][:xdp] on edge and agent. Version v, numbered from 1
# in order, has its agent for link l on port 57vl, and its edge forwards
# 127.0.0.1:54vl (iperf3, TCP and UDP) and [::]:76vl (UDP echo) over that link. LANES
# sets the edge's udp_threads, which versions before it do not know; xdp has it take
# its players' datagrams through AF_XDP on the edge's external interface, which only
# one version at a time can, and not while mimic runs.
deploy() {
  undeploy
  local v=0 spec name binary lanes xdp threads link l agents services
  for spec in "$@"; do
    v=$((v + 1))
    name=${spec%%=*} binary=${spec#*=} lanes='' xdp=''
    if [[ $binary == *:xdp ]]; then
      binary=${binary%:xdp}
      xdp="\"xdp\":[\"$(on "$EDGE" 'ip route get 1.1.1.1 | grep -oP "dev \K\S+"')\"],"
    fi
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
        --unit rpbench-agent-$name-$link -p LimitNOFILE=1048576 $AGENT_CPUS \
        $OPT/bin-$name $OPT/agent-$name-$link.json" <<EOF
{"role":"agent","tunnels":{"$link":{"address":"${VIA[$link]}:57$v$l","services":["iperf","echo"]}},
 "services":[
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
{"role":"edge","agents":{$agents},$threads$xdp"services":[$services]}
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

# Busy and total ticks of all the host's CPUs: its kernel's network stack works for
# no process in particular.
busy() { # host
  on "$1" "awk '/^cpu / {print \$2 + \$3 + \$4 + \$7 + \$8, \$2 + \$3 + \$4 + \$5 + \$6 + \$7 + \$8 + \$9}' /proc/stat"
}

# Between two busy outputs, the host's CPUs in use, in cores.
cores() { # before after cpus
  local -a before after
  read -ra before <<<"$1"
  read -ra after <<<"$2"
  awk -v b=$((after[0] - before[0])) -v t=$((after[1] - before[1])) -v n="$3" \
    'BEGIN { printf "%.2f", n * b / t }'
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
