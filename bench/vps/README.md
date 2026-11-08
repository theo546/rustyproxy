# Benchmarks between VMs

The scripts behind the VM measurements of the main README. Debian VMs, each
reachable over SSH as root with a key: an **edge**, an **agent**, and one for
**players**, which may be the agent's: players then get half its CPUs, the agent
and the echo the other half. The scripts run from a machine with bash, ssh and, for
`build.sh`, Docker.

```
players VM ──► edge VM ══ direct link ══════════════════════════► agent VM ──► iperf3 server
 rustyproxy-bench       ══ WireGuard ═══════════════════════════►              UDP echo
                        ══ WireGuard over phantun (fake TCP) ════►
                        ══ WireGuard over rustytun (fake TCP) ═══►
                        ══ WireGuard over mimic (fake TCP) ══════►
```

## Running

```sh
bench/vps/build.sh 986991e /tmp/before       # static binaries of any revision
bench/vps/build.sh HEAD /tmp/after
export EDGE=192.0.2.1 AGENT=192.0.2.2 PLAYERS=192.0.2.3
bench/vps/setup.sh /tmp/after/rustyproxy-bench /tmp/rustytun   # rustytun's Docker build

bench/vps/iperf.sh before=/tmp/before/rustyproxy after=/tmp/after/rustyproxy after4=/tmp/after/rustyproxy:4
CPUS="4 2 1" COUNTS="500 1000 2000" bench/vps/players.sh before=/tmp/before/rustyproxy after=/tmp/after/rustyproxy
bench/vps/hops.sh phantun 2000 after=/tmp/after/rustyproxy

bench/vps/teardown.sh
```

Versions to compare are given as `NAME=BINARY`, `NAME=BINARY:LANES` to set the
edge's `udp_threads`, and `:xdp` at the end for its players' datagrams to go
through AF_XDP on the edge VM's external interface, which only one version at a
time can, and not over mimic, whose XDP program takes the interface. Each run
starts them on edge and agent and stops them when it ends.
Their configurations name the edge's agents and the agent's tunnels, so versions
from before the `tunnels` setting do not run.

- **`iperf.sh`**: `iperf3 -R -u -b 1000m -t 30 -P 5` from the edge, 5 UDP flows of
  1 Gbit/s from the agent's side, over each link alone and through each version, in
  1400 and 1200-byte datagrams (`SIZES`); then TCP both ways through each version
  over each link. With the CPU of rustyproxy on both sides, in % of a core, and of
  each whole VM, in cores: rustytun and mimic work in the kernel.
- **`players.sh`**: players sending 300-byte datagrams 66 times a second (`SIZE`,
  `PPS`) to the echo, through each version over each of `LINKS` (phantun by
  default), for each of `COUNTS` players, with the edge limited to each of `CPUS`
  vCPU. Loss, p50 and p99 of the round trips, CPU of each side, and of the whole
  edge VM, which counts what its kernel spends on the network: AF_XDP spares mostly
  that. Versions take turns, over `ROUNDS` rounds.
- **`hops.sh`**: one players run, with each VM's packet counters around it and the
  UDP sockets that queue or drop halfway through: where datagrams wait or get lost.

## What `setup.sh` installs

Everything is named `rpbench`: units, interfaces, nftables table, `/opt/rpbench`,
and `/etc/sysctl.d/90-rpbench.conf`. `teardown.sh` removes it all; the sysctls stay
in effect until a reboot.

- On every VM: iperf3, nftables, python3 and wireguard-tools from Debian,
  `rustyproxy-bench`, and the tuning the main README describes; on edge and agent,
  mimic 0.7.0 from Debian too, with its kernel module (DKMS) and the kernel's
  headers.
- **Links**: the agent's public address directly; WireGuard `rpwg`, 10.199.0.1 to
  .2, on UDP 51900; and with a 1428-byte MTU, WireGuard `rpph`, 10.100.0.1 to .2,
  carried by phantun 0.8.1 (checked against its SHA-256) over fake TCP 4567,
  `rprt`, 10.102.0.1 to .2, by rustytun over fake TCP 4568, and `rpmi`, 10.103.0.1
  to .2, by mimic on UDP 51903, only while it runs: its XDP program turns the
  receive offloads of the edge's card off, which every link would pay for.
- **Agent**: iperf3 on 5201 and a UDP echo on 127.0.0.1:7000. Outside the links,
  only the edge reaches 5201 and the versions' ports.
- **Ports of version v over link l** (1 direct, 2 WireGuard, 3 phantun, 4 rustytun,
  5 mimic): the agent listens on 57vl; the edge forwards 127.0.0.1:54vl, TCP and
  UDP, to iperf3, and 76vl, which only the players VM reaches, to the echo.

## Reading the results

Shared vCPUs drift: the same run varies by 1 to 2 ms of p50 and a few % of
throughput from one hour to the next, hence the turns. Past what a link carries,
loss and latency measure the VMs as much as rustyproxy: `hops.sh` tells which.
