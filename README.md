# rustyproxy

TCP/UDP game proxy for exposing servers that live on private networks. An **edge**
on a public machine accepts players and forwards their traffic to **agents** next
to the game servers, over private links such as WireGuard (optionally carried by
phantun). An agent picks an upstream server and, if asked, makes it see the
player's real address.

```
player ──► edge (public VPS) ══ WireGuard ══► agent (home server) ──► game server
                             ══ WireGuard ══► agent (other host)  ──► game server
```

- TCP and UDP, IPv4 and IPv6, any number of services and agents.
- Minecraft Java routing by the hostname players connect to, across agents too,
  with a message for players when a server or a whole agent is down.
- Upstream failover by priority, with recently failed upstreams tried last.
- Real client addresses for upstreams: PROXY protocol v1/v2 (v2 for UDP too), or
  transparent connections spoofing the client address.
- Configuration reloaded in place, without dropping players.
- Optionally, UDP on the edge bypasses the kernel's network stack, through AF_XDP.
- One binary of about 1 MB, using a few MB of RAM at rest and tens under heavy load.

## How it works

The link between edge and agent is expected to be private and authenticated
(WireGuard does both), so traffic crosses it unencrypted, behind a small header
carrying the service, the client address and the address the client reached:

- **TCP**: every client connection gets its own connection to an agent, starting
  with the header. Bytes are then moved by the kernel with `splice(2)`, never copied
  to userspace. With TCP Fast Open, which the agent's host enables with
  `net.ipv4.tcp_fastopen = 3`, the header rides in the SYN, so the extra hop costs
  no round trip.
- **UDP**: the edge keeps no state. Datagrams travel as records (header, length,
  payload) and replies come back with the same header, telling the edge where to
  send them. The edge only accepts these from the agents' exact addresses. Records
  received together are packed into datagrams up to the path MTU, because WireGuard
  and phantun pay per packet; nothing is ever delayed to fill a datagram. The agent
  opens one upstream socket per client flow and closes it after `udp_timeout_secs`
  of silence.
- **UDP threads**: the edge runs `udp_threads` lanes; the kernel spreads clients over
  them, and each has its own tunnel socket and a thread each way, or one for both
  on a single CPU, where it packs better. The agent hands each lane to one of its
  threads, one per CPU, which owns those flows both ways. A thread busy more than
  three quarters of the time gives flows away, sockets and all, to the threads with
  the most room left: it then hands them the flows' datagrams, and gets the replies
  back to pack them with the lane's others. A single lane thus uses as many of the
  agent's threads as its load needs, and only then, as datagrams handed over cost
  more. All of them batch with `recvmmsg`/`sendmmsg`, send runs of datagrams of one
  size to one destination as a single UDP GSO message, and get runs the kernel
  coalesced (GRO): the network stack is crossed once per run rather than once per
  datagram. Players' datagrams are mostly alone in their flow's socket: through
  io_uring, the agent sends and receives those of all its flows with one system call
  rather than one each.
- **AF_XDP**: with `xdp`, an XDP program on the edge's network cards hands the UDP
  datagrams addressed to its listeners, as the card received them, to AF_XDP
  sockets, one per receive queue, which the lanes read: the kernel's network stack
  never sees them. Replies to the clients met that way leave as frames the edge
  builds, to the MAC address the client's last datagram came from, so there is no
  neighbor table to consult. The kernel still carries everything else, fragments
  included, the replies too large for the interface's MTU, and those of clients not
  met yet. The program goes away with the edge. Neither does nftables see those
  datagrams: with `xdp_limits`, the lanes limit new flows themselves.

An agent trusts whatever reaches its tunnel address: anyone able to send it traffic
can reach its upstreams, with any client address. Bind it to the WireGuard address
so that only authenticated peers can.

## Configuration

Both roles read one JSON file: `rustyproxy config.json`. `rustyproxy --check
config.json` validates it without starting. Services are matched between edge and
agent by `id` and transport, so a TCP and a UDP service can share an id, like `gmod`
below.

On `SIGHUP`, both roles reload the file. New connections and flows follow it; open
TCP connections stay where they are, and so do UDP flows unless their service moves
to another agent. An invalid file, a listener that cannot bind or a host name that
does not resolve leaves the running configuration in place; `--check` only catches
the first. An edge opens and closes listeners as needed; changing an agent's tunnel
address needs a restart.

### Edge

```json
{
  "role": "edge",
  "agents": {
    "home": "10.100.0.2:5689",
    "other": "10.102.0.2:5689"
  },
  "services": [
    {
      "id": "minecraft", "protocol": "minecraft", "listen": ["[::]:25565"],
      "agent": "home", "hosts": { "new.example.com": "other" }
    },
    { "id": "gmod", "protocol": "udp", "listen": ["[::]:27015"], "agent": "home" },
    { "id": "gmod", "protocol": "tcp", "listen": ["[::]:27015"], "agent": "home" },
    { "id": "cs2", "protocol": "udp", "listen": ["[::]:27016"], "agent": "other" }
  ]
}
```

| Field | |
|---|---|
| `agents` | Agents by name, at their tunnel address (IP and port) on the private link. |
| `services[].protocol` | `tcp`, `udp` or `minecraft`. |
| `services[].listen` | Addresses (IP and port) to listen on. `[::]` also accepts IPv4 unless `net.ipv6.bindv6only` is set. |
| `services[].agent` | Agent to forward to. Can be left out when there is only one. |
| `services[].hosts` | For `minecraft`: agents by hostname, case-insensitive. Other hostnames go to `agent`. |
| `udp_threads` | UDP lanes, 1 by default. A lane packs the datagrams of its own clients together: one sends the fewest packets, which WireGuard and phantun are charged for. More lanes raise the UDP ceiling over links that are not, see [Performance](#performance). Changes on restart. |
| `xdp` | Network interfaces whose UDP datagrams to the listeners go through AF_XDP, none by default; each receive queue goes to lane `queue % udp_threads`. Needs `CAP_BPF`, `CAP_NET_ADMIN`, `CAP_NET_RAW`, 4 MiB of locked memory per queue, and an MTU of at most 1778. Where it cannot, the edge says why and carries everything through the kernel. Datagrams taken that way cross neither nftables nor iptables. Changes on restart. |
| `xdp_limits` | `{"per_address": 10, "per_port": 1000}`: new UDP flows a second taken through `xdp`, from one IPv4 address or IPv6 /64 and to one port, with bursts of twice as many; none by default. Datagrams of a new flow over either limit are dropped, and their count logged each minute. A flow counts from its first datagram, without waiting for a reply as conntrack does, and stays known until its lane, at 16384 flows, forgets the half quiet the longest. Changes on reload. |

A `minecraft` service on the edge reads the handshake to pick the agent, which then
routes the hostname to an upstream.

UDP replies leave from the address the client sent to, so a wildcard listener works
on hosts with several addresses.

### Agent

```json
{
  "role": "agent",
  "tunnel": "10.100.0.2:5689",
  "mark": 123,
  "udp_timeout_secs": 60,
  "services": [
    {
      "id": "minecraft",
      "protocol": "minecraft",
      "hosts": {
        "play.example.com": [
          { "address": "172.30.10.10:25565", "transparent": true },
          { "address": "[fd30:10::10]:25565", "transparent": true }
        ],
        "*": [{ "address": "127.0.0.1:25566", "proxy_protocol": "v2" }]
      }
    },
    {
      "id": "gmod",
      "protocol": "udp",
      "upstreams": [
        { "address": "172.30.20.10:27015", "transparent": true, "priority": 10 },
        { "address": "172.30.20.10:27015" }
      ]
    },
    { "id": "gmod", "protocol": "tcp", "upstreams": [{ "address": "172.30.20.10:27015" }] }
  ]
}
```

| Field | |
|---|---|
| `tunnel` | Address (IP and port) to listen on for the edge, TCP and UDP. |
| `mark` | Firewall mark of transparent sockets, which routes their replies back: see [Transparent upstreams](#transparent-upstreams). |
| `udp_timeout_secs` | Idle time after which a UDP flow is closed. Default 60. |
| `udp_max_flows` | Open UDP flows at most, all services and threads together, default 16384. Beyond, the thread that needs room closes the half of its flows quiet the longest, which spares players: they send all the time. |
| `udp_threads` | UDP threads, one per CPU by default. Each edge lane has one, which hands flows over to the others when busy. Changes on restart. |
| `udp_io_uring` | io_uring for UDP upstream sockets, `true` by default. Needs Linux 5.18; where io_uring is unavailable, such as under Docker's default seccomp profile, the agent says so at start and makes one system call per socket. Changes on restart. |
| `services[].protocol` | `tcp`, `udp` or `minecraft`. |
| `services[].upstreams` | For `tcp` and `udp`. |
| `services[].hosts` | For `minecraft`: upstreams by hostname, case-insensitive. `"*"` catches every other hostname, including players connecting by IP address. |

Upstreams:

| Field | |
|---|---|
| `address` | `host:port`, resolved at start and on reload. Every address of a name is an upstream. |
| `priority` | Higher first, default 0. Equal priorities take turns. An upstream that failed in the last 10 s is tried after the others. |
| `proxy_protocol` | `v1` or `v2`. UDP supports only `v2`. |
| `transparent` | Connect from the client's address. Only used for clients of the same address family. |

Minecraft players get a message rather than a dead connection, in the server list
too: "Unknown server address" when their hostname has no route, "Server
unavailable" when the edge cannot reach the agent or the agent its upstreams.

### Logs

Logs go to stderr; `RUSTYPROXY_LOG=error|warn|info|debug` sets the level (`info` by
default). Under systemd, levels are passed to the journal. Every minute, agents log
each service that had any activity:

```
minecraft: 12 connections, 3 new, 410 kbit/s up, 8350 kbit/s down
gmod: 31 flows, 6 new, 1720 kbit/s up, 9940 kbit/s down
```

Connections and flows are those open at that moment, `new` those opened during the
minute, and rates are averages over the minute; `up` is what clients send. When the
flow table was full, the line also tells how many flows were evicted.

## Running

### NixOS

```nix
{
  inputs.rustyproxy.url = "git+https://gitea.theo546.cloud/docker/rustyproxy.git";
  inputs.rustyproxy.inputs.nixpkgs.follows = "nixpkgs";

  outputs = { nixpkgs, rustyproxy, ... }: {
    nixosConfigurations.home = nixpkgs.lib.nixosSystem {
      modules = [
        rustyproxy.nixosModules.default
        {
          services.rustyproxy = {
            enable = true;
            settings = {
              role = "agent";
              tunnel = "10.100.0.2:5689";
              services = [ /* ... */ ];
            };
          };
        }
      ];
    };
  };
}
```

The module runs the proxy as a hardened service with a dynamic user, sets
`net.ipv4.tcp_fastopen = 3` on agents and raises `net.core.[rw]mem_max`, unless the
system sets them otherwise. It runs `--check` on the configuration when the system
is built, so a configuration the proxy would refuse never gets deployed.
Configuration changes reload the service, restarting an agent only for a new tunnel
address. `openFirewall` opens the ports an edge listens
on; an agent's tunnel port is for the private interface to open, for example with
`networking.firewall.interfaces.wg0`.

On hosts using nftables, edges rate-limit new connections and UDP flows in the
kernel, before anything reaches the tunnel: by default 10 per second from one IPv4
address or IPv6 /64, and 1000 per second per port, with bursts of twice as many.
Players already connected are never limited. See `limits.*`.

`transparent.enable` sets up the routing below and grants `CAP_NET_RAW`. It needs
nftables and systemd-networkd (`networking.useNetworkd`).

An edge with `xdp` gets the capabilities, the `bpf` system call and the locked
memory it needs. nftables never sees the UDP datagrams it takes that way: the
module has the edge apply the limits above to them itself, with `xdp_limits`.

### Docker

```sh
docker build -t rustyproxy .
docker run -d --name rustyproxy --network host -v ./config:/config:ro rustyproxy
docker kill -s HUP rustyproxy   # reload ./config/config.json
```

The directory is mounted rather than the file, which editors replace: a mounted file
would stay the old one. The image holds only the static binary. On the host, set
`net.ipv4.tcp_fastopen = 3` on agents and `net.core.[rw]mem_max` to at least 8 MiB,
the tunnel's socket buffers. Transparent agents need the routing rules on the host;
Docker's default `NET_RAW` capability covers the rest on Linux 5.17 or later. An
edge with `xdp` needs `--cap-add BPF --cap-add NET_ADMIN`, and enough locked memory,
which `--ulimit memlock=-1` makes sure of.

Since version 25, Docker's default seccomp profile forbids io_uring, whose
operations escape its filtering and whose kernel code has had its share of flaws.
Agents then go without it, which they say when they start, for about 7 % more CPU.
To let them use it, add it to Docker's own profile, here for Docker 29 or later,
and again after upgrading Docker:

```sh
v=$(docker version --format '{{.Server.Version}}')
curl -fsSL https://raw.githubusercontent.com/moby/moby/docker-v$v/vendor/github.com/moby/profiles/seccomp/default.json \
  | jq '.syscalls += [{"names": ["io_uring_setup", "io_uring_enter", "io_uring_register"], "action": "SCMP_ACT_ALLOW"}]' \
  > seccomp.json
docker run -d --name rustyproxy --network host --security-opt seccomp=./seccomp.json \
  -v ./config:/config:ro rustyproxy
```

`--security-opt seccomp=unconfined` works too, but filters nothing at all.

## Transparent upstreams

A transparent upstream sees connections coming from the player's address. Its replies
are addressed to the player, so the agent's host must route them back to rustyproxy
rather than to the internet. The NixOS module does it with `transparent.enable`;
elsewhere:

```sh
scripts/transparent-routing.sh up 123     # mark, as in the agent's "mark"
scripts/transparent-routing.sh down 123
```

Connections opened by rustyproxy carry the mark, which nftables copies to conntrack;
packets of those connections coming back get a second mark, routed to a table that
delivers everything locally. This works for upstreams in Docker bridge networks and
for upstreams on the agent's host alike, without listing subnets. Requirements:

- The upstream must route the player's address through the agent's host: true for
  containers on a bridge of that host, and for the host itself.
- The upstream must listen on the player's address family; list one upstream per
  family, as in the example above.
- A UDP upstream running on the agent's host itself must listen on the address
  configured as upstream, not on a wildcard: a wildcard socket answers from whatever
  address routes to the player, which conntrack cannot match.

## Performance

`bench/` holds `rustyproxy-bench`, a load generator with echo servers. After `cargo
build --release --workspace`, `target/release/rustyproxy-bench local
target/release/rustyproxy` runs an edge and an agent on loopback under several
loads; `udp` and `tcp` subcommands load a remote setup. [`bench/vps`](bench/vps)
holds the scripts behind the measurements between VMs below.

On loopback (Ryzen 5900X), CPU being the edge's and the agent's together:

| Load | Result |
|---|---|
| TCP, 1 connection, echoed | 18-19 Gbit/s, 0.75 core |
| TCP, 8 connections, echoed | 52-55 Gbit/s, 4.7 cores |
| TCP, 200 players, 20 msg/s | p50 0.1 ms, p99 0.17 ms |
| UDP, 1 flow, 100k packets/s | no loss, p50 0.07 ms, 1.7 cores |
| UDP, 500 players, 66 packets/s | no loss, p50 0.06-0.07 ms, 0.9 core |
| UDP, 2000 players, 30 packets/s | no loss, p50 0.1 ms, 1.8-1.9 cores |
| UDP, 1 flow, as fast as possible | 2.1-2.3 Gbit/s, 1.7 cores |
| UDP, 8 flows, as fast as possible | 3.2-4.3 Gbit/s, 3.5-4 cores |

The agent's thread that a lane reaches gives flows away once busy more than three
quarters of the time. At 2000 players sending 66 datagrams of 300 bytes per second,
nothing is lost and p50 is 0.8-1.4 ms, where that thread alone loses 5-9 % with a
p50 of 130 ms; at 3000, 10 % are lost rather than 40 %. Short of that, it costs CPU
for little: the thread gives flows away before it is full, and each datagram
handed over is copied once more. 2000 players at 30 datagrams per second take the
agent a core rather than 0.6, and 8 flows as fast as possible 2.4-2.6 cores
rather than 0.6.

Between Hetzner VMs with shared vCPU (EPYC Genoa): the edge on one limited to 4, 2
or 1 vCPU, the agent on a 4-vCPU one reached over WireGuard carried by phantun, and
players simulated from a third one, each sending 66 datagrams of 300 bytes per
second; hosts tuned as below. Latencies include the 26 ms of the round trip between
the three.

Through the kernel, with one lane:

| Players | Edge on 4 vCPU | 2 vCPU | 1 vCPU |
|---|---|---|---|
| 500 | < 0.1 % loss, p50 26.5 ms, p99 29-31 ms | < 0.1 % loss, p50 27 ms, p99 31-35 ms | < 0.1 % loss, p50 28 ms, p99 35-43 ms |
| 1000 | < 0.1 % loss, p50 29-32 ms, p99 48-60 ms | < 0.4 % loss, p50 37-39 ms, p99 76-111 ms | 18-19 % loss, p50 124-129 ms |
| 2000 | 37-41 % loss | 43-46 % loss | 61-64 % loss |

With `xdp`:

| Players | Edge on 4 vCPU | 2 vCPU | 1 vCPU |
|---|---|---|---|
| 500 | < 0.1 % loss, p50 26.5 ms, p99 29 ms | < 0.1 % loss, p50 27 ms, p99 32-35 ms | < 0.1 % loss, p50 27-28 ms, p99 33-34 ms |
| 1000 | < 0.1 % loss, p50 29-29.5 ms, p99 37-41 ms | < 0.3 % loss, p50 30.5-31.5 ms, p99 41-69 ms | 0.06-0.6 % loss, p50 43-45 ms, p99 77-79 ms |
| 2000 | 39 % loss | 35-37 % loss | 37-45 % loss |

TCP over the same link, edge on 4 vCPU: 760 Mbit/s up, 610-640 Mbit/s down.
Directly or over WireGuard alone, 1000 players lose almost nothing, with a p50 of 27
and 29-29.5 ms on 4 vCPU, 28-29 and 33-43 ms on 1, or 27-27.5 and 28 ms there with
`xdp`.

At 1000 players, rustyproxy takes half a core on the edge, 0.2-0.35 with `xdp`, and
0.4-0.65 on the agent, about 7 % less than without io_uring. With `xdp`, the edge's
VM as a whole, kernel and phantun included, uses 10-20 % less CPU over phantun,
30-50 % less directly; on one vCPU, which the edge shares with phantun, that is what
lets 1000 players through. From 2000 players on, every version loses about as much,
directly too: the VMs' network drops the packets, not rustyproxy. `xdp` still cuts
the p50 of what gets through by a quarter to a half.

`xdp_limits` looks up each datagram's flow, 27 ns on a Ryzen 9 5900X, as much as
the lookup of its client's MAC address: 0.2 % of a core at 1000 players. A datagram
of a new flow it refuses costs 57 ns. Its 16384 flows take a lane up to 2 MB.

With `udp_threads: 4` on the edge, 1000 players lose 0.5-1.5 % with a p50 of 42-48
ms on 4 vCPU, 0.2-0.5 % and 41-43 ms on 2: each lane only packs its own clients'
datagrams together, so phantun gets more packets. Over links where packets cost
little, more lanes raise the ceiling instead.

### UDP through each link

`iperf3 -c <IP> -p <PORT> -R -u -l 1400 -b 1000m -t 30 -P 5` sends 5 UDP flows of
1 Gbit/s from the server to the client, 5 Gbit/s in all, here between the edge's
VM, on 4 vCPU, and the agent's: client next to the edge, server next to the agent.
Each link carries it alone, then with rustyproxy over it, with one lane and with
four; the same with 1200-byte datagrams (`-l 1200`). What gets through:

| Link | Datagrams | Link alone | Through rustyproxy | `udp_threads: 4` |
|---|---|---|---|---|
| Direct | 1400 B | 3.1-3.2 Gbit/s | 2.2-2.3 Gbit/s | 3.1-3.2 Gbit/s |
| Direct | 1200 B | 2.6-2.8 Gbit/s | 1.85-1.95 Gbit/s | 2.6-2.8 Gbit/s |
| WireGuard | 1400 B | almost nothing, fragmented | 20-500 Mbit/s, fragmented | 13 Mbit/s, fragmented |
| WireGuard | 1200 B | 1.15 Gbit/s | 1.75-1.9 Gbit/s | 1.75 Gbit/s |
| WireGuard over phantun | 1400 B | 590-650 Mbit/s | 320 Mbit/s, fragmented | 300 Mbit/s, fragmented |
| WireGuard over phantun | 1200 B | 550-570 Mbit/s | 565-580 Mbit/s | 580-595 Mbit/s |

- With one lane, the agent's thread that packs its replies fills a vCPU at about
  200 000 datagrams per second, 2 Gbit/s, while the others read and send for it;
  four lanes carry what the direct link does alone. Over WireGuard and phantun, one
  lane carries as much as four.
- WireGuard carries more under rustyproxy than alone: rustyproxy hands it runs of
  datagrams as single GSO messages, where iperf3 sends one datagram per call.
- A 1400-byte datagram takes 1428 bytes as an IP packet: more than WireGuard's
  default 1420-byte MTU, and with rustyproxy's 22 bytes, more than the 1428 of
  WireGuard over phantun too. The kernel then sends it as two fragments, and at
  these rates most of them are lost, more or fewer from one run to the next. Game
  datagrams usually stay around 1200 bytes, which fit everywhere.

### Tuning the hosts

- **UDP buffers.** phantun keeps the default 208 KB socket buffers, and its sockets
  were overflowing (millions of drops). Raising the defaults took TCP over the bare
  tunnel from 200 to 350 Mbit/s, and UDP from 340 to 400 Mbit/s before loss.
- **BBR.** On a quiet home connection, cubic and BBR are close (BBR adds about 25 %
  to the proxied upload). When the home connection is busy, cubic collapses (150 to
  520 Mbit/s from one minute to the next during a download) where BBR holds.
- **No `fq` qdisc.** BBR paces by itself since Linux 4.13. `fq` limits each flow to
  100 queued packets, and all of phantun's traffic is a single flow: under load,
  `fq` dropped tens of thousands of packets that `fq_codel` lets through.

```nix
boot.kernel.sysctl = {
  "net.core.rmem_default" = 8388608;
  "net.core.wmem_default" = 8388608;
  "net.core.rmem_max" = 33554432;
  "net.core.wmem_max" = 33554432;
  "net.core.default_qdisc" = "fq_codel";
  "net.ipv4.tcp_congestion_control" = "bbr";
};
```

## Development

```sh
nix develop          # or any Rust >= 1.92
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

`nix flake check` also builds the package and boots client, edge, agent and backend
VMs to check what upstreams see over IPv4 and IPv6, that clients' UDP bypasses the
edge's kernel through AF_XDP and has its new flows limited there, that agent and
edge reload without restarting, and that the edge limits a connection flood.

Miri runs the unit tests under both of its aliasing models. It cannot make system
calls: those of `src/udp.rs` go to a stand-in kernel, `src/udp/kernel.rs`, which
reads and writes through message headers as Linux does, and tests needing real
sockets are skipped.

```sh
nix develop .#miri -c cargo miri test --bin rustyproxy
MIRIFLAGS=-Zmiri-tree-borrows nix develop .#miri -c cargo miri test --bin rustyproxy
```

Dependencies: `tokio` (TCP and timers), `socket2` (socket options; also used by
tokio), `libc` (`splice`, `recvmmsg`, `sendmmsg`, `epoll`, io_uring's, AF_XDP's and
`bpf`'s system calls, `sigwait`), `serde` and `serde_json` (configuration). The
io_uring, AF_XDP and XDP code used is small enough to be written here, in
`src/uring.rs` and `src/xdp/`, rather than taken from crates or built with an eBPF
toolchain. With their own dependencies that makes 16 crates
built on Linux, 5 of them only at build time for serde's derive.

## License

GNU Affero General Public License v3.0 only, see [LICENSE](LICENSE).
