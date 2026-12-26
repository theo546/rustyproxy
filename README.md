# rustyproxy

TCP/UDP proxy for services on private networks. An **edge** on a public machine
accepts clients and forwards their traffic over a private link, such as WireGuard,
carried as fake TCP where UDP fares badly, to **agents** next to the servers. An
agent picks an upstream server and, if asked, shows it the client's real address.

```
                               ┌── private link ──> agent (home server) ──> servers
clients ──> edge (public VPS) ─┤
                               └── private link ──> agent (other host) ───> servers
```

- TCP and UDP, IPv4 and IPv6, any number of services and agents.
- Minecraft Java routing by the hostname players connect to, across agents too,
  with a message for players when a server or a whole agent is down.
- Upstream failover by priority, with recently failed upstreams tried last.
- Real client addresses for upstreams: PROXY protocol v1/v2 (v2 for UDP too), or
  transparent connections spoofing the client address.
- Configuration reloaded in place, without dropping clients.
- Optionally, UDP on the edge bypasses the kernel's network stack, through AF_XDP.
- One binary of about 1 MB, using a few MB of RAM at rest and tens under heavy load.

## How it works

Traffic crosses the link between edge and agent unencrypted, behind a small header
giving the service, the client's address and the address it reached: the link must be
private and authenticated, as WireGuard is. What reaches one of an agent's tunnels,
with any client address, reaches only that tunnel's services: bind each tunnel to the
agent's address on the link to the edges it serves.

- **TCP**: one connection to the agent per client connection, starting with the
  header, then `splice(2)`: the kernel moves the bytes without copying them to
  userspace. With TCP Fast Open (`net.ipv4.tcp_fastopen = 3` on the agent's host),
  the header rides in the SYN, so the extra hop costs no round trip.
- **UDP**: the edge keeps no state. Datagrams travel as records (header, length,
  payload), and replies come back with the header telling the edge where to send
  them, accepted only from the agents' addresses. Records received together share
  datagrams up to the path MTU, as WireGuard and its tunnels pay per packet; nothing
  waits to fill one. The agent opens one upstream socket per client flow, closed
  after `udp_timeout_secs` of silence.
- **UDP threads**: the edge spreads clients over `udp_threads` lanes, each going to
  one agent thread (one per CPU). A thread busy more than three quarters of the time
  hands flows over to the others, and packs their replies with its own. System
  calls are batched: `recvmmsg`/`sendmmsg`, GSO, GRO, and io_uring on the agent.
- **AF_XDP**: with `xdp`, UDP datagrams for the edge's listeners go from the network
  card straight to the lanes, past the kernel's network stack and nftables (hence
  `xdp_limits`), and the replies to those clients go back the same way. The kernel
  still carries fragments, replies larger than the MTU and clients not met yet. The
  XDP program goes away when the edge stops.

## Configuration

Both roles read one JSON file: `rustyproxy config.json`. `rustyproxy --check
config.json` validates it without starting. Edge and agent match services by `id`
and transport, so a TCP and a UDP service can share an id, like `gmod` below.

On `SIGHUP`, both roles reload the file. New connections and flows follow it; open
TCP connections stay where they are, and so do UDP flows unless their service moves
to another agent. An invalid file, a listener that cannot bind or a host name that
does not resolve leaves the running configuration in place (`--check` only catches
the first). An edge opens and closes listeners as needed; settings marked so below
need a restart.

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
| `services[].protocol` | `tcp`, `udp` or `minecraft`, which reads the handshake to pick the agent; the agent then routes the hostname to an upstream. |
| `services[].listen` | Addresses (IP and port) to listen on. `[::]` also accepts IPv4 unless `net.ipv6.bindv6only` is set. UDP replies leave from the address the client sent to, so a wildcard works on hosts with several addresses. |
| `services[].agent` | Agent to forward to. Can be left out when there is only one. |
| `services[].hosts` | For `minecraft`: agents by hostname, case-insensitive. Other hostnames go to `agent`. |
| `udp_threads` | UDP lanes, 1 by default. One lane sends the fewest packets, which WireGuard and fake TCP tunnels pay for; more raise the UDP ceiling over links that do not, see [Performance](#performance). Restart. |
| `xdp` | Network interfaces whose UDP datagrams to the listeners go through AF_XDP, none by default; receive queue *n* goes to lane *n* % `udp_threads`. Needs `CAP_BPF`, `CAP_NET_ADMIN`, `CAP_NET_RAW`, 4 MiB of locked memory per queue and an MTU of at most 1778; otherwise the edge says why and carries everything through the kernel. These datagrams bypass nftables, iptables and conntrack: replies to UDP leaving the host from a listened port, as a masqueraded torrent client's uTP and DHT do, would go to the edge too. Restart. |
| `xdp_limits` | `{"per_address": 10, "per_port": 1000}`: new UDP flows per second through `xdp`, from one IPv4 address or IPv6 /64 and to one port, in bursts of twice as many; none by default. Datagrams of new flows over a limit are dropped and counted in the log each minute. A flow counts from its first datagram (conntrack waits for a reply); a lane remembers 16384, then forgets the quieter half. |

### Agent

```json
{
  "role": "agent",
  "tunnels": {
    "eu": { "address": "10.100.0.2:5689", "services": ["minecraft", "gmod"] },
    "us": { "address": "10.103.0.2:5689", "services": ["gmod"] }
  },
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
| `tunnels` | Where edges reach the agent, by name: an `address` (IP and port) to listen on, TCP and UDP, and the ids of the `services` reached through it, TCP and UDP alike. Connections and datagrams for other services are dropped; an empty list drops them all. Every service needs a tunnel. New addresses take a restart, lists only a reload. |
| `mark` | Firewall mark of transparent sockets, which routes their replies back, see [Transparent upstreams](#transparent-upstreams). |
| `udp_timeout_secs` | Idle time after which a UDP flow is closed, 60 by default. |
| `udp_max_flows` | Most UDP flows open at once, all services and threads together, 16384 by default. Beyond, the thread that needs room closes the half of its flows quiet the longest, which spares players: they send all the time. |
| `udp_threads` | UDP threads, one per CPU by default. Restart. |
| `udp_io_uring` | io_uring for upstream UDP sockets, `true` by default. Needs Linux 5.18; where io_uring is unavailable, as under Docker's default seccomp profile, the agent says so at start and makes one system call per socket. Restart. |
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

Logs go to stderr, at the level of `RUSTYPROXY_LOG=error|warn|info|debug` (`info` by
default), passed to the journal under systemd. Every minute, agents log each service
that had any activity:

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
  inputs.rustyproxy.url = "github:theo546/rustyproxy";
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
              tunnels.eu = {
                address = "10.100.0.2:5689";
                services = [ "minecraft" ];
              };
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
system sets them otherwise. It runs `--check` when the system is built, so a
configuration the proxy would refuse never gets deployed. Configuration changes
reload the service, restarting an agent only for new tunnel addresses.

- `openFirewall` opens the ports an edge listens on. An agent's tunnel ports are for
  the private interfaces to open, for example with `networking.firewall.interfaces.wg0`.
- With nftables, edges rate-limit new connections and UDP flows in the kernel,
  before anything reaches the tunnel: by default 10 per second from one IPv4
  address or IPv6 /64 and 1000 per second per port, in bursts of twice as many.
  Clients already connected are never limited. See `limits.*`.
- An edge with `xdp` gets the capabilities, the `bpf` system call and the locked
  memory it needs, and applies the limits above itself, with `xdp_limits`, to the
  datagrams nftables no longer sees.
- `transparent.enable` sets up the routing of [transparent
  upstreams](#transparent-upstreams) and grants `CAP_NET_RAW`. It needs nftables and
  systemd-networkd (`networking.useNetworkd`).

### Docker

```sh
docker run -d --name rustyproxy --network host -v ./config:/config:ro \
  ghcr.io/theo546/rustyproxy
docker kill -s HUP rustyproxy   # reload ./config/config.json
```

- The image is for x86_64 and arm64. `latest` follows the main branch, and each
  [release](https://github.com/theo546/rustyproxy/releases) has its own, by version,
  and the binaries, to run without Docker. `docker build -t rustyproxy .` builds it.
- Mount the directory, not the file: editors replace the file, and a mounted file
  would stay the old one.
- The image holds only the static binary. On the host, set `net.ipv4.tcp_fastopen =
  3` on agents, and `net.core.[rw]mem_max` to at least 8 MiB, the tunnel's socket
  buffers.
- Transparent agents need the [routing rules](#transparent-upstreams) on the host;
  Docker's default `NET_RAW` capability covers the rest on Linux 5.17 or later.
- An edge with `xdp` needs `--cap-add BPF --cap-add NET_ADMIN --ulimit memlock=-1`.

Since Docker 25, the default seccomp profile forbids io_uring, whose operations
escape its filtering. Agents then go without it, for about 7 % more CPU. To allow
it, add it to Docker's own profile (Docker 29 or later, again after each upgrade):

```sh
v=$(docker version --format '{{.Server.Version}}')
curl -fsSL https://raw.githubusercontent.com/moby/moby/docker-v$v/vendor/github.com/moby/profiles/seccomp/default.json \
  | jq '.syscalls += [{"names": ["io_uring_setup", "io_uring_enter", "io_uring_register"], "action": "SCMP_ACT_ALLOW"}]' \
  > seccomp.json
docker run -d --name rustyproxy --network host --security-opt seccomp=./seccomp.json \
  -v ./config:/config:ro ghcr.io/theo546/rustyproxy
```

`--security-opt seccomp=unconfined` works too, but filters nothing at all.

## Transparent upstreams

A transparent upstream sees connections coming from the client's address. Its
replies are addressed to the client, so the agent's host must route them back to
rustyproxy rather than to the internet. The NixOS module does it with
`transparent.enable`; elsewhere:

```sh
scripts/transparent-routing.sh up 123     # mark, as in the agent's "mark"
scripts/transparent-routing.sh down 123
```

Connections opened by rustyproxy carry the mark, which nftables copies to conntrack;
packets of those connections coming back get a second mark, routed to a table that
delivers everything locally. This works for upstreams in Docker bridge networks and
on the agent's host alike, without listing subnets. Requirements:

- The upstream must route the client's address through the agent's host: true for
  containers on a bridge of that host, and for the host itself.
- The upstream must listen on the client's address family; list one upstream per
  family, as in the example above.
- A UDP upstream on the agent's host itself must listen on the address configured
  as upstream, not on a wildcard: a wildcard socket answers from whatever address
  routes to the client, which conntrack cannot match.

## Performance

`bench/` holds `rustyproxy-bench`, a load generator with echo servers. After `cargo
build --release --workspace`, `target/release/rustyproxy-bench local
target/release/rustyproxy` runs an edge and an agent on loopback under several
loads; its `udp` and `tcp` subcommands load a remote setup. [`bench/vps`](bench/vps)
holds the scripts behind the measurements between VMs.

### On loopback

Ryzen 9 5900X, edge and agent CPU together:

| Load | Result |
|---|---|
| TCP, 1 connection, echoed | 18-19 Gbit/s, 0.75 core |
| TCP, 8 connections, echoed | 52-55 Gbit/s, 4.7 cores |
| TCP, 200 players, 20 msg/s each | p50 0.1 ms, p99 0.17 ms |
| UDP, 1 flow, 100k packets/s | no loss, p50 0.07 ms, 1.7 cores |
| UDP, 500 players, 66 packets/s each | no loss, p50 0.06-0.07 ms, 0.9 core |
| UDP, 2000 players, 30 packets/s each | no loss, p50 0.1 ms, 1.8-1.9 cores |
| UDP, 1 flow, as fast as possible | 2.1-2.3 Gbit/s, 1.7 cores |
| UDP, 8 flows, as fast as possible | 3.2-4.3 Gbit/s, 3.5-4 cores |

An edge lane reaches one agent thread, which, once busy more than three quarters of
the time, hands some of its flows over to the others (see [How it
works](#how-it-works)). Against a thread keeping all its flows, with datagrams of
300 bytes through one lane:

| Load | Flows spread over threads | One thread only |
|---|---|---|
| 2000 players, 66 packets/s each | no loss, p50 0.8-1.4 ms | 5-9 % loss, p50 130 ms |
| 3000 players, 66 packets/s each | 10 % loss | 40 % loss |
| 2000 players, 30 packets/s each | agent: 1 core | agent: 0.6 core |
| 8 flows, as fast as possible | agent: 2.4-2.6 cores | agent: 0.6 core |

Short of what one thread carries, handing over costs CPU for little: the thread
gives flows away before it is full, and each datagram handed over is copied once
more.

### Between two VMs

- Two Hetzner VMs with 4 shared vCPU (EPYC Genoa, Debian 13, Linux 6.12), in
  Nuremberg and Falkenstein, 2.9 ms apart, [tuned](#tuning-the-hosts).
- The edge on one, limited to 4 or 1 vCPU. The agent on 2 vCPU of the other, 1000
  players simulated from its other 2, each sending 66 datagrams of 300 bytes per
  second to an echo.
- Links: direct, WireGuard, and WireGuard carried as fake TCP by phantun 0.8.1,
  [rustytun](https://github.com/theo546/rustytun) or mimic 0.7.0 (Debian's,
  with its kernel module), MTU 1428 over these three. mimic cannot run beside
  `xdp`: its own XDP program takes the edge's network card.
- Links take turns, over six rounds through the kernel and three with `xdp` or over
  mimic. Values range over the rounds; "≤" gives the worst round's loss, when the
  best lost less than 0.1 %. CPU is the edge VM's as a whole, in cores, its kernel
  and the tunnel included.

Edge on **1 vCPU**, shared with its kernel and the tunnel:

| Link | Loss | p50 | CPU | Loss, `xdp` | p50, `xdp` | CPU, `xdp` |
|---|---|---|---|---|---|---|
| Direct | ≤ 0.28 % | 8.3-9.5 ms | 0.63-0.69 | ≤ 0.011 % | 7.8-7.9 ms | 0.37-0.41 |
| WireGuard | 0.11-3.7 % | 22-37 ms | 0.77-0.80 | ≤ 0.022 % | 8.2-9.7 ms | 0.54-0.58 |
| WG over phantun | 21-46 % | 114-218 ms | 0.86-0.87 | ≤ 8.6 % | 29-55 ms | 0.79-0.82 |
| WG over rustytun | ≤ 1.8 % | 21-33 ms | 0.78-0.80 | ≤ 0.34 % | 9.4-10.6 ms | 0.55-0.57 |
| WG over mimic | 1.8-8.6 % | 32-46 ms | 0.76-0.82 | | | |

Edge on **4 vCPU**:

| Link | Loss | p50 | CPU | Loss, `xdp` | p50, `xdp` | CPU, `xdp` |
|---|---|---|---|---|---|---|
| Direct | ≤ 2 % | 7.7-11.6 ms | 0.67-1.01 | ≤ 0.35 % | 7.9-9 ms | 0.40-0.55 |
| WireGuard | ≤ 1.1 % | 8.9-21 ms | 1.22-1.54 | ≤ 0.6 % | 8.1-10.2 ms | 0.87-1.15 |
| WG over phantun | ≤ 7.6 % | 17-93 ms | 1.58-1.74 | ≤ 5.8 % | 22-38 ms | 1.31-1.36 |
| WG over rustytun | ≤ 1.3 % | 9.6-14 ms | 1.38-1.53 | ≤ 0.42 % | 9.9-11.7 ms | 0.91-1.01 |
| WG over mimic | ≤ 0.03 % | 9.4-14 ms | 1.43-1.59 | | | |

- On 1 vCPU, `xdp` is what lets 1000 players through. Over rustytun, almost nothing
  is lost and the p50 stays within 3 ms of the direct link's; phantun still loses up
  to 8.6 % and adds 21-47 ms, as it moves every packet through a TUN interface and a
  userspace process, where rustytun and mimic rewrite headers in the kernel.
- On 4 vCPU, rustyproxy itself takes 0.45-0.8 of a core on the edge (0.25-0.45 with
  `xdp`) and 0.5-0.8 on the agent. Rounds drift together: in one of them, every link
  lost 0.35-5.8 %.
- At 500 players, every link loses less than 0.2 % on 2 or 1 vCPU (up to 0.8 % on
  4 in the first rounds), at a p50 of 5.6-11 ms.
- At 2000 players, every link loses 20-77 %, phantun the most. The setup gives in,
  not the edge: the agent's VM, which also runs the players and the echo, falls
  behind, and the VMs' network drops a tenth of what it sends to the edge.
- With `udp_threads: 4` on the edge (4 vCPU), phantun loses 25-26 % at a p50 of
  160-183 ms, rather than 0.7-2.8 % and 33-55 ms with one lane: each lane packs only
  its own clients' datagrams, so phantun gets more packets. Over rustytun, which
  costs little per packet, nothing changes: 0-0.01 % lost either way.
- `xdp_limits` costs 27 ns per datagram on a Ryzen 9 5900X, 0.2 % of a core at 1000
  players, and 57 ns per datagram it refuses; a lane's 16384 flows take up to 2 MB.

### Throughput through each link

`iperf3 -c <IP> -p <PORT> -R -u -l 1200 -b 1000m -t 30 -P 5`: 5 UDP flows of
1 Gbit/s, 5 Gbit/s in all, from a server next to the agent to a client next to the
edge (on 4 vCPU), over each link alone, then through rustyproxy. Then TCP through
rustyproxy, 10 s each way:

| Link | UDP, link alone | UDP, through rustyproxy | TCP, up / down |
|---|---|---|---|
| Direct | 2.05-2.56 Gbit/s | 1.97-2.18 Gbit/s | 8-8.3 / 5.1-6.1 Gbit/s |
| WireGuard | 1.16-1.19 Gbit/s | 1.67-1.73 Gbit/s | 1.59 / 1.61 Gbit/s |
| WG over phantun | 0.50-0.55 Gbit/s | 0.58-0.62 Gbit/s | 0.64 / 0.75 Gbit/s |
| WG over rustytun | 0.81-0.89 Gbit/s | 1.14-1.42 Gbit/s | 1.61 / 1.14 Gbit/s |
| WG over mimic | 0.96-1.01 Gbit/s | 1.30-1.38 Gbit/s | 1.44-1.58 / 1.39-1.59 Gbit/s |

- The agent's VM, which sends, fills its 4 vCPU in every run, so this measures what
  each link costs per packet. Through rustyproxy, the agent's thread that packs the
  replies fills a vCPU at about 200 000 datagrams per second, 2 Gbit/s.
- Links carry more through rustyproxy than alone: it hands WireGuard runs of
  datagrams as single GSO messages, where iperf3 sends one datagram per call.
- Datagrams of 1400 bytes do not fit: they take 1450 as IP packets in rustyproxy's
  records, more than the tunnels' 1428-byte MTU and WireGuard's default 1420, so they
  are fragmented and, at these rates, mostly lost (311-316 Mbit/s get through over
  phantun, 1-82 over the others). Game datagrams usually stay around 1200 bytes.

### Tuning the hosts

- **UDP buffers.** phantun keeps the default 208 KB socket buffers, which overflow
  (millions of drops): raising the defaults took it alone from 200 to 350 Mbit/s of
  TCP, and from 340 to 400 Mbit/s of UDP. rustytun and mimic, in the kernel, have
  none.
- **BBR.** Close to cubic on a quiet home connection (about 25 % more proxied
  upload), it holds on a busy one, where cubic collapses (150 to 520 Mbit/s from one
  minute to the next during a download).
- **`fq_codel`, not `fq`.** `fq` limits each flow to 100 queued packets, and a
  tunnel is a single flow: under load, it dropped tens of thousands of phantun's
  packets. BBR paces by itself since Linux 4.13, without `fq`.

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

`nix flake check` also builds the package, runs the two tests its build skips, which
need the CPUs to themselves to get the agent busy, and boots client, agent, backend
and two edge VMs to check what upstreams see over IPv4 and IPv6 through each edge,
that the second edge only reaches its tunnel's services, that clients' UDP bypasses
the first edge's kernel through AF_XDP and has its new flows limited there, that
agent and edge reload without restarting, and that the edge limits a connection
flood.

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
toolchain. That makes 16 crates built on Linux, 5 of them only at build time, for
serde's derive.

## License

GNU Affero General Public License v3.0 only, see [LICENSE](LICENSE).
