# Boots a client, two edges, an agent and a backend and checks, over IPv4 and IPv6,
# what address upstreams see: the client's for transparent upstreams (behind the
# agent or on the agent itself), through either edge, the agent's otherwise. The
# first edge takes UDP from clients through AF_XDP, and limits new UDP flows itself
# there. The second reaches the agent through a tunnel of its own, which serves it
# only some services, until a reload of the agent adds the last one. Then reloads
# the edge, and floods it with new connections.
#
# The test driver numbers nodes alphabetically and gives node N the addresses
# 192.168.V.N and 2001:db8:V::N on each of its VLANs V.
{ pkgs, module }:

let
  inherit (pkgs) lib;

  # Answers every TCP connection and UDP datagram with the address it came from.
  # usage: whoami PORT [IPV4 IPV6]
  whoami = pkgs.writers.writePython3Bin "whoami" { } ''
    import socket
    import sys
    import threading

    port = int(sys.argv[1])
    binds = sys.argv[2:] or ["0.0.0.0", "::"]


    def serve(family, kind, address):
        server = socket.socket(family, kind)
        # An IPv6 address may still be tentative when this starts.
        server.setsockopt(socket.IPPROTO_IP, socket.IP_FREEBIND, 1)
        if family == socket.AF_INET6:
            server.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        server.bind((address, port))
        if kind == socket.SOCK_DGRAM:
            while True:
                _, peer = server.recvfrom(64)
                server.sendto(peer[0].encode(), peer)
        server.listen()
        while True:
            conn, peer = server.accept()
            conn.recv(64)
            conn.sendall(peer[0].encode())
            conn.close()


    for family, address in zip((socket.AF_INET, socket.AF_INET6), binds):
        for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
            args = (family, kind, address)
            threading.Thread(target=serve, args=args).start()
  '';

  query = pkgs.writers.writePython3Bin "query" { } ''
    import socket
    import sys
    import time

    proto, host, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    kind = socket.SOCK_STREAM if proto == "tcp" else socket.SOCK_DGRAM
    for attempt in range(5):
        with socket.socket(family, kind) as s:
            s.settimeout(2)
            try:
                s.connect((host, port))
                s.send(b"hi")
                reply = s.recv(64).decode()
                if reply:
                    print(reply)
                    break
            except OSError:
                pass
        time.sleep(1)
    else:
        sys.exit(f"no reply from {host} port {port}")
  '';

  # Opens COUNT connections or UDP flows at once and prints how many got through in
  # a second.
  # usage: flood tcp|udp HOST PORT COUNT
  flood = pkgs.writers.writePython3Bin "flood" { } ''
    import socket
    import sys
    import time

    proto, host, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
    kind = socket.SOCK_STREAM if proto == "tcp" else socket.SOCK_DGRAM
    sockets = []
    for _ in range(int(sys.argv[4])):
        s = socket.socket(socket.AF_INET, kind)
        s.setblocking(False)
        s.connect_ex((host, port))
        if kind == socket.SOCK_DGRAM:
            s.send(b"hi")
        sockets.append(s)
    time.sleep(1)
    through = 0
    for s in sockets:
        try:
            if kind == socket.SOCK_STREAM:
                s.getpeername()
            else:
                s.recv(64)
            through += 1
        except OSError:
            pass
    print(through)
  '';

  whoamiService = args: {
    wantedBy = [ "multi-user.target" ];
    serviceConfig.ExecStart = "${whoami}/bin/whoami ${args}";
  };

  # Edge ports of the services.
  ports = {
    remote = 7000;
    local = 7001;
    plain = 7002;
  };

  # Every service over both protocols.
  bothProtocols =
    f:
    lib.concatMap (
      id:
      map (f id) [
        "tcp"
        "udp"
      ]
    ) (lib.attrNames ports);

  agentServices =
    routes:
    bothProtocols (
      id: protocol: {
        inherit id protocol;
        upstreams = routes.${id};
      }
    );
  upstreams =
    transparent:
    map (address: {
      inherit address transparent;
    });
  routes = {
    remote = upstreams true [
      "192.168.2.2:7000"
      "[2001:db8:2::2]:7000"
    ];
    local = upstreams true [
      "192.168.2.1:7001"
      "[2001:db8:2::1]:7001"
    ];
    plain = upstreams false [ "192.168.2.2:7000" ];
  };

  # Each edge listens for every service.
  edgeServices = bothProtocols (
    id: protocol: {
      inherit id protocol;
      listen = [ "[::]:${toString ports.${id}}" ];
    }
  );
in
pkgs.testers.runNixOSTest {
  name = "rustyproxy";

  nodes = {
    # 1
    agent = {
      imports = [ module ];
      # The second edge's link is VLAN 4.
      virtualisation.vlans = [
        1
        2
        4
      ];
      networking.useNetworkd = true;
      networking.nftables.enable = true;
      networking.firewall = {
        allowedTCPPorts = [ 5689 ];
        allowedUDPPorts = [ 5689 ];
      };
      # A UDP server on the agent itself must bind the upstream address: a wildcard
      # socket would answer from whatever address routes to the client.
      systemd.services.whoami = whoamiService "7001 192.168.2.1 2001:db8:2::1";
      services.rustyproxy = {
        enable = true;
        transparent.enable = true;
        settings = {
          role = "agent";
          tunnels = {
            edge = {
              address = "192.168.1.1:5689";
              services = lib.attrNames ports;
            };
            edge2 = {
              address = "192.168.4.1:5689";
              services = [
                "remote"
                "local"
              ];
            };
          };
          services = agentServices routes;
        };
      };
      # "plain" turns transparent, IPv4 only, and reaches the second edge too.
      specialisation.reload.configuration = {
        services.rustyproxy.settings = {
          services = lib.mkForce (
            agentServices (routes // { plain = upstreams true [ "192.168.2.2:7000" ]; })
          );
          tunnels.edge2.services = lib.mkForce (lib.attrNames ports);
        };
      };
    };

    # 2
    backend = {
      virtualisation.vlans = [ 2 ];
      # The agent routes client addresses, like a container bridge does; metric 1
      # beats the default route of the test driver's own network.
      networking.defaultGateway = {
        address = "192.168.2.1";
        interface = "eth1";
        metric = 1;
      };
      networking.defaultGateway6 = {
        address = "2001:db8:2::1";
        interface = "eth1";
        metric = 1;
      };
      networking.firewall.enable = false;
      systemd.services.whoami = whoamiService "7000";
    };

    # 3
    client = {
      virtualisation.vlans = [ 3 ];
      environment.systemPackages = [
        flood
        query
      ];
    };

    # 4
    edge = {
      imports = [ module ];
      virtualisation.vlans = [
        1
        3
      ];
      networking.nftables.enable = true;
      services.rustyproxy = {
        enable = true;
        openFirewall = true;
        settings = {
          role = "edge";
          agents.agent = "192.168.1.1:5689";
          # The clients' VLAN.
          xdp = [ "eth2" ];
          services = edgeServices;
        };
      };
      # "plain" on a second port too.
      specialisation.reload.configuration = {
        services.rustyproxy.settings.services = [
          {
            id = "plain";
            protocol = "tcp";
            listen = [ "[::]:7003" ];
          }
        ];
      };
    };

    # 5
    edge2 = {
      imports = [ module ];
      virtualisation.vlans = [
        3
        4
      ];
      services.rustyproxy = {
        enable = true;
        openFirewall = true;
        settings = {
          role = "edge";
          agents.agent = "192.168.4.1:5689";
          services = edgeServices;
        };
      };
    };
  };

  testScript = ''
    start_all()
    agent.wait_for_unit("rustyproxy.service")
    agent.wait_for_open_port(7001, "192.168.2.1")
    agent.wait_for_open_port(7001, "2001:db8:2::1")
    backend.wait_for_open_port(7000)
    for node in [edge, edge2]:
        node.wait_for_unit("rustyproxy.service")
        node.wait_until_succeeds("ss -Htln sport = :7000 | grep -q .")

    # Edge n is at 192.168.3.n and 2001:db8:3::n.
    def check(n, port, seen_v4, seen_v6):
        for edge_ip, seen in [(f"192.168.3.{n}", seen_v4), (f"2001:db8:3::{n}", seen_v6)]:
            for proto in ["tcp", "udp"]:
                with subtest(f"{proto} to {edge_ip} port {port}"):
                    out = client.succeed(f"query {proto} {edge_ip} {port}").strip()
                    assert out == seen, f"upstream saw {out}, expected {seen}"

    for n in [4, 5]:
        check(n, 7000, "192.168.3.3", "2001:db8:3::3")
        check(n, 7001, "192.168.3.3", "2001:db8:3::3")
    check(4, 7002, "192.168.2.1", "192.168.2.1")

    with subtest("the second edge only reaches the services of its tunnel"):
        for proto in ["tcp", "udp"]:
            client.fail(f"query {proto} 192.168.3.5 7002")

    with subtest("UDP from clients bypasses the edge's kernel through AF_XDP"):
        edge.succeed("journalctl -u rustyproxy | grep -q 'xdp on eth2'")

        # Through the kernel, each query takes two datagrams in: the client's, and the
        # agent's reply; through AF_XDP, only the agent's. Addresses that came up after
        # the edge started are taken within seconds.
        def bypassed(edge_ip):
            edge.succeed("nstat -n")
            for _ in range(5):
                client.succeed(f"query udp {edge_ip} 7002")
            counted = edge.succeed("nstat -z UdpInDatagrams Udp6InDatagrams | awk 'NR>1 {n += $2} END {print n}'")
            return int(counted) == 5

        for edge_ip in ["192.168.3.4", "2001:db8:3::4"]:
            retry(lambda _: bypassed(edge_ip), timeout_seconds=30)

    with subtest("the edge rate-limits new UDP flows per address through AF_XDP"):
        # Until the client's budget is full again: a burst of 20.
        client.succeed("sleep 2")
        through = int(client.succeed("flood udp 192.168.3.4 7002 200"))
        assert 20 <= through <= 22, f"{through} flows got through"

    with subtest("the agent reloads its configuration in place"):
        pid = agent.succeed("systemctl show -P MainPID rustyproxy")
        agent.succeed("/run/booted-system/specialisation/reload/bin/switch-to-configuration test")
        agent.wait_until_succeeds("journalctl -u rustyproxy | grep -q 'configuration reloaded'")
        assert agent.succeed("systemctl show -P MainPID rustyproxy") == pid
        for edge_ip in ["192.168.3.4", "192.168.3.5"]:
            for proto in ["tcp", "udp"]:
                out = client.succeed(f"query {proto} {edge_ip} 7002").strip()
                assert out == "192.168.3.3", f"upstream saw {out} through {edge_ip}"

    with subtest("the edge reloads its configuration in place"):
        pid = edge.succeed("systemctl show -P MainPID rustyproxy")
        edge.succeed("/run/booted-system/specialisation/reload/bin/switch-to-configuration test")
        edge.wait_until_succeeds("journalctl -u rustyproxy | grep -q 'configuration reloaded'")
        assert edge.succeed("systemctl show -P MainPID rustyproxy") == pid
        out = client.succeed("query tcp 192.168.3.4 7003").strip()
        assert out == "192.168.3.3", f"upstream saw {out} through the new port"

    with subtest("the edge rate-limits new connections per address"):
        connected = int(client.succeed("flood tcp 192.168.3.4 7000 200"))
        assert 10 <= connected < 100, f"{connected} connections got through"

    with subtest("the edge logs the UDP flows it refused"):
        edge.wait_until_succeeds("journalctl -u rustyproxy | grep -q 'over the limit per address'")
  '';
}
