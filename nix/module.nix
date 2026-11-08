{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.services.rustyproxy;
  settingsFormat = pkgs.formats.json { };
  # nftables never sees what the edge takes through XDP: the edge applies limits.*
  # to it itself, unless the settings give their own xdp_limits.
  settings =
    lib.optionalAttrs (useXdp && useLimits) {
      xdp_limits = {
        per_address = limits.perAddress;
        per_port = limits.perPort;
      };
    }
    // cfg.settings;
  # Checked at build time: a configuration the proxy refuses never gets deployed.
  configFile = pkgs.runCommand "rustyproxy.json" { } ''
    json=${settingsFormat.generate "rustyproxy.json" settings}
    ${lib.getExe cfg.package} --check $json
    cp $json $out
  '';
  isAgent = cfg.settings.role == "agent";
  inherit (cfg) limits transparent;
  useLimits = limits.enable && !isAgent;
  useXdp = !isAgent && (cfg.settings.xdp or [ ]) != [ ];

  port = address: lib.toInt (lib.last (lib.splitString ":" address));
  # Minecraft services are TCP.
  listenPorts =
    transport:
    lib.optionals (!isAgent) (
      lib.unique (
        map port (
          lib.concatMap (service: service.listen) (
            lib.filter (
              service: (if service.protocol == "udp" then "udp" else "tcp") == transport
            ) cfg.settings.services
          )
        )
      )
    );
  # Sorted: the agent tells its tunnels apart by address, so renaming one reloads it.
  tunnelAddresses = lib.optionals isAgent (
    lib.sort lib.lessThan (lib.catAttrs "address" (lib.attrValues cfg.settings.tunnels))
  );
  boundPorts = if isAgent then map port tunnelAddresses else listenPorts "tcp" ++ listenPorts "udp";

  capabilities =
    lib.optional (lib.any (port: port < 1024) boundPorts) "CAP_NET_BIND_SERVICE"
    ++ lib.optional transparent.enable "CAP_NET_RAW"
    # Loading the XDP program and its maps, attaching it, and AF_XDP sockets.
    ++ lib.optionals useXdp [
      "CAP_BPF"
      "CAP_NET_ADMIN"
      "CAP_NET_RAW"
    ];

  # Connections opened by the agent carry `mark`, saved in conntrack. Their replies,
  # coming back from a container bridge or from a local server, get `replyMark`,
  # which routes them to a table delivering everything locally.
  transparentRules =
    let
      mark = toString cfg.settings.mark;
      replyMark = toString transparent.replyMark;
    in
    ''
      chain output {
        type route hook output priority mangle; policy accept;
        meta mark ${mark} ct mark set ${mark}
        ct mark ${mark} meta mark != ${mark} meta mark set ${replyMark}
      }

      # After the firewall's reverse path filter (priority mangle + 10), which would
      # otherwise check the source against the local table.
      chain prerouting {
        type filter hook prerouting priority filter; policy accept;
        ct mark ${mark} meta mark set ${replyMark}
      }
    '';

  # One token bucket per client address (or IPv6 /64) and one per port. Packets of
  # established connections and flows are not "new" and never counted.
  limitRules =
    let
      ports =
        map (port: "tcp . ${toString port}") (listenPorts "tcp")
        ++ map (port: "udp . ${toString port}") (listenPorts "udp");
      over = rate: "limit rate over ${toString rate}/second burst ${toString (2 * rate)} packets";
    in
    ''
      set clients4 { type ipv4_addr; flags dynamic, timeout; timeout 1m; size 65536; }
      set clients6 { type ipv6_addr; flags dynamic, timeout; timeout 1m; size 65536; }
      set ports { type inet_proto . inet_service; flags dynamic, timeout; timeout 1m; size 1024; }

      chain input {
        type filter hook input priority filter - 1; policy accept;
        ct state new meta l4proto . th dport { ${lib.concatStringsSep ", " ports} } jump flood
      }

      chain flood {
        update @clients4 { ip saddr ${over limits.perAddress} } drop
        update @clients6 { ip6 saddr & ffff:ffff:ffff:ffff:: ${over limits.perAddress} } drop
        update @ports { meta l4proto . th dport ${over limits.perPort} } drop
      }
    '';
in
{
  options.services.rustyproxy = {
    enable = lib.mkEnableOption "rustyproxy, a TCP/UDP game proxy";

    package = lib.mkOption {
      type = lib.types.package;
      default = pkgs.callPackage ./package.nix { };
      defaultText = lib.literalExpression "pkgs.callPackage ./package.nix { }";
      description = "The rustyproxy package to use.";
    };

    settings = lib.mkOption {
      inherit (settingsFormat) type;
      description = ''
        Configuration of this node, written to /etc/rustyproxy.json. See the README
        for the format of edge and agent configurations. Changes are reloaded in
        place, except new tunnel addresses on an agent, or new `udp_threads`,
        `udp_io_uring` or `xdp`, which restart it.
      '';
      example = lib.literalExpression ''
        {
          role = "edge";
          agents.home = "10.100.0.2:5689";
          services = [
            { id = "minecraft"; protocol = "minecraft"; listen = [ "[::]:25565" ]; }
            { id = "gmod"; protocol = "udp"; listen = [ "[::]:27015" ]; }
          ];
        }
      '';
    };

    openFirewall = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Open the ports the edge listens on.";
    };

    limits = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = config.networking.nftables.enable;
        defaultText = lib.literalExpression "config.networking.nftables.enable";
        description = ''
          Rate-limit new TCP connections and UDP flows on an edge's ports with
          nftables, before they reach the tunnel. Players already connected are not
          affected. Only applies to edges. With `xdp`, the edge limits the UDP it
          takes that way itself, through its `xdp_limits` setting.
        '';
      };
      perAddress = lib.mkOption {
        type = lib.types.ints.positive;
        default = 10;
        description = ''
          New connections and flows per second from one IPv4 address or IPv6 /64,
          in bursts of up to twice as many.
        '';
      };
      perPort = lib.mkOption {
        type = lib.types.ints.positive;
        default = 1000;
        description = ''
          New connections and flows per second on one port, all clients together,
          in bursts of up to twice as many.
        '';
      };
    };

    transparent = {
      enable = lib.mkEnableOption ''
        routing for transparent upstreams on the agent, so that upstream replies
        addressed to client IPs come back to rustyproxy. Sets the `mark` setting to
        123 unless given
      '';
      replyMark = lib.mkOption {
        type = lib.types.ints.u32;
        default = 124;
        description = "Firewall mark given to replies of transparent connections.";
      };
      table = lib.mkOption {
        type = lib.types.ints.u32;
        default = 100;
        description = "Routing table delivering marked replies locally.";
      };
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = transparent.enable -> isAgent && config.systemd.network.enable;
        message = "services.rustyproxy.transparent applies to agents using systemd-networkd.";
      }
      {
        assertion = transparent.enable || useLimits -> config.networking.nftables.enable;
        message = "services.rustyproxy.transparent and limits need networking.nftables.enable.";
      }
      {
        assertion = transparent.enable -> cfg.settings.mark != transparent.replyMark;
        message = "services.rustyproxy.transparent.replyMark must differ from the mark setting.";
      }
    ];

    services.rustyproxy.settings.mark = lib.mkIf transparent.enable (lib.mkDefault 123);

    # Weaker than mkDefault: any other definition wins, without conflicting.
    boot.kernel.sysctl = {
      # Lets the agent accept the tunnel header inside the SYN of edge connections.
      "net.ipv4.tcp_fastopen" = lib.mkIf isAgent (lib.mkOverride 1100 3);
      # Lets UDP sockets grow their buffers without CAP_NET_ADMIN.
      "net.core.rmem_max" = lib.mkOverride 1100 8388608;
      "net.core.wmem_max" = lib.mkOverride 1100 8388608;
    };

    networking.firewall = lib.mkIf cfg.openFirewall {
      allowedTCPPorts = listenPorts "tcp";
      allowedUDPPorts = listenPorts "udp";
    };

    networking.nftables.tables.rustyproxy = lib.mkIf (transparent.enable || useLimits) {
      family = "inet";
      content =
        lib.optionalString transparent.enable transparentRules + lib.optionalString useLimits limitRules;
    };

    # The usual name of lo's network, so that it merges with any other definition:
    # networkd applies a single .network file per link.
    systemd.network.networks."40-lo" = lib.mkIf transparent.enable {
      matchConfig.Name = "lo";
      # Ahead of rules routing by source, such as VPN tables of container bridges.
      routingPolicyRules = [
        {
          FirewallMark = transparent.replyMark;
          Table = transparent.table;
          Family = "both";
          Priority = 100;
        }
      ];
      routes =
        map
          (destination: {
            Type = "local";
            Destination = destination;
            Table = transparent.table;
          })
          [
            "0.0.0.0/0"
            "::/0"
          ];
    };

    environment.etc."rustyproxy.json".source = configFile;

    systemd.services.rustyproxy = {
      description = "rustyproxy ${cfg.settings.role}";
      wantedBy = [ "multi-user.target" ];
      wants = [ "network-online.target" ];
      after = [ "network-online.target" ];
      # Keeps retrying while the private link comes up at boot.
      startLimitIntervalSec = 0;
      reloadTriggers = [ configFile ];
      restartTriggers = tunnelAddresses ++ [
        (cfg.settings.udp_threads or null)
        (cfg.settings.udp_io_uring or null)
        (cfg.settings.xdp or null)
      ];
      serviceConfig = {
        ExecStart = "${lib.getExe cfg.package} /etc/rustyproxy.json";
        ExecReload = "${pkgs.coreutils}/bin/kill -HUP $MAINPID";
        Restart = "always";
        RestartSec = 2;

        # Also implies NoNewPrivileges, ProtectSystem=strict, PrivateTmp,
        # RestrictSUIDSGID and RemoveIPC. With the system call filter and no other
        # capabilities, the clock, hostname, kernel and cgroup settings are moot.
        DynamicUser = true;
        AmbientCapabilities = capabilities;
        # AF_XDP sockets lock their frames in memory.
        LimitMEMLOCK = lib.mkIf useXdp "infinity";
        LockPersonality = true;
        MemoryDenyWriteExecute = true;
        PrivateDevices = true;
        ProcSubset = "pid";
        ProtectHome = true;
        ProtectProc = "invisible";
        # AF_UNIX for nscd, through which NixOS resolves host names; AF_NETLINK for
        # the addresses of XDP's interfaces.
        RestrictAddressFamilies = [
          "AF_INET"
          "AF_INET6"
          "AF_UNIX"
        ]
        ++ lib.optionals useXdp [
          "AF_NETLINK"
          "AF_XDP"
        ];
        RestrictNamespaces = true;
        SystemCallArchitectures = "native";
        SystemCallFilter = [
          "@system-service"
          "~@privileged"
        ]
        ++ lib.optional useXdp "bpf";
      };
    };
  };
}
