#!/bin/sh
# Routing for "transparent" upstreams: upstream replies addressed to a client IP are
# delivered to rustyproxy instead of being routed to the internet.
#
# Connections opened by rustyproxy carry MARK (the agent's "mark" setting) and get it
# saved in conntrack. Their replies, coming back from a container bridge or from a
# local server, get REPLY_MARK, which routes them to the local table TABLE.
#
# usage: transparent-routing.sh up|down [MARK] [REPLY_MARK] [TABLE]
set -eu
action=${1:?up or down}
mark=${2:-123}
reply=${3:-124}
table=${4:-100}

down() {
	nft delete table inet rustyproxy 2>/dev/null || true
	for family in -4 -6; do
		ip "$family" rule del pref 100 fwmark "$reply" lookup "$table" 2>/dev/null || true
		ip "$family" route del local default dev lo table "$table" 2>/dev/null || true
	done
}

case $action in
up)
	# Leftovers of an interrupted run would make the commands below fail.
	down
	nft -f - <<NFT
table inet rustyproxy {
	chain output {
		type route hook output priority mangle; policy accept;
		meta mark $mark ct mark set $mark
		ct mark $mark meta mark != $mark meta mark set $reply
	}
	# After reverse path filters (iptables' at priority mangle, the NixOS firewall's
	# at mangle + 10), which would otherwise check the source against the local table.
	chain prerouting {
		type filter hook prerouting priority filter; policy accept;
		ct mark $mark meta mark set $reply
	}
}
NFT
	for family in -4 -6; do
		# Ahead of rules routing by source, such as VPN tables of container bridges.
		ip "$family" rule add pref 100 fwmark "$reply" lookup "$table"
		ip "$family" route add local default dev lo table "$table"
	done
	;;
down)
	down
	;;
*)
	echo "usage: $0 up|down [MARK] [REPLY_MARK] [TABLE]" >&2
	exit 2
	;;
esac
