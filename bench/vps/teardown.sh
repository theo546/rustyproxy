#!/usr/bin/env bash
# Removes what setup.sh and the runs installed, and brings the edge's CPUs back
# online. The sysctls stay in effect until the next reboot.
source "$(dirname "$0")/common.sh"
on "$EDGE" 'for cpu in /sys/devices/system/cpu/cpu[1-9]*; do echo 1 > $cpu/online; done'
for host in "${HOSTS[@]}"; do
  on "$host" "for unit in \$(systemctl list-units --all --plain --no-legend 'rpbench-*' \
      | cut -d' ' -f1); do systemctl stop \$unit; systemctl reset-failed \$unit 2>/dev/null; done
    for link in rpwg rpph rprt rpmi; do ip link del \$link 2>/dev/null; done
    modprobe -r mimic 2>/dev/null
    nft delete table inet rpbench 2>/dev/null
    rm -rf $OPT /etc/sysctl.d/90-rpbench.conf; true"
done
