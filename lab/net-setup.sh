#!/bin/bash
# Lab network inside the Colima VM.
#
# ARTEX's egress proxy never lets an agent reach Docker bridge subnets, bridge
# gateways or loopback, and reaches private addresses only when an operator puts
# them in scope. So the target lives on its own address, 10.66.0.10, on a dummy
# interface in the VM. Target containers publish their port on that address only.
# Everything else on that address (the VM's sshd, for instance) is dropped, so
# putting 10.66.0.10 in scope exposes the target and nothing else.
#
# Re-run after every `colima start`: the VM forgets the interface on restart.
set -euo pipefail

LAB_IP=${LAB_IP:-10.66.0.10}
LAB_PORTS=${LAB_PORTS:-80}

colima ssh -- sudo sh -euc "
  ip link show lab0 >/dev/null 2>&1 || ip link add lab0 type dummy
  ip addr replace $LAB_IP/32 dev lab0
  ip link set lab0 up
  # Published ports reach containers via DNAT + FORWARD, not INPUT, so this only
  # blocks services the VM itself listens on (sshd, docker-proxy fallbacks).
  iptables -N LAB_IN 2>/dev/null || iptables -F LAB_IN
  for p in $(echo "$LAB_PORTS" | tr , ' '); do iptables -A LAB_IN -p tcp --dport \$p -j RETURN; done
  iptables -A LAB_IN -j DROP
  iptables -C INPUT -d $LAB_IP -j LAB_IN 2>/dev/null || iptables -I INPUT -d $LAB_IP -j LAB_IN
"
echo "lab address $LAB_IP ready (open ports: $LAB_PORTS)"
