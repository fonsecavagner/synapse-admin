#!/usr/bin/env bash
# Synapse Builtin Check: Linux Container Virtual Interfaces (veth / docker / br)
[ -d /sys/class/net ] || exit 0
VETH=$(ls -1 /sys/class/net 2>/dev/null | grep -cE '^(veth|docker|br-|cni|virbr)')
[ "$VETH" -eq 0 ] && exit 0
echo "0 \"Synapse: Container Host Interfaces\" container_ifs=${VETH} Interfaces virtuais de container/bridge: ${VETH}"
