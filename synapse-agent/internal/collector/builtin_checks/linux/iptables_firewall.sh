#!/bin/sh
# Synapse Builtin Check: Linux Firewall (nftables / iptables)
if command -v nft >/dev/null 2>&1; then
  RULES=$(nft list ruleset 2>/dev/null | grep -cE '^\s+(accept|drop|reject|jump|counter|ip |ip6 |tcp |udp )')
  if [ "$RULES" -gt 0 ]; then
    echo "0 \"Synapse: Linux Firewall\" firewall_rules=${RULES} nftables ativo (${RULES} regras)"
    exit 0
  fi
fi
if command -v iptables >/dev/null 2>&1; then
  RULES=$(iptables -S 2>/dev/null | grep -c '^-A ')
  if [ "$RULES" -gt 0 ]; then
    echo "0 \"Synapse: Linux Firewall\" firewall_rules=${RULES} iptables ativo (${RULES} regras)"
    exit 0
  fi
fi
