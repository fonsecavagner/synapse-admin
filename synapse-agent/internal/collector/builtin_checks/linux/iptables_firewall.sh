#!/bin/sh
# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

# Synapse Builtin Check: Linux Firewall (nftables / iptables)
# Treat active base chains and DROP/REJECT default policies as firewall configuration.
NFT_AVAILABLE=0
NFT_RULES=0
if command -v nft >/dev/null 2>&1; then
  OUTPUT=$(nft list ruleset 2>/dev/null)
  RC=$?
  if [ "$RC" -eq 0 ]; then
    NFT_AVAILABLE=1
    # Count explicit verdict/rule statements and restrictive base-chain policies.
    NFT_RULES=$(printf '%s\n' "$OUTPUT" | grep -cE '^[[:space:]]*(.*[[:space:]])?(accept|drop|reject|jump|goto|counter)([[:space:]]|$)|.*policy[[:space:]]+(drop|reject)([[:space:];]|$)' || true)
    NFT_CHAINS=$(printf '%s\n' "$OUTPUT" | grep -cE '^[[:space:]]*chain[[:space:]]+[[:alnum:]_.:-]+[[:space:]]*\{' || true)
    if [ "$NFT_RULES" -gt 0 ]; then
      echo "0 \"Synapse: Linux Firewall\" firewall_rules=${NFT_RULES} nftables ativo (${NFT_RULES} regras/politicas; ${NFT_CHAINS} chains)"
      exit 0
    fi
  fi
fi

# nft can be installed with an empty ruleset while iptables/ip6tables is active.
IPTABLES_AVAILABLE=0
IPTABLES_RULES=0
IPTABLES_CHAINS=0
IPTABLES_BACKEND=""
for TOOL in iptables ip6tables; do
  if command -v "$TOOL" >/dev/null 2>&1; then
    OUTPUT=$("$TOOL" -S 2>/dev/null)
    RC=$?
    if [ "$RC" -eq 0 ]; then
      IPTABLES_AVAILABLE=1
      RULE_COUNT=$(printf '%s\n' "$OUTPUT" | grep -cE '^-A ' || true)
      RESTRICTIVE_POLICIES=$(printf '%s\n' "$OUTPUT" | grep -cE '^-P[[:space:]]+[^[:space:]]+[[:space:]]+(DROP|REJECT)([[:space:]]|$)' || true)
      CHAIN_COUNT=$(printf '%s\n' "$OUTPUT" | grep -cE '^-N ' || true)
      IPTABLES_CHAINS=$((IPTABLES_CHAINS + CHAIN_COUNT))
      if [ "$RULE_COUNT" -gt 0 ] || [ "$RESTRICTIVE_POLICIES" -gt 0 ]; then
        IPTABLES_RULES=$((IPTABLES_RULES + RULE_COUNT + RESTRICTIVE_POLICIES))
        IPTABLES_BACKEND="${IPTABLES_BACKEND}${IPTABLES_BACKEND:+/}${TOOL}"
      fi
    fi
  fi
done
if [ "$IPTABLES_RULES" -gt 0 ]; then
  echo "0 \"Synapse: Linux Firewall\" firewall_rules=${IPTABLES_RULES} ${IPTABLES_BACKEND} ativo (${IPTABLES_RULES} regras) · inclui políticas padrão restritivas; ${IPTABLES_CHAINS} chains personalizadas"
  exit 0
fi
if [ "$NFT_AVAILABLE" -eq 1 ] || [ "$IPTABLES_AVAILABLE" -eq 1 ]; then
  echo '1 "Synapse: Linux Firewall" firewall_rules=0 nftables/iptables sem regras detectáveis (sem política DROP/REJECT ou regra explícita; verifique chains)'
  exit 0
fi
echo '3 "Synapse: Linux Firewall" firewall_rules=UNKNOWN firewall_status=UNKNOWN (nenhum backend de firewall pôde ser consultado)'
