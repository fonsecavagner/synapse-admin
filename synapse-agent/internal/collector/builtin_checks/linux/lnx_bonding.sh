#!/bin/sh
# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

# Synapse Builtin Check: Linux Network Bonding
[ -d /proc/net/bonding ] || exit 0
BONDS=0
DOWN=0
for f in /proc/net/bonding/*; do
  [ -r "$f" ] || continue
  BONDS=$((BONDS + 1))
  D=$(grep -c 'MII Status: down' "$f")
  DOWN=$((DOWN + D))
done
[ "$BONDS" -eq 0 ] && exit 0
ST=0
[ "$DOWN" -gt 0 ] && ST=2
echo "$ST \"Synapse: Network Bonding\" bonds=${BONDS}|slaves_down=${DOWN};1;1 Interfaces bond: ${BONDS} · Enlaces down: ${DOWN}"
