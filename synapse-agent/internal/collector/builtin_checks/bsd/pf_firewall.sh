#!/bin/sh
# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

# Synapse Builtin Check: PF Firewall (FreeBSD/OpenBSD/macOS)
command -v pfctl >/dev/null 2>&1 || exit 0
OUT=$(pfctl -s info 2>/dev/null) || exit 0
[ -z "$OUT" ] && exit 0
ENABLED=$(printf '%s\n' "$OUT" | grep -ic 'Status: Enabled')
STATES=$(printf '%s\n' "$OUT" | awk '/current entries/ {print $3; exit}')
[ -z "$STATES" ] && STATES=0
ST=0
[ "$ENABLED" -eq 0 ] && ST=1
echo "$ST \"Synapse: PF Firewall\" pf_enabled=${ENABLED}|pf_states=${STATES} PF $([ "$ENABLED" -gt 0 ] && echo ativo || echo inativo) · Estados: ${STATES}"
