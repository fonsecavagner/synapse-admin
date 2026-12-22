#!/bin/sh
# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

# Synapse Builtin Check: Linux DM-Multipath Storage
command -v multipath >/dev/null 2>&1 || exit 0
OUT=$(multipath -ll 2>/dev/null) || exit 0
[ -z "$(printf '%s' "$OUT" | tr -d '[:space:]')" ] && exit 0
FAILED=$(printf '%s\n' "$OUT" | grep -ic 'failed')
ACTIVE=$(printf '%s\n' "$OUT" | grep -ic 'active ready')
ST=0
[ "$FAILED" -gt 0 ] && ST=2
echo "$ST \"Synapse: Multipath Storage\" active_paths=${ACTIVE}|failed_paths=${FAILED};1;1 Caminhos ativos: ${ACTIVE} · Falhos: ${FAILED}"
