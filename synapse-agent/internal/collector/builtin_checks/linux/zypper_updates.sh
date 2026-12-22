#!/bin/sh
# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

# Synapse Builtin Check: Zypper Updates (SUSE/openSUSE)
command -v zypper >/dev/null 2>&1 || exit 0
OUT=$(zypper --non-interactive --no-refresh list-updates 2>/dev/null) || exit 0
TOTAL=$(printf '%s\n' "$OUT" | awk -F'|' '/^v / {c++} END{print c+0}')
ST=0
[ "$TOTAL" -gt 0 ] && ST=1
echo "$ST \"Synapse: Zypper Updates\" updates=${TOTAL};1;20 Atualizacoes Zypper pendentes: ${TOTAL}"
