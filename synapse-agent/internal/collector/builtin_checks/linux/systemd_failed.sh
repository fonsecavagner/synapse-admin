#!/bin/sh
# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

# Synapse Builtin Check: Systemd Failed Units
command -v systemctl >/dev/null 2>&1 || exit 0
[ -d /run/systemd/system ] || exit 0
OUT=$(systemctl --failed --no-legend --plain 2>/dev/null) || exit 0
CNT=$(printf '%s\n' "$OUT" | awk 'NF>0 {c++} END{print c+0}')
NAMES=$(printf '%s\n' "$OUT" | awk 'NF>0 {print $1}' | head -n 5 | tr '\n' ' ')
ST=0
[ "$CNT" -gt 0 ] && ST=2
MSG="Todas as unidades systemd saudaveis"
[ "$CNT" -gt 0 ] && MSG="Unidades com falha (${CNT}): ${NAMES}"
echo "$ST \"Synapse: Systemd Failed Units\" failed_units=${CNT};1;1 ${MSG}"
