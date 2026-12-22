#!/bin/sh
# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

# Synapse Builtin Check: Linux Disk Quotas
command -v repquota >/dev/null 2>&1 || exit 0
grep -qE 'usrquota|grpquota|quota' /proc/mounts 2>/dev/null || exit 0
OUT=$(repquota -a -s 2>/dev/null) || exit 0
EXCEEDED=$(printf '%s\n' "$OUT" | awk '$2 ~ /\+/ {c++} END{print c+0}')
ST=0
[ "$EXCEEDED" -gt 0 ] && ST=1
echo "$ST \"Synapse: Disk Quotas\" quota_exceeded=${EXCEEDED};1;5 Usuarios/grupos acima da cota: ${EXCEEDED}"
