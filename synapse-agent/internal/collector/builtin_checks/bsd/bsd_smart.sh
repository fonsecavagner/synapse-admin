#!/bin/sh
# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

# Synapse Builtin Check: Disk SMART Health (BSD/macOS)
command -v smartctl >/dev/null 2>&1 || exit 0
DEVS=$(smartctl --scan 2>/dev/null | awk '{print $1}') || exit 0
[ -z "$DEVS" ] && exit 0
TOTAL=0; FAILED=0
for d in $DEVS; do
  H=$(smartctl -H "$d" 2>/dev/null) || continue
  TOTAL=$((TOTAL + 1))
  printf '%s\n' "$H" | grep -qiE 'PASSED|OK' || FAILED=$((FAILED + 1))
done
[ "$TOTAL" -eq 0 ] && exit 0
ST=0; [ "$FAILED" -gt 0 ] && ST=2
echo "$ST \"Synapse: Disk SMART Health\" disks=${TOTAL}|failed=${FAILED};1;1 Discos SMART: ${TOTAL} · Falhas: ${FAILED}"
