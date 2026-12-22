#!/bin/sh
# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

# Synapse Builtin Check: CUPS Print Queues
command -v lpstat >/dev/null 2>&1 || exit 0
PRN=$(lpstat -p 2>/dev/null) || exit 0
[ -z "$PRN" ] && exit 0
TOTAL=$(printf '%s\n' "$PRN" | grep -c '^printer ')
DISABLED=$(printf '%s\n' "$PRN" | grep -ic 'disabled')
JOBS=$(lpstat -o 2>/dev/null | wc -l | tr -d ' ')
ST=0
[ "$DISABLED" -gt 0 ] && ST=1
echo "$ST \"Synapse: CUPS Print Queues\" printers=${TOTAL}|disabled=${DISABLED};1;3|queued_jobs=${JOBS};20;100 Impressoras: ${TOTAL} (desativadas: ${DISABLED}) · Fila: ${JOBS}"
