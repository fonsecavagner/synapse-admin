#!/bin/sh
# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

# Synapse Builtin Check: IPMI Hardware Sensors
[ -e /dev/ipmi0 ] || [ -e /dev/ipmi/0 ] || exit 0
command -v ipmitool >/dev/null 2>&1 || exit 0
OUT=$(ipmitool sdr elist compact 2>/dev/null) || exit 0
[ -z "$OUT" ] && exit 0
TOTAL=$(printf '%s\n' "$OUT" | wc -l | tr -d ' ')
CRIT=$(printf '%s\n' "$OUT" | grep -icE '\| (cr|nc|nr) ')
ST=0
[ "$CRIT" -gt 0 ] && ST=2
echo "$ST \"Synapse: IPMI Sensors\" sensors=${TOTAL}|alerts=${CRIT};1;1 Sensores IPMI: ${TOTAL} · Alertas: ${CRIT}"
