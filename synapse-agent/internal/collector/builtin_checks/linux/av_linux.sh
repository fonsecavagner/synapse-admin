#!/bin/sh
# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

# Synapse Builtin Check: Linux Antivirus (ClamAV / Kaspersky / Symantec)
FOUND=""
ACTIVE=0
if command -v clamd >/dev/null 2>&1 || [ -x /usr/sbin/clamd ]; then
  FOUND="ClamAV"
  pgrep -x clamd >/dev/null 2>&1 && ACTIVE=1
elif [ -x /opt/kaspersky/kesl/bin/kesl-control ]; then
  FOUND="Kaspersky"
  pgrep -f kesl >/dev/null 2>&1 && ACTIVE=1
elif [ -d /opt/Symantec/symantec_antivirus ]; then
  FOUND="Symantec"
  pgrep -f rtvscand >/dev/null 2>&1 && ACTIVE=1
fi
[ -z "$FOUND" ] && exit 0
ST=0
[ "$ACTIVE" -eq 0 ] && ST=2
echo "$ST \"Synapse: Linux Antivirus\" av_running=${ACTIVE} Antivirus ${FOUND}: $([ "$ACTIVE" -eq 1 ] && echo ativo || echo parado)"
