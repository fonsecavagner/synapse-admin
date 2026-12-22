#!/bin/sh
# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

# Synapse Builtin Check: Disk S.M.A.R.T. Health
command -v smartctl >/dev/null 2>&1 || exit 0
DEVS=$(smartctl --scan 2>/dev/null)
SCAN_RC=$?
if [ "$SCAN_RC" -ne 0 ]; then
  echo '2 "Synapse: Disk SMART Health" disks=0|failed=1|max_temp_c=0 SMART scan falhou'
  exit 0
fi
DEVS=$(printf '%s\n' "$DEVS" | awk 'NF {print $1}')
if [ -z "$DEVS" ]; then
  echo '0 "Synapse: Disk SMART Health" disks=0|failed=0|max_temp_c=0 Nenhum disco SMART detectado'
  exit 0
fi
TOTAL=0
FAILED=0
MAXTEMP=0
for d in $DEVS; do
  H=$(smartctl -H "$d" 2>/dev/null)
  H_RC=$?
  DISK_FAILED=0
  TOTAL=$((TOTAL + 1))
  # smartctl uses an exit bitmask: any bit indicates a problem, even if
  # the text says PASSED. A successful zero exit also requires a healthy result.
  if [ "$H_RC" -ne 0 ] || ! printf '%s\n' "$H" | grep -qiE 'PASSED|OK'; then
    DISK_FAILED=1
  fi
  A=$(smartctl -A "$d" 2>/dev/null)
  A_RC=$?
  if [ "$A_RC" -ne 0 ]; then
    DISK_FAILED=1
  else
    T=$(printf '%s\n' "$A" | awk '
      /Temperature_Celsius/ { if ($NF ~ /^[0-9]+$/) { print $NF; exit } }
      /^[[:space:]]*Temperature:[[:space:]]*[0-9]+/ { for (i=1; i<=NF; i++) if ($i ~ /^[0-9]+$/) { print $i; exit } }
    ')
    case "$T" in ''|*[!0-9]*) T=0 ;; esac
    if [ "$T" -gt "$MAXTEMP" ]; then MAXTEMP=$T; fi
  fi
  [ "$DISK_FAILED" -eq 0 ] || FAILED=$((FAILED + 1))
done
ST=0
[ "$MAXTEMP" -ge 55 ] && ST=1
if [ "$FAILED" -gt 0 ] || [ "$MAXTEMP" -ge 65 ]; then ST=2; fi
echo "$ST \"Synapse: Disk SMART Health\" disks=${TOTAL}|failed=${FAILED};1;1|max_temp_c=${MAXTEMP}C;55;65 Discos SMART: ${TOTAL} · Falhas: ${FAILED} · Temp max: ${MAXTEMP}C"
