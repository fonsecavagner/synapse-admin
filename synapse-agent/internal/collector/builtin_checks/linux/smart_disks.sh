#!/bin/sh
# Synapse Builtin Check: Disk S.M.A.R.T. Health
command -v smartctl >/dev/null 2>&1 || exit 0
DEVS=$(smartctl --scan 2>/dev/null | awk '{print $1}') || exit 0
[ -z "$DEVS" ] && exit 0
TOTAL=0
FAILED=0
MAXTEMP=0
for d in $DEVS; do
  H=$(smartctl -H "$d" 2>/dev/null) || continue
  TOTAL=$((TOTAL + 1))
  printf '%s\n' "$H" | grep -qiE 'PASSED|OK' || FAILED=$((FAILED + 1))
  T=$(smartctl -A "$d" 2>/dev/null | awk '/Temperature_Celsius|Temperature:/ {for(i=1;i<=NF;i++) if($i~/^[0-9]+$/ && $i>=15 && $i<=99){print $i; exit}}' | head -n 1)
  if [ -n "$T" ] && [ "$T" -gt "$MAXTEMP" ] 2>/dev/null; then MAXTEMP=$T; fi
done
[ "$TOTAL" -eq 0 ] && exit 0
ST=0
[ "$MAXTEMP" -ge 55 ] && ST=1
[ "$FAILED" -gt 0 ] || [ "$MAXTEMP" -ge 65 ] && ST=2
echo "$ST \"Synapse: Disk SMART Health\" disks=${TOTAL}|failed=${FAILED};1;1|max_temp_c=${MAXTEMP}C;55;65 Discos SMART: ${TOTAL} · Falhas: ${FAILED} · Temp max: ${MAXTEMP}C"
