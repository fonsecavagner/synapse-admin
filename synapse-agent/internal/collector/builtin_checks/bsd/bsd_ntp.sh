#!/bin/sh
# Synapse Builtin Check: NTP Sync (BSD/macOS)
if command -v ntpq >/dev/null 2>&1; then
  OUT=$(ntpq -pn 2>/dev/null | grep '^\*') || exit 0
  OFF=$(printf '%s\n' "$OUT" | awk '{print ($9<0?-$9:$9)}' | head -n 1)
  [ -z "$OFF" ] && OFF=0
  echo "P \"Synapse: BSD NTP Sync\" ntp_offset_ms=${OFF}ms;100;500 NTP sincronizado · Offset ${OFF} ms"
fi
