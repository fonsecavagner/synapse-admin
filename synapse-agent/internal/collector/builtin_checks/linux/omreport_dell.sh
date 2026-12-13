#!/bin/sh
# Synapse Builtin Check: Dell OpenManage (omreport)
command -v omreport >/dev/null 2>&1 || exit 0
OUT=$(omreport chassis 2>/dev/null) || exit 0
[ -z "$OUT" ] && exit 0
BAD=$(printf '%s\n' "$OUT" | grep -icE 'Critical|Non-Critical|Failed')
ST=0
[ "$BAD" -gt 0 ] && ST=2
echo "$ST \"Synapse: Dell OpenManage\" alerts=${BAD};1;1 Chassis Dell OpenManage · Alertas: ${BAD}"
