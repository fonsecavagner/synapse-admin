#!/bin/sh
# Synapse Builtin Check: FreeBSD GEOM Mirror
command -v gmirror >/dev/null 2>&1 || exit 0
OUT=$(gmirror status -s 2>/dev/null) || exit 0
[ -z "$OUT" ] && exit 0
DEGR=$(printf '%s\n' "$OUT" | grep -ic 'DEGRADED')
COMP=$(printf '%s\n' "$OUT" | grep -ic 'COMPLETE')
ST=0
[ "$DEGR" -gt 0 ] && ST=2
echo "$ST \"Synapse: GEOM Mirror\" complete=${COMP}|degraded=${DEGR};1;1 Espelhos GEOM: ${COMP} completos, ${DEGR} degradados"
