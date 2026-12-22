#!/bin/sh
# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

# Synapse Builtin Check: Hardware RAID (StorCLI / MegaCLI)
BIN=""
command -v storcli64 >/dev/null 2>&1 && BIN="storcli64"
[ -z "$BIN" ] && command -v storcli >/dev/null 2>&1 && BIN="storcli"
[ -z "$BIN" ] && command -v megacli >/dev/null 2>&1 && BIN="megacli"
[ -z "$BIN" ] && exit 0
if [ "$BIN" = "megacli" ]; then
  OUT=$(megacli -LDInfo -Lall -aALL 2>/dev/null) || exit 0
  DEGR=$(printf '%s\n' "$OUT" | grep -icE 'Degraded|Offline')
  OPT=$(printf '%s\n' "$OUT" | grep -ic 'Optimal')
else
  OUT=$("$BIN" /call/vall show 2>/dev/null) || exit 0
  DEGR=$(printf '%s\n' "$OUT" | grep -icE 'Dgrd|OfLn|Pdgd')
  OPT=$(printf '%s\n' "$OUT" | grep -ic 'Optl')
fi
[ "$OPT" -eq 0 ] && [ "$DEGR" -eq 0 ] && exit 0
ST=0
[ "$DEGR" -gt 0 ] && ST=2
echo "$ST \"Synapse: Hardware RAID\" optimal_vd=${OPT}|degraded_vd=${DEGR};1;1 Volumes RAID: ${OPT} otimos, ${DEGR} degradados (${BIN})"
