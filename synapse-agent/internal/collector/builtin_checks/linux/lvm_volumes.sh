#!/bin/sh
# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

# Synapse Builtin Check: LVM Volume Groups
command -v vgs >/dev/null 2>&1 || exit 0
OUT=$(vgs --noheadings --units b --nosuffix -o vg_name,vg_size,vg_free 2>/dev/null) || exit 0
[ -z "$(printf '%s' "$OUT" | tr -d '[:space:]')" ] && exit 0
printf '%s\n' "$OUT" | awk '
NF>=3 && $2>0 {
  vg=$1; sz=$2; fr=$3; used=sz-fr; pct=(used/sz)*100.0;
  if (pct > maxp) { maxp=pct; maxvg=vg; }
  cnt++;
}
END {
  if (cnt>0) {
    printf "P \"Synapse: LVM Volumes\" max_vg_used_pct=%.1f%%;80;95|vg_count=%d VGs: %d · Maior uso: %s (%.1f%%)\n", maxp, cnt, cnt, maxvg, maxp
  }
}'
