#!/bin/sh
# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

# Synapse Builtin Check: ZFS Pools (FreeBSD/OpenBSD/macOS)
command -v zpool >/dev/null 2>&1 || exit 0
OUT=$(zpool list -H -o name,health,cap 2>/dev/null) || exit 0
[ -z "$OUT" ] && exit 0
printf '%s\n' "$OUT" | awk '
NF>=3 {
  cnt++;
  gsub(/%/, "", $3); cap=$3+0;
  if(cap>maxc){ maxc=cap; maxn=$1; }
  if($2 != "ONLINE") bad++;
}
END {
  if(cnt>0){
    st=0; if(maxc>=80) st=1; if(bad>0 || maxc>=95) st=2;
    printf "%d \"Synapse: ZFS Pools\" pools=%d|unhealthy=%d;1;1|max_cap_pct=%.1f%%;80;95 Pools ZFS: %d · Nao-ONLINE: %d · Maior uso: %s (%.1f%%)\n", st, cnt, bad, maxc, cnt, bad, maxn, maxc
  }
}'
