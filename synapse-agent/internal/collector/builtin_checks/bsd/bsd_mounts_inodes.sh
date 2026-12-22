#!/bin/sh
# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

# Synapse Builtin Check: BSD / macOS Filesystem Inodes
df -iP 2>/dev/null | awk '
NR>1 && $1 !~ /^(devfs|fdescfs|procfs|map|tmpfs)/ {
  for(i=1;i<=NF;i++) if($i ~ /^[0-9]+%$/) {
    v=$i; gsub(/%/,"",v); v+=0;
    if(v>maxi){ maxi=v; mp=$NF; }
    cnt++;
  }
}
END {
  if(cnt>0) printf "P \"Synapse: BSD Filesystem Inodes\" max_inode_pct=%.1f%%;80;95 Maior uso de inodes: %.1f%% (%s)\n", maxi, maxi, mp
}'
