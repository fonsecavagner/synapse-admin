#!/bin/sh
# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

# Synapse Builtin Check: NVIDIA GPU Telemetry
command -v nvidia-smi >/dev/null 2>&1 || exit 0
OUT=$(nvidia-smi --query-gpu=temperature.gpu,utilization.gpu,memory.used,memory.total --format=csv,noheader,nounits 2>/dev/null) || exit 0
[ -z "$OUT" ] && exit 0
printf '%s\n' "$OUT" | awk -F',' '
NF>=4 {
  c++; t=$1+0; u=$2+0; mu=$3+0; mt=$4+0;
  if(t>mtmp) mtmp=t;
  if(u>mutil) mutil=u;
  if(mt>0){ mp=(mu/mt)*100; if(mp>mmem) mmem=mp; }
}
END {
  if(c>0){
    printf "P \"Synapse: NVIDIA GPU\" gpu_max_temp_c=%.0fC;80;90|gpu_util_pct=%.0f%%;90;98|gpu_mem_pct=%.1f%%;85;95|gpu_count=%d GPUs: %d · Temp max: %.0fC · Util: %.0f%% · VRAM: %.1f%%\n", mtmp, mutil, mmem, c, c, mtmp, mutil, mmem
  }
}'
