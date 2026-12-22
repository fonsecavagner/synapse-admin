#!/bin/sh
# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

# Synapse Builtin Check: Linux Kernel File Handles
[ -r /proc/sys/fs/file-nr ] || exit 0
read ALLOC FREE MAX < /proc/sys/fs/file-nr 2>/dev/null || exit 0
[ -z "$MAX" ] || [ "$MAX" -le 0 ] && exit 0
PCT=$(awk -v a="$ALLOC" -v m="$MAX" 'BEGIN{printf "%.2f", (a/m)*100}')
echo "P \"Synapse: File Handles\" file_handles_pct=${PCT}%;80;95|allocated=${ALLOC}|max=${MAX} Descritores abertos: ${ALLOC}/${MAX} (${PCT}%)"
