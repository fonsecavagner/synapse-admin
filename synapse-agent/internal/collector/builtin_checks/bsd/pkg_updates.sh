#!/bin/sh
# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

# Synapse Builtin Check: BSD / macOS Updates
if command -v pkg >/dev/null 2>&1; then
  OUT=$(pkg upgrade -n 2>/dev/null)
  CNT=$(printf '%s\n' "$OUT" | awk '/Number of packages to be upgraded:/ {print $NF; exit}')
  [ -z "$CNT" ] && CNT=0
  ST=0; [ "$CNT" -gt 0 ] && ST=1
  echo "$ST \"Synapse: BSD Package Updates\" updates=${CNT};1;20 Pacotes FreeBSD pkg pendentes: ${CNT}"
  exit 0
fi
if command -v syspatch >/dev/null 2>&1; then
  CNT=$(syspatch -c 2>/dev/null | wc -l | tr -d ' ')
  ST=0; [ "$CNT" -gt 0 ] && ST=1
  echo "$ST \"Synapse: OpenBSD Syspatch\" updates=${CNT};1;5 Patches OpenBSD pendentes: ${CNT}"
  exit 0
fi
