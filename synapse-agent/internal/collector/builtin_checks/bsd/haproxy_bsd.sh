#!/bin/sh
# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

# Synapse Builtin Check: HAProxy Status (BSD/macOS)
SOCK=""
for p in /var/run/haproxy.sock /tmp/haproxy.sock /var/run/haproxy/admin.sock; do
  [ -S "$p" ] && SOCK="$p" && break
done
[ -z "$SOCK" ] && exit 0
command -v socat >/dev/null 2>&1 || command -v nc >/dev/null 2>&1 || exit 0
OUT=$( (command -v socat >/dev/null 2>&1 && echo "show stat" | socat stdio "$SOCK" 2>/dev/null) || (echo "show stat" | nc -U "$SOCK" 2>/dev/null) ) || exit 0
[ -z "$OUT" ] && exit 0
DOWN=$(printf '%s\n' "$OUT" | awk -F',' 'NR>1 && $18=="DOWN" {c++} END{print c+0}')
UP=$(printf '%s\n' "$OUT" | awk -F',' 'NR>1 && ($18=="UP" || $18=="OPEN") {c++} END{print c+0}')
ST=0
[ "$DOWN" -gt 0 ] && ST=2
echo "$ST \"Synapse: HAProxy\" backends_up=${UP}|backends_down=${DOWN};1;1 HAProxy: ${UP} UP/OPEN · ${DOWN} DOWN"
