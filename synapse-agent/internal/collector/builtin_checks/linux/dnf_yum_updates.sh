#!/bin/sh
# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

# Synapse Builtin Check: DNF/YUM Updates (RHEL/CentOS/Rocky/Fedora)
BIN=""
command -v dnf >/dev/null 2>&1 && BIN="dnf"
[ -z "$BIN" ] && command -v yum >/dev/null 2>&1 && BIN="yum"
[ -z "$BIN" ] && exit 0
OUT=$("$BIN" -q -C check-update 2>/dev/null)
RC=$?
[ "$RC" -ne 0 ] && [ "$RC" -ne 100 ] && exit 0
TOTAL=$(printf '%s\n' "$OUT" | awk 'NF==3 && $1 !~ /^(Last|Obsoleting|Security:)/ {c++} END{print c+0}')
ST=0
[ "$TOTAL" -gt 0 ] && ST=1
echo "$ST \"Synapse: DNF/YUM Updates\" updates=${TOTAL};1;25 Pacotes pendentes (${BIN}): ${TOTAL}"
