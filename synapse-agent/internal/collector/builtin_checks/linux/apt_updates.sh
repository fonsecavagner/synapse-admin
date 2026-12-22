#!/bin/sh
# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

# Synapse Builtin Check: APT Pending Updates (Debian/Ubuntu)
command -v apt-get >/dev/null 2>&1 || exit 0
OUT=$(apt-get -s -o Debug::NoLocking=true upgrade 2>/dev/null) || exit 0
TOTAL=$(printf '%s\n' "$OUT" | grep -c '^Inst ')
SEC=$(printf '%s\n' "$OUT" | grep '^Inst ' | grep -ic 'security')
ST=0
[ "$TOTAL" -gt 0 ] && ST=1
[ "$SEC" -gt 0 ] && ST=2
REBOOT=0
[ -f /var/run/reboot-required ] && REBOOT=1 && [ "$ST" -lt 1 ] && ST=1
echo "$ST \"Synapse: APT Updates\" updates=${TOTAL};1;20|security_updates=${SEC};1;1|reboot_required=${REBOOT} Pendentes: ${TOTAL} (seguranca: ${SEC}, reboot: ${REBOOT})"
