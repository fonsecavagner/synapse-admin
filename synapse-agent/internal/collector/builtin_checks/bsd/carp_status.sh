#!/bin/sh
# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

# Synapse Builtin Check: CARP High Availability (FreeBSD/OpenBSD)
command -v ifconfig >/dev/null 2>&1 || exit 0
OUT=$(ifconfig 2>/dev/null | grep -i 'carp:') || exit 0
[ -z "$OUT" ] && exit 0
MASTER=$(printf '%s\n' "$OUT" | grep -ic 'MASTER')
BACKUP=$(printf '%s\n' "$OUT" | grep -ic 'BACKUP')
INIT=$(printf '%s\n' "$OUT" | grep -ic 'INIT')
ST=0
[ "$INIT" -gt 0 ] && ST=2
echo "$ST \"Synapse: CARP HA\" master=${MASTER}|backup=${BACKUP}|init=${INIT};1;1 Interfaces CARP: ${MASTER} MASTER, ${BACKUP} BACKUP, ${INIT} INIT"
