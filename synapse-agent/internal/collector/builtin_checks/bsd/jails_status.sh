#!/bin/sh
# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

# Synapse Builtin Check: FreeBSD Jails
command -v jls >/dev/null 2>&1 || exit 0
CNT=$(jls -q jid 2>/dev/null | wc -l | tr -d ' ')
[ -z "$CNT" ] && exit 0
[ "$CNT" -eq 0 ] && exit 0
echo "0 \"Synapse: FreeBSD Jails\" jails_running=${CNT} FreeBSD Jails ativos: ${CNT}"
