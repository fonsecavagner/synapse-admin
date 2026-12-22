#!/bin/sh
# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

# Synapse Builtin Check: Oracle Database Instances (pmon)
PROCS=$(pgrep -fa 'ora_pmon_|db_pmon_' 2>/dev/null) || exit 0
[ -z "$PROCS" ] && exit 0
CNT=$(printf '%s\n' "$PROCS" | wc -l | tr -d ' ')
SIDS=$(printf '%s\n' "$PROCS" | awk '{print $NF}' | sed 's/.*pmon_//' | tr '\n' ',' | sed 's/,$//')
echo "0 \"Synapse: Oracle DB\" oracle_instances=${CNT} Instancias Oracle ativas (${CNT}): ${SIDS}"
