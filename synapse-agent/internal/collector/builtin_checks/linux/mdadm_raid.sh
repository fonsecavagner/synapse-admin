#!/bin/sh
# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

# Synapse Builtin Check: Linux Software RAID (/proc/mdstat)
[ -r /proc/mdstat ] || exit 0
grep -q '^md[0-9]' /proc/mdstat || exit 0
ARRAYS=$(grep -c '^md[0-9]' /proc/mdstat)
DEGRADED=$(grep -E '\[[U_]+_[U_]*\]' /proc/mdstat | wc -l | tr -d ' ')
RECOVERY=$(grep -Ec 'recovery|reshape|resync' /proc/mdstat)
ST=0
MSG="Arrays: ${ARRAYS} saudaveis"
if [ "$DEGRADED" -gt 0 ]; then
  ST=2
  MSG="RAID DEGRADADO (${DEGRADED}/${ARRAYS} arrays com disco falho)"
elif [ "$RECOVERY" -gt 0 ]; then
  ST=1
  MSG="RAID em reconstrucao/resync (${RECOVERY}/${ARRAYS})"
fi
echo "$ST \"Synapse: MDADM RAID\" arrays=${ARRAYS}|degraded=${DEGRADED};1;1|recovering=${RECOVERY} ${MSG}"
