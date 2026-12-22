#!/bin/sh
# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

# Synapse Builtin Check: Mail Queue (Postfix / Sendmail)
command -v mailq >/dev/null 2>&1 || command -v postqueue >/dev/null 2>&1 || exit 0
OUT=$( (command -v postqueue >/dev/null 2>&1 && postqueue -p 2>/dev/null) || mailq 2>/dev/null ) || exit 0
[ -z "$OUT" ] && exit 0
if printf '%s\n' "$OUT" | grep -qi 'Mail queue is empty'; then
  CNT=0
else
  CNT=$(printf '%s\n' "$OUT" | grep -cE '^[0-9A-Fa-f]{6,}')
fi
echo "P \"Synapse: Mail Queue\" mail_queue=${CNT};50;200 Mensagens na fila de e-mail: ${CNT}"
