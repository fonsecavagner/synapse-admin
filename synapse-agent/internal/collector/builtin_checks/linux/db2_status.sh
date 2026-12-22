#!/bin/sh
# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

# Synapse Builtin Check: IBM DB2 Instances
command -v db2ilist >/dev/null 2>&1 || exit 0
INSTANCES=$(db2ilist 2>/dev/null)
RC=$?
if [ "$RC" -ne 0 ]; then
  echo '2 "Synapse: IBM DB2" instances=0|running_procs=0 DB2: falha ao consultar instâncias'
  exit 0
fi
INST=$(printf '%s\n' "$INSTANCES" | awk 'NF {n++} END {print n+0}')
[ "$INST" -eq 0 ] && exit 0
if ! command -v pgrep >/dev/null 2>&1; then
  echo "2 \"Synapse: IBM DB2\" instances=${INST}|running_procs=0 DB2: pgrep indisponível"
  exit 0
fi
PROCS=$(pgrep -fc db2sysc 2>/dev/null)
RC=$?
if [ "$RC" -eq 1 ]; then PROCS=0
elif [ "$RC" -ne 0 ]; then
  echo "2 \"Synapse: IBM DB2\" instances=${INST}|running_procs=0 DB2: falha ao consultar processos"
  exit 0
fi
case "$PROCS" in ''|*[!0-9]*) echo "2 \"Synapse: IBM DB2\" instances=${INST}|running_procs=0 DB2: resposta inválida de pgrep"; exit 0 ;; esac
ST=0
[ "$PROCS" -eq 0 ] && ST=2
echo "$ST \"Synapse: IBM DB2\" instances=${INST}|running_procs=${PROCS} Instancias DB2: ${INST} · Processos db2sysc: ${PROCS}"
