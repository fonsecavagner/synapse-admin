#!/bin/sh
# Synapse Builtin Check: IBM DB2 Instances
command -v db2ilist >/dev/null 2>&1 || exit 0
INST=$(db2ilist 2>/dev/null | wc -l | tr -d ' ')
[ "$INST" -eq 0 ] && exit 0
PROCS=$(pgrep -fc db2sysc 2>/dev/null || echo 0)
ST=0
[ "$PROCS" -eq 0 ] && ST=2
echo "$ST \"Synapse: IBM DB2\" instances=${INST}|running_procs=${PROCS} Instancias DB2: ${INST} · Processos db2sysc: ${PROCS}"
