#!/bin/sh
# Synapse Builtin Check: SAP HANA Instances
[ -d /usr/sap ] || exit 0
PROCS=$(pgrep -fc hdbindexserver 2>/dev/null || echo 0)
[ "$PROCS" -eq 0 ] && exit 0
echo "0 \"Synapse: SAP HANA\" hdb_indexservers=${PROCS} SAP HANA indexserver ativo (${PROCS})"
