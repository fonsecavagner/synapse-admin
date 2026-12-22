#!/bin/sh
# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

# Synapse Builtin Check: SAP HANA Instances
SAP_ROOT=${SAP_ROOT:-/usr/sap}
[ -d "$SAP_ROOT" ] || exit 0
if ! command -v pgrep >/dev/null 2>&1; then
  echo '2 "Synapse: SAP HANA" hdb_indexservers=0 SAP HANA: pgrep indisponível'
  exit 0
fi
PROCS=$(pgrep -fc hdbindexserver 2>/dev/null)
RC=$?
if [ "$RC" -eq 1 ]; then PROCS=0
elif [ "$RC" -ne 0 ]; then
  echo '2 "Synapse: SAP HANA" hdb_indexservers=0 SAP HANA: falha ao consultar processos'
  exit 0
fi
case "$PROCS" in ''|*[!0-9]*) echo '2 "Synapse: SAP HANA" hdb_indexservers=0 SAP HANA: resposta inválida de pgrep'; exit 0 ;; esac
[ "$PROCS" -eq 0 ] && exit 0
echo "0 \"Synapse: SAP HANA\" hdb_indexservers=${PROCS} SAP HANA indexserver ativo (${PROCS})"
