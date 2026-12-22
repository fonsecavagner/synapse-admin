#!/bin/sh
# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

# Synapse Builtin Check: IBM Spectrum Protect / TSM Client
command -v dsmc >/dev/null 2>&1 || exit 0
if ! command -v pgrep >/dev/null 2>&1; then
  echo '2 "Synapse: TSM Backup" dsmc_procs=0 TSM: pgrep indisponível'
  exit 0
fi
RUNNING=$(pgrep -fc dsmc 2>/dev/null)
RC=$?
if [ "$RC" -eq 1 ]; then RUNNING=0
elif [ "$RC" -ne 0 ]; then
  echo '2 "Synapse: TSM Backup" dsmc_procs=0 TSM: falha ao consultar processos'
  exit 0
fi
case "$RUNNING" in ''|*[!0-9]*) echo '2 "Synapse: TSM Backup" dsmc_procs=0 TSM: resposta inválida de pgrep'; exit 0 ;; esac
ST=0
[ "$RUNNING" -eq 0 ] && ST=2
echo "$ST \"Synapse: TSM Backup\" dsmc_procs=${RUNNING} Cliente TSM instalado (processos dsmc: ${RUNNING})"
