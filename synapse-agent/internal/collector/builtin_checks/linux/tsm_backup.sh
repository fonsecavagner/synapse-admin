#!/bin/sh
# Synapse Builtin Check: IBM Spectrum Protect / TSM Client
command -v dsmc >/dev/null 2>&1 || exit 0
RUNNING=$(pgrep -fc dsmc 2>/dev/null || echo 0)
echo "0 \"Synapse: TSM Backup\" dsmc_procs=${RUNNING} Cliente TSM instalado (processos dsmc: ${RUNNING})"
