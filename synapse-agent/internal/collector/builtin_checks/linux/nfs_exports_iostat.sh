#!/bin/sh
# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

# Synapse Builtin Check: NFS Exports & Mounts
EXPORTS=0
[ -r /etc/exports ] && EXPORTS=$(grep -cvE '^\s*(#|$)' /etc/exports)
MOUNTS=$(awk '$3 ~ /^nfs/ {c++} END{print c+0}' /proc/mounts 2>/dev/null)
[ "$EXPORTS" -eq 0 ] && [ "$MOUNTS" -eq 0 ] && exit 0
echo "0 \"Synapse: NFS Exports & Mounts\" nfs_exports=${EXPORTS}|nfs_mounts=${MOUNTS} Exportacoes: ${EXPORTS} · Montagens NFS ativas: ${MOUNTS}"
