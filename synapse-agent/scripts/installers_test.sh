#!/usr/bin/env bash
# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
for script in "$ROOT/scripts/install_linux.sh" "$ROOT/scripts/install_macos.sh"; do
  bash -n "$script"
  grep -q 'read -rsp "Token único de pareamento:' "$script"
  ! grep -q -- '--token "\$TOKEN"' "$script"
  grep -q 'trap rollback_upgrade ERR INT TERM' "$script"
  grep -q '\$TOKEN.*\$INTERVAL' "$script"
done
sh -n "$ROOT/scripts/install_bsd.sh"
grep -q 'systemd/SynapseAgent.service' "$ROOT/scripts/install_linux.sh"
grep -q 'install -m 0644 "\$SERVICE_SRC" "\$SERVICE_DEST"' "$ROOT/scripts/install_linux.sh"
grep -q 'systemctl enable SynapseAgent.service' "$ROOT/scripts/install_linux.sh"
grep -q 'Caminho do certificado CA PEM' "$ROOT/scripts/install_macos.sh"
echo 'installer shell regression checks passed'
