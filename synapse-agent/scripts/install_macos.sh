#!/usr/bin/env bash
# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "Execute como root (sudo $0 ...)." >&2
  exit 1
fi

BIN_SRC="${1:-./synapse-agent-darwin-arm64}"
if [[ ! -f "$BIN_SRC" ]]; then
  echo "Binário não encontrado em: $BIN_SRC" >&2
  exit 1
fi

TARGET_BIN="/usr/local/bin/synapse-agent"
CFG="/Library/Application Support/SynapseAgent/config.json"
mkdir -p "/Library/Application Support/SynapseAgent"
chmod 0700 "/Library/Application Support/SynapseAgent"

if [[ -f "$CFG" && ! -x "$TARGET_BIN" ]]; then
  echo "Configuração de agente existente, mas binário instalado ausente; abortando para não sobrescrever identidade/chaves." >&2
  exit 1
fi

# Upgrade path: retain the current cryptographic identity and all local settings.
if [[ -f "$CFG" && -x "$TARGET_BIN" ]]; then
  "$TARGET_BIN" status --config "$CFG" >/dev/null
  BACKUP_BIN="$(mktemp /usr/local/bin/synapse-agent.backup.XXXXXX)"
  TEMP_BIN="${TARGET_BIN}.new.$$"
  cp -p "$TARGET_BIN" "$BACKUP_BIN"
  if ! "$TARGET_BIN" stop-service --config "$CFG" >/dev/null 2>&1; then
    rm -f "$BACKUP_BIN"
    echo "Não foi possível parar o serviço; atualização cancelada sem alterar o binário ou config.json." >&2
    exit 1
  fi
  ROLLBACK_ACTIVE=1
  rollback_upgrade() {
    local rc=$?
    if [[ ${ROLLBACK_ACTIVE:-0} -eq 1 ]]; then
      "$TARGET_BIN" stop-service --config "$CFG" >/dev/null 2>&1 || true
      if [[ -f "$BACKUP_BIN" ]]; then
        mv -f "$BACKUP_BIN" "$TARGET_BIN"
        "$TARGET_BIN" start-service --config "$CFG" >/dev/null 2>&1 || true
      fi
      rm -f "${TEMP_BIN:-}"
      echo "Atualização falhou; binário anterior restaurado e config.json preservado." >&2
    fi
    exit "$rc"
  }
  trap rollback_upgrade ERR INT TERM
  install -m 0755 "$BIN_SRC" "$TEMP_BIN"
  mv -f "$TEMP_BIN" "$TARGET_BIN"
  "$TARGET_BIN" status --config "$CFG" >/dev/null
  "$TARGET_BIN" start-service --config "$CFG"
  ROLLBACK_ACTIVE=0
  trap - ERR INT TERM
  rm -f "$BACKUP_BIN"
  echo "Agente atualizado sem novo pareamento; identidade, chaves e config.json foram preservados."
  exit 0
fi

install -m 0755 "$BIN_SRC" "$TARGET_BIN"

read -rp "URL do servidor Synapse (ex.: https://monitor.empresa.com:8766): " SERVER_URL
if [[ -t 0 ]]; then
  read -rsp "Token único de pareamento: " TOKEN
  printf '\n'
else
  read -rp "Token único de pareamento: " TOKEN
fi
echo "Intervalo de atualização:"
echo "  1) 30 segundos"
echo "  2) 1 minuto (padrão)"
echo "  3) 2 minutos"
echo "  4) 3 minutos"
echo "  5) 5 minutos"
read -rp "Opção [2]: " OPT
case "${OPT:-2}" in
  1|30)  INTERVAL=30 ;;
  2|60)  INTERVAL=60 ;;
  3|120) INTERVAL=120 ;;
  4|180) INTERVAL=180 ;;
  5|300) INTERVAL=300 ;;
  *)     echo "Intervalo inválido."; exit 1 ;;
esac

CA_ARGS=()
# Existing config is preserved on upgrades. For fresh installation, accept a trusted CA path.
read -rp "Caminho do certificado CA PEM (Enter para padrão do sistema): " CA_CERT
if [[ -n "$CA_CERT" ]]; then CA_ARGS+=(--ca-cert "$CA_CERT"); fi
printf '%s\n%s\n' "$TOKEN" "$INTERVAL" | /usr/local/bin/synapse-agent enroll --server "$SERVER_URL" --interactive --config "$CFG" "${CA_ARGS[@]}"
unset TOKEN
/usr/local/bin/synapse-agent install-service --config "$CFG" || true
/usr/local/bin/synapse-agent start-service --config "$CFG"
echo "SynapseAgent instalado e iniciado via launchd no macOS."
