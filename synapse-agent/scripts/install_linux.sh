#!/usr/bin/env bash
# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "Execute como root (sudo $0 ...)." >&2
  exit 1
fi

BIN_SRC="${1:-./synapse-agent}"
if [[ ! -f "$BIN_SRC" ]]; then
  echo "Binário não encontrado em: $BIN_SRC" >&2
  echo "Uso: sudo $0 /caminho/para/synapse-agent-linux-amd64" >&2
  exit 1
fi

TARGET_BIN="/usr/local/bin/synapse-agent"
CFG="/etc/synapse-agent/config.json"
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
SERVICE_SRC="${SCRIPT_DIR}/systemd/SynapseAgent.service"
SERVICE_DEST="/etc/systemd/system/SynapseAgent.service"
mkdir -p /etc/synapse-agent
chmod 0700 /etc/synapse-agent

start_agent_service() {
  local action="${1:-start}"
  if [[ -f "$SERVICE_SRC" ]] && command -v systemctl >/dev/null 2>&1; then
    install -m 0644 "$SERVICE_SRC" "$SERVICE_DEST"
    systemctl daemon-reload
    systemctl enable SynapseAgent.service >/dev/null
    if [[ "$action" == "restart" ]]; then
      systemctl restart SynapseAgent.service
    else
      systemctl start SynapseAgent.service
    fi
  else
    "$TARGET_BIN" start-service --config "$CFG"
  fi
}

if [[ -f "$CFG" && ! -x "$TARGET_BIN" ]]; then
  echo "Configuração de agente existente, mas binário instalado ausente; abortando para não sobrescrever identidade/chaves." >&2
  exit 1
fi

# Upgrade path: keep the existing identity/session keys and never enroll again.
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
        start_agent_service >/dev/null 2>&1 || true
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
  start_agent_service restart
  ROLLBACK_ACTIVE=0
  trap - ERR INT TERM
  rm -f "$BACKUP_BIN"
  echo "Agente atualizado sem novo pareamento; identidade, token/chaves e config.json foram preservados."
  echo "Blindagem systemd reaplicada; verifique com: systemd-analyze security SynapseAgent.service"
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

read -rp "Caminho do certificado CA PEM (Enter para padrão do sistema): " CA_CERT
EXTRA_ARGS=()
if [[ -n "$CA_CERT" ]]; then
  EXTRA_ARGS+=(--ca-cert "$CA_CERT")
fi

# stdin is consumed by the agent's interactive reader; token is absent from argv/env/logs.
printf '%s\n%s\n' "$TOKEN" "$INTERVAL" | /usr/local/bin/synapse-agent enroll \
  --server "$SERVER_URL" --interactive --config /etc/synapse-agent/config.json \
  "${EXTRA_ARGS[@]}"
unset TOKEN

start_agent_service
echo "SynapseAgent instalado e iniciado como serviço systemd."
echo "Blindagem systemd aplicada (capacidades mínimas, ProtectSystem=strict, NoNewPrivileges)."
echo "Verifique com: systemd-analyze security SynapseAgent.service"
