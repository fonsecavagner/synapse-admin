#!/bin/sh
# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

set -eu

if [ "$(id -u)" -ne 0 ]; then
  echo "Execute como root (sudo $0 ...)." >&2
  exit 1
fi

BIN_SRC=${1:-./synapse-agent}
if [ ! -f "$BIN_SRC" ]; then
  echo "Binário não encontrado em: $BIN_SRC" >&2
  exit 1
fi
TARGET_BIN=/usr/local/bin/synapse-agent
CFG=/etc/synapse-agent/config.json
mkdir -p /etc/synapse-agent
chmod 0700 /etc/synapse-agent

if [ -f "$CFG" ] && [ ! -x "$TARGET_BIN" ]; then
  echo "Configuração existente sem binário; abortando para preservar a identidade." >&2
  exit 1
fi

if [ -f "$CFG" ] && [ -x "$TARGET_BIN" ]; then
  "$TARGET_BIN" status --config "$CFG" >/dev/null
  "$TARGET_BIN" stop-service --config "$CFG" >/dev/null
  install -m 0755 "$BIN_SRC" "${TARGET_BIN}.new"
  mv -f "${TARGET_BIN}.new" "$TARGET_BIN"
  "$TARGET_BIN" status --config "$CFG" >/dev/null
  "$TARGET_BIN" start-service --config "$CFG"
  echo "Agente atualizado sem novo pareamento; identidade, chaves e config.json preservados."
  exit 0
fi

install -m 0755 "$BIN_SRC" "$TARGET_BIN"
printf '%s' "URL do servidor Synapse (ex.: https://monitor.empresa.com:8766): "
IFS= read -r SERVER_URL
printf '%s' "Token único de pareamento: "
stty -echo
if ! IFS= read -r TOKEN; then stty echo; exit 1; fi
stty echo
printf '\n'
printf '%s\n' "Intervalo: 1) 30s  2) 1m (padrão)  3) 2m  4) 3m  5) 5m"
printf '%s' "Opção [2]: "
IFS= read -r OPT
case "${OPT:-2}" in
  1|30) INTERVAL=30 ;; 2|60) INTERVAL=60 ;; 3|120) INTERVAL=120 ;;
  4|180) INTERVAL=180 ;; 5|300) INTERVAL=300 ;;
  *) echo "Intervalo inválido." >&2; exit 1 ;;
esac
printf '%s' "Caminho do certificado CA PEM (Enter para padrão do sistema): "
IFS= read -r CA_CERT
# Token chega via stdin do leitor interativo, nunca em argumentos nem no ambiente.
if [ -n "$CA_CERT" ]; then
  printf '%s\n%s\n' "$TOKEN" "$INTERVAL" | "$TARGET_BIN" enroll --server "$SERVER_URL" --interactive --config "$CFG" --ca-cert "$CA_CERT"
else
  printf '%s\n%s\n' "$TOKEN" "$INTERVAL" | "$TARGET_BIN" enroll --server "$SERVER_URL" --interactive --config "$CFG"
fi
unset TOKEN
"$TARGET_BIN" install-service --config "$CFG"
"$TARGET_BIN" start-service --config "$CFG"
echo "SynapseAgent instalado e iniciado pelo mecanismo de serviço nativo do agente."
