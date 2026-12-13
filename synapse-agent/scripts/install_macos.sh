#!/usr/bin/env bash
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

install -m 0755 "$BIN_SRC" /usr/local/bin/synapse-agent
mkdir -p "/Library/Application Support/SynapseAgent"
chmod 0700 "/Library/Application Support/SynapseAgent"
CFG="/Library/Application Support/SynapseAgent/config.json"

read -rp "URL do servidor Synapse (ex.: https://monitor.empresa.com:8766): " SERVER_URL
read -rp "Token único de pareamento: " TOKEN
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

/usr/local/bin/synapse-agent enroll --server "$SERVER_URL" --token "$TOKEN" --interval "$INTERVAL" --config "$CFG"
/usr/local/bin/synapse-agent install-service --config "$CFG" || true
/usr/local/bin/synapse-agent start-service --config "$CFG"
echo "SynapseAgent instalado e iniciado via launchd no macOS."
