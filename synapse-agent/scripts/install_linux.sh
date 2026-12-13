#!/usr/bin/env bash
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

install -m 0755 "$BIN_SRC" /usr/local/bin/synapse-agent
mkdir -p /etc/synapse-agent
chmod 0700 /etc/synapse-agent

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

read -rp "Caminho do certificado CA PEM (Enter para padrão do sistema): " CA_CERT
EXTRA_ARGS=()
if [[ -n "$CA_CERT" ]]; then
  EXTRA_ARGS+=(--ca-cert "$CA_CERT")
else
  read -rp "Ignorar verificação TLS (apenas certificado autoassinado)? [s/N]: " INSEC
  if [[ "${INSEC,,}" == "s" || "${INSEC,,}" == "y" ]]; then
    EXTRA_ARGS+=(--insecure)
  fi
fi

/usr/local/bin/synapse-agent enroll \
  --server "$SERVER_URL" \
  --token "$TOKEN" \
  --interval "$INTERVAL" \
  --config /etc/synapse-agent/config.json \
  "${EXTRA_ARGS[@]}"

/usr/local/bin/synapse-agent install-service --config /etc/synapse-agent/config.json || true
/usr/local/bin/synapse-agent start-service --config /etc/synapse-agent/config.json
echo "SynapseAgent instalado e iniciado como serviço systemd."
