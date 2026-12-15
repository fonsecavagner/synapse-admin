#!/usr/bin/env bash
set -euo pipefail
umask 077

PROJECT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
if [[ -f "${PROJECT_DIR}/.env" ]]; then
  set -a
  # .env deve conter atribuições compatíveis com shell, sem comandos arbitrários.
  # shellcheck disable=SC1091
  source "${PROJECT_DIR}/.env"
  set +a
fi
CERT_PATH="${TLS_CERT_PATH:-${PROJECT_DIR}/tls/server.crt}"
KEY_PATH="${TLS_KEY_PATH:-${PROJECT_DIR}/tls/server.key}"
PORT="${PORT:-8501}"
export PORT
export DATABASE_PATH="${DATABASE_PATH:-${PROJECT_DIR}/dados_clientes.sqlite3}"
STREAMLIT="${PROJECT_DIR}/.venv/bin/streamlit"
PYTHON="${PROJECT_DIR}/.venv/bin/python"
WORKER_PID=""
BACKUP_WORKER_PID=""
HEALTH_API_PID=""
AGENT_API_PID=""
WORKER_LOG="${TICKET_WORKER_LOG:-${PROJECT_DIR}/ticket_worker.log}"
BACKUP_WORKER_LOG="${BACKUP_WORKER_LOG:-${PROJECT_DIR}/backup_worker.log}"
HEALTH_API_LOG="${HEALTH_API_LOG:-${PROJECT_DIR}/health_api.log}"
AGENT_API_LOG="${AGENT_API_LOG:-${PROJECT_DIR}/agent_api.log}"
HEALTH_API_ENABLED="${SYNAPSE_HEALTH_API_ENABLED:-1}"
HEALTH_BIND="${SYNAPSE_HEALTH_BIND:-127.0.0.1}"
HEALTH_PORT="${SYNAPSE_HEALTH_PORT:-8765}"
AGENT_API_ENABLED="${SYNAPSE_AGENT_API_ENABLED:-1}"
AGENT_API_BIND="${SYNAPSE_AGENT_API_BIND:-127.0.0.1}"
AGENT_API_PORT="${SYNAPSE_AGENT_API_PORT:-8766}"
export SYNAPSE_TICKET_WORKER_MANAGED=1

rotate_private_log() {
  local log_file="$1"
  mkdir -p "$(dirname "${log_file}")"
  if [[ -f "${log_file}" && "$(wc -c <"${log_file}")" -gt 1048576 ]]; then
    mv -f "${log_file}" "${log_file}.1"
    chmod 600 "${log_file}.1"
  fi
  touch "${log_file}"
  chmod 600 "${log_file}"
}

stop_workers() {
  local pid
  for pid in "${AGENT_API_PID}" "${HEALTH_API_PID}" "${BACKUP_WORKER_PID}" "${WORKER_PID}"; do
    if [[ -n "${pid}" ]] && kill -0 "${pid}" 2>/dev/null; then
      kill -TERM "${pid}" 2>/dev/null || true
    fi
  done
  for pid in "${AGENT_API_PID}" "${HEALTH_API_PID}" "${BACKUP_WORKER_PID}" "${WORKER_PID}"; do
    if [[ -n "${pid}" ]]; then
      wait "${pid}" 2>/dev/null || true
    fi
  done
}
trap stop_workers EXIT INT TERM

if [[ ! -x "${PYTHON}" ]]; then
  echo "ERRO: Python do ambiente virtual não encontrado em ${PYTHON}." >&2
  exit 1
fi
if [[ -f "${PROJECT_DIR}/ticket_worker.py" ]]; then
  rotate_private_log "${WORKER_LOG}"
  "${PYTHON}" "${PROJECT_DIR}/ticket_worker.py" >>"${WORKER_LOG}" 2>&1 &
  WORKER_PID=$!
  echo "Worker de chamados por e-mail iniciado (PID ${WORKER_PID}); consulte ${WORKER_LOG} para diagnósticos sem conteúdo de mensagens ou credenciais."
fi
if [[ -f "${PROJECT_DIR}/backup_worker.py" ]]; then
  rotate_private_log "${BACKUP_WORKER_LOG}"
  "${PYTHON}" "${PROJECT_DIR}/backup_worker.py" --database "${DATABASE_PATH}" >>"${BACKUP_WORKER_LOG}" 2>&1 &
  BACKUP_WORKER_PID=$!
  echo "Worker de backups automáticos iniciado (PID ${BACKUP_WORKER_PID}); logs estruturados em ${BACKUP_WORKER_LOG}."
fi
if [[ "${HEALTH_API_ENABLED}" != "0" && -f "${PROJECT_DIR}/health_api.py" ]]; then
  if [[ "${HEALTH_BIND}" != "127.0.0.1" && "${HEALTH_BIND}" != "::1" && "${HEALTH_BIND}" != "localhost" && -z "${SYNAPSE_HEALTH_TOKEN:-}" ]]; then
    echo "ERRO: SYNAPSE_HEALTH_BIND=${HEALTH_BIND} exige SYNAPSE_HEALTH_TOKEN definido para acesso não-local." >&2
    exit 1
  fi
  rotate_private_log "${HEALTH_API_LOG}"
  "${PYTHON}" "${PROJECT_DIR}/health_api.py" >>"${HEALTH_API_LOG}" 2>&1 &
  HEALTH_API_PID=$!
  echo "API de saúde iniciada em ${HEALTH_BIND}:${HEALTH_PORT} (PID ${HEALTH_API_PID}); logs estruturados em ${HEALTH_API_LOG}."
fi
if [[ "${AGENT_API_ENABLED}" != "0" && -f "${PROJECT_DIR}/agent_api.py" ]]; then
  rotate_private_log "${AGENT_API_LOG}"
  "${PYTHON}" "${PROJECT_DIR}/agent_api.py" >>"${AGENT_API_LOG}" 2>&1 &
  AGENT_API_PID=$!
  echo "API de agentes iniciada em ${AGENT_API_BIND}:${AGENT_API_PORT} (PID ${AGENT_API_PID}); logs estruturados em ${AGENT_API_LOG}."
fi

if [[ -f "$CERT_PATH" && -f "$KEY_PATH" ]]; then
  if ! openssl x509 -in "$CERT_PATH" -noout >/dev/null 2>&1; then
    echo "ERRO: certificado TLS inválido: ${CERT_PATH}" >&2
    exit 1
  fi
  if ! openssl x509 -in "$CERT_PATH" -checkend 0 -noout >/dev/null 2>&1; then
    echo "ERRO: certificado TLS expirado: ${CERT_PATH}" >&2
    exit 1
  fi
  CERT_PUBLIC_KEY="$(openssl x509 -in "$CERT_PATH" -pubkey -noout | openssl pkey -pubin -outform DER | base64 | tr -d '\r\n')"
  PRIVATE_PUBLIC_KEY="$(openssl pkey -in "$KEY_PATH" -passin pass: -pubout -outform DER | base64 | tr -d '\r\n')"
  if [[ -z "$CERT_PUBLIC_KEY" || "$CERT_PUBLIC_KEY" != "$PRIVATE_PUBLIC_KEY" ]]; then
    echo "ERRO: a chave privada não corresponde ao certificado TLS." >&2
    exit 1
  fi
  if ! chmod 600 "$KEY_PATH"; then
    echo "ERRO: não foi possível restringir as permissões da chave privada TLS." >&2
    exit 1
  fi
  echo "Iniciando Streamlit com HTTPS na porta ${PORT}."
  "${STREAMLIT}" run "${PROJECT_DIR}/app.py" \
    --server.headless=true --server.address=0.0.0.0 --server.port="${PORT}" \
    --server.sslCertFile="$CERT_PATH" --server.sslKeyFile="$KEY_PATH"
  exit $?
fi

if [[ -e "$CERT_PATH" || -e "$KEY_PATH" ]]; then
  echo "ERRO: existe apenas parte do par certificado/chave; corrija a configuração TLS antes de iniciar." >&2
  exit 1
fi

echo "Nenhum par de certificado/chave foi encontrado; iniciando sem TLS apenas para configuração local inicial."
echo "O serviço ficará limitado a 127.0.0.1. Configure o certificado como administrador e reinicie antes de permitir acesso pela rede."
"${STREAMLIT}" run "${PROJECT_DIR}/app.py" \
  --server.headless=true --server.address=127.0.0.1 --server.port="${PORT}"
