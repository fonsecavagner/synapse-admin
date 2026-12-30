#!/usr/bin/env bash
# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

set -euo pipefail
umask 077

PROJECT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
ENV_FILE="${PROJECT_DIR}/.env"
if [[ -e "${ENV_FILE}" || -L "${ENV_FILE}" ]]; then
  if ! "${PROJECT_DIR}/.venv/bin/python" - "${ENV_FILE}" <<'ENV_CHECK_PY'
import os, stat, sys
path = sys.argv[1]
try:
    info = os.lstat(path)
except OSError:
    raise SystemExit(1)
if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
        or info.st_mode & 0o022):
    raise SystemExit(1)
ENV_CHECK_PY
  then
    echo "ERRO: .env deve ser arquivo regular, pertencente ao usuário do serviço e não gravável por grupo/outros." >&2
    exit 1
  fi
  set -a
  # .env deve conter atribuições compatíveis com shell, sem comandos arbitrários.
  # Valores com espaços (como DATABASE_URL) precisam estar entre aspas.
  # shellcheck disable=SC1091
  source "${ENV_FILE}"
  set +a
fi
CERT_PATH="${TLS_CERT_PATH:-${PROJECT_DIR}/tls/server.crt}"
KEY_PATH="${TLS_KEY_PATH:-${PROJECT_DIR}/tls/server.key}"
PORT="${PORT:-8501}"
export PORT
if [[ -z "${DATABASE_URL:-}" ]]; then
  echo "ERRO: configure DATABASE_URL para PostgreSQL." >&2
  exit 1
fi
export DATABASE_URL="${DATABASE_URL:-host=/var/run/postgresql dbname=synapse_admin user=$(id -un)}"
STREAMLIT="${PROJECT_DIR}/.venv/bin/streamlit"
PYTHON="${PROJECT_DIR}/.venv/bin/python"
AGENT_API_PID=""
SESSION_COOKIE_GATEWAY_PID=""
# Logs do Synapse em /var/log/synapse-admin (fail2ban lê o security.log de lá).
# SYNAPSE_LOG_DIR troca o diretório; sem permissão para criá-lo/gravar, usa <projeto>/logs.
LOG_DIR="${SYNAPSE_LOG_DIR:-/var/log/synapse-admin}"
if ! mkdir -p "${LOG_DIR}" 2>/dev/null || [[ ! -w "${LOG_DIR}" || ! -x "${LOG_DIR}" ]]; then
  echo "AVISO: sem permissão para gravar em ${LOG_DIR}; usando ${PROJECT_DIR}/logs." >&2
  LOG_DIR="${PROJECT_DIR}/logs"
  mkdir -p "${LOG_DIR}" 2>/dev/null || true
fi
export SYNAPSE_LOG_DIR="${LOG_DIR}"
export SYNAPSE_SECURITY_LOG="${SYNAPSE_SECURITY_LOG:-${LOG_DIR}/security.log}"
AGENT_API_LOG="${AGENT_API_LOG:-${LOG_DIR}/agent_api.log}"
AGENT_API_ENABLED="${SYNAPSE_AGENT_API_ENABLED:-1}"
AGENT_API_BIND="${SYNAPSE_AGENT_API_BIND:-0.0.0.0}"
AGENT_API_PORT="${SYNAPSE_AGENT_API_PORT:-8766}"
AGENT_API_TLS="${SYNAPSE_AGENT_API_TLS:-1}"
if [[ -z "${SYNAPSE_AGENT_API_BIND:-}" && ( ! -f "${CERT_PATH}" || ! -f "${KEY_PATH}" ) ]]; then
  # Sem par TLS, o launcher está em modo de configuração local; não exponha a API.
  AGENT_API_BIND="127.0.0.1"
fi
SESSION_COOKIE_GATEWAY_PORT="${SESSION_COOKIE_GATEWAY_PORT:-8767}"
SESSION_CONTROL_LOG="${SESSION_CONTROL_LOG:-${LOG_DIR}/session_control.log}"
SESSION_COOKIE_GATEWAY_LOG="${SESSION_COOKIE_GATEWAY_LOG:-${LOG_DIR}/session_cookie_gateway.log}"
export SESSION_COOKIE_GATEWAY_LOG
SESSION_CONTROL_LOG_RETENTION_MONTHS="${SESSION_CONTROL_LOG_RETENTION_MONTHS:-12}"
export SESSION_CONTROL_LOG SESSION_CONTROL_LOG_RETENTION_MONTHS
# O worker IMAP de chamados é iniciado pelo próprio app.py, com lock para evitar
# polling duplicado. O worker de backup é iniciado pela unidade systemd dedicada.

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

wait_for_session_gateway() {
  "${PYTHON}" - "${SESSION_COOKIE_GATEWAY_PID}" "${SESSION_COOKIE_GATEWAY_PORT}" "${SESSION_COOKIE_GATEWAY_BIND:-127.0.0.1}" <<'PY'
import os, socket, sys, time
pid, port, bind = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
host = bind if bind not in ("0.0.0.0", "::", "") else "127.0.0.1"
for _ in range(40):
    try:
        os.kill(pid, 0)
        with socket.create_connection((host, port), timeout=0.4):
            raise SystemExit(0)
    except (OSError, ValueError):
        time.sleep(0.25)
raise SystemExit(1)
PY
}

supervise_agent_api() (
  local api_child="" exit_code=0 sleep_pid=""
  shutdown_api_child() {
    trap - TERM INT
    if [[ -n "${sleep_pid}" ]]; then
      kill -TERM "${sleep_pid}" 2>/dev/null || true
    fi
    if [[ -n "${api_child}" ]] && kill -0 "${api_child}" 2>/dev/null; then
      kill -TERM "${api_child}" 2>/dev/null || true
      wait "${api_child}" 2>/dev/null || true
    fi
    exit 0
  }
  trap shutdown_api_child TERM INT
  while true; do
    exit_code=0
    "${PYTHON}" "${PROJECT_DIR}/agent_api.py" >>"${AGENT_API_LOG}" 2>&1 &
    api_child=$!
    wait "${api_child}" || exit_code=$?
    api_child=""
    printf '{"event":"agent_api_process_exited","exit_code":%s,"restart_after_seconds":5,"time":"%s"}\n' \
      "${exit_code}" "$(date -Is)" >>"${AGENT_API_LOG}"
    sleep 5 &
    sleep_pid=$!
    wait "${sleep_pid}" || true
    sleep_pid=""
  done
)

stop_workers() {
  local pid
  for pid in "${SESSION_COOKIE_GATEWAY_PID}" "${AGENT_API_PID}"; do
    if [[ -n "${pid}" ]] && kill -0 "${pid}" 2>/dev/null; then
      kill -TERM "${pid}" 2>/dev/null || true
    fi
  done
  for pid in "${SESSION_COOKIE_GATEWAY_PID}" "${AGENT_API_PID}"; do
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

# Lista de hosts aceitos pelo Streamlit (proteção contra DNS rebinding).
# Os hosts do SYNAPSE_ALLOWED_HOSTS e o hostname da origem do gateway e do
# PUBLIC_APP_URL são SEMPRE mesclados: uma lista parcial no .env (por exemplo
# "localhost,127.0.0.1" gravada por versões antigas do install_protection.sh)
# fazia o Streamlit rejeitar o próprio acesso com "Rejecting WebSocket
# connection with disallowed Origin or Host header".
resolve_allowed_hosts() {
  SYNAPSE_ALLOWED_HOSTS="$("${PYTHON}" - "${SYNAPSE_ALLOWED_HOSTS:-}" "${SESSION_COOKIE_GATEWAY_ALLOWED_ORIGIN:-}" "${PUBLIC_APP_URL:-}" <<'HOSTS_PY'
import sys
from urllib.parse import urlsplit

extra, origins = sys.argv[1], sys.argv[2:]
hosts = []

def add(value):
    value = value.strip().lower()
    if value and value not in hosts:
        hosts.append(value)

for value in extra.split(","):
    add(value)
for raw in origins:
    if not raw:
        continue
    try:
        add(urlsplit(raw).hostname or "")
    except ValueError:
        continue
for loop in ("localhost", "127.0.0.1", "[::1]"):
    add(loop)
print(",".join(hosts))
HOSTS_PY
)"
  export SYNAPSE_ALLOWED_HOSTS
}

# Reject an invalid HTTPS origin before starting the agent API or cookie gateway.
if [[ -f "${CERT_PATH}" && -f "${KEY_PATH}" ]]; then
  if [[ -z "${SESSION_COOKIE_GATEWAY_ALLOWED_ORIGIN:-}" || -z "${SESSION_COOKIE_GATEWAY_URL:-}" ]]; then
    echo "ERRO: configure SESSION_COOKIE_GATEWAY_ALLOWED_ORIGIN e SESSION_COOKIE_GATEWAY_URL antes de iniciar em HTTPS." >&2
    exit 1
  fi
  PREFLIGHT_REASON="$( "${PYTHON}" - "${SESSION_COOKIE_GATEWAY_ALLOWED_ORIGIN}" "${SESSION_COOKIE_GATEWAY_URL}" "${PUBLIC_APP_URL:-}" "${PORT}" <<'PREFLIGHT_PY'
import sys
from urllib.parse import urlsplit
app, gateway = urlsplit(sys.argv[1]), urlsplit(sys.argv[2])
public = urlsplit(sys.argv[3]) if sys.argv[3] else None
port = int(sys.argv[4])
def origin(u):
    default = 443 if u.scheme == "https" else 80
    return f"{u.scheme.lower()}://{u.hostname.lower()}" + (f":{u.port}" if u.port and u.port != default else "")
def bad(u):
    return (not u.hostname or u.username or u.password or u.path not in ("", "/")
            or u.query or u.fragment)
if bad(app) or app.scheme != "https":
    print("app_invalida: SESSION_COOKIE_GATEWAY_ALLOWED_ORIGIN deve ser só https://HOST (ou https://HOST:8501 no acesso direto), sem caminho, porta de gateway, usuário ou parâmetros"); sys.exit(1)
if bad(gateway) or gateway.scheme != "https":
    print("url_invalida: SESSION_COOKIE_GATEWAY_URL deve ser só https://HOST:PORTA (porta do gateway, sem caminho)"); sys.exit(1)
if app.hostname.lower() != gateway.hostname.lower():
    print(f"host_diferente: a origem do cookie ({app.hostname}) e a URL do gateway ({gateway.hostname}) precisam ter o mesmo nome"); sys.exit(1)
direct = (app.port or 443) == port
proxy = False
if public:
    if bad(public) or public.scheme != "https":
        print("public_url_invalida: PUBLIC_APP_URL deve ser https://HOST, sem barra no fim nem parâmetros"); sys.exit(1)
    proxy = origin(app) == origin(public)
if not (direct or proxy):
    if public:
        print(f"proxy_nao_confere: PUBLIC_APP_URL ({origin(public)}) difere da origem do cookie ({origin(app)}); com nginx as duas precisam ser idênticas (ex.: https://{app.hostname})")
    else:
        print(f"sem_public_app_url: acesso direto exige porta {port} na origem (https://{app.hostname}:{port}); para nginx, defina PUBLIC_APP_URL=https://{app.hostname}")
    sys.exit(2)
print("ok")
PREFLIGHT_PY
  )"
  if [[ "${PREFLIGHT_REASON}" != "ok" ]]; then
    echo "ERRO: origem HTTPS inválida. Acesso direto exige SESSION_COOKIE_GATEWAY_ALLOWED_ORIGIN=https://HOST:${PORT}; para proxy, configure PUBLIC_APP_URL com a origem pública HTTPS exata." >&2
    echo "  motivo: ${PREFLIGHT_REASON}" >&2
    echo "  SESSION_COOKIE_GATEWAY_ALLOWED_ORIGIN=${SESSION_COOKIE_GATEWAY_ALLOWED_ORIGIN}" >&2
    echo "  SESSION_COOKIE_GATEWAY_URL=${SESSION_COOKIE_GATEWAY_URL}" >&2
    echo "  PUBLIC_APP_URL=${PUBLIC_APP_URL:-<vazio>}" >&2
    exit 1
  fi
fi
# O worker de backup agendado é iniciado pela unidade systemd correspondente.
if [[ "${AGENT_API_ENABLED}" != "0" && -f "${PROJECT_DIR}/agent_api.py" ]]; then
  if [[ "${AGENT_API_TLS}" != "1" && "${AGENT_API_BIND}" != "127.0.0.1" && "${AGENT_API_BIND}" != "::1" && "${AGENT_API_BIND}" != "localhost" ]]; then
    echo "ERRO: a API de agentes em bind não-local exige SYNAPSE_AGENT_API_TLS=1." >&2
    exit 1
  fi
  export SYNAPSE_AGENT_API_BIND="${AGENT_API_BIND}" SYNAPSE_AGENT_API_PORT="${AGENT_API_PORT}" SYNAPSE_AGENT_API_TLS="${AGENT_API_TLS}"
  export TLS_CERT_PATH="${CERT_PATH}" TLS_KEY_PATH="${KEY_PATH}"
  rotate_private_log "${AGENT_API_LOG}"
  supervise_agent_api &
  AGENT_API_PID=$!
  API_READY=0
  for _ in {1..50}; do
    if ! kill -0 "${AGENT_API_PID}" 2>/dev/null; then
      break
    fi
    if "${PYTHON}" - "${AGENT_API_BIND}" "${AGENT_API_PORT}" <<'PY' >/dev/null 2>&1
import socket, sys
host, port = sys.argv[1], int(sys.argv[2])
try:
    with socket.create_connection(("127.0.0.1" if host in ("0.0.0.0", "::") else host, port), timeout=0.2):
        pass
except OSError:
    raise SystemExit(1)
PY
    then
      API_READY=1
      break
    fi
    sleep 0.1
  done
  if [[ "${API_READY}" != "1" ]]; then
    echo "ERRO: a API de monitoração não iniciou em ${AGENT_API_BIND}:${AGENT_API_PORT}. Consulte ${AGENT_API_LOG}." >&2
    tail -40 "${AGENT_API_LOG}" >&2 || true
    exit 1
  fi
  echo "API de monitoração supervisionada em ${AGENT_API_BIND}:${AGENT_API_PORT} com TLS (supervisor PID ${AGENT_API_PID}); logs em ${AGENT_API_LOG}."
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
  GATEWAY_ORIGIN="${SESSION_COOKIE_GATEWAY_ALLOWED_ORIGIN:-}"
  GATEWAY_URL="${SESSION_COOKIE_GATEWAY_URL:-}"
  if [[ -z "${GATEWAY_ORIGIN}" || -z "${GATEWAY_URL}" ]]; then
    echo "ERRO: com HTTPS, configure SESSION_COOKIE_GATEWAY_ALLOWED_ORIGIN (origem pública exata) e SESSION_COOKIE_GATEWAY_URL (URL HTTPS do gateway)." >&2
    exit 1
  fi
  if ! "${PYTHON}" - "${GATEWAY_ORIGIN}" "${GATEWAY_URL}" "${PUBLIC_APP_URL:-}" "${PORT}" <<'PY'
from sys import argv
from urllib.parse import urlsplit
app = urlsplit(argv[1])
gateway = urlsplit(argv[2])
public = urlsplit(argv[3]) if argv[3] else None
port = int(argv[4])
def origin(parts):
    default_port = 443 if parts.scheme == "https" else 80
    return f"{parts.scheme.lower()}://{parts.hostname.lower()}" + (f":{parts.port}" if parts.port and parts.port != default_port else "")
if (not app.hostname or not gateway.hostname
        or app.scheme != "https" or gateway.scheme != "https"
        or app.hostname.lower() != gateway.hostname.lower()
        or gateway.path not in ("", "/") or gateway.query or gateway.fragment
        or gateway.username or gateway.password
        or app.path not in ("", "/") or app.query or app.fragment
        or app.username or app.password):
    raise SystemExit(1)
direct = (app.port or 443) == port
proxy = False
if public:
    if (not public.hostname or public.scheme != "https" or public.path not in ("", "/")
            or public.query or public.fragment or public.username or public.password):
        raise SystemExit(1)
    proxy = origin(app) == origin(public)
# PUBLIC_APP_URL may be used for public links while this browser session accesses
# the direct listener. Direct access still requires the exact app port.
if not (direct or proxy):
    raise SystemExit(2)
PY
  then
    echo "ERRO: origem inválida. O gateway deve usar HTTPS e o mesmo hostname público. Acesso direto exige SESSION_COOKIE_GATEWAY_ALLOWED_ORIGIN=https://HOST:${PORT}; para proxy reverso configure PUBLIC_APP_URL com a origem HTTPS pública exata e use essa mesma origem no gateway." >&2
    exit 1
  fi
  export SESSION_COOKIE_GATEWAY_ALLOWED_ORIGIN="${GATEWAY_ORIGIN}"
  export SESSION_COOKIE_GATEWAY_PORT SESSION_COOKIE_GATEWAY_BIND="${SESSION_COOKIE_GATEWAY_BIND:-0.0.0.0}"
  export TLS_CERT_PATH="${CERT_PATH}" TLS_KEY_PATH="${KEY_PATH}"
  GATEWAY_LOG="${SESSION_COOKIE_GATEWAY_LOG}"
  rotate_private_log "${GATEWAY_LOG}"
  "${PYTHON}" "${PROJECT_DIR}/session_cookie_gateway.py" >>"${GATEWAY_LOG}" 2>&1 &
  SESSION_COOKIE_GATEWAY_PID=$!
  export SESSION_COOKIE_GATEWAY_URL="${GATEWAY_URL}" SESSION_COOKIE_SECURE=true
  echo "Gateway seguro de sessão iniciado em ${SESSION_COOKIE_GATEWAY_BIND}:${SESSION_COOKIE_GATEWAY_PORT} (PID ${SESSION_COOKIE_GATEWAY_PID})."
  if ! wait_for_session_gateway; then
    echo "ERRO: gateway seguro de sessão não ficou pronto; Streamlit não será iniciado." >&2
    exit 1
  fi
  export TLS_CERT_PATH="$CERT_PATH" TLS_KEY_PATH="$KEY_PATH"
  resolve_allowed_hosts
  "${PYTHON}" "${PROJECT_DIR}/run_streamlit_hardened.py" "${PORT}" --tls
  exit $?
fi

if [[ -e "$CERT_PATH" || -e "$KEY_PATH" ]]; then
  echo "ERRO: existe apenas parte do par certificado/chave; corrija a configuração TLS antes de iniciar." >&2
  exit 1
fi

echo "Nenhum par de certificado/chave foi encontrado; iniciando sem TLS apenas para configuração local inicial."
echo "O serviço ficará limitado a 127.0.0.1. Configure o certificado como administrador e reinicie antes de permitir acesso pela rede."
# Modo local sem TLS: o .env protegido tem origens https://<domínio> (públicas).
# O gateway recusa iniciar com Secure=false e origem https, e o acesso aqui é
# só por http://127.0.0.1:8501, então as origens são forçadas para o loopback.
export SESSION_COOKIE_GATEWAY_ALLOWED_ORIGIN="http://127.0.0.1:${PORT}"
export SESSION_COOKIE_GATEWAY_URL="http://127.0.0.1:${SESSION_COOKIE_GATEWAY_PORT}"
export SESSION_COOKIE_GATEWAY_BIND="127.0.0.1" SESSION_COOKIE_GATEWAY_PORT SESSION_COOKIE_SECURE=false
rotate_private_log "${SESSION_COOKIE_GATEWAY_LOG}"
"${PYTHON}" "${PROJECT_DIR}/session_cookie_gateway.py" >>"${SESSION_COOKIE_GATEWAY_LOG}" 2>&1 &
SESSION_COOKIE_GATEWAY_PID=$!
if ! wait_for_session_gateway; then
  echo "ERRO: gateway de sessão local não ficou pronto; Streamlit não será iniciado." >&2
  echo "Últimas linhas de ${SESSION_COOKIE_GATEWAY_LOG}:" >&2
  tail -n 8 "${SESSION_COOKIE_GATEWAY_LOG}" 2>/dev/null >&2 || true
  echo "Crie o certificado TLS (sudo bash scripts/install_protection.sh, aceite o autoassinado de 365 dias ou use Let's Encrypt) e reinicie." >&2
  kill -TERM "${SESSION_COOKIE_GATEWAY_PID}" 2>/dev/null || true
  exit 1
fi
export SYNAPSE_STREAMLIT_BIND="127.0.0.1" SYNAPSE_HSTS_ENABLED=0
"${PYTHON}" "${PROJECT_DIR}/run_streamlit_hardened.py" "${PORT}"
