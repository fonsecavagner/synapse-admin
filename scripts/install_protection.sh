#!/usr/bin/env bash
# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.
#
# Instalador guiado da proteção do servidor Synapse Admin.
#
#   sudo bash scripts/install_protection.sh            # modo interativo
#   sudo bash scripts/install_protection.sh --dry-run  # mostra o que faria, sem alterar
#   sudo bash scripts/install_protection.sh --yes ...  # usa os padrões (não perguntar)
#
# O instalador faz backup de tudo que altera em /root/synapse-protection-backup-<data>
# e grava um log em /root/synapse-protection-<data>.log. Cada etapa pode ser
# recusada. Nada é aplicado sem confirmação no final.
set -euo pipefail

PROJECT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
DEPLOY="${PROJECT_DIR}/deploy"
STAMP="$(date +%Y%m%d-%H%M%S)"
BACKUP_DIR="/root/synapse-protection-backup-${STAMP}"
UNIT_DIR="${SYNAPSE_UNIT_DIR:-/etc/systemd/system}"   # SYNAPSE_UNIT_DIR só para testes
LOG_FILE="/root/synapse-protection-${STAMP}.log"
DRY_RUN=0
ASSUME_YES=0

MODE=""
FIREWALL=""
LAN_CIDR=""
INSTALL_FAIL2BAN=""
APPLY_SYSCTL=""
APPLY_SYSTEMD=""
APPLY_APPARMOR="no"
RESTART_SERVICE=""
NGINX_CERT_KIND=""   # "own" (TLS_CERT_PATH/tls/server.crt) ou "letsencrypt"
LE_DOMAIN=""
LE_EMAIL=""
LE_SETUP="nao"
SERVER_NAME=""
AGENT_VIA_PROXY="nao"  # agentes usam /api/agent/ na 443 em vez da porta 8766
AGENT_PROXY_ACTIVE="nao"
AGENT_BIND="0.0.0.0"

c_reset=$'\033[0m'; c_bold=$'\033[1m'; c_green=$'\033[32m'; c_yellow=$'\033[33m'; c_red=$'\033[31m'; c_cyan=$'\033[36m'

# Saída direta (sem tee: com stdout redirecionado o tee segura o texto no buffer)
# e gravação no log.
say()  { printf '%s\n' "$*"; printf '%s\n' "$*" >>"$LOG_FILE" || true; }
info() { say "${c_cyan}$*${c_reset}"; }
ok()   { say "${c_green}$*${c_reset}"; }
warn() { say "${c_yellow}$*${c_reset}"; }
err()  { say "${c_red}$*${c_reset}"; }
die()  { err "ERRO: $*"; exit 1; }

# Menus interativos: texto da pergunta e opções vão direto para o terminal,
# nunca para stdout. ask_choice/ask_yes_no/ask_text são chamados dentro de
# "$( ... )": o que for escrito em stdout é capturado como resposta, e foi isso
# que fazia o menu sumir e a resposta digitada ser ignorada.
ui() { printf '%s\n' "$*" >/dev/tty 2>/dev/null || printf '%s\n' "$*" >&2; }

for arg in "$@"; do
  case "$arg" in
    --dry-run) DRY_RUN=1 ;;
    --yes|-y)  ASSUME_YES=1 ;;
    -h|--help) awk 'NR>2 { if ($0 ~ /^#/) { sub(/^# ?/, ""); print } else exit }' "${BASH_SOURCE[0]}"; exit 0 ;;
    *) die "argumento desconhecido: $arg" ;;
  esac
done

[[ ${EUID} -eq 0 ]] || die "execute com sudo."
touch "$LOG_FILE"; chmod 600 "$LOG_FILE"

run() {
  # Executa (ou apenas mostra, em --dry-run) um comando.
  if [[ $DRY_RUN -eq 1 ]]; then
    say "   [dry-run] $*"
    return 0
  fi
  printf '   + %s\n' "$*" >>"$LOG_FILE"
  "$@" >>"$LOG_FILE" 2>&1
}

backup_path() {
  local path="$1"
  [[ -e "$path" ]] || return 0
  local dest="${BACKUP_DIR}${path}"
  run mkdir -p "$(dirname "$dest")"
  run cp -a "$path" "$dest"
}

ask_choice() {
  # ask_choice "Pergunta" "padrão" opção1 opção2 ...
  local question="$1" default="$2"; shift 2
  local -a opts=("$@")
  local reply i
  if [[ $ASSUME_YES -eq 1 || ! -t 0 ]]; then
    printf '%s' "$default"; return
  fi
  while true; do
    ui ""
    ui "${c_bold}${question}${c_reset}"
    for i in "${!opts[@]}"; do ui "  [$((i+1))] ${opts[$i]}"; done
    ui "  (Enter = padrão ${default})"
    read -r -p "Escolha 1-${#opts[@]} [${default}]: " reply </dev/tty || reply=""
    reply="${reply:-$default}"
    if [[ "$reply" =~ ^[0-9]+$ ]] && (( reply >= 1 && reply <= ${#opts[@]} )); then
      ui "${c_green}   -> escolhido: [$reply] ${opts[$((reply-1))]}${c_reset}"
      printf '%s\n' "   -> ${question} [$reply] ${opts[$((reply-1))]}" >>"$LOG_FILE" || true
      printf '%s' "$reply"; return
    fi
    ui "${c_yellow}   Opção inválida: digite só o número, de 1 a ${#opts[@]}.${c_reset}"
  done
}

ask_yes_no() {
  local question="$1" default="$2" reply label="[S/n]"
  [[ "$default" == "nao" ]] && label="[s/N]"
  if [[ $ASSUME_YES -eq 1 || ! -t 0 ]]; then printf '%s' "$default"; return; fi
  read -r -p "${c_bold}${question} ${label}: ${c_reset}" reply </dev/tty || reply=""
  reply="${reply:-$default}"
  case "${reply,,}" in
    s|sim|y|yes) reply="sim" ;;
    n|nao|não|no) reply="nao" ;;
    *) reply="$default" ;;
  esac
  printf '%s\n' "   -> ${question} ${reply}" >>"$LOG_FILE" || true
  printf '%s' "$reply"
}

ask_text() {
  local question="$1" default="$2" reply
  if [[ $ASSUME_YES -eq 1 || ! -t 0 ]]; then printf '%s' "$default"; return; fi
  read -r -p "${c_bold}${question} [${default}]: ${c_reset}" reply </dev/tty || reply=""
  reply="${reply:-$default}"
  printf '%s\n' "   -> ${question} ${reply}" >>"$LOG_FILE" || true
  printf '%s' "$reply"
}

public_host_from_env() {
  # Host de PUBLIC_APP_URL ou SESSION_COOKIE_GATEWAY_ALLOWED_ORIGIN do .env, se houver.
  local url host
  url="$(grep -E '^[[:space:]]*(PUBLIC_APP_URL|SESSION_COOKIE_GATEWAY_ALLOWED_ORIGIN)=' "${PROJECT_DIR}/.env" \
    | head -1 | cut -d= -f2- | tr -d "\"'" || true)"
  host="$(printf '%s' "$url" | sed -E 's#^[a-zA-Z]+://##; s#/.*$##; s#:[0-9]+$##')"
  printf '%s' "${host:-controle.vagner.local}"
}

env_value() {
  # Valor da variável no .env (sem aspas), ou vazio. O "|| true" evita que o
  # grep sem resultado (exit 1) encerre o script por causa de set -e/pipefail.
  grep -E "^[[:space:]]*$1=" "${PROJECT_DIR}/.env" 2>/dev/null | head -1 | cut -d= -f2- | tr -d "\"'" || true
}

# ---------------------------------------------------------------- inventário
info "Synapse Admin - instalador de proteção do servidor"
info "Projeto: ${PROJECT_DIR}"
[[ -f "${PROJECT_DIR}/.env" ]] || die ".env não encontrado em ${PROJECT_DIR}."
[[ $DRY_RUN -eq 1 ]] && warn "MODO SIMULAÇÃO: nada será alterado."

for tool in systemctl ufw iptables nginx fail2ban-client sysctl; do
  if command -v "$tool" >/dev/null 2>&1; then say "  encontrado: $tool"; else say "  ausente:    $tool"; fi
done

# ---------------------------------------------------------------- decisões
case "$(ask_choice "Como o navegador vai acessar o Synapse?" "1" \
  "Direto, como hoje (https://host:8501 + gateway :8767 + agentes :8766)" \
  "Atrás do nginx na porta 443 (recomendado: rate limit, timeouts, TLS 1.3)")" in
  1) MODE="direct" ;; 2) MODE="proxy" ;;
esac

case "$(ask_choice "Qual firewall usar?" "1" "ufw" "iptables")" in
  1) FIREWALL="ufw" ;; 2) FIREWALL="iptables" ;;
esac
[[ -n "$MODE" && -n "$FIREWALL" ]] || die "respostas dos menus inválidas; nada foi alterado."

if [[ "$MODE" == "proxy" ]]; then
  case "$(ask_choice "Qual certificado HTTPS o nginx vai usar?" "1" \
    "Certificado próprio (TLS_CERT_PATH/TLS_KEY_PATH do .env, padrão tls/server.crt)" \
    "Let's Encrypt (certbot; arquivos em /etc/letsencrypt/live/<domínio>/)" )" in
    1) NGINX_CERT_KIND="own" ;; 2) NGINX_CERT_KIND="letsencrypt" ;;
  esac
  if [[ "$NGINX_CERT_KIND" == "letsencrypt" ]]; then
    LE_DOMAIN="$(ask_text "Domínio público do certificado Let's Encrypt (ex.: monitor.suaempresa.com)" \
      "$(public_host_from_env)")"
    LE_EMAIL="$(ask_text "E-mail para avisos do Let's Encrypt (expiração do certificado)" "$(env_value COMPANY_EMAIL)")"
    LE_SETUP="$(ask_yes_no "Preparar o Let's Encrypt agora? (nginx na porta 80 + certbot emite o certificado)" "sim")"
  fi
  AGENT_VIA_PROXY="$(ask_yes_no "Agentes pela mesma porta 443 do nginx (fecha a 8766 para fora)?" "sim")"
fi

LAN_CIDR="$(ask_text "Rede local confiável (CIDR) que pode acessar as portas do Synapse e o SSH" "192.168.0.0/16")"
if [[ "$MODE" == "direct" ]]; then
  warn "Modo direto: SSH (22), painel (8501), gateway (8767) e agentes (8766) ficarão abertos SOMENTE para ${LAN_CIDR}."
  warn "Agentes, clientes ou SSH vindos de fora dessa rede serão bloqueados. Se for o caso, Ctrl+C agora e rode de novo escolhendo o modo proxy."
fi
INSTALL_FAIL2BAN="$(ask_yes_no "Instalar/configurar fail2ban (bane IPs de força bruta no firewall)?" "sim")"
APPLY_SYSCTL="$(ask_yes_no "Aplicar ajustes de kernel contra DDoS/spoofing (sysctl)?" "sim")"
APPLY_SYSTEMD="$(ask_yes_no "Aplicar endurecimento do serviço systemd (contra invasão e fileless)?" "sim")"
APPLY_APPARMOR="$(ask_yes_no "Instalar perfil AppArmor opcional em modo de teste (complain)?" "nao")"
if [[ "$APPLY_SYSTEMD" == "sim" || "$MODE" == "proxy" ]]; then
  RESTART_SERVICE="$(ask_yes_no "Reiniciar synapse-admin ao final? (usuários conectados serão desconectados)" "sim")"
else
  RESTART_SERVICE="nao"
fi

if [[ "$MODE" == "proxy" ]]; then
  STREAMLIT_BIND="127.0.0.1"; GATEWAY_BIND="127.0.0.1"
  if [[ "$AGENT_VIA_PROXY" == "sim" ]]; then
    PORTS=(22 443); AGENT_BIND="127.0.0.1"; AGENT_PROXY_ACTIVE="sim"
  else
    PORTS=(22 443 8766); AGENT_BIND="0.0.0.0"
  fi
  # Porta 80 (HTTP) só para o desafio/renovação do Let's Encrypt.
  [[ "$NGINX_CERT_KIND" == "letsencrypt" ]] && PORTS=(80 "${PORTS[@]}")
else
  PORTS=(22 8501 8766 8767); STREAMLIT_BIND="0.0.0.0"; GATEWAY_BIND="0.0.0.0"
fi

# Logs do Synapse em /var/log/synapse-admin (padrão do código e do run_https.sh).
LOG_DIR="$(env_value SYNAPSE_LOG_DIR)"; LOG_DIR="${LOG_DIR:-/var/log/synapse-admin}"
SECURITY_LOG="$(env_value SYNAPSE_SECURITY_LOG)"; SECURITY_LOG="${SECURITY_LOG:-${LOG_DIR}/security.log}"
SERVICE_OWNER="$(stat -c %U "${PROJECT_DIR}/.env")"; SERVICE_GROUP="$(stat -c %G "${PROJECT_DIR}/.env")"

say ""
say "${c_bold}Resumo:${c_reset}"
say "  Modo de acesso ........ ${MODE}"
if [[ "$MODE" == "proxy" ]]; then
  if [[ "$NGINX_CERT_KIND" == "letsencrypt" ]]; then
    say "  Certificado HTTPS ..... Let's Encrypt (${LE_DOMAIN}), preparar agora: ${LE_SETUP}"
  else
    say "  Certificado HTTPS ..... próprio (tls/server.crt ou TLS_CERT_PATH)"
  fi
  say "  Agentes na 443 ........ ${AGENT_VIA_PROXY} (API em ${AGENT_BIND}:8766)"
fi
say "  Firewall .............. ${FIREWALL}"
say "  Rede confiável ........ ${LAN_CIDR}"
say "  Portas liberadas ...... ${PORTS[*]} (TCP, somente da rede confiável)"
say "  Serviço systemd ....... unidade em /etc/systemd/system (criada se faltar)"
say "  fail2ban .............. ${INSTALL_FAIL2BAN}"
say "  sysctl ................ ${APPLY_SYSCTL}"
say "  systemd ............... ${APPLY_SYSTEMD}"
say "  AppArmor (complain) ... ${APPLY_APPARMOR}"
say "  Reiniciar serviço ..... ${RESTART_SERVICE}"
say "  Logs do Synapse ....... ${LOG_DIR} (fail2ban lê ${SECURITY_LOG})"
say "  Backup ................ ${BACKUP_DIR}"
if [[ $ASSUME_YES -eq 0 && -t 0 ]]; then
  read -r -p "${c_bold}Aplicar agora? [S/n]: ${c_reset}" reply </dev/tty || reply=""
  [[ "${reply,,}" == n* || "${reply,,}" == nao ]] && { say "Cancelado; nada foi alterado."; exit 0; }
fi
run mkdir -p "$BACKUP_DIR"

# ---------------------------------------------------------------- 1. .env
apply_env() {
  local env_file="${PROJECT_DIR}/.env"
  backup_path "$env_file"
  if [[ $DRY_RUN -eq 0 ]]; then
    cp -a "$env_file" "${env_file}.bak-${STAMP}"
    set_env() {
      local key="$1" value="$2"
      if grep -qE "^[[:space:]]*${key}=" "$env_file"; then
        sed -i -E "s#^[[:space:]]*${key}=.*#${key}=${value}#" "$env_file"
      else
        printf '%s=%s\n' "$key" "$value" >>"$env_file"
      fi
    }
    set_env SYNAPSE_STREAMLIT_BIND "$STREAMLIT_BIND"
    set_env SESSION_COOKIE_GATEWAY_BIND "$GATEWAY_BIND"
    set_env SYNAPSE_BEHIND_TRUSTED_PROXY "$([[ "$MODE" == "proxy" ]] && echo 1 || echo 0)"
    if [[ "$MODE" == "proxy" ]]; then
      # Atrás do nginx a API de agentes não precisa escutar em 0.0.0.0 quando o
      # nginx encaminha /api/agent/. Com o proxy, o IP real do agente vem do
      # X-Forwarded-For, e só do próprio nginx (127.0.0.1).
      set_env SYNAPSE_AGENT_API_BIND "$AGENT_BIND"
      if [[ "$AGENT_PROXY_ACTIVE" == "sim" ]]; then
        set_env SYNAPSE_AGENT_TRUSTED_PROXIES "127.0.0.1"
      fi
      # Preenche o que estiver vazio e corrige valores incompatíveis com o
      # nginx (o launcher recusa subir com "origem HTTPS inválida" quando a
      # origem do cookie difere do PUBLIC_APP_URL ou aponta para a porta 8501).
      local origin="https://${SERVER_NAME}"
      local cur_app cur_url cur_pub
      cur_app="$(grep -E "^[[:space:]]*SESSION_COOKIE_GATEWAY_ALLOWED_ORIGIN=" "$env_file" | tail -1 | cut -d= -f2- | tr -d "\"'[:space:]" || true)"
      cur_url="$(grep -E "^[[:space:]]*SESSION_COOKIE_GATEWAY_URL=" "$env_file" | tail -1 | cut -d= -f2- | tr -d "\"'[:space:]" || true)"
      cur_pub="$(grep -E "^[[:space:]]*PUBLIC_APP_URL=" "$env_file" | tail -1 | cut -d= -f2- | tr -d "\"'[:space:]" || true)"
      if [[ "$cur_app" != "${origin}/" && "$cur_app" != "$origin" ]] || [[ "$cur_url" != "${origin}/" && "$cur_url" != "$origin" ]] || [[ "$cur_pub" != "${origin}/" && "$cur_pub" != "$origin" ]]; then
        warn "  origens do .env incompatíveis com o nginx: corrigindo para ${origin} (antes: APP=${cur_app:-vazio} URL=${cur_url:-vazio} PUBLIC=${cur_pub:-vazio})"
        set_env PUBLIC_APP_URL "$origin"
        set_env SESSION_COOKIE_GATEWAY_ALLOWED_ORIGIN "$origin"
        set_env SESSION_COOKIE_GATEWAY_URL "$origin"
      fi
    fi
    # SYNAPSE_ALLOWED_HOSTS: run_https.sh mescla automaticamente o host da origem
    # do gateway; não gravamos uma lista fixa aqui (rejeitava o acesso real).
    chown "$(stat -c %U "$env_file")":"$(stat -c %G "$env_file")" "$env_file"
    chmod 600 "$env_file"
    ok "  .env atualizado (backup em ${env_file}.bak-${STAMP})"
  else
    say "   [dry-run] ajustaria SYNAPSE_STREAMLIT_BIND=${STREAMLIT_BIND}, SESSION_COOKIE_GATEWAY_BIND=${GATEWAY_BIND}"
  fi
}
info "[1/9] Variáveis do serviço (.env)"
apply_env

# ---------------------------------------------------------------- 2. logs
info "[2/9] Logs do Synapse (${LOG_DIR})"
install_logs() {
  if [[ $DRY_RUN -eq 0 ]]; then
    mkdir -p "${LOG_DIR}"
    touch "${LOG_DIR}/security.log" "${LOG_DIR}/agent_api.log"
    chown -R "$SERVICE_OWNER":"$SERVICE_GROUP" "${LOG_DIR}"
    chmod 750 "${LOG_DIR}"; chmod 600 "${LOG_DIR}/security.log" "${LOG_DIR}/agent_api.log"
    # Logs de versões anteriores (<projeto>/logs e agent_api.log ao lado do .env).
    local old new
    for pair in "${PROJECT_DIR}/logs/security.log:${LOG_DIR}/security.log" \
                "${PROJECT_DIR}/agent_api.log:${LOG_DIR}/agent_api.log" \
                "${PROJECT_DIR}/session_cookie_gateway.log:${LOG_DIR}/session_cookie_gateway.log" \
                "${PROJECT_DIR}/session_control.log:${LOG_DIR}/session_control.log"; do
      old="${pair%%:*}"; new="${pair##*:}"
      [[ -f "$old" && ! -s "$new" ]] && cp -a "$old" "$new" && chown "$SERVICE_OWNER":"$SERVICE_GROUP" "$new" && \
        say "   migrado: ${old} -> ${new}"
    done
    backup_path /etc/logrotate.d/synapse-admin
    sed -e "s#@LOG_DIR@#${LOG_DIR}#g" -e "s#@OWNER@#${SERVICE_OWNER}#g" -e "s#@GROUP@#${SERVICE_GROUP}#g" \
      "${DEPLOY}/logrotate/synapse-admin" > /etc/logrotate.d/synapse-admin
    chmod 0644 /etc/logrotate.d/synapse-admin
    logrotate -d /etc/logrotate.d/synapse-admin >>"$LOG_FILE" 2>&1 && ok "  diretório e logrotate prontos" || warn "  logrotate -d falhou; veja ${LOG_FILE}"
  else
    say "   [dry-run] criaria ${LOG_DIR} (dono ${SERVICE_OWNER}) e /etc/logrotate.d/synapse-admin"
  fi
}
install_logs

# ---------------------------------------------------------------- 3. serviço
install_systemd_units() {
  # Unidades principais (systemd/synapse-*.service): o pacote também tem os
  # drop-ins de endurecimento, que só valem se a unidade existir.
  local unit src dest rendered
  for unit in synapse-admin.service synapse-backup-worker.service; do
    src="${PROJECT_DIR}/systemd/${unit}"; dest="${UNIT_DIR}/${unit}"
    if [[ ! -f "$src" ]]; then warn "  ${src} não encontrado; ${unit} não instalada."; continue; fi
    rendered="$(sed -e "s#^User=.*#User=${SERVICE_OWNER}#" -e "s#^Group=.*#Group=${SERVICE_GROUP}#" \
      -e "s#/opt/Synapse#${PROJECT_DIR}#g" "$src")"
    if [[ -f "$dest" ]]; then
      if [[ "$rendered" == "$(cat "$dest")" ]]; then
        say "  ${unit}: já instalada em ${dest}"
      else
        backup_path "$dest"
        warn "  ${unit}: já existe em ${dest} e difere do pacote; mantida (cópia em ${BACKUP_DIR})"
      fi
      continue
    fi
    if [[ $DRY_RUN -eq 0 ]]; then
      printf '%s\n' "$rendered" > "$dest"
      chown root:root "$dest" 2>/dev/null || true; chmod 0644 "$dest"
      ok "  ${unit} criada em ${dest} (User=${SERVICE_OWNER}, ${PROJECT_DIR})"
    else
      say "   [dry-run] criaria ${dest} (User=${SERVICE_OWNER}, WorkingDirectory=${PROJECT_DIR})"
    fi
  done
  if [[ "$UNIT_DIR" != "/etc/systemd/system" ]]; then
    return 0   # teste: só gera os arquivos, sem systemctl
  fi
  if [[ $DRY_RUN -eq 0 ]]; then
    # systemd exige ExecStart executável.
    [[ -f "${PROJECT_DIR}/run_https.sh" ]] && chmod 0750 "${PROJECT_DIR}/run_https.sh"
    systemctl daemon-reload >>"$LOG_FILE" 2>&1 || true
    systemctl enable synapse-admin.service >>"$LOG_FILE" 2>&1 || warn "  não foi possível habilitar synapse-admin.service"
    [[ -f ${UNIT_DIR}/synapse-backup-worker.service ]] && systemctl enable synapse-backup-worker.service >>"$LOG_FILE" 2>&1 || true
  fi
}
info "[3/9] Serviço systemd"
install_systemd_units

# ---------------------------------------------------------------- autoassinado
verify_listening() {
  # Confere se o painel (Streamlit), o gateway de sessão e a API de agentes
  # subiram de fato. Em modo proxy, Streamlit e gateway escutam só em 127.0.0.1
  # (o acesso é pela 443 do nginx): "não aparecer na lista" não é erro.
  [[ $DRY_RUN -eq 1 ]] && return 0
  local pattern port host want i ok_all=1
  pattern="ss -H -ltn"
  command -v ss >/dev/null 2>&1 || pattern="netstat -ltn"
  local listeners
  listeners="$($pattern 2>/dev/null || true)"
  for port in 8501 8767 8766; do
    host="$(printf '%s\n' "$listeners" | awk -v p="$port" '{print $4}' | grep -E "[:.]${port}\$" | head -1 || true)"
    if [[ -z "$host" ]]; then
      err "  porta ${port} não está escutando"
      ok_all=0
      [[ "$port" == "8501" ]] && say "     Streamlit não subiu: journalctl -u synapse-admin -n 80 --no-pager | grep -i -A3 'ERRO\\|Traceback'"
      [[ "$port" == "8767" ]] && say "     gateway não subiu: veja SYNAPSE_LOG_DIR/session_cookie_gateway.log"
      continue
    fi
    case "$host" in
      *127.0.0.1*|*::1*|*\[::1\]*) ok "  porta ${port}: só loopback (${host})" ;;
      *) ok "  porta ${port}: ${host}" ;;
    esac
  done
  if [[ "$MODE" == "proxy" ]]; then
    if systemctl is-active --quiet nginx; then ok "  nginx ativo: acesse https://${SERVER_NAME:-<domínio>}/ (não use :8501)"
    else err "  nginx não está ativo: systemctl status nginx"; ok_all=0; fi
  fi
  if [[ $ok_all -eq 0 ]]; then
    warn "  O serviço reinicia sozinho a cada 5 s; se as portas continuarem ausentes:"
    say "     systemctl status synapse-admin --no-pager; journalctl -u synapse-admin -n 80 --no-pager"
    say "     sudo -u ${SERVICE_OWNER} /bin/bash ${PROJECT_DIR}/run_https.sh   # roda em primeiro plano e mostra o erro"
  fi
}
ensure_self_signed_cert() {
  # Primeiro uso sem certificado: gera um autoassinado de 365 dias para o
  # launcher/nginx subirem. Não mexe em certificado que já existe.
  local cert key hostname sans ans ip
  cert="$(env_value TLS_CERT_PATH)"; cert="${cert:-${PROJECT_DIR}/tls/server.crt}"
  key="$(env_value TLS_KEY_PATH)"; key="${key:-${PROJECT_DIR}/tls/server.key}"
  if [[ -s "$cert" && -s "$key" ]]; then
    say "  certificado existente mantido: ${cert}"
    return 0
  fi
  hostname="$(public_host_from_env)"
  sans="DNS:${hostname},DNS:localhost,IP:127.0.0.1,IP:::1"
  for ip in $(hostname -I 2>/dev/null || true); do
    [[ "$ip" == *:* || "$ip" == 127.* ]] && continue
    sans+=",IP:${ip}"
  done
  ans="$(ask_yes_no "Certificado TLS não encontrado em ${cert}: criar um autoassinado válido por 365 dias para o primeiro uso?" "sim")"
  if [[ "$ans" != "sim" ]]; then
    warn "  sem certificado o launcher só abre por túnel SSH local."
    return 1
  fi
  if [[ $DRY_RUN -eq 1 ]]; then
    say "   [dry-run] openssl req -x509 ... CN=${hostname}, 365 dias -> ${cert}"
    return 0
  fi
  command -v openssl >/dev/null 2>&1 || { warn "  openssl não encontrado; instale openssl."; return 1; }
  mkdir -p "$(dirname "$cert")" "$(dirname "$key")"
  backup_path "$cert"; backup_path "$key"
  if openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 365 -keyout "$key" -out "$cert" \
       -subj "/O=Synapse Admin (autoassinado)/CN=${hostname}" -addext "subjectAltName=${sans}" \
       >>"$LOG_FILE" 2>&1; then
    chmod 600 "$key"; chmod 644 "$cert"
    chown "$SERVICE_OWNER":"$SERVICE_GROUP" "$cert" "$key" 2>/dev/null || true
    ok "  certificado autoassinado criado: ${cert} (CN=${hostname}, 365 dias; troque por um válido depois)"
    return 0
  fi
  warn "  falha ao gerar o certificado; veja ${LOG_FILE}"
  return 1
}
# Sempre: o launcher (Streamlit 8501 e gateway 8767) precisa de um par TLS,
# inclusive no modo Let's Encrypt (o nginx fala HTTPS com 127.0.0.1 e não
# verifica esse certificado). Antes, com Let's Encrypt, a 8501 não subia.
info "Certificado TLS interno do launcher (primeiro uso)"
ensure_self_signed_cert || true

# ---------------------------------------------------------------- Let's Encrypt
open_port_now() {
  # Abre uma porta para qualquer origem (ACME do Let's Encrypt). A etapa do
  # firewall mantém a 80 liberada para todos e fecha o resto para LAN_CIDR.
  local port="$1"
  if [[ "$FIREWALL" == "ufw" ]]; then
    command -v ufw >/dev/null 2>&1 || run apt-get install -y ufw
    run ufw allow proto tcp from any to any port "$port" comment synapse-acme
  elif ! iptables -w -C INPUT -p tcp --dport "$port" -j ACCEPT 2>/dev/null; then
    run iptables -w -I INPUT 1 -p tcp --dport "$port" -j ACCEPT
  fi
}

prepare_letsencrypt() {
  # Emite o certificado antes da configuração final: nginx só com HTTP na 80,
  # porta 80 aberta para o desafio, certbot webroot.
  local acme_conf=/etc/nginx/conf.d/00-synapse-acme.conf certbot_args
  command -v nginx >/dev/null 2>&1 || run apt-get install -y nginx
  command -v certbot >/dev/null 2>&1 || run apt-get install -y certbot
  backup_path "$acme_conf"
  if [[ $DRY_RUN -eq 0 ]]; then
    install -d -m 0755 /var/www/html
    cat > "$acme_conf" <<EOF
# Synapse Admin - temporário, só para o desafio ACME do certbot (webroot)
server {
    listen 80;
    listen [::]:80;
    server_name ${LE_DOMAIN};
    root /var/www/html;
    location ^~ /.well-known/acme-challenge/ { root /var/www/html; }
    location / { return 404; }
}
EOF
    if ! nginx -t >>"$LOG_FILE" 2>&1; then
      warn "  nginx -t falhou ao preparar o HTTP da 80; veja ${LOG_FILE}"
      nginx -t 2>&1 | tail -5 | tee -a "$LOG_FILE"
      rm -f "$acme_conf"
      return 1
    fi
    systemctl enable --now nginx >>"$LOG_FILE" 2>&1 || true
    systemctl reload nginx >>"$LOG_FILE" 2>&1 || systemctl restart nginx >>"$LOG_FILE" 2>&1 || true
  else
    say "   [dry-run] escreveria ${acme_conf} (HTTP 80 só para ACME)"
  fi
  open_port_now 80
  certbot_args=(certonly --webroot -w /var/www/html -d "$LE_DOMAIN" --non-interactive --agree-tos --keep-until-expiring)
  if [[ -n "$LE_EMAIL" ]]; then certbot_args+=(-m "$LE_EMAIL"); else certbot_args+=(--register-unsafely-without-email); fi
  if run certbot "${certbot_args[@]}"; then
    [[ $DRY_RUN -eq 0 ]] && rm -f "$acme_conf"
    if [[ $DRY_RUN -eq 1 ]]; then say "   [dry-run] certificado emitido para ${LE_DOMAIN}"; else
      ok "  certificado Let's Encrypt emitido para ${LE_DOMAIN} (renovação automática do certbot)"
    fi
    return 0
  fi
  warn "  certbot não conseguiu emitir o certificado."
  warn "  Confira: DNS de ${LE_DOMAIN} aponta para este servidor e a porta 80 chega até o nginx."
  warn "  Arquivo temporário mantido em ${acme_conf}; depois de resolver, rode o instalador de novo."
  return 1
}

# ---------------------------------------------------------------- 4. nginx
install_nginx() {
  command -v nginx >/dev/null 2>&1 || run apt-get install -y nginx
  backup_path /etc/nginx/sites-enabled/default
  backup_path /etc/nginx/sites-available/synapse-admin.conf
  backup_path /etc/nginx/snippets/synapse-proxy.conf
  backup_path /etc/nginx/conf.d/00-synapse-http.conf
  local cert key server_name
  if [[ "$NGINX_CERT_KIND" == "letsencrypt" ]]; then
    cert="/etc/letsencrypt/live/${LE_DOMAIN}/fullchain.pem"
    key="/etc/letsencrypt/live/${LE_DOMAIN}/privkey.pem"
    if [[ ! -f "$cert" || ! -f "$key" ]]; then
      if [[ "$LE_SETUP" != "sim" ]]; then
        die "certificado Let's Encrypt não encontrado ($cert) e a preparação automática foi recusada.
  Emita antes com:
  sudo apt-get install -y certbot nginx
  sudo certbot certonly --webroot -w /var/www/html -d ${LE_DOMAIN}
e rode o instalador de novo."
      fi
      info "  Let's Encrypt: preparando nginx HTTP (80) e emitindo o certificado"
      if ! prepare_letsencrypt; then
        if [[ $DRY_RUN -eq 1 ]]; then
          say "   [dry-run] seguiria com ${cert}"
        else
          return 1
        fi
      fi
      [[ -f "$cert" && -f "$key" ]] || [[ $DRY_RUN -eq 1 ]] || die "certificado não ficou disponível em $cert"
    fi
    server_name="$(ask_text "Nome usado no navegador (Hostname)" "$LE_DOMAIN")"
  else
    cert="$(grep -E '^[[:space:]]*TLS_CERT_PATH=' "${PROJECT_DIR}/.env" | cut -d= -f2- | tr -d "\"'" || true)"
    key="$(grep -E '^[[:space:]]*TLS_KEY_PATH=' "${PROJECT_DIR}/.env" | cut -d= -f2- | tr -d "\"'" || true)"
    cert="${cert:-${PROJECT_DIR}/tls/server.crt}"; key="${key:-${PROJECT_DIR}/tls/server.key}"
    if [[ ! -f "$cert" || ! -f "$key" ]]; then
      if [[ $DRY_RUN -eq 1 ]]; then
        say "   [dry-run] certificado simulado em $cert (gerado no passo de primeiro uso)"
      else
        die "certificado/chave TLS não encontrados ($cert / $key); rode o instalador e aceite o autoassinado."
      fi
    fi
    server_name="$(ask_text "Nome usado no navegador (Hostname)" "$(public_host_from_env)")"
  fi
  server_name="${server_name:-controle.vagner.local}"
  SERVER_NAME="$server_name"
  if [[ $DRY_RUN -eq 0 ]]; then
    install -d -m 0755 /etc/nginx/snippets
    install -m 0644 "${DEPLOY}/nginx/synapse-http.conf" /etc/nginx/conf.d/00-synapse-http.conf
    install -m 0644 "${DEPLOY}/nginx/synapse-proxy.conf" /etc/nginx/snippets/synapse-proxy.conf
    sed -e "s#controle\.vagner\.local#${server_name}#g" \
        -e "s#/opt/Synapse/tls/server.crt#${cert}#g" \
        -e "s#/opt/Synapse/tls/server.key#${key}#g" \
        "${DEPLOY}/nginx/synapse-admin.conf" > /etc/nginx/sites-available/synapse-admin.conf
    if [[ "$AGENT_VIA_PROXY" != "sim" ]]; then
      sed -i '/^[[:space:]]*# BEGIN synapse-agent-proxy$/,/^[[:space:]]*# END synapse-agent-proxy$/d' \
        /etc/nginx/sites-available/synapse-admin.conf
    fi
    if [[ "$NGINX_CERT_KIND" == "letsencrypt" ]]; then
      # webroot não recarrega o nginx na renovação: gancho de deploy.
      install -d -m 0755 /var/www/html   # webroot do certbot (nginx serve /.well-known)
      install -d -m 0755 /etc/letsencrypt/renewal-hooks/deploy
      printf '#!/bin/sh\nsystemctl reload nginx\n' > /etc/letsencrypt/renewal-hooks/deploy/synapse-nginx-reload.sh
      chmod 0755 /etc/letsencrypt/renewal-hooks/deploy/synapse-nginx-reload.sh
    fi
    ln -sf /etc/nginx/sites-available/synapse-admin.conf /etc/nginx/sites-enabled/synapse-admin.conf
    rm -f /etc/nginx/sites-enabled/default
    if ! nginx -t >>"$LOG_FILE" 2>&1; then
      warn "  nginx -t falhou; restaurando configuração anterior."
      nginx -t 2>&1 | tail -5 | tee -a "$LOG_FILE"
      return 1
    fi
    systemctl enable --now nginx >/dev/null 2>&1 || true
    systemctl reload nginx
    local agent_msg="8766 só rede local"
    [[ "$AGENT_VIA_PROXY" == "sim" ]] && agent_msg="agentes também na 443 (/api/agent/)"
    ok "  nginx configurado para ${server_name} (443 -> 127.0.0.1:8501/8767; ${agent_msg})"
  else
    say "   [dry-run] instalaria /etc/nginx/... com server_name=${server_name}"
  fi
}
if [[ "$MODE" == "proxy" ]]; then
  info "[4/9] Proxy reverso nginx"
  if ! install_nginx; then
    warn "  Continuando sem nginx; modo direto permanece válido."
    MODE="direct"; PORTS=(22 8501 8766 8767); AGENT_PROXY_ACTIVE="nao"
    # O .env já foi ajustado para 127.0.0.1: volta ao acesso direto.
    if [[ $DRY_RUN -eq 0 ]]; then
      env_file="${PROJECT_DIR}/.env"
      sed -i -E "s#^[[:space:]]*SYNAPSE_STREAMLIT_BIND=.*#SYNAPSE_STREAMLIT_BIND=0.0.0.0#; s#^[[:space:]]*SESSION_COOKIE_GATEWAY_BIND=.*#SESSION_COOKIE_GATEWAY_BIND=0.0.0.0#; s#^[[:space:]]*SYNAPSE_BEHIND_TRUSTED_PROXY=.*#SYNAPSE_BEHIND_TRUSTED_PROXY=0#" "$env_file"
      grep -qE "^[[:space:]]*SYNAPSE_STREAMLIT_BIND=" "$env_file" || printf 'SYNAPSE_STREAMLIT_BIND=0.0.0.0\n' >>"$env_file"
      grep -qE "^[[:space:]]*SESSION_COOKIE_GATEWAY_BIND=" "$env_file" || printf 'SESSION_COOKIE_GATEWAY_BIND=0.0.0.0\n' >>"$env_file"
      warn "  .env voltou ao acesso direto (binds 0.0.0.0)."
    fi
  fi
else
  info "[4/9] Proxy reverso nginx: ignorado (modo direto)"
fi

# ---------------------------------------------------------------- 5. firewall
apply_ufw() {
  command -v ufw >/dev/null 2>&1 || run apt-get install -y ufw
  run ufw default deny incoming
  run ufw default allow outgoing
  local p
  for p in "${PORTS[@]}"; do
    # 80 (Let's Encrypt) já foi liberada para qualquer origem no desafio ACME.
    [[ "$p" == 80 ]] && continue
    run ufw allow proto tcp from "$LAN_CIDR" to any port "$p" comment synapse
  done
  run ufw --force enable
  local extra=""
  [[ " ${PORTS[*]} " == *" 80 "* ]] && extra="; 80 aberta para o desafio/renovação do Let's Encrypt"
  ok "  ufw ativo: ${PORTS[*]} (${LAN_CIDR}${extra})"
}

IPT_CHAIN="SYNAPSE_PROTECT"
IPT_PROBE="SYNAPSE_PROBE"

# Adiciona uma regra opcional; se o kernel não tiver o módulo (limit, hashlimit,
# connlimit, multiport), avisa e segue sem ela em vez de abortar.
ipt_optional() {
  if [[ $DRY_RUN -eq 1 ]]; then
    printf '   [dry-run] iptables -A %s %s\n' "$IPT_CHAIN" "$*" | tee -a "$LOG_FILE"; return 0
  fi
  iptables -w -N "$IPT_PROBE" 2>/dev/null || true
  iptables -w -F "$IPT_PROBE"
  if iptables -w -A "$IPT_PROBE" "$@" >>"$LOG_FILE" 2>&1; then
    iptables -w -D "$IPT_PROBE" "$@" >>"$LOG_FILE" 2>&1 || true
    iptables -w -X "$IPT_PROBE" 2>/dev/null || true
    iptables -w -A "$IPT_CHAIN" "$@" >>"$LOG_FILE" 2>&1 || warn "  regra recusada: $*"
  else
    iptables -w -X "$IPT_PROBE" 2>/dev/null || true
    warn "  módulo de kernel ausente; regra ignorada: $*"
  fi
}

apply_iptables() {
  run iptables -w -N "$IPT_CHAIN" 2>/dev/null || true
  run iptables -w -F "$IPT_CHAIN"
  ipt_optional -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
  ipt_optional -i lo -j ACCEPT
  # Limite de ICMP e de novas conexões por origem (mitiga flood simples).
  ipt_optional -p icmp --icmp-type echo-request -m limit --limit 10/s --limit-burst 20 -j ACCEPT
  ipt_optional -p tcp --syn -m hashlimit --hashlimit-name synapse_syn --hashlimit-above 60/s --hashlimit-burst 120 -j DROP
  ipt_optional -p tcp --syn -m connlimit --connlimit-above 80 --connlimit-mask 32 -j REJECT --reject-with tcp-reset
  local lan_ports=("${PORTS[@]}") drop_ports=("${PORTS[@]}")
  if [[ " ${PORTS[*]} " == *" 80 "* ]]; then
    # Let's Encrypt: 80 de qualquer origem (desafio e renovação).
    ipt_optional -p tcp --dport 80 -m conntrack --ctstate NEW -j ACCEPT
    drop_ports=()
    for p in "${PORTS[@]}"; do [[ "$p" != 80 ]] && drop_ports+=("$p"); done
  fi
  ipt_optional -p tcp -s "$LAN_CIDR" -m multiport --dports "$(IFS=,; echo "${lan_ports[*]}")" -j ACCEPT
  if (( ${#drop_ports[@]} )); then
    ipt_optional -p tcp -m multiport --dports "$(IFS=,; echo "${drop_ports[*]}")" -j DROP
  fi
  run iptables -w -A "$IPT_CHAIN" -j RETURN
  run iptables -w -C INPUT -j "$IPT_CHAIN" 2>/dev/null || run iptables -w -I INPUT 1 -j "$IPT_CHAIN"
  backup_path /etc/iptables/rules.v4
  backup_path /etc/systemd/system/synapse-firewall.service
  if [[ $DRY_RUN -eq 0 ]]; then
    mkdir -p /etc/iptables
    if command -v netfilter-persistent >/dev/null 2>&1; then
      netfilter-persistent save >>"$LOG_FILE" 2>&1 || iptables-save > /etc/iptables/rules.v4
      systemctl enable netfilter-persistent >>"$LOG_FILE" 2>&1 || true
    else
      iptables-save > /etc/iptables/rules.v4
    fi
    # Carga no boot: unidade própria (não depende de iptables-persistent, que
    # pergunta durante o apt). iptables-restore limpa e recarrega as tabelas,
    # então rodar junto com netfilter-persistent não duplica regras.
    local ipt_restore
    ipt_restore="$(command -v iptables-restore || echo /usr/sbin/iptables-restore)"
    {
      printf '[Unit]\n'
      printf 'Description=Synapse Admin - firewall (iptables de /etc/iptables/rules.v4)\n'
      printf 'DefaultDependencies=no\n'
      printf 'After=local-fs.target\n'
      printf 'Before=network-pre.target shutdown.target\n'
      printf 'Wants=network-pre.target\n'
      printf 'Conflicts=shutdown.target\n\n'
      printf '[Service]\n'
      printf 'Type=oneshot\n'
      printf "ExecStart=/bin/sh -c '%s < /etc/iptables/rules.v4'\n" "$ipt_restore"
      printf 'ExecStop=%s --flush\n' "$ipt_restore"
      printf 'RemainAfterExit=yes\n\n'
      printf '[Install]\n'
      printf 'WantedBy=sysinit.target\n'
    } > /etc/systemd/system/synapse-firewall.service
    chmod 0644 /etc/systemd/system/synapse-firewall.service
    systemctl daemon-reload >>"$LOG_FILE" 2>&1 || true
    systemctl enable synapse-firewall.service >>"$LOG_FILE" 2>&1 \
      || warn "  não foi possível habilitar synapse-firewall.service (veja ${LOG_FILE})"
  fi
  ok "  iptables: chain ${IPT_CHAIN} aplicada (${PORTS[*]} para ${LAN_CIDR}); recarregada no boot por synapse-firewall.service"
}

info "[5/9] Firewall"
if [[ "$FIREWALL" == "ufw" ]]; then apply_ufw; else apply_iptables; fi

# ---------------------------------------------------------------- 4. fail2ban
ensure_jail_logs() {
  # Cria (sem truncar) todos os logpath das jails. O fail2ban com backend
  # polling recusa iniciar se algum arquivo ainda não existe.
  # logpath pode ter continuação (linhas seguintes indentadas), ex.:
  #   logpath = /var/log/nginx/synapse_access.log
  #             /var/log/nginx/synapse_access80.log
  local jail=/etc/fail2ban/jail.d/synapse.local f lp cur=""
  local -a entries=()
  if [[ -r "$jail" ]]; then
    while IFS= read -r line; do
      if [[ "$line" =~ ^[[:space:]]*logpath[[:space:]]*= ]]; then
        [[ -n "$cur" ]] && entries+=("$cur")
        cur="${line#*=}"
      elif [[ -n "$cur" && "$line" =~ ^[[:space:]]+[^[:space:]#=\[] ]]; then
        cur+=" $line"
      elif [[ -n "$line" && ! "$line" =~ ^[[:space:]] ]]; then
        [[ -n "$cur" ]] && entries+=("$cur")
        cur=""
      fi
    done < "$jail"
    [[ -n "$cur" ]] && entries+=("$cur")
  fi
  for lp in "${entries[@]}"; do
    lp="${lp%%#*}"
    for f in $lp; do
      [[ "$f" == /* ]] || continue
      if [[ $DRY_RUN -eq 1 ]]; then say "   [dry-run] garantiria o log $f"; continue; fi
      mkdir -p "$(dirname "$f")"
      [[ -e "$f" ]] || : > "$f"
      if [[ "$(dirname "$f")" == "${LOG_DIR}" ]]; then
        chown "$SERVICE_OWNER":"$SERVICE_GROUP" "$f"; chmod 0600 "$f"
      fi
      say "  log da jail garantido: $f"
    done
  done
}

install_fail2ban() {
  command -v fail2ban-client >/dev/null 2>&1 || run apt-get install -y fail2ban
  for f in filter.d/synapse-security.conf filter.d/synapse-agent.conf filter.d/synapse-nginx.conf filter.d/synapse-exploit.conf filter.d/synapse-scan.conf jail.d/synapse.local; do
    backup_path "/etc/fail2ban/${f}"
    if [[ $DRY_RUN -eq 0 ]]; then
      install -D -m 0644 "${DEPLOY}/fail2ban/${f}" "/etc/fail2ban/${f}"
    else
      say "   [dry-run] instalaria /etc/fail2ban/${f}"
    fi
  done
  if [[ $DRY_RUN -eq 0 ]]; then
    # As jails synapse-security e synapse-agent-auth leem o security.log do Synapse
    # (/var/log/synapse-admin por padrão; ou o caminho do .env).
    sed -i -E "s#^(logpath[[:space:]]*=[[:space:]]*).*(logs/security\.log|agent_api\.log)[[:space:]]*$#\1${SECURITY_LOG}#" /etc/fail2ban/jail.d/synapse.local
    # Rede confiável do instalador também nunca é banida (SSH, painel e agentes da LAN).
    if ! grep -qwF "$LAN_CIDR" /etc/fail2ban/jail.d/synapse.local; then
      sed -i -E "s#^ignoreip  =(.*)#ignoreip  =\\1 ${LAN_CIDR}#" /etc/fail2ban/jail.d/synapse.local
    fi
    # ufw: o fail2ban bane com o cliente do ufw em vez de regras iptables próprias.
    if [[ "$FIREWALL" == "ufw" ]]; then
      sed -i -E "s#^banaction = iptables-multiport#banaction = ufw#; s#^banaction_allports = iptables-allports#banaction_allports = ufw#" \
        /etc/fail2ban/jail.d/synapse.local
    fi
    # fail2ban (backend polling) não inicia se algum logpath não existir:
    # cria todos os arquivos das jails antes de subir o serviço.
    ensure_jail_logs
    if ! fail2ban-client -t >>"$LOG_FILE" 2>&1; then
      warn "  fail2ban-client -t falhou; veja ${LOG_FILE}"
      fail2ban-client -t 2>&1 | tail -5 | tee -a "$LOG_FILE"
      return 1
    fi
    systemctl enable fail2ban >>"$LOG_FILE" 2>&1 || true
    systemctl restart fail2ban
    sleep 2
    fail2ban-client status >>"$LOG_FILE" 2>&1 || true
    if systemctl is-active --quiet fail2ban; then
      ok "  fail2ban ativo: $(fail2ban-client status 2>/dev/null | grep 'Jail list' | sed 's/.*://')"
    else
      warn "  fail2ban NÃO subiu; veja journalctl -u fail2ban -n 20 e ${LOG_FILE}"
      journalctl -u fail2ban -n 8 --no-pager 2>/dev/null | tee -a "$LOG_FILE" || true
    fi
  fi
}
info "[6/9] fail2ban"
[[ "$INSTALL_FAIL2BAN" == "sim" ]] && install_fail2ban || say "  pulado."

# ---------------------------------------------------------------- 7. sysctl
info "[7/9] Kernel (sysctl)"
if [[ "$APPLY_SYSCTL" == "sim" ]]; then
  backup_path /etc/sysctl.d/90-synapse-hardening.conf
  if [[ $DRY_RUN -eq 0 ]]; then
    install -m 0644 "${DEPLOY}/sysctl/90-synapse-hardening.conf" /etc/sysctl.d/90-synapse-hardening.conf
    sysctl --system >>"$LOG_FILE" 2>&1 || warn "  alguns parâmetros não puderam ser aplicados (veja ${LOG_FILE})"
    ok "  sysctl aplicado"
  fi
else
  say "  pulado."
fi

# ---------------------------------------------------------------- 8. systemd
info "[8/9] Endurecimento do serviço (systemd)"
if [[ "$APPLY_SYSTEMD" == "sim" ]]; then
  for unit in synapse-admin.service synapse-backup-worker.service; do
    if [[ ! -f "${UNIT_DIR}/${unit}" && ! ( -f "${PROJECT_DIR}/systemd/${unit}" && $DRY_RUN -eq 1 ) ]]; then
      say "  ${unit} não instalada (passo 3); drop-in não aplicado."
      continue
    fi
    dir="/etc/systemd/system/${unit}.d"
    backup_path "${dir}/90-hardening.conf"
    if [[ $DRY_RUN -eq 0 ]]; then
      # Mesma renderização das unidades: caminho da pasta instalada, não só /opt/Synapse.
      mkdir -p "$dir"
      sed -e "s#/opt/Synapse#${PROJECT_DIR}#g" "${DEPLOY}/systemd/${unit}.d/90-hardening.conf" > "${dir}/90-hardening.conf"
      chmod 0644 "${dir}/90-hardening.conf"
    else
      say "   [dry-run] instalaria ${dir}/90-hardening.conf"
    fi
  done
  # HOME do Streamlit dentro do projeto (ProtectHome=yes bloqueia ~/.streamlit).
  st_home="${PROJECT_DIR}/.streamlit-home"
  if [[ $DRY_RUN -eq 0 ]]; then
    install -d -m 0700 -o "${SERVICE_OWNER}" -g "${SERVICE_GROUP}" "$st_home" "$st_home/.streamlit" "$st_home/.config" \
      || warn "  não foi possível criar ${st_home} (o launcher tenta de novo ao iniciar)"
  else
    say "   [dry-run] criaria ${st_home} (0700, dono ${SERVICE_OWNER})"
  fi
  if [[ $DRY_RUN -eq 0 ]]; then
    systemctl daemon-reload
    ok "  drop-ins instalados"
  fi
else
  say "  pulado."
fi

# ---------------------------------------------------------------- 9. apparmor
info "[9/9] AppArmor (opcional)"
if [[ "$APPLY_APPARMOR" == "sim" ]]; then
  if [[ $DRY_RUN -eq 0 ]]; then
    command -v apparmor_parser >/dev/null 2>&1 || apt-get install -y apparmor apparmor-utils >>"$LOG_FILE" 2>&1
    backup_path /etc/apparmor.d/opt.Synapse.app.py
    install -m 0644 "${DEPLOY}/apparmor/opt.Synapse.app.py" /etc/apparmor.d/opt.Synapse.app.py
    if apparmor_parser -p /etc/apparmor.d/opt.Synapse.app.py >>"$LOG_FILE" 2>&1; then
      ok "  perfil carregado (o perfil fica inativo até aa-enforce)"
    else
      warn "  perfil não carregou; veja ${LOG_FILE} e ajuste os caminhos"
    fi
  fi
else
  say "  pulado."
fi

if [[ "$RESTART_SERVICE" == "sim" ]]; then
  if systemctl is-active --quiet synapse-admin.service; then
    info "Reiniciando synapse-admin.service"
    run systemctl restart synapse-admin.service
  else
    info "Iniciando synapse-admin.service"
    run systemctl start synapse-admin.service
  fi
  for _ in 1 2 3 4 5 6 7 8; do
    [[ $DRY_RUN -eq 1 ]] && break
    systemctl is-active --quiet synapse-admin.service && sleep 2 && break
    sleep 2
  done
  if [[ $DRY_RUN -eq 1 ]] || systemctl is-active --quiet synapse-admin.service; then ok "  serviço ativo"; verify_listening; else
    err "  serviço NÃO subiu. Verifique: journalctl -u synapse-admin -n 80"
    warn "  Backup em ${BACKUP_DIR}"
  fi
fi

# Marca a versão da proteção e garante o timer synapse-protection-update.timer,
# que reaplica sozinho (em até 24 h) o que vier em versões novas do pacote.
if [[ $DRY_RUN -eq 0 && -f "${PROJECT_DIR}/scripts/update_protection.sh" ]]; then
  if bash "${PROJECT_DIR}/scripts/update_protection.sh" --stamp-only >>"$LOG_FILE" 2>&1; then
    ok "  timer de atualização da proteção: synapse-protection-update.timer"
  else
    warn "  não foi possível criar o timer de atualização (veja ${LOG_FILE})"
  fi
fi

say ""
ok "Concluído. Log: ${LOG_FILE}"
say ""
say "Verificação rápida:"
say "  sudo ${PROJECT_DIR}/.venv/bin/python ${PROJECT_DIR}/scripts/server_security_audit.py --host <hostname>"
say "  curl -skI https://<hostname>/ | grep -i strict-transport-security"
say "  sudo fail2ban-client status synapse-security"
say "  sudo tail -n 20 ${SECURITY_LOG}          # eventos de segurança lidos pelo fail2ban"
if [[ "$MODE" == "proxy" ]]; then
  say ""
  say "${c_bold}Modo proxy:${c_reset} o .env recebeu (ou corrigiu para) PUBLIC_APP_URL,"
  say "  SESSION_COOKIE_GATEWAY_ALLOWED_ORIGIN e SESSION_COOKIE_GATEWAY_URL com https://${SERVER_NAME}."
  if [[ "$AGENT_PROXY_ACTIVE" == "sim" ]]; then
    say "  Agentes: --server \"https://${SERVER_NAME}\" (sem porta); SYNAPSE_AGENT_TRUSTED_PROXIES=127.0.0.1."
  fi
fi
say ""
say "Logs do Synapse: ${LOG_DIR} (SYNAPSE_LOG_DIR troca; rotina de rotação em /etc/logrotate.d/synapse-admin)."
say ""
say "Para desfazer: restaure os arquivos de ${BACKUP_DIR} nos caminhos originais e rode"
say "  systemctl daemon-reload && systemctl restart synapse-admin fail2ban nginx"
