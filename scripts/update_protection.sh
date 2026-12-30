#!/usr/bin/env bash
# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.
#
# Atualiza a proteção do servidor depois de instalar uma versão nova do Synapse Admin.
# Diferente do install_protection.sh (interativo, decide firewall/rede), este script
# NÃO pergunta nada e NÃO mexe em firewall, .env, banco ou dados: só repõe as
# configurações que vêm no pacote (deploy/), preservando o que é local:
#   - domínio, certificado/chave TLS e modo (proxy ou direto) do nginx atual
#   - perfil de agentes (scripts/tune_for_agents.sh) e demais linhas "synapse-tune:"
#   - bloco /api/agent/ presente ou não (agentes na 8766 x na 443)
#   - ignoreip (rede confiável), banaction ufw/iptables e logpath do fail2ban
#
#   sudo bash scripts/update_protection.sh              # aplica se o pacote mudou
#   sudo bash scripts/update_protection.sh --status     # mostra se há atualização
#   sudo bash scripts/update_protection.sh --force      # reaplica mesmo sem mudança
#   sudo bash scripts/update_protection.sh --dry-run    # mostra o que faria
#   sudo bash scripts/update_protection.sh --no-restart # não reinicia o synapse-admin
#
# Roda sozinho todo dia pelo synapse-protection-update.timer (criado na primeira
# execução): depois de trocar o código por uma versão nova, a proteção é aplicada em
# até 24 h; para aplicar na hora, rode o primeiro comando.
#
# Backup de tudo que altera: /root/synapse-protection-update-<data>/
# Log: /var/log/synapse-admin/protection-update.log
set -euo pipefail

PROTECTION_VERSION="1.6.43"   # troque a cada versão com mudança em deploy/

PROJECT_DIR="${PROJECT_DIR:-$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)}"
DEPLOY="${PROJECT_DIR}/deploy"
STAMP_DIR="${SYNAPSE_STAMP_DIR:-/etc/synapse-admin}"
STAMP_FILE="${STAMP_DIR}/protection.stamp"
UNIT_DIR="${SYNAPSE_UNIT_DIR:-/etc/systemd/system}"
NGINX_DIR="${SYNAPSE_NGINX_DIR:-/etc/nginx}"
F2B_DIR="${SYNAPSE_FAIL2BAN_DIR:-/etc/fail2ban}"
SYSCTL_DIR="${SYNAPSE_SYSCTL_DIR:-/etc/sysctl.d}"
APPARMOR_DIR="${SYNAPSE_APPARMOR_DIR:-/etc/apparmor.d}"
LOGROTATE_DIR="${SYNAPSE_LOGROTATE_DIR:-/etc/logrotate.d}"
BACKUP_ROOT="${SYNAPSE_BACKUP_ROOT:-/root}"
NGINX_SITE="${NGINX_DIR}/sites-available/synapse-admin.conf"
DRY_RUN=0
FORCE=0
STATUS_ONLY=0
STAMP_ONLY=0
TIMER_ONLY=0
NO_PACKAGES=0
NO_RESTART=0
RESTART="auto"

say()  { printf '%s\n' "$*" 2>/dev/null || true; }
info() { say "==> $*"; }
ok()   { say "  ok: $*"; }
warn() { say "  aviso: $*"; }
die()  { say "erro: $*" >&2; exit 1; }
run()  { if [[ $DRY_RUN -eq 1 ]]; then say "  [dry-run] $*"; else "$@"; fi; }

usage() { sed -n '2,30p' "$0" | sed 's/^# \{0,1\}//'; exit 0; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run)       DRY_RUN=1; shift ;;
    --force)         FORCE=1; shift ;;
    --status)        STATUS_ONLY=1; shift ;;
    --no-restart)    NO_RESTART=1; shift ;;
    --restart)       RESTART="yes"; shift ;;
    --stamp-only)    STAMP_ONLY=1; shift ;;
    --install-timer) TIMER_ONLY=1; shift ;;
    --no-packages)   NO_PACKAGES=1; shift ;;
    -h|--help)       usage ;;
    *) die "opção desconhecida: $1 (use --help)" ;;
  esac
done

[[ -d "$DEPLOY" ]] || die "pasta deploy/ não encontrada em ${PROJECT_DIR}"
# Caminhos do sistema exigem root; com diretórios próprios (testes, servidor isolado) não.
if [[ $STATUS_ONLY -eq 0 && $DRY_RUN -eq 0 && $EUID -ne 0 \
      && "$NGINX_DIR" == /etc/nginx && "$UNIT_DIR" == /etc/systemd/system && "$STAMP_DIR" == /etc/synapse-admin ]]; then
  die "execute com root: sudo bash scripts/update_protection.sh"
fi

# ---------------------------------------------------------------- impressão digital
fingerprint() {
  # Versão + conteúdo de tudo que vai para o sistema. Mudou um arquivo, muda a marca.
  local f
  {
    printf 'version=%s\n' "$PROTECTION_VERSION"
    for f in "${DEPLOY}"/nginx/*.conf "${DEPLOY}"/fail2ban/filter.d/*.conf \
             "${DEPLOY}"/fail2ban/jail.d/*.local "${DEPLOY}"/sysctl/*.conf \
             "${DEPLOY}"/systemd/*/*.conf "${DEPLOY}"/logrotate/* \
             "${DEPLOY}"/apparmor/*; do
      [[ -f "$f" ]] && sha256sum "$f"
    done
    sha256sum "${BASH_SOURCE[0]}"
  } | sha256sum | cut -d' ' -f1
}

write_stamp() {
  if [[ $DRY_RUN -eq 1 ]]; then say "  [dry-run] gravaria ${STAMP_FILE}"; return 0; fi
  mkdir -p "$STAMP_DIR"
  printf 'version=%s\nfingerprint=%s\napplied=%s\nproject=%s\n' \
    "$PROTECTION_VERSION" "$1" "$(date -Is)" "$PROJECT_DIR" > "$STAMP_FILE"
  chmod 0644 "$STAMP_FILE"
}

install_timer() {
  # Timer diário: depois de trocar o código por uma versão nova, a proteção é
  # aplicada sozinha (o script sai na hora quando a impressão digital não mudou).
  local svc="${UNIT_DIR}/synapse-protection-update.service" tmr="${UNIT_DIR}/synapse-protection-update.timer" new=0
  if [[ $DRY_RUN -eq 1 ]]; then say "  [dry-run] garantiria o timer synapse-protection-update.timer"; return 0; fi
  if [[ ! -f "$svc" ]]; then
    {
      printf '[Unit]\nDescription=Synapse Admin - atualiza a proteção do servidor (nginx, fail2ban, sysctl)\nAfter=network-online.target\n\n'
      printf '[Service]\nType=oneshot\nExecStart=/usr/bin/env bash %s\nNice=10\nIOSchedulingClass=idle\n' "${PROJECT_DIR}/scripts/update_protection.sh"
    } > "$svc"
    chmod 0644 "$svc"; new=1
    ok "serviço do timer criado: synapse-protection-update.service"
  fi
  if [[ ! -f "$tmr" ]]; then
    {
      printf '[Unit]\nDescription=Synapse Admin - atualização diária da proteção\n\n'
      printf '[Timer]\nOnCalendar=daily\nRandomizedDelaySec=2h\nPersistent=true\n\n'
      printf '[Install]\nWantedBy=timers.target\n'
    } > "$tmr"
    chmod 0644 "$tmr"; new=1
    ok "timer diário criado: synapse-protection-update.timer"
  fi
  [[ $new -eq 1 ]] && systemctl daemon-reload >/dev/null 2>&1 || true
  systemctl enable --now synapse-protection-update.timer >/dev/null 2>&1 \
    || warn "não foi possível habilitar synapse-protection-update.timer"
}

FP="$(fingerprint)"
INSTALLED_FP="$(sed -n 's/^fingerprint=//p' "$STAMP_FILE" 2>/dev/null || true)"
INSTALLED_VER="$(sed -n 's/^version=//p' "$STAMP_FILE" 2>/dev/null || true)"

case "$( [[ $STAMP_ONLY -eq 1 ]] && echo stamp || { [[ $TIMER_ONLY -eq 1 ]] && echo timer || { [[ $STATUS_ONLY -eq 1 ]] && echo status || echo run; }; } )" in
  stamp)  write_stamp "$FP"; install_timer; ok "marca de proteção atualizada (${PROTECTION_VERSION})"; exit 0 ;;
  timer)  install_timer; exit 0 ;;
  status)
    if [[ "$FP" == "$INSTALLED_FP" ]]; then
      say "Proteção atualizada (versão ${INSTALLED_VER:-?})."
    else
      say "Há atualização de proteção: instalada ${INSTALLED_VER:-não aplicada} -> ${PROTECTION_VERSION}."
      say "Aplique agora: sudo bash scripts/update_protection.sh"
    fi
    if systemctl list-unit-files synapse-protection-update.timer 2>/dev/null | grep -q synapse-protection-update; then
      say "Timer: $(systemctl is-active synapse-protection-update.timer 2>/dev/null || true) / $(systemctl is-enabled synapse-protection-update.timer 2>/dev/null || true)"
    else
      say "Timer: não instalado (é criado na primeira execução sem --dry-run)."
    fi
    exit 0 ;;
esac

if [[ "$FP" == "$INSTALLED_FP" && $FORCE -eq 0 && $DRY_RUN -eq 0 ]]; then
  install_timer
  ok "proteção já está na versão ${PROTECTION_VERSION}; nada a fazer (--force para reaplicar)"
  exit 0
fi

# Log em arquivo só na execução real (com stdout fechado, pelo timer, nada quebra).
LOG_FILE="${LOG_FILE:-}"
if [[ $DRY_RUN -eq 0 && -z "$LOG_FILE" && $EUID -eq 0 && -d /var/log/synapse-admin ]]; then
  LOG_FILE=/var/log/synapse-admin/protection-update.log
fi
if [[ -n "$LOG_FILE" ]]; then
  if { true >>"$LOG_FILE"; } 2>/dev/null; then exec >>"$LOG_FILE" 2>&1; else LOG_FILE=""; fi
fi
say ""
say "$(date -Is) atualizando proteção ${INSTALLED_VER:-nenhuma} -> ${PROTECTION_VERSION} (${PROJECT_DIR})"

BACKUP_DIR="${BACKUP_ROOT}/synapse-protection-update-$(date +%Y%m%d-%H%M%S)"
run mkdir -p "$BACKUP_DIR"

backup() {
  # cópia de um arquivo do sistema, mantendo o caminho relativo na pasta de backup
  local path="$1" rel
  [[ -e "$path" ]] || return 0
  rel="${path#/}"
  if [[ $DRY_RUN -eq 1 ]]; then say "  [dry-run] backup ${path}"; return 0; fi
  mkdir -p "${BACKUP_DIR}/$(dirname "$rel")"
  cp -a "$path" "${BACKUP_DIR}/${rel}"
}

install_file() {
  # install_file <origem> <destino> [modo] -> 0 instalou, 1 já igual
  local src="$1" dest="$2" mode="${3:-0644}"
  [[ -f "$dest" ]] && cmp -s "$src" "$dest" && return 1
  backup "$dest"
  if [[ $DRY_RUN -eq 1 ]]; then say "  [dry-run] instalaria ${dest}"; return 0; fi
  install -D -m "$mode" "$src" "$dest"
  return 0
}

preserve_tune() {
  # Leva para o arquivo novo o valor de cada linha marcada "# synapse-tune:<chave> <valor>"
  # (comentário ou diretiva: "# synapse-tune:agent_capacity 1000", "rate=60r/s;  # synapse-tune:agent_rps").
  local old="$1" new="$2" line key
  grep -Eq '# synapse-tune:[a-z_]+' "$old" 2>/dev/null || return 0
  while IFS= read -r line; do
    key="$(printf '%s' "$line" | sed -nE 's/.*# synapse-tune:([a-z_]+).*/\1/p')"
    [[ -n "$key" ]] || continue
    python3 - "$line" "$key" "$new" <<'PY'
import re, sys
old_line, key, path = sys.argv[1:4]
marker = "# synapse-tune:" + key
old_prefix, _, value = old_line.partition(marker)
value = value.strip()
lines = open(path, encoding="utf-8").read().splitlines(keepends=True)
for i, ln in enumerate(lines):
    if marker in ln:
        new_prefix, _, rest = ln.partition(marker)
        if value:   # "# synapse-tune:agent_capacity 1000" -> troca o valor depois da marca
            rest = re.sub(r"^[ \t]+\S+", " " + value, rest, count=1)
        else:       # "...;   # synapse-tune:agent_rps" -> troca a diretiva inteira
            new_prefix = old_prefix.rstrip() + "   "
        lines[i] = new_prefix + marker + rest
        break
open(path, "w", encoding="utf-8").write("".join(lines))
PY
  done < <(grep -E '# synapse-tune:[a-z_]+' "$old")
}

NGINX_CHANGED=0; F2B_CHANGED=0; OTHER_CHANGED=0; SYSTEMD_CHANGED=0
INSTALLED_NEW=(); PENDING=()

install_nginx_update() {
  if [[ ! -f "$NGINX_SITE" && -f "${NGINX_DIR}/sites-enabled/synapse-admin.conf" && ! -L "${NGINX_DIR}/sites-enabled/synapse-admin.conf" ]]; then
    NGINX_SITE="${NGINX_DIR}/sites-enabled/synapse-admin.conf"
  fi
  if ! command -v nginx >/dev/null 2>&1 || [[ ! -f "$NGINX_SITE" ]]; then
    say "  nginx: proxy reverso do Synapse não configurado (modo direto ou instalação nova)."
    PENDING+=("nginx (proxy reverso 443): sudo bash scripts/install_protection.sh")
    return 0
  fi
  local server_name cert key has_agent tmp
  # Último server_name que não é "_" (o bloco 443 do domínio; o 443 padrão usa _)
  server_name="$(sed -n 's/^[[:space:]]*server_name[[:space:]]\+\([^;]*\);.*/\1/p' "$NGINX_SITE" | grep -v '^_$' | tail -1 || true)"
  server_name="${server_name%% *}"
  [[ -z "$server_name" ]] && server_name="controle.vagner.local"
  cert="$(sed -n 's/^[[:space:]]*ssl_certificate[[:space:]]\+\([^;]*\);.*/\1/p' "$NGINX_SITE" | head -1)"
  key="$(sed -n 's/^[[:space:]]*ssl_certificate_key[[:space:]]\+\([^;]*\);.*/\1/p' "$NGINX_SITE" | head -1)"
  cert="${cert:-${PROJECT_DIR}/tls/server.crt}"; key="${key:-${PROJECT_DIR}/tls/server.key}"
  if grep -q '^[[:space:]]*# BEGIN synapse-agent-proxy' "$NGINX_SITE"; then has_agent=1; else has_agent=0; fi
  say "  nginx: domínio ${server_name}; certificado ${cert}; agentes na 443: $([[ $has_agent -eq 1 ]] && echo sim || echo nao)"

  tmp="$(mktemp)"
  sed -e "s#controle\.vagner\.local#${server_name}#g" \
      -e "s#/opt/Synapse/tls/server.crt#${cert}#g" \
      -e "s#/opt/Synapse/tls/server.key#${key}#g" \
      "${DEPLOY}/nginx/synapse-admin.conf" > "$tmp"
  if [[ $has_agent -eq 0 ]]; then
    sed -i '/^[[:space:]]*# BEGIN synapse-agent-proxy$/,/^[[:space:]]*# END synapse-agent-proxy$/d' "$tmp"
  fi
  preserve_tune "$NGINX_SITE" "$tmp"

  if cmp -s "$tmp" "$NGINX_SITE"; then
    say "  nginx: synapse-admin.conf já está atualizado."
    rm -f "$tmp"
  elif [[ $DRY_RUN -eq 1 ]]; then
    say "  [dry-run] atualizaria ${NGINX_SITE} (domínio ${server_name})"
    rm -f "$tmp"
  else
    backup "$NGINX_SITE"
    cp -a "$NGINX_SITE" "${BACKUP_DIR}/synapse-admin.conf.new"   # "new" = versão em uso
    cat "$tmp" > "$NGINX_SITE"; rm -f "$tmp"
    if [[ "$NGINX_SITE" == */sites-available/* ]]; then
      ln -sf "${NGINX_DIR}/sites-available/synapse-admin.conf" "${NGINX_DIR}/sites-enabled/synapse-admin.conf"
    fi
    if ! nginx -t; then
      warn "nginx -t falhou; restaurando synapse-admin.conf anterior"
      cp -a "${BACKUP_DIR}${NGINX_SITE}" "$NGINX_SITE"
      die "nginx não recarregado (corrija e rode de novo)"
    fi
    NGINX_CHANGED=1
    ok "synapse-admin.conf atualizado (anterior em ${BACKUP_DIR}${NGINX_SITE})"
  fi
  if install_file "${DEPLOY}/nginx/synapse-http.conf" "${NGINX_DIR}/conf.d/00-synapse-http.conf"; then
    NGINX_CHANGED=1; ok "00-synapse-http.conf atualizado"
  fi
  if install_file "${DEPLOY}/nginx/synapse-proxy.conf" "${NGINX_DIR}/snippets/synapse-proxy.conf"; then
    NGINX_CHANGED=1; ok "synapse-proxy.conf atualizado"
  fi
}

ensure_jail_logs() {
  # Cria (sem truncar) os logpath das jails: o fail2ban (backend polling) não
  # sobe se algum arquivo não existe. logpath pode ter continuação indentada.
  local jail="${F2B_DIR}/jail.d/synapse.local" lp seen=" "
  [[ -r "$jail" ]] || return 0
  for lp in $(awk '
      /^[ \t]*logpath[ \t]*=/ { if (cur != "") print cur; cur = $0; sub(/^[^=]*=/, "", cur); next }
      cur != "" && /^[ \t]+[^ \t#=\[]/ { cur = cur " " $0; next }
      /^[^ \t]/ { if (cur != "") print cur; cur = "" }
      END { if (cur != "") print cur }' "$jail" | sed 's/#.*//'); do
    [[ "$lp" == /* ]] || continue
    [[ "$seen" == *" ${lp} "* ]] && continue
    seen+="${lp} "
    if [[ $DRY_RUN -eq 1 ]]; then say "  [dry-run] garantiria o log ${lp}"; continue; fi
    mkdir -p "$(dirname "$lp")"
    [[ -e "$lp" ]] || : > "$lp"
    if [[ "$(dirname "$lp")" == "/var/log/synapse-admin" && -f "${PROJECT_DIR}/.env" ]]; then
      chown "$(stat -c %U "${PROJECT_DIR}/.env")":"$(stat -c %G "${PROJECT_DIR}/.env")" "$lp" 2>/dev/null || true
      chmod 0600 "$lp"
    fi
    say "  log da jail garantido: ${lp}"
  done
}

apply_env_to_jail() {
  # Mantém o que o install_protection.sh ajustou: logpath do security.log do .env,
  # ignoreip (rede confiável) e banaction ufw.
  local jail="$1" old="$2" logdir seclog
  if [[ -f "${PROJECT_DIR}/.env" ]]; then
    logdir="$(grep -E '^[[:space:]]*SYNAPSE_LOG_DIR=' "${PROJECT_DIR}/.env" | head -1 | cut -d= -f2- | tr -d "\"'" || true)"
    seclog="$(grep -E '^[[:space:]]*SYNAPSE_SECURITY_LOG=' "${PROJECT_DIR}/.env" | head -1 | cut -d= -f2- | tr -d "\"'" || true)"
    seclog="${seclog:-${logdir:-/var/log/synapse-admin}/security.log}"
    sed -i -E "s#^(logpath[[:space:]]*=[[:space:]]*).*(logs/security\.log|agent_api\.log)[[:space:]]*\$#\1${seclog}#" "$jail"
  fi
  [[ -f "$old" ]] || return 0
  grep -E '^[[:space:]]*ignoreip[[:space:]]*=' "$old" | head -1 > "${BACKUP_DIR}/ignoreip.txt" || true
  # Só as linhas [DEFAULT]: as jails exploit/scan têm banaction próprio de propósito
  awk '/^\[DEFAULT\]/{d=1; next} /^\[/{exit} d && /^[[:space:]]*banaction(_allports)?[[:space:]]*=/{print}' "$old" > "${BACKUP_DIR}/banaction.txt" || true
  if [[ -s "${BACKUP_DIR}/ignoreip.txt" ]]; then
    OLD="${BACKUP_DIR}/ignoreip.txt" python3 - "$jail" <<'PY'
import os, re, sys
path = sys.argv[1]
line = open(os.environ["OLD"], encoding="utf-8").read().strip()
text = open(path, encoding="utf-8").read()
open(path, "w", encoding="utf-8").write(re.sub(r"^[ \t]*ignoreip[ \t]*=.*$", lambda m: line, text, count=1, flags=re.M))
PY
  fi
  if [[ -s "${BACKUP_DIR}/banaction.txt" ]]; then
    OLD="${BACKUP_DIR}/banaction.txt" python3 - "$jail" <<'PY'
import os, re, sys
path = sys.argv[1]
text = open(path, encoding="utf-8").read()
for line in open(os.environ["OLD"], encoding="utf-8").read().splitlines():
    key = line.split("=")[0].strip()
    text = re.sub(r"^[ \t]*" + re.escape(key) + r"[ \t]*=.*$", lambda m, l=line.strip(): l, text, count=1, flags=re.M)
open(path, "w", encoding="utf-8").write(text)
PY
  fi
}

install_fail2ban_update() {
  if ! command -v fail2ban-client >/dev/null 2>&1; then
    if [[ $NO_PACKAGES -eq 1 ]]; then say "  fail2ban: não instalado (--no-packages); filtros não copiados."; return 0; fi
    say "  fail2ban: não instalado; instalando (apt-get install -y fail2ban)"
    run apt-get install -y fail2ban
    if [[ $DRY_RUN -eq 0 ]] && ! command -v fail2ban-client >/dev/null 2>&1; then
      warn "fail2ban não ficou disponível"; return 0
    fi
    [[ $DRY_RUN -eq 1 ]] && return 0
  fi
  local f jail="${F2B_DIR}/jail.d/synapse.local" old
  old="$(mktemp)"; [[ -f "$jail" ]] && cp "$jail" "$old" || : > "$old"
  for f in "${DEPLOY}"/fail2ban/filter.d/*.conf; do
    if install_file "$f" "${F2B_DIR}/filter.d/$(basename "$f")"; then
      F2B_CHANGED=1; ok "filter.d/$(basename "$f") atualizado"
    fi
  done
  if install_file "${DEPLOY}/fail2ban/jail.d/synapse.local" "$jail"; then
    F2B_CHANGED=1
    if [[ $DRY_RUN -eq 0 ]]; then
      apply_env_to_jail "$jail" "$old"
      grep -qE '^[[:space:]]*banaction[[:space:]]*=[[:space:]]*ufw' "$jail" && say "  fail2ban: mantidas as ações ufw"
      ensure_jail_logs
      if ! fail2ban-client -t; then
        warn "fail2ban-client -t falhou; restaurando jail anterior"
        cp -a "${BACKUP_DIR}${F2B_DIR}/jail.d/synapse.local" "$jail" 2>/dev/null || cp -a "$old" "$jail"
        rm -f "$old"
        return 1
      fi
    fi
    ok "jail.d/synapse.local atualizada"
  fi
  rm -f "$old"
  if [[ $F2B_CHANGED -eq 0 ]]; then say "  fail2ban: já atualizado."; return 0; fi
  if [[ $DRY_RUN -eq 1 ]]; then say "  [dry-run] validaria e reiniciaria o fail2ban"; return 0; fi
  systemctl reload fail2ban 2>/dev/null || systemctl restart fail2ban
  ok "fail2ban recarregado: $(fail2ban-client status 2>/dev/null | grep 'Jail list' | sed 's/.*://' || true)"
}

install_other_update() {
  # Atualiza o que existe e INSTALA o que falta (versões novas podem trazer
  # proteções novas). AppArmor continua opcional: só é atualizado se já existe.
  local unit dir rendered
  if [[ -f "${SYSCTL_DIR}/90-synapse-hardening.conf" ]]; then
    if install_file "${DEPLOY}/sysctl/90-synapse-hardening.conf" "${SYSCTL_DIR}/90-synapse-hardening.conf"; then
      OTHER_CHANGED=1; ok "sysctl atualizado"
    fi
  else
    if install_file "${DEPLOY}/sysctl/90-synapse-hardening.conf" "${SYSCTL_DIR}/90-synapse-hardening.conf"; then
      OTHER_CHANGED=1; INSTALLED_NEW+=("sysctl/90-synapse-hardening.conf"); ok "sysctl instalado (não existia)"
    fi
  fi
  if [[ $OTHER_CHANGED -eq 1 && $DRY_RUN -eq 0 ]]; then sysctl --system >/dev/null 2>&1 || warn "alguns parâmetros do sysctl não puderam ser aplicados"; fi
  if [[ -f "${LOGROTATE_DIR}/synapse-admin" ]]; then
    if install_file "${DEPLOY}/logrotate/synapse-admin" "${LOGROTATE_DIR}/synapse-admin"; then
      OTHER_CHANGED=1; ok "logrotate atualizado"
    fi
  else
    if install_file "${DEPLOY}/logrotate/synapse-admin" "${LOGROTATE_DIR}/synapse-admin"; then
      OTHER_CHANGED=1; INSTALLED_NEW+=("logrotate"); ok "logrotate instalado (não existia)"
    fi
  fi
  for unit in synapse-admin.service synapse-backup-worker.service; do
    # só para unidades instaladas em /etc/systemd/system (não mexe em unidade de distro)
    [[ -f "${UNIT_DIR}/${unit}" ]] || { say "  ${unit}: unidade não instalada; drop-in pulado"; continue; }
    dir="${UNIT_DIR}/${unit}.d"
    [[ -f "${dir}/90-hardening.conf" ]] || { [[ $DRY_RUN -eq 0 ]] && mkdir -p "$dir"; }
    rendered="$(mktemp)"
    sed -e "s#/opt/Synapse#${PROJECT_DIR}#g" "${DEPLOY}/systemd/${unit}.d/90-hardening.conf" > "$rendered"
    if install_file "$rendered" "${dir}/90-hardening.conf"; then
      OTHER_CHANGED=1
      [[ "$unit" == "synapse-admin.service" ]] && SYSTEMD_CHANGED=1
      ok "${unit}.d/90-hardening.conf atualizado"
    fi
    rm -f "$rendered"
  done
  if [[ -f "${APPARMOR_DIR}/opt.Synapse.app.py" ]] && command -v apparmor_parser >/dev/null 2>&1; then
    rendered="$(mktemp)"
    sed -e "s#/opt/Synapse#${PROJECT_DIR}#g" "${DEPLOY}/apparmor/opt.Synapse.app.py" > "$rendered"
    if install_file "$rendered" "${APPARMOR_DIR}/opt.Synapse.app.py"; then
      OTHER_CHANGED=1; ok "perfil AppArmor atualizado"
      if [[ $DRY_RUN -eq 0 ]]; then apparmor_parser -r "$rendered" >/dev/null 2>&1 || warn "perfil AppArmor não recarregou"; fi
    fi
    rm -f "$rendered"
  fi
}

info "Atualizando proteção para ${PROTECTION_VERSION}"
install_nginx_update
install_fail2ban_update || die "fail2ban não recarregado (jail anterior restaurada)"
install_other_update

if [[ $NGINX_CHANGED -eq 1 && $DRY_RUN -eq 0 ]]; then
  systemctl reload nginx 2>/dev/null || systemctl restart nginx 2>/dev/null || true
  ok "nginx recarregado"
fi
if [[ $OTHER_CHANGED -eq 1 && $DRY_RUN -eq 0 ]]; then
  systemctl daemon-reload >/dev/null 2>&1 || true
fi

install_timer

# Reinicia o synapse-admin só quando o endurecimento da unidade mudou.
[[ $SYSTEMD_CHANGED -eq 1 && $RESTART == "auto" ]] && RESTART="yes"
[[ $NO_RESTART -eq 1 ]] && RESTART="no"
if [[ $RESTART == "yes" && $DRY_RUN -eq 0 ]]; then
  systemctl restart synapse-admin.service >/dev/null 2>&1 || true
  ok "synapse-admin reiniciado"
fi

write_stamp "$FP"
say ""
info "Resumo da proteção ${PROTECTION_VERSION}"
if [[ ${#INSTALLED_NEW[@]} -gt 0 ]]; then
  say "  instalado agora (não existia): ${INSTALLED_NEW[*]}"
fi
[[ $NGINX_CHANGED -eq 1 ]] && say "  nginx: atualizado" || say "  nginx: sem mudança"
[[ $F2B_CHANGED -eq 1 ]] && say "  fail2ban: atualizado e recarregado" || say "  fail2ban: sem mudança"
if [[ ${#PENDING[@]} -gt 0 ]]; then
  warn "ainda falta (requer decisão: modo de acesso/firewall):"
  for p in "${PENDING[@]}"; do say "    - ${p}"; done
fi
if command -v fail2ban-client >/dev/null 2>&1 && [[ $DRY_RUN -eq 0 ]]; then
  say "  jails ativas: $(fail2ban-client status 2>/dev/null | grep 'Jail list' | sed 's/.*://' || true)"
fi
say "  backup: ${BACKUP_DIR}"
say "  status: sudo bash scripts/update_protection.sh --status"
