#!/usr/bin/env bash
# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.
#
# Dimensiona nginx, API de agentes (8766), systemd, kernel e PostgreSQL/
# TimescaleDB para a quantidade de agentes monitorados.
#
# Perfis: 600 (padrão da instalação) 800 1000 1200 2000 2000+
#
# Uso (no servidor, como root):
#   sudo bash scripts/tune_for_agents.sh 600              # aplica o perfil
#   sudo bash scripts/tune_for_agents.sh 1200 --dry-run   # só mostra
#   sudo bash scripts/tune_for_agents.sh 2000 --yes-db    # reinicia o PostgreSQL
#   sudo bash scripts/tune_for_agents.sh --show           # perfil em uso
#   sudo bash scripts/tune_for_agents.sh --bench 600      # teste rápido de fila
#
# O que muda (todos os arquivos têm backup em /root/synapse-tune-backup-<data>/):
#   nginx      worker_connections / worker_rlimit_nofile / multi_accept
#              (bloco marcado em /etc/nginx/nginx.conf), upstream da API de
#              agentes (max_conns, keepalive) e limit_req/limit_conn da zona
#              synapse_agent em /etc/nginx/sites-available/synapse-admin.conf
#   API         drop-in systemd 80-agents.conf: SYNAPSE_AGENT_API_WORKERS,
#               _MAX_CONNECTIONS, _BACKLOG, LimitNOFILE, MemoryMax
#   kernel      /etc/sysctl.d/91-synapse-agents.conf (somaxconn, syn backlog,
#               file-max, conntrack, faixa de portas)
#   PostgreSQL  conf.d/zz-synapse-agents.conf (max_connections, memória,
#               workers do TimescaleDB), calculado pela RAM da máquina
#   Sem --yes-db, o PostgreSQL só recarrega o que dá com "reload"; o
#   max_connections novo entra no próximo restart (o script avisa).
#
# Depois: sudo fail2ban-client reload não é necessário; o nginx é recarregado
# sem cortar conexões (nginx -s reload) e o synapse-admin é reiniciado.
set -euo pipefail

PROJECT_DIR="${PROJECT_DIR:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
NGINX_SITE=/etc/nginx/sites-available/synapse-admin.conf
NGINX_CONF=/etc/nginx/nginx.conf
BACKUP_DIR="/root/synapse-tune-backup-$(date +%Y%m%d-%H%M%S)"
DRY_RUN=0
YES_DB=0
ACTION=apply
PROFILE=""

say()  { printf '%s\n' "$*"; }
info() { printf '\n\033[1;34m==> %s\033[0m\n' "$*"; }
ok()   { printf '  \033[1;32mok\033[0m %s\n' "$*"; }
warn() { printf '  \033[1;33maviso\033[0m %s\n' "$*"; }
die()  { printf '  \033[1;31merro\033[0m %s\n' "$*" >&2; exit 1; }
run()  { if [[ $DRY_RUN -eq 1 ]]; then printf '  [dry-run] %s\n' "$*"; else "$@"; fi; }

usage() { sed -n '2,30p' "$0" | sed 's/^# \{0,1\}//'; exit 0; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    600|800|1000|1200|2000|2000+) PROFILE="$1"; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    --yes-db)  YES_DB=1; shift ;;
    --show)    ACTION=show; shift ;;
    --bench)   ACTION=bench; BENCH_N="${2:-600}"; [[ "${BENCH_N:-}" =~ ^[0-9]+$ ]] || die "--bench N (número de conexões)"; shift 2 ;;
    -h|--help) usage ;;
    *) die "argumento desconhecido: $1 (use --help)" ;;
  esac
done

[[ $EUID -eq 0 || $DRY_RUN -eq 1 ]] || die "execute como root (sudo)"

# ------------------------------------------------------------ perfis
# agents  rps  burst  conn  up_max  keepalive  api_workers  api_conns  backlog  pg_max  memmax  nofile    wconn
profile_values() {
  case "$1" in
    600)    P="600 40 600 300 256 64 64 512 1024 100 6G 65536 8192" ;;
    800)    P="800 50 800 400 512 64 96 768 2048 120 8G 131072 12288" ;;
    1000)   P="1000 60 1000 500 512 128 128 1024 2048 150 10G 131072 16384" ;;
    1200)   P="1200 70 1200 600 768 128 160 1280 4096 175 12G 131072 20480" ;;
    2000)   P="2000 120 2000 1000 1024 256 256 2048 4096 250 20G 262144 30720" ;;
    2000+)  P="2500 150 2500 1500 1536 256 384 4096 8192 400 32G 524288 40960" ;;
    *) return 1 ;;
  esac
  read -r AGENTS RPS BURST CONN UPMAX KA APIW APICONN BACKLOG PGMAX MEMMAX NOFILE WCONN <<<"$P"
}

ram_gb() { awk '/MemTotal/ {printf "%d", $2/1024/1024}' /proc/meminfo; }

cpu_count() { nproc 2>/dev/null || getconf _NPROCESSORS_ONLN || echo 2; }

show_current() {
  local cap="-"
  [[ -f "$NGINX_SITE" ]] && cap="$(sed -n 's/.*synapse-tune:agent_capacity \([0-9+]*\).*/\1/p' "$NGINX_SITE" | head -1)"
  say "Perfil em uso (nginx): ${cap:--}"
  if [[ -f /etc/systemd/system/synapse-admin.service.d/80-agents.conf ]]; then
    say "systemd:"; grep -E '^Environment=|^LimitNOFILE|^MemoryMax' /etc/systemd/system/synapse-admin.service.d/80-agents.conf | sed 's/^/  /'
  else
    say "systemd: perfil padrão (32 threads, 256 conexões, backlog 512)"
  fi
  [[ -f /etc/postgresql/*/main/conf.d/zz-synapse-agents.conf ]] 2>/dev/null && \
    say "PostgreSQL:" && grep -E '^max_connections|^shared_buffers' /etc/postgresql/*/main/conf.d/zz-synapse-agents.conf | sed 's/^/  /'
  say "RAM: $(ram_gb) GB, CPUs: $(cpu_count)"
}

# ------------------------------------------------------------ nginx
tune_nginx() {
  info "nginx (worker_connections=${WCONN}, upstream ${UPMAX}/${KA}, limite por IP ${RPS}r/s burst ${BURST})"
  if [[ ! -f "$NGINX_CONF" ]]; then warn "$NGINX_CONF não existe (sem proxy reverso?)"; return 0; fi
  backup_path "$NGINX_CONF"
  backup_path "$NGINX_SITE"
  if [[ $DRY_RUN -eq 0 ]]; then
    python3 - "$NGINX_CONF" "$NGINX_SITE" "$AGENTS" "$RPS" "$BURST" "$CONN" "$UPMAX" "$KA" "$WCONN" <<'PY'
import re, sys
conf, site, agents, rps, burst, conn, upmax, ka, wconn = sys.argv[1:]
text = open(conf).read()
block = ("# BEGIN synapse-agents (tune_for_agents.sh; não edite à mão)\n"
         f"worker_rlimit_nofile {max(65536, int(wconn)*2)};\n"
         "# END synapse-agents\n")
text = re.sub(r"# BEGIN synapse-agents.*?# END synapse-agents\n", "", text, flags=re.S)
text = block + text
# multi_accept + worker_connections dentro do bloco events
if re.search(r"events\s*\{[^}]*\}", text, flags=re.S):
    def fix(m):
        body = re.sub(r"^\s*(worker_connections|multi_accept)\s+[^;]+;\s*$", "", m.group(1), flags=re.M)
        return "events {" + body.rstrip() + f"\n    worker_connections {wconn};\n    multi_accept on;\n}}"
    text = re.sub(r"events\s*\{([^}]*)\}", fix, text, count=1, flags=re.S)
else:
    text = re.sub(r"^(http\s*\{)", f"events {{\n    worker_connections {wconn};\n    multi_accept on;\n}}\n\\1", text, count=1, flags=re.M)
open(conf, "w").write(text)
print(f"  nginx.conf: worker_connections={wconn}, multi_accept on, rlimit_nofile={max(65536, int(wconn)*2)}")

if site and __import__("os").path.exists(site):
    s = open(site).read()
    reps = [
        (r"(# synapse-tune:agent_capacity )\S+", r"\g<1>" + agents),
        (r"(zone=synapse_agent:10m rate=)\d+r/s", r"\g<1>" + rps + "r/s"),
        (r"(server 127\.0\.0\.1:8766 max_conns=)\d+", r"\g<1>" + upmax),
        (r"(^\s*keepalive )\d+(;\s*# synapse-tune:agent_keepalive)", r"\g<1>" + ka + r"\g<2>"),
        (r"(limit_conn synapse_agent_conn )\d+", r"\g<1>" + conn),
        (r"(zone=synapse_agent burst=)\d+", r"\g<1>" + burst),
    ]
    n = 0
    for pat, rep in reps:
        s, k = re.subn(pat, rep, s, count=1, flags=re.M)
        n += k
    open(site, "w").write(s)
    print(f"  synapse-admin.conf: {n} valores atualizados")
else:
    print("  synapse-admin.conf: não encontrado (modo direto), nada a ajustar")
PY
  else
    say "  [dry-run] ajustaria $NGINX_CONF e $NGINX_SITE (perfil $AGENTS)"
    return 0
  fi
  if nginx -t >>"$LOG" 2>&1; then
    run systemctl reload nginx
    ok "nginx recarregado"
  else
    warn "nginx -t falhou; restaurando backup"
    cp -a "$BACKUP_DIR"/nginx.conf "$NGINX_CONF" 2>/dev/null || true
    [[ -f "$BACKUP_DIR"/synapse-admin.conf ]] && cp -a "$BACKUP_DIR"/synapse-admin.conf "$NGINX_SITE"
    nginx -t 2>&1 | tail -3 >&2
    FAILED=1
    return 1
  fi
}

# ------------------------------------------------------------ systemd / API
tune_systemd() {
  local unit=/etc/systemd/system/synapse-admin.service
  local dropin=/etc/systemd/system/synapse-admin.service.d/80-agents.conf
  info "API de agentes (threads=${APIW}, conexões=${APICONN}, backlog=${BACKLOG}, memória=${MEMMAX})"
  if [[ ! -f "$unit" ]]; then warn "$unit não existe; pulando"; return 0; fi
  [[ $DRY_RUN -eq 0 ]] && mkdir -p "$(dirname "$dropin")"
  backup_path "$dropin"
  if [[ $DRY_RUN -eq 1 ]]; then say "  [dry-run] escreveria $dropin"; return 0; fi
  cat >"$dropin" <<EOF
# Gerado por scripts/tune_for_agents.sh (perfil ${AGENTS} agentes). Não edite à mão.
[Service]
Environment=SYNAPSE_AGENT_API_WORKERS=${APIW}
Environment=SYNAPSE_AGENT_API_MAX_CONNECTIONS=${APICONN}
Environment=SYNAPSE_AGENT_API_BACKLOG=${BACKLOG}
LimitNOFILE=${NOFILE}
MemoryMax=${MEMMAX}
EOF
  chmod 0644 "$dropin"
  systemctl daemon-reload
  run systemctl restart synapse-admin
  ok "drop-in 80-agents.conf aplicado"
}

# ------------------------------------------------------------ kernel
tune_kernel() {
  local f=/etc/sysctl.d/91-synapse-agents.conf
  local somax=$(( WCONN * 4 )) syn=$(( WCONN * 2 )) ct=$(( AGENTS * 512 ))
  (( ct < 262144 )) && ct=262144
  (( somax < 4096 )) && somax=4096
  info "kernel (somaxconn=${somax}, syn_backlog=${syn}, conntrack=${ct}, file-max=$(( NOFILE * 8 )))"
  backup_path "$f"
  if [[ $DRY_RUN -eq 1 ]]; then say "  [dry-run] escreveria $f"; return 0; fi
  cat >"$f" <<EOF
# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only
# Gerado por scripts/tune_for_agents.sh (perfil ${AGENTS} agentes).
# Complementa 90-synapse-hardening.conf (SYN cookies etc.).
net.core.somaxconn = ${somax}
net.ipv4.tcp_max_syn_backlog = ${syn}
net.core.netdev_max_backlog = ${syn}
net.ipv4.ip_local_port_range = 10240 65000
fs.file-max = $(( NOFILE * 8 ))
# Muitas conexões de agentes (inclusive banidas por longos períodos).
net.netfilter.nf_conntrack_max = ${ct}
vm.swappiness = 10
EOF
  sysctl --system >>"$LOG" 2>&1 || warn "sysctl --system retornou erro (veja $LOG)"
  ok "sysctl aplicado ($f)"
}

# ------------------------------------------------------------ PostgreSQL
pg_conf_dir() {
  local d
  for d in /etc/postgresql/*/main; do [[ -d "$d/conf.d" ]] && { echo "$d/conf.d"; return; }; done
  # PGDG: /var/lib/postgresql/<ver>/postgresql.conf com include_dir = 'conf.d'
  d="$(sudo -u postgres psql -Atqc 'show data_directory' 2>/dev/null || true)"
  [[ -n "$d" && -d "$d/conf.d" ]] && echo "$d/conf.d"
}

tune_postgres() {
  info "PostgreSQL/TimescaleDB (max_connections=${PGMAX})"
  local dir; dir="$(pg_conf_dir || true)"
  if [[ -z "$dir" ]]; then warn "conf.d do PostgreSQL não encontrado; configure à mão (docs §PostgreSQL para muitos agentes)"; return 0; fi
  local f="$dir/zz-synapse-agents.conf"
  local ram cpu sb ec wm mwm wbp mwp twbw
  ram="$(ram_gb)"; cpu="$(cpu_count)"
  sb=$(( ram / 4 )); (( sb > 32 )) && sb=32; (( sb < 1 )) && sb=1
  ec=$(( ram * 6 / 10 )); (( ec > 96 )) && ec=96
  case "$AGENTS" in
    600) wm=4; mwm=256 ;;
    800|1000) wm=6; mwm=512 ;;
    1200) wm=8; mwm=512 ;;
    2000) wm=8; mwm=1024 ;;
    2000+) wm=16; mwm=1024 ;;
  esac
  wbp=$(( cpu * 2 )); (( wbp > 16 )) && wbp=16
  mwp=$cpu
  twbw=$(( cpu * 2 )); (( twbw < 16 )) && twbw=16; (( twbw > 32 )) && twbw=32
  local need=$(( AGENTS / 6 )); (( need < 20 )) && need=20
  if (( ram < AGENTS / 60 )); then
    warn "RAM ${ram} GB é baixa para ${AGENTS} agentes (recomendado: ${AGENTS%/}/60 ~ $(( AGENTS / 60 + 1 )) GB ou banco em outro host)"
  fi
  backup_path "$f"
  if [[ $DRY_RUN -eq 1 ]]; then say "  [dry-run] escreveria $f"; return 0; fi
  cat >"$f" <<EOF
# Gerado por scripts/tune_for_agents.sh (perfil ${AGENTS} agentes, RAM ${ram} GB, ${cpu} CPUs).
# Não edite à mão: rode o script com outro perfil.
max_connections = ${PGMAX}
superuser_reserved_connections = 3
shared_buffers = ${sb}GB
effective_cache_size = ${ec}GB
work_mem = ${wm}MB
maintenance_work_mem = ${mwm}MB
# TimescaleDB (compressão e retenção em background).
max_worker_processes = ${mwp}
max_parallel_workers = ${mwp}
max_parallel_workers_per_gather = 2
max_background_workers = ${wbp}
timescaledb.max_background_workers = ${twbw}
timescaledb.telemetry_level = off
wal_compression = on
random_page_cost = 1.1
effective_io_concurrency = 200
checkpoint_timeout = 15min
checkpoint_completion_target = 0.9
EOF
  chmod 0640 "$f" 2>/dev/null || true
  if [[ $YES_DB -eq 1 ]]; then
    systemctl restart postgresql
    ok "PostgreSQL reiniciado (max_connections=${PGMAX})"
  else
    systemctl reload postgresql 2>/dev/null || true
    ok "PostgreSQL recarregado; max_connections=${PGMAX} entra no próximo restart (systemctl restart postgresql)"
  fi
}

backup_path() {
  [[ -e "$1" ]] || return 0
  [[ $DRY_RUN -eq 1 ]] && return 0
  mkdir -p "$BACKUP_DIR"
  cp -a "$1" "$BACKUP_DIR/$(basename "$1")"
}

# ------------------------------------------------------------ teste de fila
bench() {
  info "Teste de fila com ${AGENTS} conexões simultâneas em https://127.0.0.1:8766"
  local okn=0 fail=0
  for i in $(seq 1 "$AGENTS"); do
    (curl -sk -o /dev/null -m 10 --max-time 10 https://127.0.0.1:8766/api/agent/v1/health 2>/dev/null && echo ok || echo fail) >>"/tmp/synapse-bench-$$.txt" &
    (( i % 100 == 0 )) && wait
  done
  wait
  okn=$(grep -c ok "/tmp/synapse-bench-$$.txt" || true)
  fail=$(grep -c fail "/tmp/synapse-bench-$$.txt" || true)
  rm -f "/tmp/synapse-bench-$$.txt"
  say "  respostas ok: ${okn}, falhas: ${fail}"
  say "  (fila maior que o esperado em produção: aqui todos chegam juntos)"
}

# ------------------------------------------------------------ main
LOG="/var/log/synapse-tune.log"
[[ $DRY_RUN -eq 1 ]] && LOG=/tmp/synapse-tune-dryrun.log
mkdir -p "$(dirname "$LOG")" 2>/dev/null || true; touch "$LOG" 2>/dev/null || LOG=/tmp/synapse-tune.log
if [[ $ACTION == show ]]; then show_current; exit 0; fi
FAILED=0
if [[ $ACTION == bench ]]; then
  AGENTS="$BENCH_N"; bench; exit 0
fi
[[ -n "$PROFILE" ]] || die "informe o perfil: 600 | 800 | 1000 | 1200 | 2000 | 2000+ (ou --help)"
profile_values "$PROFILE" || die "perfil inválido: $PROFILE (use 600 | 800 | 1000 | 1200 | 2000 | 2000+)"

info "Perfil ${AGENTS} agentes (RAM $(ram_gb) GB, CPUs $(cpu_count))"
tune_kernel
tune_systemd
tune_nginx || true
tune_postgres
info "Concluído"
say "  Log: $LOG"
say "  Backups: $BACKUP_DIR"
say "  Verificação: sudo bash scripts/tune_for_agents.sh --show"
say "               sudo -u postgres psql -Atc 'show max_connections'"
say "               curl -sk https://127.0.0.1:8766/api/agent/v1/health"
exit "$FAILED"
