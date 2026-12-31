#!/bin/sh
# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.
#
# Synapse Security Configuration Assessment (SCA) - coletor Unix/Linux/macOS/BSD.
#
# Executa SOMENTE consultas de leitura sobre a máquina local, conforme regras
# declarativas enviadas pelo servidor (política cifrada e autenticada). Não
# recebe código: a entrada é um fluxo TSV gerado pelo agente Go, validado antes
# de chegar aqui (sem TAB, CR, LF, US/RS ou barra vertical nos valores).
#
# Entrada (stdin), uma regra por bloco terminado em END:
#   RULE  <id> <kind>
#   FILE  <caminho>                       (arquivo base opcional do kind)
#   KEY   <nome> <esperado|esperado2>     (sshd / login_defs / pwquality)
#   DFLT  <nome> <valor|valor2>           (valor padrão do OpenSSH)
#   VAL   <op>:<valor> <chave>            (login_defs / pwquality: op=ge,le,eq,in)
#   VAL   <chave> <esperado|esperado2>    (sysctl)
#   PERM  <modo> <dono> <caminho>
#   DIR   <diretorio>
#   ALLOW <item>
#   SVC   <nome>
#   END
#
# Saída (stdout):
#   OBS    <id> <item observado>          (somente regras aprendíveis, para o aprendizado de comportamento)
#   RESULT <id> <PASS|FAIL|UNKNOWN> <detalhe>
#   DONE   <quantidade de regras avaliadas>

TAB=$(printf '\t')
US=$(printf '\035')
RS=$(printf '\036')

rid=""; kind=""; file=""
keys=""; dflts=""; vals=""; perms=""; dirs=""; allows=""; svcs=""

san() { printf '%s' "$1" | tr '\000-\037' ' ' | cut -c1-280; }

add() { # var item
  eval "cur=\$$1"
  if [ -n "$cur" ]; then cur="$cur$US$2"; else cur="$2"; fi
  eval "$1=\$cur"
}

result() { printf 'RESULT\t%s\t%s\t%s\n' "$1" "$2" "$(san "$3")"; }
obs() { printf 'OBS\t%s\t%s\n' "$1" "$(san "$2" | cut -c1-120)"; }

rootpath() {
  if [ -n "${SCA_ROOT:-}" ]; then printf '%s%s' "${SCA_ROOT%/}" "$1"; else printf '%s' "$1"; fi
}

# Imprime "modo dono" (GNU stat, com fallback BSD/macOS).
stat_mode_owner() {
  if stat -c '%a %U' "$1" >/dev/null 2>&1; then
    stat -c '%a %U' "$1"
  else
    stat -f '%Lp %Su' "$1"
  fi
}

norm_mode() {
  printf '%s' "$1" | sed 's/^0*\([0-7][0-7][0-7]\)$/\1/; s/^0*\([0-7]\)$/00\1/'
}

# Valor efetivo de uma diretiva OpenSSH (semelhança com sshd -T, somente leitura):
#  - Include é expandido em ordem (glob relativo a /etc/ssh, como no OpenSSH);
#  - diretivas dentro de blocos Match valem só para conexões que casam com o Match,
#    portanto não definem o valor global (ficam registrados em SSHD_MATCH_HIT);
#  - vale o primeiro valor encontrado fora de Match.
# Resultado em SSHD_VALUE; retorna 1 quando não há diretiva explícita.
SSHD_VALUE=""
SSHD_MATCH_HIT=0
sshd_effective() { # arquivo key profundidade base
  _se_cfg=$1; _se_key=$2; _se_depth=$3; _se_base=$4
  [ -r "$_se_cfg" ] || return 1
  [ "$_se_depth" -gt 8 ] && return 1
  _se_lkey=$(printf '%s' "$_se_key" | tr 'A-Z' 'a-z')
  _se_inmatch=0
  while IFS= read -r _se_line || [ -n "$_se_line" ]; do
    _se_line=$(printf '%s' "$_se_line" | tr -d '\r')
    case "$_se_line" in ''|'#'*|' '*|"\t"*) ;; esac
    _se_line=${_se_line%%[[:space:]]#*}
    _se_noglob=0; case $- in *f*) _se_noglob=1;; esac
    set -f
    set -- $_se_line
    [ "$_se_noglob" -eq 0 ] && set +f
    [ $# -lt 1 ] && continue
    _se_kw=$(printf '%s' "$1" | tr 'A-Z' 'a-z')
    if [ "$_se_kw" = match ]; then _se_inmatch=1; continue; fi
    if [ "$_se_kw" = include ] && [ $# -ge 2 ]; then
      case "$2" in /*) _se_pat=$2;; *) _se_pat=$_se_base/$2;; esac
      case $- in *f*) set +f;; esac
      for _se_inc in $_se_pat; do
        sshd_effective "$_se_inc" "$_se_key" $((_se_depth+1)) "$_se_base" && { set -f; return 0; }
      done
      set -f
      continue
    fi
    if [ "$_se_inmatch" -eq 1 ]; then
      [ "$_se_kw" = "$_se_lkey" ] && SSHD_MATCH_HIT=1
      continue
    fi
    if [ "$_se_kw" = "$_se_lkey" ] && [ $# -ge 2 ]; then
      SSHD_VALUE=$(printf '%s' "$2" | tr 'A-Z' 'a-z' | tr -d '"')
      return 0
    fi
  done < "$_se_cfg"
  return 1
}

json_no() { :; }

web_config_check() { # usa listas SVC, DIR, KEY já validadas no agente
  # Este kind verifica apenas diretivas simples em arquivos *.conf sob raízes
  # conhecidas. Não executa apachectl/nginx, não consulta rede e não altera estado.
  present=0; files=""; roots=""
  left=$svcs
  while [ -n "$left" ]; do
    rec=${left%%$US*}; [ "$rec" = "$left" ] && left="" || left=${left#*$US}
    case "$rec" in apache2|httpd|nginx) ;; *) continue;; esac
    if [ -z "${SCA_ROOT:-}" ] && command -v "$rec" >/dev/null 2>&1; then present=1; fi
    case "$rec" in
      apache2|httpd) for b in /usr/sbin/apache2 /usr/sbin/httpd /usr/bin/apache2 /usr/bin/httpd /usr/local/apache2/bin/httpd; do [ -x "$(rootpath "$b")" ] && present=1; done;;
      nginx) for b in /usr/sbin/nginx /usr/bin/nginx /usr/local/nginx/sbin/nginx; do [ -x "$(rootpath "$b")" ] && present=1; done;;
    esac
  done
  left=$dirs
  while [ -n "$left" ]; do
    rec=${left%%$US*}; [ "$rec" = "$left" ] && left="" || left=${left#*$US}
    case "$rec" in /etc/apache2|/etc/httpd|/etc/nginx) ;; *) continue;; esac
    rp=$(rootpath "$rec")
    [ -d "$rp" ] || continue
    roots="$roots $rp"
    # Diretórios/configs residuais não comprovam que o software está instalado.
    found=$(find -L "$rp" -type f \( -name '*.conf' -o -name 'httpd.conf' \) 2>/dev/null | awk 'NR<=256')
    files="$files $found"
  done
  if [ "$present" -eq 0 ]; then
    result "$rid" UNKNOWN "Fora de escopo: Apache/Nginx não detectado neste host"
    return
  fi
  [ -n "$(printf '%s' "$files" | tr -d '[:space:]')" ] || { result "$rid" UNKNOWN "Serviço detectado, mas arquivos .conf não estão acessíveis nas raízes suportadas"; return; }
  fails=""; unknown=""; checked=0; left=$keys
  while [ -n "$left" ]; do
    rec=${left%%$US*}; [ "$rec" = "$left" ] && left="" || left=${left#*$US}
    k=${rec%%$RS*}; exp=${rec#*$RS};
    case "$k" in TraceEnable|ServerTokens|ServerSignature|server_tokens) ;; *) unknown="$unknown $k(critério não suportado)"; continue;; esac
    seen=0; mismatch=""
    for f in $files; do
      [ -r "$f" ] || continue
      vals_found=$(awk -v k="$(printf '%s' "$k" | tr 'A-Z' 'a-z')" '
        /^[[:space:]]*#/ {next}
        { line=$0; sub(/[[:space:]]*#.*/, "", line); gsub(/^[[:space:]]+|[[:space:]]+$/, "", line); n=split(line,a,/[[:space:]]+/); if (tolower(a[1])==k && n>=2) { v=tolower(a[2]); sub(/[;].*/, "", v); print v } }
      ' "$f" 2>/dev/null)
      for cur in $vals_found; do
        seen=1; ok=0; old_ifs=$IFS; IFS='|'
        for e in $exp; do [ "$cur" = "$(printf '%s' "$e" | tr 'A-Z' 'a-z')" ] && ok=1; done
        IFS=$old_ifs
        [ "$ok" -eq 1 ] || mismatch="$mismatch $f:$k=$cur"
      done
    done
    if [ "$seen" -eq 0 ]; then unknown="$unknown $k(sem diretiva legível)"; continue; fi
    checked=$((checked+1)); [ -n "$mismatch" ] && fails="$fails$mismatch"
  done
  if [ -n "$fails" ]; then result "$rid" FAIL "Diretivas fora do esperado:$fails"
  elif [ -n "$unknown" ] || [ "$checked" -eq 0 ]; then result "$rid" UNKNOWN "Critério não totalmente observável:$unknown"
  else result "$rid" PASS "Diretivas observadas correspondem aos valores esperados"; fi
}

run_rule() {
  case "$kind" in
    web_config)
      web_config_check
      ;;
    sshd_value)
      cfg=$(rootpath "${file:-/etc/ssh/sshd_config}")
      if [ ! -r "$cfg" ]; then result "$rid" UNKNOWN "sshd_config indisponível ($cfg)"; return; fi
      fails=""; fails_n=0; unk=""; match_note=0; left=${keys}
      while [ -n "$left" ]; do
        rec=${left%%$US*}; [ "$rec" = "$left" ] && left="" || left=${left#*$US}
        k=${rec%%$RS*}; exp=${rec#*$RS}
        SSHD_VALUE=""; SSHD_MATCH_HIT=0
        if ! sshd_effective "$cfg" "$k" 0 "$(dirname "$cfg")"; then
          cur=$(dflt "$k")
          [ "$SSHD_MATCH_HIT" -eq 1 ] && match_note=1
        else
          cur=$SSHD_VALUE
        fi
        if [ -z "$cur" ]; then unk="$unk $k"; continue; fi
        found=0
        old_ifs=$IFS; IFS='|'
        for e in $exp; do
          case "$e" in
            "~"*) rng=${e#\~}; lo=${rng%%:*}; hi=${rng#*:}
                  [ "$cur" -ge "$lo" ] 2>/dev/null && [ "$cur" -le "$hi" ] 2>/dev/null && found=1;;
            *) [ "$cur" = "$e" ] && found=1;;
          esac
        done
        IFS=$old_ifs
        if [ "$found" -eq 0 ]; then
          fails_n=$((fails_n+1)); fails="$fails $k=$cur"
        fi
      done
      note=""
      [ "$match_note" -eq 1 ] && note=" (avaliado o valor global; há diretiva em bloco Match válida só para conexões específicas)"
      if [ "$fails_n" -gt 0 ]; then result "$rid" FAIL "Fora do esperado:$fails$note"
      elif [ -n "$unk" ]; then result "$rid" UNKNOWN "Sem valor explícito:$unk$note"
      else result "$rid" PASS "Configuração SSH conforme$note"; fi
      ;;
    file_perm)
      fails_n=0; fails=""; n=0; left=${perms}
      while [ -n "$left" ]; do
        rec=${left%%$US*}; [ "$rec" = "$left" ] && left="" || left=${left#*$US}
        want=${rec%%$RS*}; rest=${rec#*$RS}; owner=${rest%%$RS*}; rest=${rest#*$RS}; p=${rest%%$RS*}; opt=${rest#*$RS}
        [ "$opt" = "$p" ] && opt=""
        n=$((n+1)); rp=$(rootpath "$p")
        if [ ! -e "$rp" ]; then
          if [ "$opt" = "opt" ]; then continue; fi
          fails_n=$((fails_n+1)); fails="$fails $p ausente"; continue
        fi
        mo=$(stat_mode_owner "$rp"); got=$(norm_mode "${mo%% *}"); usr=${mo#* }
        mok=0; old_ifs=$IFS; IFS='|'
        for w in $want; do [ "$got" = "$w" ] && mok=1; done
        IFS=$old_ifs
        if [ "$mok" -eq 0 ] || [ "$usr" != "$owner" ]; then
          fails_n=$((fails_n+1)); fails="$fails $p=$got/$usr (esperado $(printf %s "$want" | tr "|" "/")/$owner)"
        fi
      done
      if [ "$n" -eq 0 ]; then result "$rid" UNKNOWN "Nenhum caminho configurado"
      elif [ "$fails_n" -gt 0 ]; then result "$rid" FAIL "Permissões divergentes:$fails"
      else result "$rid" PASS "Permissões e dono corretos"; fi
      ;;
    login_defs)
      cfg=$(rootpath "${file:-/etc/login.defs}")
      if [ ! -r "$cfg" ]; then result "$rid" UNKNOWN "login.defs indisponível"; return; fi
      fails_n=0; fails=""; unk=""; left=${vals}
      while [ -n "$left" ]; do
        rec=${left%%$US*}; [ "$rec" = "$left" ] && left="" || left=${left#*$US}
        spec=${rec%%$RS*}; k=${rec#*$RS}
        op=${spec%%:*}; want=${spec#*:}
        cur=$(awk -v k="$k" '!/^[[:space:]]*#/ && $1==k {print $2; exit}' "$cfg")
        if [ -z "$cur" ]; then unk="$unk $k"; continue; fi
        if ! cmp_op "$cur" "$op" "$want"; then fails_n=$((fails_n+1)); fails="$fails $k=$cur (esperado $op $want)"; fi
      done
      if [ "$fails_n" -gt 0 ]; then result "$rid" FAIL "Política divergente:$fails"
      elif [ -n "$unk" ]; then result "$rid" UNKNOWN "Chaves ausentes em $(basename "$cfg"):$unk"
      else result "$rid" PASS "Política conforme"; fi
      ;;
    keyfile)
      cfg=$(rootpath "${file:-/etc/security/pwquality.conf}")
      if [ ! -r "$cfg" ]; then result "$rid" FAIL "Arquivo de política ausente: ${file:-/etc/security/pwquality.conf}"; return; fi
      fails_n=0; fails=""; unk=""; left=${vals}
      while [ -n "$left" ]; do
        rec=${left%%$US*}; [ "$rec" = "$left" ] && left="" || left=${left#*$US}
        spec=${rec%%$RS*}; k=${rec#*$RS}
        op=${spec%%:*}; want=${spec#*:}
        cur=$(awk -v k="$k" '!/^[[:space:]]*#/ {split($0,a,"="); gsub(/[[:space:]]/,"",a[1]); if (a[1]==k) {gsub(/[[:space:]]/,"",a[2]); print a[2]; exit}}' "$cfg")
        if [ -z "$cur" ]; then unk="$unk $k"; continue; fi
        if ! cmp_op "$cur" "$op" "$want"; then fails_n=$((fails_n+1)); fails="$fails $k=$cur (esperado $op $want)"; fi
      done
      if [ "$fails_n" -gt 0 ]; then result "$rid" FAIL "Política divergente:$fails"
      elif [ -n "$unk" ]; then result "$rid" FAIL "Chaves não definidas em $(basename "$cfg") (o padrão do módulo pode não atender ao CIS):$unk"
      else result "$rid" PASS "Política conforme"; fi
      ;;
    sysctl)
      fails_n=0; fails=""; unk=""; left=${vals}
      while [ -n "$left" ]; do
        rec=${left%%$US*}; [ "$rec" = "$left" ] && left="" || left=${left#*$US}
        k=${rec%%$RS*}; exp=${rec#*$RS}
        f=$(rootpath "/proc/sys/$(printf '%s' "$k" | tr '.' '/')")
        if [ ! -r "$f" ]; then unk="$unk $k"; continue; fi
        cur=$(tr -s '[:space:]' ' ' < "$f" | sed 's/^ //; s/ $//')
        ok=1; old_ifs=$IFS; IFS='|'
        for e in $exp; do [ "$cur" = "$e" ] && ok=0; done
        IFS=$old_ifs
        if [ "$ok" -eq 0 ]; then :; else
          old_ifs=$IFS; IFS=' '
          for part in $cur; do
            ok=1; IFS='|'; for e in $exp; do [ "$part" = "$e" ] && ok=0; done; IFS=' '
            [ "$ok" -ne 0 ] && break
          done
          IFS=$old_ifs
        fi
        [ "$ok" -ne 0 ] && { fails_n=$((fails_n+1)); fails="$fails $k=$cur"; }
      done
      if [ "$fails_n" -gt 0 ]; then result "$rid" FAIL "Kernel fora do esperado:$fails"
      elif [ -n "$unk" ]; then result "$rid" UNKNOWN "Parâmetros ausentes:$unk"
      else result "$rid" PASS "Parâmetros de kernel conforme"; fi
      ;;
    passwd_uid0)
      pw=$(rootpath /etc/passwd)
      if [ ! -r "$pw" ]; then result "$rid" UNKNOWN "/etc/passwd indisponível"; return; fi
      bad=$(awk -F: '$3==0 && $1!="root" {print $1}' "$pw")
      if [ -n "$bad" ]; then
        for u in $bad; do obs "$rid" "conta:$u"; done
        result "$rid" FAIL "Contas além de root com UID 0: $(echo $bad | tr ' ' ',')"
      else result "$rid" PASS "Somente root possui UID 0"; fi
      ;;
    passwd_dup_uid)
      pw=$(rootpath /etc/passwd)
      if [ ! -r "$pw" ]; then result "$rid" UNKNOWN "/etc/passwd indisponível"; return; fi
      bad=$(awk -F: '$3>=1000 && $1!="nobody" {c[$3]++; n[$3]=n[$3]" "$1} END {for (u in c) if (c[u]>1) print u":"n[u]}' "$pw")
      if [ -n "$bad" ]; then
        for u in $bad; do obs "$rid" "uid:$u"; done
        result "$rid" FAIL "UIDs duplicados: $(echo $bad | tr '\n' ';')"
      else result "$rid" PASS "Sem UIDs duplicados entre usuários"; fi
      ;;
    passwd_empty_password)
      sh=$(rootpath /etc/shadow)
      if [ ! -r "$sh" ]; then result "$rid" UNKNOWN "/etc/shadow ilegível (permissão)"; return; fi
      bad=$(awk -F: '$2=="" {print $1}' "$sh")
      if [ -n "$bad" ]; then
        for u in $bad; do obs "$rid" "conta:$u"; done
        result "$rid" FAIL "Contas sem senha: $(echo $bad | tr ' ' ',')"
      else result "$rid" PASS "Nenhuma conta sem senha"; fi
      ;;
    passwd_system_shell)
      pw=$(rootpath /etc/passwd)
      if [ ! -r "$pw" ]; then result "$rid" UNKNOWN "/etc/passwd indisponível"; return; fi
      bad=$(awk -F: '$3<1000 && $1!="root" && $1!="sync" && $1!="shutdown" && $1!="halt" && $7!="" {s=$7; sub(/.*\//,"",s); if (s!="nologin" && s!="false" && s!="sync" && s!="git-shell") print $1}' "$pw")
      if [ -n "$bad" ]; then
        for u in $bad; do obs "$rid" "conta:$u"; done
        result "$rid" FAIL "Contas de sistema com shell de login: $(echo $bad | tr ' ' ',')"
      else result "$rid" PASS "Contas de sistema sem shell de login"; fi
      ;;
    suid_allowlist|sgid_allowlist)
      if [ -z "$dirs" ]; then result "$rid" UNKNOWN "Nenhum diretório configurado"; return; fi
      perm=-4000; [ "$kind" = "sgid_allowlist" ] && perm=-2000
      found=""; left=${dirs}
      while [ -n "$left" ]; do
        rec=${left%%$US*}; [ "$rec" = "$left" ] && left="" || left=${left#*$US}
        d=$(rootpath "$rec"); [ -d "$d" ] || continue
        found="$found$(find "$d" -xdev -maxdepth 6 -type f -perm "$perm" 2>/dev/null | sed "s#^${SCA_ROOT:-}##" | sort | tr '\n' ' ')"
      done
      bad=""; n=0
      for f in $found; do
        ok=0; left2=${allows}
        while [ -n "$left2" ]; do
          rec=${left2%%$US*}; [ "$rec" = "$left2" ] && left2="" || left2=${left2#*$US}
          case "$f" in $rec) ok=1;; esac
        done
        if [ "$ok" -eq 0 ]; then bad="$bad $f"; n=$((n+1)); fi
      done
      if [ "$n" -gt 0 ]; then
        i=0
        for f in $bad; do obs "$rid" "arquivo:$f"; i=$((i+1)); [ "$i" -ge 40 ] && break; done
        result "$rid" FAIL "$n arquivo(s) fora da lista padrão:$bad"
      else result "$rid" PASS "Nenhum arquivo fora da lista padrão"; fi
      ;;
    listen_ports)
      tcp=$(rootpath /proc/net/tcp); [ -r "$tcp" ] || { result "$rid" UNKNOWN "/proc/net/tcp indisponível"; return; }
      items=""
      for f in /proc/net/tcp /proc/net/tcp6 /proc/net/udp /proc/net/udp6; do
        p=$(rootpath "$f"); [ -r "$p" ] || continue
        case "$f" in */tcp*) proto=tcp;; *) proto=udp;; esac
        # Exclui portas efêmeras de cliente (último octeto do endereço local + estado) sem sqlite/ss.

        # Converte a porta hexadecimal sem strtonum (mawk/busybox awk não suportam).
        items="$items$(awk -v proto="$proto" 'NR>1 && ((proto=="tcp" && $4=="0A") || (proto=="udp" && ($4=="07" || $4=="0A"))) {split($2,a,":"); h=toupper(a[2]); v=0; for (i=1;i<=length(h);i++) {c=index("0123456789ABCDEF",substr(h,i,1)); v=v*16+(c-1)}; print v "/" proto}' "$p" | sort -n -u | tr '\n' ' ')"
      done
      bad=""; n=0; seen=""
      for it in $items; do
        case " $seen " in *" $it "*) continue;; esac
        seen="$seen $it"
        ok=0; left2=${allows}
        while [ -n "$left2" ]; do
          rec=${left2%%$US*}; [ "$rec" = "$left2" ] && left2="" || left2=${left2#*$US}
          [ "$it" = "$rec" ] && ok=1
        done
        [ "$ok" -eq 0 ] && { bad="$bad $it"; n=$((n+1)); }
      done
      if [ "$n" -gt 0 ]; then
        i=0; for it in $bad; do obs "$rid" "porta:$it"; i=$((i+1)); [ "$i" -ge 40 ] && break; done
        result "$rid" FAIL "$n porta(s) escutando fora da lista:$bad"
      else result "$rid" PASS "Portas de escuta conforme a lista"; fi
      ;;
    services_disabled)
      if ! command -v systemctl >/dev/null 2>&1; then
        if command -v rc-update >/dev/null 2>&1; then   # OpenRC (Alpine, Gentoo)
          bad=""; left=${svcs}
          while [ -n "$left" ]; do
            rec=${left%%$US*}; [ "$rec" = "$left" ] && left="" || left=${left#*$US}
            [ -e "$(rootpath /etc/init.d/$rec)" ] || continue
            rc-update show 2>/dev/null | grep -qw "$rec" && bad="$bad $rec(habilitado)"
            rc-service "$rec" status >/dev/null 2>&1 && bad="$bad $rec(ativo)"
          done
          if [ -n "$bad" ]; then result "$rid" FAIL "Serviços de risco presentes:$bad"
          else result "$rid" PASS "Serviços de risco ausentes ou desabilitados"; fi
          return
        fi
        result "$rid" UNKNOWN "Gerenciador de serviços não reconhecido (sem systemctl/rc-update)"; return
      fi
      bad=""; left=${svcs}
      while [ -n "$left" ]; do
        rec=${left%%$US*}; [ "$rec" = "$left" ] && left="" || left=${left#*$US}
        st=$(systemctl is-active "$rec" 2>/dev/null); en=$(systemctl is-enabled "$rec" 2>/dev/null)
        case "$st" in active|reloading|activating) bad="$bad $rec(ativo)";; esac
        case "$en" in enabled|enabled-runtime) bad="$bad $rec(habilitado)";; esac
      done
      if [ -n "$bad" ]; then result "$rid" FAIL "Serviços de risco presentes:$bad"
      else result "$rid" PASS "Serviços de risco ausentes ou desabilitados"; fi
      ;;
    mac_enabled)
      sel=$(rootpath /sys/fs/selinux/enforce)
      if [ -r "$sel" ] && [ -n "$(cat "$sel" 2>/dev/null)" ]; then
        [ "$(cat "$sel" 2>/dev/null)" = "1" ] && { result "$rid" PASS "SELinux em modo enforcing"; return; }
        # SELinux montado mas desligado: só é falha se o host foi configurado para SELinux.
        sc=$(rootpath /etc/selinux/config)
        if [ -r "$sc" ] && grep -Eq '^[[:space:]]*SELINUX=enforcing' "$sc"; then
          result "$rid" FAIL "SELinux configurado em enforcing mas não está ativo"; return
        fi
      fi
      aa=$(rootpath /sys/kernel/security/apparmor/profiles)
      if [ -r "$aa" ]; then
        if grep -q . "$aa" 2>/dev/null; then result "$rid" PASS "AppArmor com perfis carregados"; else result "$rid" FAIL "AppArmor ativo sem perfis carregados"; fi
        return
      fi
      if command -v getenforce >/dev/null 2>&1; then
        [ "$(getenforce 2>/dev/null)" = "Enforcing" ] && { result "$rid" PASS "SELinux em modo enforcing"; return; }
        result "$rid" FAIL "SELinux não está em enforcing"; return
      fi
      if [ -e "$(rootpath /sys/kernel/security)" ]; then
        result "$rid" FAIL "Nenhum MAC ativo (SELinux/AppArmor)"
      else
        result "$rid" UNKNOWN "Status do MAC indisponível (/sys/kernel/security inacessível)"
      fi
      ;;
    auditd_enabled)
      if ! command -v auditctl >/dev/null 2>&1 && [ ! -e "$(rootpath /sbin/auditd)" ]; then
        result "$rid" FAIL "auditd não instalado"; return
      fi
      if command -v systemctl >/dev/null 2>&1 && [ "$(systemctl is-active auditd 2>/dev/null)" = "active" ]; then
        result "$rid" PASS "auditd ativo"; return
      fi
      if pgrep -x auditd >/dev/null 2>&1; then result "$rid" PASS "auditd ativo"; return; fi
      result "$rid" FAIL "auditd instalado mas inativo"
      ;;
    ntp_sync)
      if command -v timedatectl >/dev/null 2>&1; then
        v=$(timedatectl show -p NTPSynchronized --value 2>/dev/null)
        case "$v" in yes) result "$rid" PASS "Relógio sincronizado (systemd-timesyncd/NTP)"; return;; no) result "$rid" FAIL "timedatectl: relógio não sincronizado"; return;; esac
      fi
      if command -v chronyc >/dev/null 2>&1 && chronyc tracking 2>/dev/null | grep -q 'Leap status[[:space:]]*:[[:space:]]*Normal'; then
        result "$rid" PASS "Relógio sincronizado (chrony)"; return
      fi
      if command -v ntpq >/dev/null 2>&1 && ntpq -pn 2>/dev/null | grep -q '^\*'; then
        result "$rid" PASS "Relógio sincronizado (ntpq)"; return
      fi
      if command -v sntp >/dev/null 2>&1 && sntp -t 3 "$(rootpath /etc/ntp.conf)" >/dev/null 2>&1; then :; fi
      result "$rid" UNKNOWN "Ferramenta de sincronização não disponível para confirmar"
      ;;
    world_writable)
      if [ -z "$dirs" ]; then result "$rid" UNKNOWN "Nenhum diretório configurado"; return; fi
      bad=""; n=0; left=${dirs}
      while [ -n "$left" ]; do
        rec=${left%%$US*}; [ "$rec" = "$left" ] && left="" || left=${left#*$US}
        d=$(rootpath "$rec"); [ -d "$d" ] || continue
        for f in $(find "$d" -xdev -maxdepth 4 -type f -perm -0002 ! -perm -1000 2>/dev/null | sed "s#^${SCA_ROOT:-}##"); do bad="$bad $f"; n=$((n+1)); done
      done
      if [ "$n" -gt 0 ]; then result "$rid" FAIL "$n arquivo(s) graváveis por todos sem sticky bit:$bad"
      else result "$rid" PASS "Sem arquivos graváveis por todos"; fi
      ;;
    home_dir_perms)
      pw=$(rootpath /etc/passwd)
      if [ ! -r "$pw" ]; then result "$rid" UNKNOWN "/etc/passwd indisponível"; return; fi
      bad=""; n=0
      while IFS=: read -r user _ uid _ _ home shell; do
        [ "$uid" -ge 1000 ] 2>/dev/null || continue
        [ "$user" = "nobody" ] && continue
        s=${shell##*/}; case "$s" in nologin|false|sync) continue;; esac
        case "$home" in ""|/nonexistent|/|/bin) continue;; esac
        h=$(rootpath "$home"); [ -d "$h" ] || continue
        mo=$(stat_mode_owner "$h"); m=${mo%% *}; usr=${mo#* }; m=$(norm_mode "$m")
        if [ "$usr" != "$user" ]; then bad="$bad $user(dono=$usr)"; n=$((n+1)); continue; fi
        case "$m" in
          *[2367]) bad="$bad $user($m)"; n=$((n+1)); continue;;
        esac
        [ $(( 0${m} & 07 )) -ne 0 ] && { bad="$bad $user($m)"; n=$((n+1)); }
      done < "$pw"
      if [ "$n" -gt 0 ]; then
        i=0; for u in $bad; do obs "$rid" "usuario:${u%%(*}"; i=$((i+1)); [ "$i" -ge 40 ] && break; done
        result "$rid" FAIL "$n home(s) com permissão ampla ou dono incorreto:$bad"
      else result "$rid" PASS "Homes de usuários restritos ao dono"; fi
      ;;
    log_persistent)
      if [ -d "$(rootpath /var/log/journal)" ]; then result "$rid" PASS "Journal persistente (/var/log/journal existe)"; return; fi
      jc=$(rootpath /etc/systemd/journald.conf)
      if [ -r "$jc" ] && awk '!/^[[:space:]]*#/ {split($0,a,"="); if (a[1]=="Storage" && (a[2]=="persistent" || a[2]=="auto")) f=1} END {exit !f}' "$jc"; then
        result "$rid" PASS "Journal com Storage=persistent/auto"; return
      fi
      if ! command -v journalctl >/dev/null 2>&1; then result "$rid" UNKNOWN "systemd-journald indisponível"; return; fi
      result "$rid" FAIL "Journald sem armazenamento persistente"
      ;;
    *)
      result "$rid" UNKNOWN "Critério não suportado nesta plataforma ($kind)"
      ;;
  esac
}

dflt() { # key -> valor padrão configurado pelo catálogo
  left=${dflts}
  while [ -n "$left" ]; do
    rec=${left%%$US*}; [ "$rec" = "$left" ] && left="" || left=${left#*$US}
    [ "${rec%%$RS*}" = "$1" ] && { printf '%s' "${rec#*$RS}"; return; }
  done
  printf ''
}

cmp_op() { # atual op esperado
  case "$2" in
    ge) [ "$1" -ge "$3" ] 2>/dev/null;;
    le) [ "$1" -le "$3" ] 2>/dev/null;;
    gt) [ "$1" -gt "$3" ] 2>/dev/null;;
    eq) [ "$1" = "$3" ];;
    in) old_ifs=$IFS; IFS='|'; ok=1; for e in $3; do [ "$1" = "$e" ] && ok=0; done; IFS=$old_ifs; return $ok;;
    *) return 1;;
  esac
}

count=0
while IFS="$TAB" read -r tag a b c d; do
  case "$tag" in
    RULE) rid="$a"; kind="$b"; file=""; keys=""; dflts=""; vals=""; perms=""; dirs=""; allows=""; svcs="";;
    FILE) file="$a";;
    KEY) add keys "$a$RS$b";;
    DFLT) add dflts "$a$RS$b";;
    VAL)
      case "$kind" in
        login_defs|keyfile) add vals "$a$RS$b";;
        *) add vals "$a$RS$b";;
      esac;;
    PERM) add perms "$a$RS$b$RS$c$RS$d";;
    DIR) add dirs "$a";;
    ALLOW) add allows "$a";;
    SVC) add svcs "$a";;
    END) run_rule; count=$((count+1)); rid="";;
  esac
done
printf 'DONE\t%s\n' "$count"
exit 0
