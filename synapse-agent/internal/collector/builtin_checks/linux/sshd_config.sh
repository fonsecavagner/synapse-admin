#!/bin/sh
# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

# Synapse Builtin Check: SSHD Security Config
# sshd_config_path exists to test parsing without touching the host configuration.
CONFIG=${SSHD_CONFIG_PATH:-/etc/ssh/sshd_config}
if [ ! -r "$CONFIG" ]; then
  echo '3 "Synapse: SSHD Config" root_login_yes=0 SSHD PermitRootLogin=UNKNOWN PasswordAuth=UNKNOWN (configuração indisponível)'
  exit 0
fi

# OpenSSH semantics: first obtained value wins, Include is expanded in order and
# directives inside Match blocks apply only to matching connections, so the global
# value is the first one found outside Match (same approach as `sshd -T`).
SSHD_VALUE=""
SSHD_MATCH_HIT=0
sshd_effective() { # file key depth base
  _se_cfg=$1; _se_key=$2; _se_depth=$3; _se_base=$4
  [ -r "$_se_cfg" ] || return 1
  [ "$_se_depth" -gt 8 ] && return 1
  _se_lkey=$(printf '%s' "$_se_key" | tr 'A-Z' 'a-z')
  _se_inmatch=0
  while IFS= read -r _se_line || [ -n "$_se_line" ]; do
    _se_line=$(printf '%s' "$_se_line" | tr -d '\r')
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

# Base dos Include relativos: /etc/ssh (padrão do OpenSSH) ou SSHD_INCLUDE_BASE nos testes.
SSHD_BASE=${SSHD_INCLUDE_BASE:-/etc/ssh}
SSHD_RV=""; SSHD_NOTE=0
resolve() { # key default  (resultado em SSHD_RV; sem subshell para preservar SSHD_NOTE)
  SSHD_VALUE=""; SSHD_MATCH_HIT=0
  if sshd_effective "$CONFIG" "$1" 0 "$SSHD_BASE"; then
    SSHD_RV=$SSHD_VALUE
  else
    [ "$SSHD_MATCH_HIT" -eq 1 ] && SSHD_NOTE=1
    SSHD_RV=$2
  fi
}
resolve PermitRootLogin prohibit-password; ROOT_LOGIN=$SSHD_RV
resolve PasswordAuthentication yes; PASS_AUTH=$SSHD_RV
NOTE=""
[ "$SSHD_NOTE" -eq 1 ] && NOTE=", regra em bloco Match válida só para conexões específicas"

case "$ROOT_LOGIN" in yes|no|prohibit-password|without-password|forced-commands-only) ;; *) ROOT_LOGIN=UNKNOWN ;; esac
case "$PASS_AUTH" in yes|no) ;; *) PASS_AUTH=UNKNOWN ;; esac
if [ "$ROOT_LOGIN" = UNKNOWN ] || [ "$PASS_AUTH" = UNKNOWN ]; then
  echo "3 \"Synapse: SSHD Config\" root_login_yes=0 SSHD PermitRootLogin=${ROOT_LOGIN} PasswordAuth=${PASS_AUTH} (diretiva inválida ou não resolvida)"
  exit 0
fi
ST=0
WARN_TXT=OK
if [ "$ROOT_LOGIN" = yes ]; then
  ST=1
  WARN_TXT=PermitRootLogin=yes
fi
echo "$ST \"Synapse: SSHD Config\" root_login_yes=$([ "$ROOT_LOGIN" = yes ] && echo 1 || echo 0) SSHD PermitRootLogin=${ROOT_LOGIN} PasswordAuth=${PASS_AUTH} (${WARN_TXT}${NOTE})"
