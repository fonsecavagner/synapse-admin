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

# OpenSSH uses first-obtained-value semantics. Match is connection-dependent,
# and Include resolution depends on globbing and file order; fail closed here.
if grep -iEq '^[[:space:]]*(Include|Match)([[:space:]]|$)' "$CONFIG"; then
  echo '3 "Synapse: SSHD Config" root_login_yes=0 SSHD PermitRootLogin=UNKNOWN PasswordAuth=UNKNOWN (Include/Match não resolvido)'
  exit 0
fi

first_value() {
  awk -v key="$1" 'tolower($1) == tolower(key) { print tolower($2); exit }' "$CONFIG"
}
ROOT_LOGIN=$(first_value PermitRootLogin)
PASS_AUTH=$(first_value PasswordAuthentication)
# OpenSSH defaults if the directives are absent.
ROOT_LOGIN=${ROOT_LOGIN:-prohibit-password}
PASS_AUTH=${PASS_AUTH:-yes}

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
echo "$ST \"Synapse: SSHD Config\" root_login_yes=$([ "$ROOT_LOGIN" = yes ] && echo 1 || echo 0) SSHD PermitRootLogin=${ROOT_LOGIN} PasswordAuth=${PASS_AUTH} (${WARN_TXT})"
