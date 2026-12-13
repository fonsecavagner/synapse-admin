#!/bin/sh
# Synapse Builtin Check: SSHD Security Config
[ -r /etc/ssh/sshd_config ] || exit 0
ROOT_LOGIN=$(grep -iE '^\s*PermitRootLogin\s+' /etc/ssh/sshd_config | tail -n 1 | awk '{print tolower($2)}')
PASS_AUTH=$(grep -iE '^\s*PasswordAuthentication\s+' /etc/ssh/sshd_config | tail -n 1 | awk '{print tolower($2)}')
ST=0
WARN_TXT="OK"
if [ "$ROOT_LOGIN" = "yes" ]; then
  ST=1
  WARN_TXT="PermitRootLogin=yes"
fi
echo "$ST \"Synapse: SSHD Config\" root_login_yes=$([ "$ROOT_LOGIN" = "yes" ] && echo 1 || echo 0) SSHD PermitRootLogin=${ROOT_LOGIN:-default} PasswordAuth=${PASS_AUTH:-default} (${WARN_TXT})"
