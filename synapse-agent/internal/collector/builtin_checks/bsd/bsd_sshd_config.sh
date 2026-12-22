#!/bin/sh
# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

# Synapse Builtin Check: SSHD Config (BSD/macOS)
[ -r /etc/ssh/sshd_config ] || exit 0
ROOT_LOGIN=$(grep -iE '^[[:space:]]*PermitRootLogin[[:space:]]+' /etc/ssh/sshd_config | tail -n 1 | awk '{print tolower($2)}')
ST=0
[ "$ROOT_LOGIN" = "yes" ] && ST=1
echo "$ST \"Synapse: SSHD Config\" root_login_yes=$([ "$ROOT_LOGIN" = "yes" ] && echo 1 || echo 0) SSHD PermitRootLogin=${ROOT_LOGIN:-default}"
