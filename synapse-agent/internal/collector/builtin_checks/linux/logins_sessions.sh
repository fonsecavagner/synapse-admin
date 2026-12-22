#!/bin/sh
# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

# Synapse Builtin Check: Active Login Sessions
command -v who >/dev/null 2>&1 || exit 0
CNT=$(who 2>/dev/null | wc -l | tr -d ' ')
echo "P \"Synapse: Active Logins\" logins=${CNT};10;25 Sessoes de login ativas: ${CNT}"
