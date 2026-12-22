#!/bin/sh
# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

# Synapse Builtin Check: Mailman Lists
BIN=""
command -v list_lists >/dev/null 2>&1 && BIN="list_lists"
[ -z "$BIN" ] && command -v mailman >/dev/null 2>&1 && BIN="mailman"
[ -z "$BIN" ] && exit 0
if [ "$BIN" = "list_lists" ]; then
  CNT=$(list_lists -b 2>/dev/null | wc -l | tr -d ' ')
else
  CNT=$(mailman lists -q 2>/dev/null | wc -l | tr -d ' ')
fi
echo "0 \"Synapse: Mailman Lists\" mailman_lists=${CNT} Listas Mailman configuradas: ${CNT}"
