#!/usr/bin/env python3
# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

# Synapse Builtin Check: Listening TCP Sockets Quick Summary (Multiplataforma)
import os, sys
if not os.path.isfile("/proc/net/tcp"):
    sys.exit(0)
try:
    lines = open("/proc/net/tcp", "r", encoding="utf-8", errors="ignore").read().splitlines()[1:]
    listen = sum(1 for ln in lines if len(ln.split()) > 3 and ln.split()[3] == "0A")
    estab = sum(1 for ln in lines if len(ln.split()) > 3 and ln.split()[3] == "01")
    print(f'0 "Synapse: Kernel TCP Sockets" tcp_listen={listen}|tcp_established={estab} Sockets TCP: {estab} estabelecidas, {listen} em escuta')
except Exception:
    sys.exit(0)
