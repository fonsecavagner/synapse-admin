#!/usr/bin/env python3
# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

# Synapse Builtin Check: Core Dump / Crash Files Watch (Multiplataforma)
import os, sys
dirs = ["/var/crash", "/var/lib/systemd/coredump"] if os.name != "nt" else []
found = 0
for d in dirs:
    if os.path.isdir(d):
        try:
            found += sum(1 for f in os.listdir(d) if not f.startswith("."))
        except Exception:
            pass
if found > 0:
    print(f'1 "Synapse: System Crash Files" crash_files={found};1;5 Arquivos de crash/coredump detectados: {found}')
