#!/usr/bin/env python3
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
