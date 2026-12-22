#!/usr/bin/env python3
# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

# Synapse Builtin Check: Critical Kernel/System Log Watch (Multiplataforma)
import os, sys
candidates = ["/var/log/syslog", "/var/log/messages", "/var/log/kern.log"]
target = next((p for p in candidates if os.path.isfile(p) and os.access(p, os.R_OK)), None)
if not target:
    sys.exit(0)
try:
    sz = os.path.getsize(target)
    with open(target, "rb") as fh:
        if sz > 65536:
            fh.seek(sz - 65536)
        chunk = fh.read().decode("utf-8", "ignore")
except Exception:
    sys.exit(0)
oom = chunk.lower().count("out of memory:")
ioerr = chunk.lower().count("i/o error")
st = 2 if (oom > 0 or ioerr > 0) else 0
print(f'{st} "Synapse: System Logwatch" oom_events={oom};1;1|io_errors={ioerr};1;1 Log {os.path.basename(target)}: OOM={oom}, I/O errors={ioerr}')
