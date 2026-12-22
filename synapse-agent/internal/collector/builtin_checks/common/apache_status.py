#!/usr/bin/env python3
# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

# Synapse Builtin Check: Apache HTTPd server-status (Multiplataforma)
import sys, urllib.request
for url in ("http://127.0.0.1/server-status?auto", "http://127.0.0.1:8080/server-status?auto"):
    try:
        with urllib.request.urlopen(url, timeout=1.5) as r:
            body = r.read(16384).decode("utf-8", "ignore")
        if "BusyWorkers:" in body:
            kv = {}
            for line in body.splitlines():
                if ":" in line:
                    k, v = line.split(":", 1)
                    kv[k.strip()] = v.strip()
            busy = int(float(kv.get("BusyWorkers", 0)))
            idle = int(float(kv.get("IdleWorkers", 0)))
            rps = float(kv.get("ReqPerSec", 0))
            print(f'0 "Synapse: Apache Status" busy_workers={busy}|idle_workers={idle}|req_per_sec={rps:.2f} Apache ativo · Busy={busy} Idle={idle} Req/s={rps:.2f}')
            sys.exit(0)
    except Exception:
        pass
