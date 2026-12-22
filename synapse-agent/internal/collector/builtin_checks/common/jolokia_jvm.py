#!/usr/bin/env python3
# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

# Synapse Builtin Check: JVM Jolokia Memory (Multiplataforma)
import json, sys, urllib.request
try:
    with urllib.request.urlopen("http://127.0.0.1:8778/jolokia/read/java.lang:type=Memory/HeapMemoryUsage", timeout=1.2) as r:
        data = json.loads(r.read(16384).decode("utf-8", "ignore"))
    val = data.get("value") or {}
    used = float(val.get("used") or 0)
    mx = float(val.get("max") or 0)
    if mx > 0:
        pct = round((used / mx) * 100.0, 1)
        print(f'P "Synapse: JVM Jolokia" jvm_heap_pct={pct}%;80;95 Heap JVM: {pct}%')
except Exception:
    sys.exit(0)
