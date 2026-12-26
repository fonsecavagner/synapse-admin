#!/usr/bin/env python3
# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

# Synapse Builtin Check: Default Gateway Reachability (Multiplataforma)
import os, platform, re, subprocess, sys
gw = ""
if os.path.isfile("/proc/net/route"):
    try:
        for ln in open("/proc/net/route", "r", encoding="utf-8", errors="ignore").read().splitlines()[1:]:
            parts = ln.split()
            if len(parts) >= 3 and parts[1] == "00000000":
                h = parts[2]
                gw = ".".join(str(int(h[i:i+2], 16)) for i in (6, 4, 2, 0))
                break
    except Exception:
        pass
if not gw or gw == "0.0.0.0":
    sys.exit(0)
cmd = ["ping", "-n", "1", "-w", "1000", gw] if platform.system().lower() == "windows" else ["ping", "-c", "1", "-W", "1", gw]
try:
    out = subprocess.check_output(cmd, timeout=2.5, stderr=subprocess.DEVNULL).decode("utf-8", "ignore")
    m = re.search(r"time[=<]\s*([0-9.]+)\s*ms", out, re.IGNORECASE)
    ms = float(m.group(1)) if m else 0.0
    print(f'P "Synapse: Gateway Latency" gw_latency_ms={ms:.2f}ms;50;200 Gateway {gw} acessivel ({ms:.2f} ms)')
except Exception:
    sys.exit(0)
