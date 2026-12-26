#!/usr/bin/env python3
# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

# Synapse Builtin Check: ISC DHCPD Active Leases
import os, re, sys
lease_files = ["/var/lib/dhcp/dhcpd.leases", "/var/lib/dhcpd/dhcpd.leases"]
target = next((p for p in lease_files if os.path.isfile(p) and os.access(p, os.R_OK)), None)
if not target:
    sys.exit(0)
try:
    txt = open(target, "r", encoding="utf-8", errors="ignore").read()
except Exception:
    sys.exit(0)
blocks = re.findall(r"lease\s+([0-9.]+)\s*\{([^}]*)\}", txt, re.DOTALL)
active = set()
for ip, body in blocks:
    if "binding state active;" in body:
        active.add(ip)
    elif "binding state free;" in body:
        active.discard(ip)
cnt = len(active)
print(f'0 "Synapse: ISC DHCPD Leases" active_leases={cnt} Leases DHCP ativos: {cnt}')
