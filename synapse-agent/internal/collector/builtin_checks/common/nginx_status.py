#!/usr/bin/env python3
# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

# Synapse Builtin Check: Nginx stub_status (Multiplataforma)
import re, sys, urllib.request
for url in ("http://127.0.0.1/nginx_status", "http://127.0.0.1:8080/nginx_status", "http://127.0.0.1/stub_status"):
    try:
        with urllib.request.urlopen(url, timeout=1.5) as r:
            body = r.read(8192).decode("utf-8", "ignore")
        m = re.search(r"Active connections:\s*(\d+)", body)
        if m:
            act = int(m.group(1))
            print(f'0 "Synapse: Nginx Status" active_connections={act} Nginx ativo · Conexoes ativas: {act}')
            sys.exit(0)
    except Exception:
        pass
