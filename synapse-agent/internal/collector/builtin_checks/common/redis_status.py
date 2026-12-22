#!/usr/bin/env python3
# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

# Synapse Builtin Check: Redis Availability (Multiplataforma)
import shutil, socket, sys
if not shutil.which("redis-cli"):
    sys.exit(0)
try:
    with socket.create_connection(("127.0.0.1", 6379), timeout=1.5) as s:
        s.sendall(b"PING\r\n")
        resp = s.recv(64).decode("utf-8", "ignore")
        ok = 1 if ("PONG" in resp or "NOAUTH" in resp) else 0
        st = 0 if ok else 2
        print(f'{st} "Synapse: Redis" redis_up={ok} Redis 127.0.0.1:6379 {"respondendo" if ok else "sem resposta valida"}')
except Exception:
    sys.exit(0)
