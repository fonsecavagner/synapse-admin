#!/usr/bin/env python3
# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

# Synapse Builtin Check: DNS Resolution Latency (Multiplataforma)
import socket, time
t0 = time.monotonic()
try:
    socket.getaddrinfo("localhost", None)
    ms = round((time.monotonic() - t0) * 1000.0, 2)
    print(f'P "Synapse: DNS Resolver" dns_ms={ms}ms;250;1000 Resolucao local OK ({ms} ms)')
except Exception as exc:
    print(f'2 "Synapse: DNS Resolver" dns_ms=0ms Falha na resolucao local: {type(exc).__name__}')
