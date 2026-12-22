#!/usr/bin/env python3
# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

# Synapse Builtin Check: PostgreSQL Availability (Multiplataforma)
import shutil, socket, sys
has_bin = bool(shutil.which("psql") or shutil.which("pg_isready"))
if not has_bin:
    sys.exit(0)
try:
    with socket.create_connection(("127.0.0.1", 5432), timeout=1.5):
        print('0 "Synapse: PostgreSQL" pg_up=1 PostgreSQL respondendo em 127.0.0.1:5432')
except Exception:
    sys.exit(0)
