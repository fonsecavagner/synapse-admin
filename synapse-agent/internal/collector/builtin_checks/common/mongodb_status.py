#!/usr/bin/env python3
# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

# Synapse Builtin Check: MongoDB Availability (Multiplataforma)
import shutil, socket, sys
if not (shutil.which("mongosh") or shutil.which("mongo") or shutil.which("mongod")):
    sys.exit(0)
try:
    with socket.create_connection(("127.0.0.1", 27017), timeout=1.5):
        print('0 "Synapse: MongoDB" mongo_up=1 MongoDB respondendo em 127.0.0.1:27017')
except Exception:
    sys.exit(0)
