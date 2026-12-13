#!/usr/bin/env python3
# Synapse Builtin Check: MySQL / MariaDB Availability (Multiplataforma)
import shutil, socket, sys
if not (shutil.which("mysql") or shutil.which("mariadb") or shutil.which("mysqladmin")):
    sys.exit(0)
try:
    with socket.create_connection(("127.0.0.1", 3306), timeout=1.5):
        print('0 "Synapse: MySQL / MariaDB" mysql_up=1 MySQL/MariaDB respondendo em 127.0.0.1:3306')
except Exception:
    sys.exit(0)
