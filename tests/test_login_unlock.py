# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.
"""Liberação manual de bloqueios de login (Configurações → Usuários)."""
from __future__ import annotations

import os
import sys
import re
import secrets
import time
from pathlib import Path

import psycopg
import pytest

import login_unlock
from login_unlock import (
    account_key_for_username,
    client_key_for_ip,
    format_remaining,
    list_login_blocks,
    resolve_ip_keys,
    unlock_login_blocks,
)

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture()
def pg_conn():
    admin_dsn = os.environ.get("DATABASE_URL", "host=/var/run/postgresql dbname=postgres")
    name = f"synapse_unlock_{secrets.token_hex(4)}"
    try:
        admin = psycopg.connect(admin_dsn, autocommit=True)
    except Exception as exc:  # pragma: no cover - environment dependent
        pytest.skip(f"PostgreSQL indisponível: {exc}")
    admin.execute(f'CREATE DATABASE "{name}"')
    dsn = re.sub(r"dbname=[^ ]+", f"dbname={name}", admin_dsn) if "dbname=" in admin_dsn else f"{admin_dsn} dbname={name}"
    conn = psycopg.connect(dsn, autocommit=True)
    conn.execute("CREATE TABLE login_rate_limits (client_key TEXT PRIMARY KEY, window_started DOUBLE PRECISION, failure_count INTEGER, blocked_until DOUBLE PRECISION, updated_at DOUBLE PRECISION)")
    conn.execute("CREATE TABLE users (id SERIAL PRIMARY KEY, username TEXT UNIQUE)")
    conn.execute("INSERT INTO users(username) VALUES ('Maria')")
    try:
        yield conn
    finally:
        conn.close()
        admin.execute(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')
        admin.close()


def test_keys_match_app_formula():
    src = (ROOT / "app.py").read_text(encoding="utf-8")
    assert '"ip:" + hmac.new(secret, str(client_ip).encode("utf-8"), hashlib.sha256)' in src
    assert '"account:" + hmac.new(secret, normalized.encode("utf-8"), hashlib.sha256)' in src
    # mesmas entradas geram as mesmas chaves
    assert account_key_for_username(" MARIA ") == account_key_for_username("maria")
    assert client_key_for_ip("203.0.113.9").startswith("ip:")


def test_list_and_unlock_blocks(pg_conn, tmp_path):
    now = time.time()
    log = tmp_path / "security.log"
    log.write_text(
        "[2026-12-28T22:00:00-03:00] synapse-security event=auth_failure src=203.0.113.9 account=abc detail=password\n"
        "[2026-12-28T22:00:01-03:00] synapse-security event=login_blocked src=198.51.100.7 account=abc seconds=60\n",
        encoding="utf-8",
    )
    ip_key = client_key_for_ip("203.0.113.9")
    unknown_key = client_key_for_ip("192.0.2.55")
    acc_key = account_key_for_username("maria")
    for key, count, until in ((ip_key, 12, now + 300), (unknown_key, 10, now + 60), (acc_key, 4, now + 7200)):
        pg_conn.execute(
            "INSERT INTO login_rate_limits VALUES (%s,%s,%s,%s,%s)",
            (key, now - 60, count, until, now - 10),
        )
    pg_conn.execute("INSERT INTO login_rate_limits VALUES ('ip:expired',0,3,%s,%s)", (now - 5, now - 20))

    blocks = list_login_blocks(pg_conn, str(log), now=now)
    by_key = {b["key"]: b for b in blocks}
    assert set(by_key) == {ip_key, unknown_key, acc_key}  # expirado não aparece
    assert by_key[ip_key]["ip"] == "203.0.113.9"
    assert by_key[ip_key]["kind"] == "ip" and by_key[ip_key]["failures"] == 12
    assert by_key[unknown_key]["ip"] is None and by_key[unknown_key]["label"].startswith("IP não identificado")
    assert by_key[acc_key]["kind"] == "account" and by_key[acc_key]["label"] == "@Maria"
    assert by_key[acc_key]["remaining_seconds"] == 7200

    assert unlock_login_blocks(pg_conn, [ip_key]) == 1
    assert [b["key"] for b in list_login_blocks(pg_conn, str(log), now=now)] == [unknown_key, acc_key] or \
        {b["key"] for b in list_login_blocks(pg_conn, str(log), now=now)} == {unknown_key, acc_key}
    assert unlock_login_blocks(pg_conn, [b["key"] for b in list_login_blocks(pg_conn, str(log), now=now)]) == 2
    assert list_login_blocks(pg_conn, str(log), now=now) == []


def test_resolve_ip_keys_without_log(tmp_path):
    assert resolve_ip_keys([client_key_for_ip("203.0.113.9")], str(tmp_path / "missing.log")) == {}
    assert login_unlock.ips_in_security_log(None) == []


def test_format_remaining():
    assert format_remaining(45) == "45s"
    assert format_remaining(125) == "2min 05s"
    assert format_remaining(3 * 3600 + 4 * 60) == "3h 04min"


def test_users_page_has_unlock_section():
    src = (ROOT / "app.py").read_text(encoding="utf-8")
    assert "Bloqueios ativos · liberar manualmente" in src
    assert "ADMIN_UNLOCK_LOGIN_BLOCK" in src and "ADMIN_UNLOCK_ALL_LOGIN_BLOCKS" in src
    section = src[src.index("**Bloqueios ativos · liberar manualmente**"): src.index("**Tempo de abandono de edição")]
    assert "disabled=not _ub_confirm" in section  # "todos" exige confirmação
    page = src[: src.index("**Bloqueios ativos · liberar manualmente**")]
    assert 'if not is_admin():\n            st.error("Acesso restrito a administradores.")' in page


def test_cli_list_and_unlock(pg_conn, tmp_path):
    """scripts/unlock_login.py: listar, recusar --all sem --yes e liberar."""
    import subprocess
    import time as _time

    os.environ.setdefault("APP_ENCRYPTION_KEY", "test-key-cli")
    now = _time.time()
    acc = account_key_for_username("maria")
    ipk = client_key_for_ip("203.0.113.9")
    pg_conn.execute("INSERT INTO login_rate_limits VALUES (%s,%s,%s,%s,%s)", (acc, now - 60, 4, now + 3600, now - 5))
    pg_conn.execute("INSERT INTO login_rate_limits VALUES (%s,%s,%s,%s,%s)", (ipk, now - 60, 11, now + 120, now - 5))

    (tmp_path / "security.log").write_text("[2026-12-28T22:00:00-03:00] synapse-security event=auth_failure src=203.0.113.9 account=x\n")
    env = dict(os.environ, DATABASE_URL=pg_conn.info.dsn, APP_ENCRYPTION_KEY="test-key-cli", SYNAPSE_SECURITY_LOG=str(tmp_path / "security.log"))
    script = str(ROOT / "scripts" / "unlock_login.py")
    out = subprocess.run([sys.executable, script, "list"], env=env, capture_output=True, text=True, cwd=str(ROOT))
    assert out.returncode == 0, out.stderr
    assert "2 bloqueio(s)" in out.stdout and "@Maria" in out.stdout and "203.0.113.9" in out.stdout
    out = subprocess.run([sys.executable, script, "unlock", "--all"], env=env, capture_output=True, text=True, cwd=str(ROOT))
    assert out.returncode == 1 and "Use --yes" in out.stdout
    out = subprocess.run([sys.executable, script, "unlock", "--user", "maria"], env=env, capture_output=True, text=True, cwd=str(ROOT))
    assert out.returncode == 0, out.stderr
    assert "1 bloqueio(s) liberado(s)" in out.stdout
    out = subprocess.run([sys.executable, script, "unlock", "--ip", "203.0.113.9", "--yes"], env=env, capture_output=True, text=True, cwd=str(ROOT))
    assert out.returncode == 0 and "1 bloqueio(s) liberado(s)" in out.stdout
    assert pg_conn.execute("SELECT COUNT(*) FROM login_rate_limits WHERE blocked_until > %s", (now,)).fetchone()[0] == 0
