# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

import socket
import threading
import time

import session_cookie_gateway as gateway


def test_connection_limit_returns_503_and_closes_excess_connection():
    server = gateway.create_server(
        ("127.0.0.1", 0), "unused", "http://localhost",
        max_concurrent_connections=1, connection_timeout=0.4,
    )
    runner = threading.Thread(target=server.serve_forever, daemon=True)
    runner.start()
    first = socket.create_connection(server.server_address)
    second = None
    try:
        # First connection owns the only worker while waiting for request bytes.
        time.sleep(0.05)
        second = socket.create_connection(server.server_address)
        second.settimeout(1)
        response = second.recv(1024)
        assert response.startswith(b"HTTP/1.1 503 Service Unavailable")
        assert b"Connection: close" in response
        assert second.recv(1) == b""
    finally:
        first.close()
        if second is not None:
            second.close()
        server.shutdown()
        server.server_close()
        runner.join(timeout=1)


def test_idle_connection_is_closed_by_read_timeout():
    server = gateway.create_server(
        ("127.0.0.1", 0), "unused", "http://localhost",
        max_concurrent_connections=1, connection_timeout=0.15,
    )
    runner = threading.Thread(target=server.serve_forever, daemon=True)
    runner.start()
    client = socket.create_connection(server.server_address)
    client.settimeout(1)
    try:
        started = time.monotonic()
        assert client.recv(1) == b""
        elapsed = time.monotonic() - started
        assert elapsed < 0.8
    finally:
        client.close()
        server.shutdown()
        server.server_close()
        runner.join(timeout=1)


def test_reaper_and_lease_writer_do_not_execute_ddl(monkeypatch):
    statements = []

    class Cursor:
        rowcount = 0

    class Connection:
        def execute(self, sql, params=None):
            statements.append(sql)
            return Cursor()

        def commit(self):
            pass

        def close(self):
            pass

    monkeypatch.setattr(gateway, "connect", lambda *args, **kwargs: Connection())
    assert gateway.revoke_sessions_without_live_tabs("unused", now=100) == 0
    assert not any("CREATE TABLE" in sql.upper() for sql in statements)
    assert all("CREATE TABLE" not in sql.upper() for sql in statements)


def test_schema_initialization_is_the_only_ddl_path(monkeypatch):
    statements = []

    class Connection:
        def execute(self, sql, params=None):
            statements.append(sql)

        def commit(self):
            pass

        def close(self):
            pass

    monkeypatch.setattr(gateway, "connect", lambda *args, **kwargs: Connection())
    gateway.initialize_tab_lease_schema("unused")
    assert len(statements) == 1
    assert statements[0].startswith("CREATE TABLE IF NOT EXISTS")
