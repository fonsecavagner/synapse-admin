# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Gravações em lote (1.6.33)."""
from __future__ import annotations

import db_batch


class _FakeCursor:
    def __init__(self):
        self.calls = []

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def executemany(self, sql, rows):
        self.calls.append((sql, list(rows)))


class _FakeConn(_FakeCursor):
    def cursor(self):
        return self


def test_executemany_chunks_and_counts():
    cur = _FakeCursor()
    assert db_batch.executemany(cur, "INSERT %s", [(i,) for i in range(5)], chunk=2) == 5
    assert [len(rows) for _, rows in cur.calls] == [2, 2, 1]


def test_executemany_on_connection_and_empty():
    conn = _FakeConn()
    assert db_batch.executemany(conn, "UPDATE %s", []) == 0
    assert conn.calls == []
    assert db_batch.executemany(conn, "UPDATE %s", [(1,)]) == 1
    assert conn.calls[0][1] == [(1,)]
