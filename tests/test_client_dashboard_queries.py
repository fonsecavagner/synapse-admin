# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from client_dashboard_ui import _history_query, _notification_history, _service_count_history  # noqa: E402


class FakeConnection:
    def __init__(self, result=None, exists=True):
        self.result = result or []
        self.exists = exists
        self.calls = []

    def execute(self, sql, params=()):
        self.calls.append((sql, list(params) if not isinstance(params, tuple) else list(params)))
        if "to_regclass" in sql:
            return FakeRows([["monitoring_notification_queue" if self.exists else None]])
        return FakeRows(self.result)


class FakeRow(dict):
    def __getitem__(self, key):
        if isinstance(key, int):
            return list(self.values())[key]
        return super().__getitem__(key)


class FakeRows:
    def __init__(self, rows):
        self.rows = rows

    def fetchall(self):
        return self.rows

    def fetchone(self):
        return self.rows[0] if self.rows else None


def test_host_history_is_scoped_by_client_and_selected_machine_ids():
    conn = FakeConnection()
    _history_query(conn, "telemetry_events", 12, [4, 9], "2026-12-20T00:00:00+00:00", 24)
    sql, params = conn.calls[0]
    assert "client_id=%s" in sql and "machine_id IN (%s,%s)" in sql
    assert params == [12, "2026-12-20T00:00:00+00:00", 4, 9]


def test_service_history_uses_same_client_and_selected_machine_scope():
    conn = FakeConnection()
    _service_count_history(conn, 5, [3], "2026-12-19T00:00:00+00:00", 24)
    sql, params = conn.calls[0]
    assert "monitoring_service_count_samples" in sql
    assert "client_id=%s" in sql and "machine_id IN (%s)" in sql
    assert params == [5, "2026-12-19T00:00:00+00:00", 3]


def test_notification_history_is_host_scoped_and_missing_table_is_safe():
    conn = FakeConnection(result=[], exists=True)
    _notification_history(conn, 8, [2, 7], "2026-12-19T00:00:00+00:00", 24)
    sql, params = conn.calls[1]
    assert "client_id=%s" in sql and "machine_id IN (%s,%s)" in sql
    assert params == [8, "2026-12-19T00:00:00+00:00", 2, 7]
    absent = FakeConnection(exists=False)
    assert _notification_history(absent, 8, [2], "cutoff", 24)["labels"] == []
    assert len(absent.calls) == 1


def test_host_history_rejects_unallowlisted_table_name():
    conn = FakeConnection()
    result = _history_query(conn, "telemetry_events; DROP TABLE users;--", 12, [4], "cutoff", 24)
    assert result == {"labels": [], "total": [], "problem": [], "warning": [], "critical": [], "unknown": []}
    assert conn.calls == []
