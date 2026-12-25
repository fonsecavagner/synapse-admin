# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Flag por host 'Não considerar resultados SCA na saúde do host' (app.sca_host_settings)."""

from __future__ import annotations

import json

import pytest

import security_sca as sca
import telemetry
from test_sca_catalog_store import pg  # noqa: F401 - fixture PostgreSQL temporário


class _Cursor:
    def __init__(self, row):
        self._row = row

    def fetchone(self):
        return self._row

    def fetchall(self):
        return self._row if isinstance(self._row, list) else []


class _FlagConn:
    """Conexão mínima: SELECT devolve a linha configurada; DML é só registrado."""

    def __init__(self, row=None, fail=False):
        self.row = row
        self.fail = fail
        self.calls: list[tuple[str, object]] = []

    def execute(self, sql, params=None):
        if self.fail:
            raise RuntimeError("sem tabela")
        self.calls.append((sql, params))
        return _Cursor(self.row)


def test_flag_default_is_off_without_row_or_table():
    assert sca.host_excludes_sca_overall(_FlagConn(None), 5) is False
    assert sca.host_excludes_sca_overall(_FlagConn(fail=True), 5) is False
    assert sca.host_excludes_sca_overall(_FlagConn(), "x") is False
    assert sca.host_excludes_sca_overall(_FlagConn(), None) is False


def test_flag_reads_row():
    assert sca.host_excludes_sca_overall(_FlagConn({"exclude_overall": 1}), 5) is True
    assert sca.host_excludes_sca_overall(_FlagConn({"exclude_overall": 0}), 5) is False


def test_set_flag_upserts(monkeypatch):
    monkeypatch.setattr(sca, "ensure_sca_host_settings", lambda conn: None)
    conn = _FlagConn()
    sca.set_host_exclude_sca_overall(conn, 7, True, actor="admin", now="2026-12-24T10:00:00Z")
    sql, params = conn.calls[-1]
    assert "INSERT INTO app.sca_host_settings" in sql and "ON CONFLICT(machine_id)" in sql
    assert params == (7, 1, "admin", "2026-12-24T10:00:00Z")


def test_map_returns_only_enabled(pg):  # noqa: F811
    sca.set_host_exclude_sca_overall(pg, 1, True, actor="admin", now="t")
    sca.set_host_exclude_sca_overall(pg, 2, False, actor="admin", now="t")
    assert sca.host_excludes_sca_overall(pg, 1) is True
    assert sca.host_excludes_sca_overall(pg, 2) is False
    assert sca.host_exclude_sca_overall_map(pg, [1, 2]) == {1: True}


class _TelemetryConn:
    def __init__(self, previous, payload):
        self.previous = previous
        self.payload = payload
        self.writes: list[tuple[str, object]] = []

    def execute(self, sql, params=None):
        if sql.lstrip().startswith("SELECT overall_status, payload_json"):
            return _Cursor({"overall_status": self.previous, "payload_json": json.dumps(self.payload)})
        self.writes.append((sql, params))
        return _Cursor(None)


def test_recompute_drops_sca_from_host_status():
    conn = _TelemetryConn("CRIT", {"cpu": {"percent": 5}, "sca": {"overall": "CRIT"}})
    reg = {"machine_id": 9, "client_id": 3, "thresholds_json": "{}", "monitored_services_json": "[]",
           "monitored_processes_json": "[]", "monitoring_rules_json": "{}"}
    previous, new = telemetry.recompute_latest_overall_status(conn, reg, now="2026-12-24T10:00:00Z")
    assert (previous, new) == ("CRIT", "OK")
    assert any(sql.startswith("UPDATE telemetry_latest") for sql, _ in conn.writes)
    assert any(sql.startswith("INSERT INTO telemetry_events") for sql, _ in conn.writes)


def test_recompute_without_change_writes_nothing():
    conn = _TelemetryConn("OK", {})
    reg = {"machine_id": 9, "client_id": 3, "thresholds_json": "{}"}
    assert telemetry.recompute_latest_overall_status(conn, reg) == ("OK", "OK")
    assert conn.writes == []


def test_recompute_never_raises():
    class Broken:
        def execute(self, *a, **k):
            raise RuntimeError("boom")

    assert telemetry.recompute_latest_overall_status(Broken(), {"machine_id": 1}) == ("", "")


def test_ingest_consults_host_flag():
    """A ingestão lê a flag do host e só eleva o estado geral quando ela está desligada."""
    import inspect

    src = inspect.getsource(telemetry.ingest_encrypted_telemetry)
    assert "_sca.host_excludes_sca_overall(main_conn, machine_id)" in src
    # SCA (2 ocorrências) e VULN (1) só elevam a saúde do host quando permitido.
    assert src.count('settings.get("elevate_overall") and') == 3
    assert src.count('and sca_counts_for_host') >= 1 and src.count('and counts_for_host') == 2
