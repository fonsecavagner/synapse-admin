# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

import base64
import hashlib

import pytest

import telemetry


class _Rows:
    def __init__(self, rows=(), rowcount=1):
        self._rows = list(rows)
        self.rowcount = rowcount

    def fetchall(self):
        return self._rows

    def fetchone(self):
        return self._rows[0] if self._rows else None


class _Conn:
    def __init__(self, eligible_ids=(), plugin_rows=(), scan_rules=()):
        self.eligible_ids = list(eligible_ids)
        self.plugin_rows = list(plugin_rows)
        self.scan_rules = list(scan_rules)
        self.calls = []

    def execute(self, sql, params=()):
        normalized = " ".join(str(sql).split())
        self.calls.append((normalized, params))
        if "SELECT m.id FROM app.machines" in normalized:
            return _Rows([{"id": value} for value in self.eligible_ids])
        if "SELECT p.id AS plugin_id" in normalized:
            return _Rows(self.plugin_rows)
        if "SELECT rule_key,pattern,description,source_url FROM agent_plugin_scan_rules" in normalized:
            return _Rows(self.scan_rules)
        return _Rows()


def test_plugin_assignment_rejects_snmp_or_unregistered_machine_before_replacing_assignments(monkeypatch):
    monkeypatch.setattr(telemetry, "ensure_monitoring_schema", lambda _conn: None)
    conn = _Conn(eligible_ids=[10])

    with pytest.raises(ValueError, match="dispositivos SNMP"):
        telemetry.set_plugin_machines(conn, 4, [10, 20], actor_username="admin")

    sql_calls = [sql for sql, _ in conn.calls]
    assert any("m.monitoring_mode='agent'" in sql for sql in sql_calls)
    assert any("ar.status='active'" in sql for sql in sql_calls)
    assert any("ar.client_id=m.client_id" in sql for sql in sql_calls)
    assert not any("DELETE FROM machine_agent_plugins" in sql for sql in sql_calls)
    assert not any("INSERT INTO machine_agent_plugins" in sql for sql in sql_calls)


def test_plugin_assignment_accepts_only_eligible_agent_hosts(monkeypatch):
    monkeypatch.setattr(telemetry, "ensure_monitoring_schema", lambda _conn: None)
    conn = _Conn(eligible_ids=[10, 11])

    telemetry.set_plugin_machines(conn, 4, [11, 10, 10], actor_username="admin")

    inserts = [(sql, params) for sql, params in conn.calls if "INSERT INTO machine_agent_plugins" in sql]
    assert len(inserts) == 2
    assert [params[0] for _, params in inserts] == [10, 11]


def test_machine_plugin_revocation_does_not_require_active_agent_eligibility(monkeypatch):
    monkeypatch.setattr(telemetry, "ensure_monitoring_schema", lambda _conn: None)
    conn = _Conn()

    telemetry.set_machine_plugins(conn, 20, [], actor_username="admin")

    assert any("DELETE FROM machine_agent_plugins WHERE machine_id=%s" in sql for sql, _ in conn.calls)
    assert not any("SELECT 1 FROM app.machines" in sql for sql, _ in conn.calls)


def test_resolved_remote_plugin_policy_is_bound_to_active_agent_machine_and_client(monkeypatch):
    monkeypatch.setattr(telemetry, "ensure_monitoring_schema", lambda _conn: None)
    script = "#!/bin/sh\necho '0 check OK'\n"
    conn = _Conn(plugin_rows=[{
        "plugin_id": 12,
        "plugin_uid": "plugin-uid",
        "name": "Check",
        "filename": "check.sh",
        "target_os": "linux",
        "interpreter": "sh",
        "script_content": script,
        "sha256": hashlib.sha256(script.encode()).hexdigest(),
        "interval_seconds": 60,
        "timeout_seconds": 5,
    }])

    result = telemetry.resolve_machine_remote_plugins(conn, 10)
    sql = conn.calls[0][0]

    assert "host.monitoring_mode='agent'" in sql
    assert "ar.status='active'" in sql
    assert "ar.client_id=host.client_id" in sql
    assert result[0]["id"] == "plugin-uid"
    assert base64.b64decode(result[0]["content_b64"]).decode() == script


def test_known_malicious_indicator_is_recorded_and_blocked_before_agent_payload(monkeypatch):
    monkeypatch.setattr(telemetry, "ensure_monitoring_schema", lambda _conn: None)
    script = "powershell.exe -EncodedCommand <redacted>"
    conn = _Conn(
        plugin_rows=[{
            "plugin_id": 13, "plugin_uid": "plugin-uid", "name": "Risky", "filename": "risky.ps1",
            "target_os": "windows", "interpreter": "powershell", "script_content": script,
            "sha256": hashlib.sha256(script.encode()).hexdigest(), "interval_seconds": 60, "timeout_seconds": 5,
        }],
        scan_rules=[{
            "rule_key": "synapse.ps.encoded-command",
            "pattern": r"(?is)\b(?:powershell|pwsh)(?:\.exe)?\b[^\r\n]{0,120}\s-(?:encodedcommand)\b",
            "description": "PowerShell codificado", "source_url": "https://attack.mitre.org/techniques/T1027/",
        }],
    )

    result = telemetry.resolve_machine_remote_plugins(conn, 10)

    assert result == []
    recorded = [params for sql, params in conn.calls if "INSERT INTO agent_plugin_scan_events" in sql]
    assert recorded
    assert recorded[0][4] == "blocked"
    assert recorded[0][5] == "synapse.ps.encoded-command"
