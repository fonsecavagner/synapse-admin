# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

import plugin_security


class _Rows:
    def __init__(self, rows=()):
        self._rows = list(rows)

    def fetchall(self):
        return self._rows


class _Conn:
    def __init__(self, rules):
        self.rules = list(rules)
        self.events = []

    def execute(self, sql, params=()):
        normalized = " ".join(str(sql).split())
        if "SELECT rule_key,pattern,description,source_url FROM agent_plugin_scan_rules" in normalized:
            return _Rows(self.rules)
        if "INSERT INTO agent_plugin_scan_events" in normalized:
            self.events.append(params)
        return _Rows()


def test_each_catalog_sample_is_detected_and_recorded(monkeypatch):
    monkeypatch.setattr(plugin_security, "_clamav_result", lambda *_args: ("unavailable", "", "ClamAV indisponível"))
    for rule in plugin_security.BUILTIN_SCRIPT_SCAN_RULES:
        conn = _Conn(plugin_security.BUILTIN_SCRIPT_SCAN_RULES)
        result = plugin_security.scan_agent_plugin_content(
            conn,
            rule["sample_code"],
            plugin_name="Indicador de teste",
            phase="test",
        )
        assert result["ok"] is False, rule["rule_key"]
        assert rule["rule_key"] in {match["rule_key"] for match in result["matches"]}
        assert any(event[4] == "blocked" and event[5] == rule["rule_key"] for event in conn.events)


def test_benign_script_is_not_blocked_but_clean_event_is_persisted(monkeypatch):
    monkeypatch.setattr(plugin_security, "_clamav_result", lambda *_args: ("unavailable", "", "ClamAV indisponível"))
    conn = _Conn(plugin_security.BUILTIN_SCRIPT_SCAN_RULES)

    result = plugin_security.scan_agent_plugin_content(
        conn,
        "#!/bin/sh\necho 'serviço local OK'\n",
        plugin_name="Status local",
        phase="test",
    )

    assert result["ok"] is True
    assert result["matches"] == []
    assert conn.events[-1][4] == "clean"
    assert "não comprova segurança" in conn.events[-1][6]


def test_scanner_error_fails_closed_and_is_recorded(monkeypatch):
    monkeypatch.setattr(plugin_security, "_clamav_result", lambda *_args: ("error", "timeout", "ClamAV"))
    conn = _Conn(plugin_security.BUILTIN_SCRIPT_SCAN_RULES)

    result = plugin_security.scan_agent_plugin_content(conn, "echo ok", plugin_name="Timeout", phase="test")

    assert result["ok"] is False
    assert result["matches"][0]["rule_key"] == "clamav:scan-error"
    assert conn.events[-1][4] == "blocked"


def test_invalid_database_rule_fails_closed_and_is_reported(monkeypatch):
    monkeypatch.setattr(plugin_security, "_clamav_result", lambda *_args: ("unavailable", "", "ClamAV indisponível"))
    conn = _Conn([{
        "rule_key": "broken", "pattern": "[", "description": "inválida", "source_url": "",
    }])

    result = plugin_security.scan_agent_plugin_content(conn, "echo ok", phase="test")

    assert result["ok"] is False
    assert result["error"]
    assert conn.events[-1][4] == "error"
    assert conn.events[-1][5] == "scanner:rule-error"


def test_oversized_script_is_blocked_before_pattern_scan():
    conn = _Conn(plugin_security.BUILTIN_SCRIPT_SCAN_RULES)

    result = plugin_security.scan_agent_plugin_content(conn, "x" * (256 * 1024 + 1), phase="test")

    assert result["ok"] is False
    assert conn.events[-1][4] == "error"
    assert conn.events[-1][5] == "scanner:size-limit"


def test_script_content_is_never_executed_by_screening(monkeypatch):
    monkeypatch.setattr(plugin_security.shutil, "which", lambda _name: None)
    monkeypatch.setattr(
        plugin_security.subprocess,
        "run",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(AssertionError("script/process execution is forbidden in this test")),
    )
    conn = _Conn(plugin_security.BUILTIN_SCRIPT_SCAN_RULES)

    result = plugin_security.scan_agent_plugin_content(conn, "echo 'only inspect these bytes'", phase="test")

    assert result["ok"] is True
    assert result["clamav"] == "unavailable"


def test_clean_delivery_recheck_does_not_write_on_every_agent_poll(monkeypatch):
    monkeypatch.setattr(plugin_security, "_clamav_result", lambda *_args: ("unavailable", "", "ClamAV indisponível"))
    conn = _Conn(plugin_security.BUILTIN_SCRIPT_SCAN_RULES)

    result = plugin_security.scan_agent_plugin_content(
        conn,
        "echo 'revalidado antes da entrega'",
        plugin_name="Status local",
        phase="delivery",
    )

    assert result["ok"] is True
    assert conn.events == []
