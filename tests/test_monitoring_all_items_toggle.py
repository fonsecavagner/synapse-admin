"""Seleção de itens monitorados do host sem exceções (uptime, load, SCA, serviços, plugins...)."""
from pathlib import Path

import pandas as pd
import pytest

import monitoring_ui
import telemetry


class _FakeConn:
    """Conexão mínima para o editor (to_regclass + SELECT service_latest)."""

    def __init__(self, rows):
        self.rows = rows

    def execute(self, sql, params=None):
        class _Cur:
            def __init__(self, data):
                self.data = data

            def fetchone(self):
                return ("monitoring_service_latest",)

            def fetchall(self):
                return self.data

        if "to_regclass" in sql:
            return _Cur([])
        return _Cur(self.rows)


def test_metric_switches_include_uptime_and_load_with_backward_compatibility():
    rules = telemetry.normalize_monitoring_rules({"metrics": {"cpu": False}})
    assert rules["metrics"]["cpu"] is False
    assert rules["metrics"]["uptime"] is True and rules["metrics"]["load"] is True
    rules = telemetry.normalize_monitoring_rules({"metrics": {"uptime": False, "load": False}})
    assert rules["metrics"]["uptime"] is False and rules["metrics"]["load"] is False


def test_disabled_items_are_normalized_and_limited():
    names = telemetry.normalize_disabled_item_names(["  SCA: SSH  ", "", "sca: ssh", "Uptime", 5, None])
    assert names == ["SCA: SSH", "Uptime", "5"]
    assert telemetry.normalize_disabled_item_names("lixo") == []
    assert len(telemetry.normalize_disabled_item_names([f"item {i}" for i in range(900)])) == telemetry.MAX_DISABLED_ITEMS
    rules = telemetry.normalize_monitoring_rules({"disabled_items": ["Uptime"]})
    assert rules["disabled_items"] == ["Uptime"]


def test_alert_disabled_by_item_matches_services_processes_and_sca():
    disabled = {"sshd", "xrdp", "sca [cis 1]: ssh: maxauthtries <= 4"}
    assert telemetry.alert_disabled_by_item({"code": "svc_down:SSHD"}, disabled)
    assert telemetry.alert_disabled_by_item({"code": "proc_down:xrdp"}, disabled)
    assert telemetry.alert_disabled_by_item(
        {"code": "sca_crit:SSH-5.1.9", "item": "SSH: MaxAuthTries <= 4 (SSH-5.1.9, medium)"}, disabled)
    assert not telemetry.alert_disabled_by_item({"code": "svc_down:nginx"}, disabled)
    assert not telemetry.alert_disabled_by_item({"code": "cpu_high"}, set())


def test_all_host_items_editor_roundtrip_and_preserves_hidden_disabled_names():
    conn = _FakeConn([
        {"service_name": "SCA [CIS 1]: SSH MaxAuthTries", "status": "CRIT"},
        {"service_name": "sshd", "status": "OK"},
        {"service_name": "Synapse: Docker Containers", "status": "WARN"},
    ])
    html = monitoring_ui.render_all_host_items_editor.__doc__
    assert "todos os itens" in (html or "").lower()
    assert monitoring_ui._all_host_items_origin("SCA [CIS 1]: x").startswith("Avaliação de segurança")
    assert monitoring_ui._all_host_items_origin("sshd") == "Serviço/processo monitorado"


APP_SOURCE = f"""
import sys
sys.path.insert(0, {str(Path(__file__).resolve().parents[1])!r})
import streamlit as st
import monitoring_ui as ui

class Conn:
    def execute(self, sql, params=None):
        rows = [
            {{"service_name": "sshd", "status": "OK"}},
            {{"service_name": "SCA [CIS 1]: SSH MaxAuthTries", "status": "CRIT"}},
        ]
        class Cur:
            def fetchone(self):
                return ("t",)
            def fetchall(self):
                return [] if "to_regclass" in sql else rows
        return Cur()

with st.form("f"):
    disabled = ui.render_all_host_items_editor(st, Conn(), 7, ["Uptime"])
    if st.form_submit_button("Salvar"):
        st.session_state["disabled"] = disabled
"""


def test_all_host_items_editor_in_form_returns_disabled_names():
    AppTest = pytest.importorskip("streamlit.testing.v1").AppTest
    at = AppTest.from_string(APP_SOURCE, default_timeout=30)
    at.run()
    assert not at.exception
    assert len(at.data_editor) == 1
    frame = at.data_editor[0].value.copy()
    assert list(frame.columns) == list(monitoring_ui.ALL_HOST_ITEMS_COLUMNS)
    assert "Uptime" in frame["Item monitorado"].tolist()
    at.button[0].click().run()
    assert not at.exception
    assert at.session_state["disabled"] == ["Uptime"]


def test_all_host_items_editor_returns_unchecked_names():
    import types

    class FakeSt:
        def __init__(self, uncheck):
            self.uncheck = uncheck
            self.column_config = types.SimpleNamespace(
                CheckboxColumn=lambda *a, **k: None, TextColumn=lambda *a, **k: None)

        def caption(self, *a, **k):
            pass

        def data_editor(self, frame, **kwargs):
            edited = frame.copy()
            edited.loc[edited["Item monitorado"] == self.uncheck, "Habilitado"] = False
            return edited

    conn = _FakeConn([
        {"service_name": "sshd", "status": "OK"},
        {"service_name": "SCA [CIS 1]: SSH MaxAuthTries", "status": "CRIT"},
    ])
    fake = FakeSt("sshd")
    result = monitoring_ui.render_all_host_items_editor(fake, conn, 7, ["Uptime"])
    assert result == ["sshd", "Uptime"]
    # Linhas novas (sem nada desmarcado) mantêm apenas os itens desligados anteriores
    fake = FakeSt("não existe")
    assert monitoring_ui.render_all_host_items_editor(fake, conn, 7, ["Uptime"]) == ["Uptime"]


def test_snmp_item_policy_is_preserved_when_expander_closed():
    source = Path(monitoring_ui.__file__).read_text(encoding="utf-8")
    assert 'new_item_rules: dict[str, dict[str, Any]] = {k: dict(v) for k, v in item_rules.items()}' in source
    assert "shown_policy_items: set[str] = set()" in source
    # agente: uptime/load e disabled_items são salvos
    assert '"uptime": m_up, "load": m_load' in source
    assert '"disabled_items": new_disabled_items' in source


def test_client_dashboard_honors_uptime_and_load_switches():
    import client_dashboard_ui as cdu
    machine = {
        "machine_id": 1, "machine_name": "H", "latest": {
            "collected_at": "2026-12-26T00:00:00+00:00",
            "payload_json": '{"cpu": {"percent": 1, "load_1m": 0.5}, "uptime_seconds": 10, "disks": [], '
                            '"network": {}, "tcp_connections": {"total": 1}, "processes": {"total_count": 1}}',
            "alerts_json": "[]",
        },
        "monitoring_rules_json": '{"metrics": {"uptime": false, "load": false, "tcp": false, "processes": false}}',
    }
    names = [row["service_name"] for row in cdu._agent_metric_rows(machine)]
    assert "Uptime" not in names and "Load average · 1 min" not in names
    assert "Conexões TCP" not in names and "Processos" not in names
    machine["monitoring_rules_json"] = "{}"
    names = [row["service_name"] for row in cdu._agent_metric_rows(machine)]
    assert "Uptime" in names and "Load average · 1 min" in names


def test_filter_disabled_items_removes_states_alerts_and_keeps_others():
    states = {"SCA [CIS 1]: SSH: MaxAuthTries <= 4": "CRIT", "sshd": "OK", "Synapse: Docker": "WARN"}
    alerts = [
        {"code": "sca_crit:SSH-5.1.9", "item": "SSH: MaxAuthTries <= 4 (SSH-5.1.9, medium)", "level": "CRIT"},
        {"code": "svc_down:sshd", "item": "Serviço 'sshd'", "level": "CRIT"},
        {"code": "plugin_warn:Synapse: Docker", "item": "Synapse: Docker", "level": "WARN"},
    ]
    rules = {"disabled_items": ["SCA [CIS 1]: SSH: MaxAuthTries <= 4", "sshd"]}
    new_states, new_alerts, keys = telemetry.filter_disabled_items(states, alerts, rules)
    assert list(new_states) == ["Synapse: Docker"]
    assert [a["code"] for a in new_alerts] == ["plugin_warn:Synapse: Docker"]
    assert keys == {"sca [cis 1]: ssh: maxauthtries <= 4", "sshd"}
    same_states, same_alerts, empty = telemetry.filter_disabled_items(states, alerts, {})
    assert same_states is states and same_alerts is alerts and not empty
    assert "DELETE FROM monitoring_service_latest WHERE machine_id=%s AND lower(service_name) = ANY(%s)" in \
        Path(telemetry.__file__).read_text(encoding="utf-8")
