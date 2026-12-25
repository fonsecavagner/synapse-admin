"""Regras por item monitorado do agente: habilitar/desabilitar e limiares WARN/CRIT."""
from pathlib import Path

import pandas as pd
import pytest

import monitoring_ui
import telemetry

TH = {"cpu_warn": 70, "cpu_crit": 90, "ram_warn": 80, "ram_crit": 95, "disk_warn": 80, "disk_crit": 90,
      "tcp_warn": 1000, "tcp_crit": 5000}


def _payload(**over):
    payload = {
        "cpu": {"percent": 5, "load_1m": 0.1},
        "memory": {"percent": 20, "used_bytes": 2 * 1024 ** 3, "total_bytes": 8 * 1024 ** 3,
                   "swap_percent": 10, "swap_total_bytes": 2 * 1024 ** 3},
        "disks": [{"device": "/dev/sda1", "mountpoint": "/", "percent": 10}],
        "network": {}, "tcp_connections": {"total": 10},
        "services": [], "processes": {"total_count": 1}, "local_plugins": [], "uptime_seconds": 100,
    }
    payload.update(over)
    return payload


def _plugin(name="Synapse: Docker Containers", status="OK", metrics=None):
    return {"name": name, "status": status, "summary": "ok",
            "metrics": metrics if metrics is not None else [
                {"name": "containers_running", "value": 3, "warn": 10, "crit": 20, "unit": ""}]}


def test_normalize_agent_item_rules_validates_keys_and_limits():
    rules = telemetry.normalize_agent_item_rules({
        "system:cpu": {"enabled": False, "warn": 90, "crit": 95},
        "system:ram": {"warn": "abc", "crit": float("inf")},
        "system:other": {"enabled": False},
        "plugin_metric:Synapse: RAID::disks_ok": {"warn": 3, "crit": 2},
        "plugin:Synapse: RAID": {"enabled": False},
        "rest:x": {"enabled": False},
        "system:tcp": "não é dict",
    })
    assert rules["system:cpu"] == {"enabled": False, "warn": 90.0, "crit": 95.0}
    assert rules["system:ram"] == {"enabled": True}
    assert "system:other" not in rules and "rest:x" not in rules and "system:tcp" not in rules
    assert rules["plugin_metric:Synapse: RAID::disks_ok"] == {"enabled": True, "warn": 3.0, "crit": 2.0}
    assert rules["plugin:Synapse: RAID"] == {"enabled": False}
    # JSON em texto também é aceito
    assert telemetry.normalize_agent_item_rules('{"system:swap": {"enabled": true}}')["system:swap"]["enabled"] is True
    assert telemetry.normalize_agent_item_rules("lixo") == {}


def test_apply_agent_item_rules_disables_plugin_and_metric():
    payload = _payload(local_plugins=[
        _plugin("Synapse: Docker Containers"),
        _plugin("Synapse: SSHD Config", metrics=[
            {"name": "permit_root", "value": 0, "warn": 1, "crit": 1},
            {"name": "max_auth_tries", "value": 6, "warn": 4, "crit": 8},
        ]),
    ])
    rules = telemetry.normalize_monitoring_rules({
        "disabled_plugin_names": ["Synapse: Docker Containers"],
        "item_rules": {"plugin_metric:Synapse: SSHD Config::max_auth_tries": {"enabled": False}},
    })
    result = telemetry.apply_agent_item_rules(payload, rules)
    names = [p["name"] for p in result["local_plugins"]]
    assert names == ["Synapse: SSHD Config"]
    assert [m["name"] for m in result["local_plugins"][0]["metrics"]] == ["permit_root"]
    assert result["local_plugins"][0]["status"] == "OK"
    # original não é alterado
    assert len(payload["local_plugins"]) == 2


def test_apply_agent_item_rules_overrides_thresholds_and_recomputes_status():
    payload = _payload(local_plugins=[
        _plugin("Synapse: RAID", status="CRIT", metrics=[{"name": "disks_ok", "value": 5, "warn": 3, "crit": 2}]),
        _plugin("Synapse: Disco livre", status="OK", metrics=[{"name": "free_gb", "value": 20, "warn": 10, "crit": 5}]),
    ])
    rules = telemetry.normalize_monitoring_rules({"item_rules": {
        "plugin_metric:Synapse: RAID::disks_ok": {"warn": 4},
        "plugin_metric:Synapse: Disco livre::free_gb": {"warn": 30, "crit": 25},
    }})
    result = telemetry.apply_agent_item_rules(payload, rules)
    raid, free = result["local_plugins"]
    assert raid["status"] == "OK"  # valor 5 ≥ warn 4
    # limiar mínimo: crit 25 < warn 30 → alerta quando abaixo
    assert free["status"] == "CRIT"
    status, alerts, _ = telemetry.evaluate_telemetry_health(payload, TH, [], [], rules)
    assert status == "CRIT"
    assert any(a["code"].startswith("plugin_crit:") and "free_gb" in a["detail"] for a in alerts)
    assert not any("disks_ok" in a.get("detail", "") for a in alerts)


def test_apply_agent_item_rules_keeps_unknown_when_not_improved():
    payload = _payload(local_plugins=[_plugin("Synapse: X", status="UNKNOWN", metrics=[{"name": "a", "value": 1, "warn": 5}])])
    result = telemetry.apply_agent_item_rules(payload, {"item_rules": {"plugin_metric:Synapse: X::a": {"warn": 10}}})
    assert result["local_plugins"][0]["status"] == "UNKNOWN"
    result = telemetry.apply_agent_item_rules(payload, {"item_rules": {"plugin_metric:Synapse: X::a": {"warn": 0}}})
    assert result["local_plugins"][0]["status"] == "WARN"


def test_system_items_can_be_disabled_and_overridden():
    payload = _payload(cpu={"percent": 97, "load_1m": 1}, tcp_connections={"total": 9000},
                       memory={"percent": 99, "used_bytes": 1, "total_bytes": 1, "swap_percent": 90, "swap_total_bytes": 1024})
    status, alerts, _ = telemetry.evaluate_telemetry_health(payload, TH, [], [])
    codes = {a["code"] for a in alerts}
    assert status == "CRIT" and {"cpu_high", "ram_high", "tcp_high"} <= codes
    assert not any(a["item"] == "Swap" for a in alerts)  # swap desligada por padrão

    rules = telemetry.normalize_monitoring_rules({"item_rules": {
        "system:cpu": {"enabled": False},
        "system:ram": {"enabled": False},
        "system:tcp": {"warn": 8500, "crit": 9500},
    }})
    status, alerts, _ = telemetry.evaluate_telemetry_health(payload, TH, [], [], rules)
    assert status == "WARN"
    assert [a["code"] for a in alerts] == ["tcp_warn"]

    rules = telemetry.normalize_monitoring_rules({"item_rules": {"system:swap": {"enabled": True, "warn": 60, "crit": 95}}})
    status, alerts, _ = telemetry.evaluate_telemetry_health(payload, TH, [], [], rules)
    swap = next(a for a in alerts if a["item"] == "Swap")
    assert swap["level"] == "WARN" and "90.0%" in swap["detail"]


def test_system_cpu_low_threshold_alerts_below_limit():
    payload = _payload(cpu={"percent": 3, "load_1m": 0})
    rules = telemetry.normalize_monitoring_rules({"item_rules": {"system:cpu": {"warn": 10, "crit": 5}}})
    status, alerts, _ = telemetry.evaluate_telemetry_health(payload, TH, [], [], rules)
    assert status == "CRIT"
    assert alerts[0]["code"] == "cpu_low" and alerts[0]["item"] == "CPU (uso total)"


def test_ui_rows_roundtrip_only_stores_changes():
    latest = _payload(local_plugins=[_plugin("Synapse: RAID", metrics=[{"name": "disks_ok", "value": 5, "warn": 3, "crit": 2}])])
    options = {"synapse: raid": {"name": "Synapse: RAID", "status": "OK", "summary": ""}}
    previous = {"plugin_metric:Sum::gone": {"enabled": False}}
    rows, keys, defaults = monitoring_ui.build_agent_item_rule_rows(latest, options, previous, TH)
    assert keys == ["system:cpu", "system:ram", "system:tcp", "system:swap",
                    "plugin_metric:Synapse: RAID::disks_ok"]
    frame = pd.DataFrame(rows)
    # sem alterações → nada novo é gravado, regra órfã preservada
    saved = monitoring_ui.parse_agent_item_rule_rows(frame, keys, defaults, previous)
    assert saved == {"plugin_metric:Sum::gone": {"enabled": False}}
    # alterações: desliga TCP, ajusta crit do RAID, habilita swap
    frame.loc[2, "Habilitado"] = False
    frame.loc[4, "Crítico (Crit)"] = 1
    frame.loc[3, "Habilitado"] = True
    saved = monitoring_ui.parse_agent_item_rule_rows(frame, keys, defaults, previous)
    assert saved["system:tcp"] == {"enabled": False}
    assert saved["plugin_metric:Synapse: RAID::disks_ok"] == {"crit": 1.0}
    assert saved["system:swap"] == {"enabled": True}
    assert telemetry.normalize_agent_item_rules(saved)["system:swap"]["enabled"] is True


def test_agent_editor_wires_item_rules_and_data_editor():
    source = Path(monitoring_ui.__file__).read_text(encoding="utf-8")
    assert '"item_rules": (' in source
    assert "render_agent_item_rule_editor(st, mid, item_rule_rows)" in source
    assert 'key=f"agent_item_rules_{machine_id}"' in source
    assert "persist_state" not in source.split("def render_agent_item_rule_editor", 1)[1].split("\ndef ", 1)[0]
    # ingest aplica as regras antes de armazenar o payload
    telemetry_source = Path(telemetry.__file__).read_text(encoding="utf-8")
    assert "payload = apply_agent_item_rules(payload, monitoring_rules)" in telemetry_source


APP_SOURCE = f"""
import sys
sys.path.insert(0, {str(Path(__file__).resolve().parents[1])!r})
import streamlit as st
import pandas as pd
import pytest
import monitoring_ui as ui

latest = {{"cpu": {{"percent": 12.5}}, "memory": {{"percent": 30, "swap_percent": 2}},
          "tcp_connections": {{"total": 42}},
          "local_plugins": [{{"name": "Synapse: RAID", "status": "OK", "metrics": [
              {{"name": "disks_ok", "value": 5, "warn": 3, "crit": 2}}]}}]}}
options = {{"synapse: raid": {{"name": "Synapse: RAID", "status": "OK"}}}}
th = {TH!r}
rows, keys, defaults = ui.build_agent_item_rule_rows(latest, options, {{}}, th)
with st.form("f"):
    edited = ui.render_agent_item_rule_editor(st, 50, rows)
    if st.form_submit_button("Salvar"):
        st.session_state["saved_rules"] = ui.parse_agent_item_rule_rows(edited, keys, defaults, {{}})
"""


def test_data_editor_inside_form_returns_edits_on_submit():
    AppTest = pytest.importorskip("streamlit.testing.v1").AppTest
    at = AppTest.from_string(APP_SOURCE, default_timeout=30)
    at.run()
    assert not at.exception
    assert len(at.data_editor) == 1
    frame = at.data_editor[0].value.copy()
    assert list(frame.columns) == list(monitoring_ui.AGENT_ITEM_EDITOR_COLUMNS)
    assert frame["Item monitorado"].tolist()[0] == "Sistema · CPU (uso total)"
    assert frame["Valor atual"].tolist()[0] == "12.5%"
    assert "saved_rules" not in at.session_state
    # Sem edições, o envio do formulário retorna a tabela original e nada é gravado.
    at.button[0].click().run()
    assert not at.exception
    assert at.session_state["saved_rules"] == {}
