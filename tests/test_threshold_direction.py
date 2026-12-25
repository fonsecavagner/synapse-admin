"""Direção dos limiares por item (mínimo/máximo) e falso CRIT de Windows Update.

Reproduz o caso reportado: ``Windows Update pendentes: 0 (segurança: 0) · Reboot pendente: Não ·
métricas fora do limite: updates_pending=0 (crítico ≤ 0), reboot_required=0 (crítico ≥ 0)``.
"""
import math

import pandas as pd
import pytest

import monitoring_ui
import telemetry
import telemetry_alerts

TH = {"cpu_warn": 70, "cpu_crit": 90, "ram_warn": 80, "ram_crit": 95, "disk_warn": 80, "disk_crit": 90,
      "tcp_warn": 1000, "tcp_crit": 5000}


def _payload(plugins):
    return {"cpu": {"percent": 5}, "memory": {"percent": 10}, "disks": [], "network": {},
            "tcp_connections": {"total": 1}, "services": [], "processes": {}, "local_plugins": plugins,
            "uptime_seconds": 100}


def _windows_updates(status="OK", pending=0, sec=0, reboot=0, legacy=False):
    """Métricas de 'Synapse: OS Updates & Reboot' no Windows (1.6.4; ``legacy`` = formato 1.6.3)."""
    reboot_metric = {"name": "reboot_required", "value": reboot}
    if not legacy:
        reboot_metric.update({"warn": 1, "dir": "max"})
    return {"name": "Synapse: OS Updates & Reboot", "status": status, "summary": "ok", "metrics": [
        {"name": "updates_pending", "value": pending, "warn": 5, "dir": "max"},
        {"name": "security_updates_pending", "value": sec, "warn": 1, "crit": 5, "dir": "max"},
        reboot_metric,
    ]}


LEGACY_UI_ARTIFACT_RULES = {"item_rules": {
    # gravadas pela tabela antiga: células vazias viravam 0
    "plugin_metric:Synapse: OS Updates & Reboot::updates_pending": {"enabled": True, "warn": 5, "crit": 0},
    "plugin_metric:Synapse: OS Updates & Reboot::reboot_required": {"enabled": True, "warn": 0, "crit": 0},
}}




@pytest.mark.parametrize("legacy", [False, True])
def test_legacy_zero_rules_do_not_flag_windows_updates(legacy):
    payload = _payload([_windows_updates(legacy=legacy)])
    rules = telemetry.normalize_monitoring_rules(LEGACY_UI_ARTIFACT_RULES)
    result = telemetry.apply_agent_item_rules(payload, rules)
    plugin = result["local_plugins"][0]
    assert plugin["status"] == "OK"
    assert "crit" not in plugin["metrics"][0]
    assert plugin["metrics"][2].get("warn") == (None if legacy else 1)
    status, alerts, _ = telemetry.evaluate_telemetry_health(result, TH, [], [], rules)
    assert status == "OK"
    assert not any(a["code"].startswith("plugin_") for a in alerts)


def test_legacy_agent_reboot_pending_is_not_hidden_by_rules():
    payload = _payload([_windows_updates(status="WARN", reboot=1, legacy=True)])
    rules = telemetry.normalize_monitoring_rules(LEGACY_UI_ARTIFACT_RULES)
    assert telemetry.apply_agent_item_rules(payload, rules)["local_plugins"][0]["status"] == "WARN"


def test_real_warnings_still_detected_with_item_rules():
    rules = telemetry.normalize_monitoring_rules(LEGACY_UI_ARTIFACT_RULES)
    payload = _payload([_windows_updates(status="WARN", pending=7, sec=2)])
    result = telemetry.apply_agent_item_rules(payload, rules)
    assert result["local_plugins"][0]["status"] == "WARN"
    status, alerts, _ = telemetry.evaluate_telemetry_health(result, TH, [], [], rules)
    assert status == "WARN"
    detail = next(a["detail"] for a in alerts if a["code"].startswith("plugin_warn:"))
    assert "updates_pending=7 (alerta ≥ 5)" in detail
    assert "reboot_required" not in detail


def test_reboot_pending_keeps_script_status_without_thresholds():
    payload = _payload([_windows_updates(status="WARN", reboot=1, legacy=True)])
    rules = {"item_rules": {"plugin_metric:Synapse: OS Updates & Reboot::reboot_required": {"enabled": True}}}
    assert telemetry.apply_agent_item_rules(payload, rules)["local_plugins"][0]["status"] == "WARN"
    # agente 1.6.4: o reboot pendente é avaliado pelo limiar Warn=1 enviado nas métricas
    payload = _payload([_windows_updates(status="WARN", reboot=1)])
    assert telemetry.apply_agent_item_rules(payload, rules)["local_plugins"][0]["status"] == "WARN"
    payload = _payload([_windows_updates(status="OK", reboot=0)])
    assert telemetry.apply_agent_item_rules(payload, rules)["local_plugins"][0]["status"] == "OK"


def test_min_direction_from_agent_metrics():
    assert telemetry.plugin_metric_level({"value": 0, "warn": 0, "crit": 0, "dir": "min"}) == 2
    assert telemetry.plugin_metric_level({"value": 1, "warn": 0, "crit": 0, "dir": "min"}) == 0
    assert telemetry.plugin_metric_level({"value": 5, "warn": 20, "crit": 10}) == 2  # convenção crit<warn
    assert telemetry.plugin_metric_level({"value": 0, "warn": 5}) == 0
    assert telemetry.plugin_metric_level({"value": 0}) == 0


def test_min_direction_alerts_in_alerts_module():
    metric = {"name": "av_enabled", "value": 0, "warn": 0, "crit": 0, "dir": "min", "unit": ""}
    assert telemetry_alerts._metric_breached(metric) == "crítico"
    plugin = {"name": "Synapse: Windows Antivirus", "status": "CRIT", "metrics": [metric]}
    assert telemetry_alerts._plugin_broken_metrics(plugin, "CRIT") == ["av_enabled=0 (crítico ≤ 0)"]
    metric["value"] = 1
    assert telemetry_alerts._metric_breached(metric) == ""


def test_explicit_null_removes_check_limit():
    metric = {"name": "security_updates_pending", "value": 3, "warn": 1, "crit": 5}
    rules = telemetry.normalize_monitoring_rules({"item_rules": {
        "plugin_metric:Synapse: OS Updates & Reboot::security_updates_pending": {"warn": None}}})
    assert rules["item_rules"]["plugin_metric:Synapse: OS Updates & Reboot::security_updates_pending"] == {
        "enabled": True, "warn": None}
    payload = _payload([_windows_updates(status="WARN", sec=3)])
    plugin = telemetry.apply_agent_item_rules(payload, rules)["local_plugins"][0]
    assert "warn" not in plugin["metrics"][1] and plugin["status"] == "OK"


def test_ui_blank_cells_for_metrics_without_limits_and_no_zero_rules():
    latest = _payload([_windows_updates(legacy=True)])
    options = {"synapse: os updates & reboot": {"name": "Synapse: OS Updates & Reboot"}}
    rows, keys, defaults = monitoring_ui.build_agent_item_rule_rows(latest, options, {}, TH)
    reboot_row = rows[keys.index("plugin_metric:Synapse: OS Updates & Reboot::reboot_required")]
    assert math.isnan(reboot_row["Atenção (Warn)"]) and math.isnan(reboot_row["Crítico (Crit)"])
    saved = monitoring_ui.parse_agent_item_rule_rows(pd.DataFrame(rows), keys, defaults, {})
    assert saved == {}


def test_ui_cleaning_a_check_limit_stores_null_and_legacy_zeros_are_dropped():
    latest = _payload([_windows_updates(legacy=True)])
    options = {"synapse: os updates & reboot": {"name": "Synapse: OS Updates & Reboot"}}
    previous = telemetry.normalize_agent_item_rules(LEGACY_UI_ARTIFACT_RULES["item_rules"])
    rows, keys, defaults = monitoring_ui.build_agent_item_rule_rows(latest, options, previous, TH)
    saved = monitoring_ui.parse_agent_item_rule_rows(pd.DataFrame(rows), keys, defaults, previous)
    # as regras com zeros da tabela antiga somem ao salvar novamente
    assert saved == {}
    frame = pd.DataFrame(rows)
    frame.loc[keys.index("plugin_metric:Synapse: OS Updates & Reboot::updates_pending"), "Atenção (Warn)"] = float("nan")
    saved = monitoring_ui.parse_agent_item_rule_rows(frame, keys, defaults, previous)
    assert saved == {"plugin_metric:Synapse: OS Updates & Reboot::updates_pending": {"warn": None}}


def test_ui_new_limit_on_metric_without_default_is_stored():
    latest = _payload([_windows_updates(legacy=True)])
    options = {"synapse: os updates & reboot": {"name": "Synapse: OS Updates & Reboot"}}
    rows, keys, defaults = monitoring_ui.build_agent_item_rule_rows(latest, options, {}, TH)
    frame = pd.DataFrame(rows)
    frame.loc[keys.index("plugin_metric:Synapse: OS Updates & Reboot::reboot_required"), "Atenção (Warn)"] = 1
    saved = monitoring_ui.parse_agent_item_rule_rows(frame, keys, defaults, {})
    assert saved == {"plugin_metric:Synapse: OS Updates & Reboot::reboot_required": {"warn": 1.0}}
    payload = _payload([_windows_updates(reboot=1, legacy=True)])
    result = telemetry.apply_agent_item_rules(payload, {"item_rules": saved})
    assert result["local_plugins"][0]["status"] == "WARN"


def test_intentional_min_limit_with_zero_crit_is_kept():
    metric = {"name": "free_gb", "value": 0, "warn": 20, "crit": 10}
    rules = {"item_rules": {"plugin_metric:Synapse: Disco livre::free_gb": {"warn": 10, "crit": 0}}}
    payload = _payload([{"name": "Synapse: Disco livre", "status": "CRIT", "summary": "", "metrics": [metric]}])
    plugin = telemetry.apply_agent_item_rules(payload, rules)["local_plugins"][0]
    assert plugin["metrics"][0]["crit"] == 0 and plugin["status"] == "CRIT"
    # já OK acima do warn: regra antiga {crit: 0} sozinha é descartada
    metric_ok = {"name": "updates_pending", "value": 0, "warn": 5}
    rules = {"item_rules": {"plugin_metric:Synapse: OS Updates & Reboot::updates_pending": {"crit": 0}}}
    payload = _payload([{"name": "Synapse: OS Updates & Reboot", "status": "OK", "summary": "",
                         "metrics": [metric_ok, {"name": "reboot_required", "value": 0, "warn": 1, "dir": "max"}]}])
    assert telemetry.apply_agent_item_rules(payload, rules)["local_plugins"][0]["status"] == "OK"
