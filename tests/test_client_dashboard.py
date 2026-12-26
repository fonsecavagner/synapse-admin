# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from client_dashboard import (  # noqa: E402
    CLIENT_DASHBOARD_WIDGETS,
    normalize_client_dashboard_layout,
    state_counts,
)
from client_dashboard_ui import (  # noqa: E402
    _agent_metric_rows,
    _build_state_drilldown_rows,
    _category_payload_with_drilldown,
    _normalize_client_dashboard_drilldown,
)


def test_dashboard_always_retains_all_eight_required_data_widgets():
    assert len(CLIENT_DASHBOARD_WIDGETS) == 8
    assert len(normalize_client_dashboard_layout([])) == 8
    layout = normalize_client_dashboard_layout([{"id": "top_alerts", "title": "Apagar", "w": 7}])
    assert {item["id"] for item in layout} == {item["id"] for item in CLIENT_DASHBOARD_WIDGETS}
    assert len(layout) == 8
    assert next(item for item in layout if item["id"] == "top_alerts")["title"] == "Principais alertas"


def test_layout_validation_clamps_geometry_and_rejects_unknown_chart_style():
    layout = normalize_client_dashboard_layout([
        {"id": "host_overview", "x": 99, "y": -10, "w": 99, "h": 99, "chart_style": "arbitrary"}
    ])
    host = next(item for item in layout if item["id"] == "host_overview")
    assert (host["x"], host["y"], host["w"], host["h"]) == (0, 0, 12, 8)
    assert host["chart_style"] == "traffic_light"


def test_layout_accepts_supported_client_chart_types():
    layout = normalize_client_dashboard_layout([{"id": "top_alerts", "chart_style": "table"}])
    assert next(item for item in layout if item["id"] == "top_alerts")["chart_style"] == "table"
    unsupported_for_overview = normalize_client_dashboard_layout([{"id": "host_overview", "chart_style": "line"}])
    assert next(item for item in unsupported_for_overview if item["id"] == "host_overview")["chart_style"] == "traffic_light"


def test_state_counts_normalize_agent_and_snmp_states():
    assert state_counts(["OK", "UP", "WARN", "critical", "offline", "pending", "INFO"]) == {
        "OK": 2,
        "WARN": 1,
        "CRIT": 2,
        "UNKNOWN": 2,
    }


def test_dashboard_schema_is_part_of_fresh_install_and_has_no_migration_dependency():
    telemetry_source = (ROOT / "telemetry.py").read_text(encoding="utf-8")
    assert "CREATE TABLE IF NOT EXISTS monitoring_client_dashboard_preferences" in telemetry_source
    assert "CREATE TABLE IF NOT EXISTS monitoring_client_dashboard_fullscreen_preferences" in telemetry_source
    assert "ALTER TABLE monitoring_client_dashboard_preferences" not in telemetry_source
    assert "CREATE TABLE IF NOT EXISTS monitoring_service_count_samples" in telemetry_source
    assert "INSERT INTO monitoring_service_count_samples" in telemetry_source
    assert '_delete_before(telemetry_conn, "monitoring_service_count_samples", "collected_at", cutoff' in telemetry_source


def test_state_count_payloads_expose_accessible_drilldown_for_every_state():
    counts = {"OK": 5, "WARN": 2, "CRIT": 1, "UNKNOWN": 3}
    for style in ("traffic_light", "pie", "bar", "table", "kpi"):
        payload = _category_payload_with_drilldown(style, counts, "service_state_counts")
        assert payload["drilldown_enabled"] is True
        assert {item["label"]: item["value"] for item in payload["drilldown_states"]} == counts
        assert all(item["drilldown"]["widget_id"] == "service_state_counts" for item in payload["drilldown_states"])
        assert all(item["drilldown"]["state"] == item["label"] for item in payload["drilldown_states"])
        if payload["kind"] == "lights":
            assert all(item["drilldown"]["state"] == item["label"].split(":", 1)[0] for item in payload["items"])


def test_drilldown_event_validation_rejects_unknown_widget_and_missing_nonce():
    valid = {"widget_id": "host_state_counts", "state": "WARN", "nonce": "click-42"}
    assert _normalize_client_dashboard_drilldown(valid) == valid
    assert _normalize_client_dashboard_drilldown({**valid, "widget_id": "arbitrary"}) is None
    assert _normalize_client_dashboard_drilldown({**valid, "state": "PENDING"})["state"] == "UNKNOWN"
    assert _normalize_client_dashboard_drilldown({**valid, "nonce": ""}) is None


def test_drilldown_rows_match_counted_state_and_include_agent_cause():
    hosts = [
        {"name": "host-a", "kind": "Agente", "status": "CRIT", "collected_at": "21/12/2026 09:00",
         "record": {"effective_status": "CRIT", "latest": {"alerts_json": '[{"level":"CRIT","code":"disk","message":"Disco cheio"}]'}}},
        {"name": "host-b", "kind": "Agente", "status": "OK", "record": {"effective_status": "OK"}},
    ]
    rows = _build_state_drilldown_rows("host_state_counts", "CRIT", hosts, [])
    assert len(rows) == 1
    assert rows[0]["Host"] == "host-a"
    assert "Disco cheio" in rows[0]["Causa / detalhe"]


def test_drilldown_rows_include_monitor_item_and_snmp_interface_causes():
    items = [
        {"host_name": "host-a", "service_name": "CPU", "status": "WARN", "kind": "Agente · item monitorado", "cause": "Uso acima do limite"},
        {"host_name": "switch-a", "service_name": "Interface · uplink", "status": "CRIT", "kind": "SNMP · interface", "cause": "Interface DOWN"},
    ]
    rows = _build_state_drilldown_rows("service_state_counts", "CRIT", [], items)
    assert rows == [{
        "Host": "switch-a", "Item monitorado": "Interface · uplink", "Origem": "SNMP · interface",
        "Estado": "Crítico", "Causa / detalhe": "Interface DOWN", "Última coleta": "—",
    }]


def test_agent_metric_rows_include_all_available_metrics_and_reuse_alert_states():
    machine = {
        "machine_id": 17,
        "machine_name": "app-01",
        "monitoring_rules_json": '{"disk_rules":[{"mountpoint":"/ignored","enabled":false}],'
        '"process_rules":[{"name":"nginx","severity":"CRIT","enabled":true}],'
        '"declarative_checks":[{"name":"web-health","enabled":true}],'
        '"ssh_checks":[{"name":"ssh-login","enabled":true}]}',
        "monitored_processes_json": '["postgres"]',
        "latest": {
            "collected_at": "2026-12-21T12:00:00Z",
            "cpu_percent": 82.0,
            "cpu_load_1m": 3.25,
            "ram_percent": 54.0,
            "net_rx_bps": 1200.0,
            "net_tx_bps": 950.0,
            "tcp_total": 12,
            "process_count": 80,
            "alerts_json": '[{"level":"WARN","code":"cpu_warn","message":"CPU elevada em 82%."},'
            '{"level":"CRIT","code":"disk_high:/var","message":"Disco /var crítico em 96%."},'
            '{"level":"WARN","code":"check_policy_pending","message":"Aguardando confirmação da política."}]',
            "payload_json": '{"cpu":{"percent":82,"load_1m":3.25},"memory":{"percent":54},'
            '"disks":[{"mountpoint":"/var","percent":96},{"mountpoint":"/ignored","percent":99}],'
            '"network":{"rx_bytes_per_sec":1200,"tx_bytes_per_sec":950},"uptime_seconds":12345,'
            '"tcp_connections":{"total":12},"processes":{"total_count":80},'
            '"local_plugins":[{"name":"Synapse: NTP / Clock Sync","status":"WARN","summary":"Relógio não sincronizado"}]}'
        },
    }

    rows = _agent_metric_rows(machine)
    by_name = {row["service_name"]: row for row in rows}
    assert by_name["CPU"]["status"] == "WARN"
    assert "CPU elevada" in by_name["CPU"]["cause"]
    assert by_name["RAM"]["status"] == "OK"
    assert by_name["Disco · /var"]["status"] == "CRIT"
    assert "Disco /var crítico" in by_name["Disco · /var"]["cause"]
    assert not any("/ignored" in name for name in by_name)
    assert by_name["Rede RX"]["status"] == "OK"
    assert by_name["Rede TX"]["status"] == "OK"
    assert by_name["Uptime"]["status"] == "OK"
    assert by_name["Load average · 1 min"]["status"] == "OK"
    assert by_name["Processos"]["status"] == "OK"
    assert by_name["Conexões TCP"]["status"] == "OK"
    assert "12 conexões" in by_name["Conexões TCP"]["cause"]
    assert "web-health" not in by_name and "ssh-login" not in by_name
    assert by_name["Processo monitorado · postgres"]["status"] == "OK"
    assert by_name["Processo monitorado · nginx"]["status"] == "OK"
    assert by_name["Synapse: NTP / Clock Sync"]["status"] == "WARN"
    assert by_name["Política atual de checks"]["status"] == "WARN"
    counts = state_counts([row["status"] for row in rows])
    assert sum(counts.values()) == len(rows)
    assert len(_build_state_drilldown_rows("service_state_counts", "WARN", [], rows)) == counts["WARN"]


def test_all_disabled_disks_are_absent_instead_of_counted_as_unknown():
    machine = {
        "machine_id": 3, "machine_name": "host-a",
        "monitoring_rules_json": '{"disk_rules":[{"mountpoint":"/data","enabled":false}]}',
        "latest": {"collected_at": "2026-12-21T12:00:00Z", "payload_json": '{"disks":[{"mountpoint":"/data","percent":99}]}'},
    }
    rows = _agent_metric_rows(machine)
    assert not any(row["service_name"].startswith("Disco") or row["service_name"] == "Discos" for row in rows)
