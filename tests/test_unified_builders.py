# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Construtores unificados e validações da revisão 1.6.33."""
from __future__ import annotations

import pytest

import database
import monitoring_operations as ops
import telemetry
import telemetry_alerts

STAMP = "2026-12-26T12:00:00Z"


def test_item_problem_shared_by_snapshot_and_ingest():
    snap = ops.compute_snapshot_problems(
        [{"machine_id": 1, "client_id": 10, "machine_name": "Desk01", "effective_status": "WARN",
          "latest": {"alerts_json": '[{"code":"cpu_high","level":"WARN","detail":"CPU 91%"}]'}}],
        [], STAMP)
    direct = ops.item_problem(1, 10, "metric|cpu", "CPU", "WARN", "cpu_high", "CPU 91%",
                              label="Desk01 · CPU", host_label="Desk01", value=91.0, stamp=STAMP)
    assert snap[0]["problem_key"] == direct["problem_key"]
    assert snap[0]["severity"] == direct["severity"] == "WARN"
    assert snap[0]["item_name"] == "CPU" and snap[0]["host_label"] == "Desk01"


def test_plugin_and_host_and_snmp_builders():
    plugin = ops.plugin_problem(1, 10, "Synapse: Docker", "crit", "daemon parado", stamp=STAMP)
    assert plugin["item_key"] == "plugin|Synapse: Docker" and plugin["code"].startswith("plugin_crit:")
    host = ops.host_agent_problem(1, 10, "Desk01", "OFFLINE", stamp=STAMP)
    assert host["severity"] == "CRIT" and host["item_key"] == "host|agente"
    snmp = ops.snmp_target_problem(1, 10, "Switch-Core", "WARN", "", tags=["site:x"], stamp=STAMP)
    assert snmp["host_label"] == "Switch-Core" and snmp["tags"] == ["site:x"]


def test_metric_direction_single_source():
    assert telemetry.metric_direction is not None
    metric = {"dir": "min"}
    assert telemetry.metric_direction(metric) == telemetry_alerts.metric_direction(metric) == "min"
    assert telemetry.metric_direction({"crit": 10, "warn": 20}) == "min"
    assert telemetry.metric_direction(None) == telemetry_alerts.metric_direction(None)


def test_schema_name_is_validated():
    with pytest.raises(ValueError):
        database.connect("host=/tmp/pgload port=55432 user=ubuntu dbname=synapse_ui_smtp", schema='app"; DROP SCHEMA public; --')
    with pytest.raises(ValueError):
        database.connect("host=/tmp/pgload port=55432 user=ubuntu dbname=synapse_ui_smtp", schema="")


def test_saved_graph_rejects_unknown_series_keys():
    base = {"name": "CPU", "series": [{"source_kind": "system_metric", "source_key": "cpu_percent", "machine_id": 1}]}
    assert ops.normalize_saved_graph(base)["series"][0]["source_key"] == "cpu_percent"
    with pytest.raises(ValueError):
        ops.normalize_saved_graph({"name": "x", "series": [{"source_kind": "system_metric", "source_key": "cpu_percent); DROP TABLE x; --"}]})
    with pytest.raises(ValueError):
        ops.normalize_saved_graph({"name": "x", "series": [{"source_kind": "snmp_metric", "source_key": "sysDescr"}]})
    assert ops.normalize_saved_graph({"name": "x", "series": [{"source_kind": "snmp_metric", "source_key": "ram_percent"}]})["series"]


def test_schema_whitelist_keeps_app_and_telemetry():
    assert database.SCHEMA_RE.fullmatch("app") and database.SCHEMA_RE.fullmatch("telemetry")
