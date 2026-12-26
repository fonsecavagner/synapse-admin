# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Regras aplicadas na ingestão da telemetria (1.6.33).

Os problemas gravados pela ingestão precisam levar o nome e os rótulos do host
para que as regras de limiar por host/rótulo e as regras de comportamento
valham da mesma forma que no snapshot da tela de Problemas."""
from __future__ import annotations

import monitoring_behavior_rules as bh
import monitoring_operations as ops
import telemetry


def test_ingest_threshold_rule_by_host_and_tag(monkeypatch):
    captured = {}

    monkeypatch.setattr(ops, "list_threshold_rules", lambda _conn: [
        {"name": "PDV disco rápido", "priority": 200, "client_id": None, "host_pattern": "PDV-*",
         "item_pattern": "disk", "direction": "max", "warn": 70, "crit": 90, "enabled": True},
        {"name": "matriz disco", "priority": 100, "client_id": None, "host_pattern": "",
         "tag": "site:matriz", "item_pattern": "disk", "direction": "max", "warn": 60, "crit": 80, "enabled": True},
    ])
    monkeypatch.setattr(ops, "upsert_problems", lambda _conn, problems, _stamp: captured.setdefault("problems", problems))
    monkeypatch.setattr(bh, "host_context", lambda _conn, mid, cid=None: {
        "machine_id": mid, "client_id": cid, "host_name": "PDV-07", "hostname": "", "category": "",
        "operating_system": "", "tags": ["site:matriz"]})
    monkeypatch.setattr(bh, "load_behavior_rules", lambda _conn: [])

    alerts = [{"code": "disk_warn:/", "level": "WARN", "detail": "Disco / em 91% de uso"}]
    telemetry._record_ingest_problems(None, None, 1, 10, alerts, {}, "2026-12-26T00:00:00Z")

    problem = captured["problems"][0]
    assert problem["severity"] == "CRIT"
    assert problem["threshold_source"] == "PDV disco rápido"
    assert problem["host_label"] == "PDV-07"
    assert problem["tags"] == ["site:matriz"]
    assert problem["item_name"]


def test_ingest_behavior_uses_short_item_name(monkeypatch):
    seen = {}

    def fake_apply(alerts, rules, host):
        seen["item"] = alerts[0]["item"]
        return alerts, {"applied": False}

    monkeypatch.setattr(bh, "load_behavior_rules", lambda _conn: [{"name": "x"}])
    monkeypatch.setattr(bh, "host_context", lambda _conn, mid, cid=None: {"machine_id": mid, "client_id": cid})
    monkeypatch.setattr(bh, "apply_to_alerts", fake_apply)
    problems = [{"problem_key": "k", "machine_id": 1, "client_id": 10, "item_key": "metric|cpu",
                 "label": "Desk01 · CPU", "item_name": "CPU", "severity": "WARN", "code": "cpu_high"}]
    telemetry._apply_behavior_to_problems(None, None, 1, 10, problems)
    assert seen["item"] == "CPU"


def test_snapshot_problems_carry_short_item_name():
    machine = {"machine_id": 1, "client_id": 10, "machine_name": "Desk01", "effective_status": "WARN",
               "latest": {"alerts_json": '[{"code":"cpu_high","level":"WARN","detail":"CPU 91%"}]'}}
    problems = ops.compute_snapshot_problems([machine], [], "2026-12-26T00:00:00Z")
    assert problems[0]["label"] == "Desk01 · CPU"
    assert problems[0]["item_name"] == "CPU"

def test_item_kind_from_short_name():
    assert bh.item_kind("", "Disco · /", "machine") == "disk"
    assert bh.item_kind("", "CPU", "machine") == "cpu"
    assert bh.item_kind("", "Desk01 · Serviço · sshd", "machine") == "service"
    assert bh.item_kind("", "SMART [sda]", "machine") == "smart"


def test_sla_excludes_items_by_kind():
    import json

    import monitoring_ops_ui as ui

    rules = [{"id": 1, "name": "discos fora do SLA", "priority": 10, "enabled": True, "mode": "first",
              "conditions_json": json.dumps({"item_kinds": ["disk"]}),
              "actions_json": json.dumps({"include_in_sla": False})}]
    machine = {"machine_id": 1, "client_id": 10, "machine_name": "Srv", "tags": []}
    items = [{"service_name": "Disco · /", "availability": 99.0}, {"service_name": "CPU", "availability": 98.0}]
    kept = ui._sla_items_allowed(items, rules, machine, [])
    assert [item["service_name"] for item in kept] == ["CPU"]
