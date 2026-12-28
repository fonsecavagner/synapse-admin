# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Testes das operações de monitoração (problemas, ack, manutenção,
dependências, regras de limiar, previsão, SLA e checks nativos)."""
from __future__ import annotations

import json
import os
import re
import secrets
from datetime import datetime, timedelta, timezone, UTC

import psycopg
import pytest

import monitoring_operations as ops


def _utc(**delta):
    return datetime.now(UTC) - timedelta(**delta)


def _machine(mid=1, cid=10, status="WARN", alerts=None, plugins=None, name="Servidor"):
    payload = {"local_plugins": plugins or []}
    return {
        "machine_id": mid, "client_id": cid, "machine_name": name, "effective_status": status,
        "latest": {
            "machine_id": mid, "alerts_json": json.dumps(alerts or []),
            "payload_json": json.dumps(payload), "collected_at": ops.utc_stamp(),
        },
        "monitoring_rules_json": "{}",
    }


def test_map_alert_code_and_problem_value():
    assert ops.map_alert_code("cpu_high") == ("metric|cpu", "CPU")
    assert ops.map_alert_code("disk_high:/") == ("disk|/", "Disco · /")
    assert ops.map_alert_code("svc_down:sshd") == ("service|sshd", "Serviço · sshd")
    assert ops.map_alert_code("") is None
    assert ops.problem_value("disk_warn:/", "Uso 86% (WARN ≥ 85%)") == 86.0
    assert ops.problem_value("cpu_high", "CPU 95,5%") == 95.5
    assert ops.problem_value("svc_down:sshd", "parado") is None


def test_compute_snapshot_problems_hosts_items_plugins_snmp():
    enriched = [
        _machine(1, 10, "WARN", [{"level": "WARN", "code": "disk_warn:/", "detail": "Uso 86% (WARN ≥ 85%)"}]),
        _machine(2, 10, "OFFLINE", []),
        _machine(3, 11, "CRIT", [], plugins=[{"name": "Synapse: Docker", "status": "CRIT", "summary": "container x unhealthy"}]),
    ]
    snmp = [{"collector_machine_id": 1, "client_id": 10, "target_name": "SW-1", "status": "CRIT", "error_message": "timeout"}]
    problems = ops.compute_snapshot_problems(enriched, snmp, "2026-01-01T00:00:00Z")
    keys = {p["problem_key"] for p in problems}
    assert "m:1|disk|/" in keys
    assert "m:2" in keys
    assert "m:3|plugin|Synapse: Docker" in keys
    assert "snmp:1|sw-1" in keys
    disk = next(p for p in problems if p["problem_key"] == "m:1|disk|/")
    assert disk["severity"] == "WARN" and disk["value"] == 86.0


def test_apply_threshold_rules_override_by_client_host_and_direction():
    problems = [
        {"problem_key": "a", "client_id": 10, "machine_id": 1, "host_label": "PDV-01", "item_key": "disk|/",
         "code": "disk_warn:/", "severity": "WARN", "value": 86.0, "tags": ["site:loja"]},
    ]
    rules = [
        {"name": "disco rápido", "priority": 200, "client_id": 10, "host_pattern": "PDV-*", "item_pattern": "disk",
         "direction": "max", "warn": 70, "crit": 95, "enabled": True},
        {"name": "baixa prioridade", "priority": 10, "client_id": None, "host_pattern": "", "item_pattern": ".*",
         "direction": "max", "warn": 99, "crit": 100, "enabled": True},
    ]
    out = ops.apply_threshold_rules(problems, rules)
    assert out[0]["severity"] == "WARN"
    assert out[0].get("threshold_source") == "disco rápido"
    min_rule = [dict(rules[0], direction="min", warn=90, crit=88)]
    assert ops.apply_threshold_rules(problems, min_rule)[0]["severity"] == "CRIT"
    with pytest.raises(ValueError):
        ops.normalize_threshold_rule({"name": "", "warn": 1})


def test_normalize_threshold_rule_validation():
    with pytest.raises(ValueError):
        ops.normalize_threshold_rule({"name": "", "warn": 1, "crit": 2})
    with pytest.raises(ValueError):
        ops.normalize_threshold_rule({"name": "x", "item_pattern": "(", "warn": 1})
    with pytest.raises(ValueError):
        ops.normalize_threshold_rule({"name": "x", "host_pattern": "<script>", "warn": 1})
    ok = ops.normalize_threshold_rule({"name": "x", "host_pattern": "PDV-*", "warn": 80, "crit": 90})
    assert ok["host_pattern"] == "PDV-*" and ok["enabled"] == 1


def test_forecast_and_availability_pure():
    now = datetime.now(UTC)
    samples = [(now - timedelta(hours=h), 60.0 + (48 - h) * 0.5) for h in range(0, 48, 2)]
    result = ops.forecast_from_samples(samples, 90.0, now=now)
    assert result and result["per_day"] > 5
    assert result["eta"] is not None
    flat = [(now - timedelta(hours=h), 70.0) for h in range(0, 48, 2)]
    assert ops.forecast_from_samples(flat, 90.0, now=now)["hours_to_threshold"] is None
    start, end = now - timedelta(hours=4), now
    stats = ops.availability_from_events(
        [(now - timedelta(hours=2), "CRIT")], start, end, initial="OK",
        maintenance=[(now - timedelta(minutes=30), now)],
    )
    assert stats["seconds"]["OK"] == 2 * 3600 and stats["seconds"]["CRIT"] == 2 * 3600
    assert stats["maintenance_seconds"] == 1800
    assert 57 < stats["availability"] < 58


def test_classify_discovered_and_merge_rules():
    catalog = [
        {"source_kind": "service", "source_key": "sshd", "item_name": "sshd", "machine_id": 1},
        {"source_kind": "service", "source_key": "novo", "item_name": "novo", "machine_id": 1},
        {"source_kind": "service", "source_key": "cups", "item_name": "cups", "machine_id": 1},
        {"source_kind": "service", "source_key": "legado", "item_name": "legado", "machine_id": 1},
        {"source_kind": "disk", "source_key": "/", "item_name": "Disco /", "machine_id": 1},
        {"source_kind": "system_metric", "source_key": "cpu_percent", "item_name": "CPU", "machine_id": 1},
    ]
    rules = {"service_rules": [{"name": "sshd", "enabled": True}, {"name": "cups", "enabled": False},
                               {"name": "sumiu", "enabled": True}],
             "disk_rules": [{"mountpoint": "/data", "enabled": True}]}
    buckets = ops.classify_discovered_items(catalog, rules, ["legado"])
    names = {k: sorted(r["name"] for r in v) for k, v in buckets.items()}
    assert names["monitored"] == ["legado", "sshd"]
    assert names["undecided"] == ["/", "novo"]
    assert names["disabled"] == ["cups"]
    assert names["missing"] == ["/data", "sumiu"]
    merged = ops.merge_item_rules(rules, [("service", "novo"), ("disk", "/"), ("service", "cups")], enabled=True, severity="WARN")
    svc = {r["name"]: r for r in merged["service_rules"]}
    assert svc["novo"]["enabled"] and svc["novo"]["severity"] == "WARN"
    assert svc["cups"]["enabled"] is True
    disk = {r["mountpoint"]: r for r in merged["disk_rules"]}
    assert disk["/"]["enabled"] and disk["/"]["crit"] == 90.0
    assert rules["service_rules"][1]["enabled"] is False  # original intacto


def test_native_checks_validation_and_policy():
    with pytest.raises(ValueError):
        ops.validate_native_check("ping", {"name": "x", "host": "http://x"})
    with pytest.raises(ValueError):
        ops.validate_native_check("certificates", {"name": "c", "target": "a.com", "warn_days": 5, "crit_days": 9})
    ping = ops.validate_native_check("ping", {"name": "Gateway", "host": "10.0.0.1", "count": 99})
    assert ping["count"] == 10
    backup = ops.validate_native_check("backup", {"name": "ERP", "kind": "systemd_unit", "target": "backup-erp.timer"})
    assert backup["warn_hours"] == 26
    policy = ops.native_checks_for_policy([
        {"kind": "ping", "spec": ping, "enabled": True},
        {"kind": "backup", "spec": backup, "enabled": False},
        {"kind": "desconhecido", "spec": {}, "enabled": True},
    ])
    assert [p["name"] for p in policy["ping"]] == ["Gateway"]
    assert policy["backup"] == [] and set(policy) == set(ops.NATIVE_CHECK_KINDS)


def test_normalize_maintenance_and_dependency_rules():
    with pytest.raises(ValueError):
        ops.normalize_maintenance({"name": "x", "kind": "once"})
    now = datetime.now(UTC)
    item = ops.normalize_maintenance({
        "name": "Janela", "kind": "once", "client_id": 10, "starts_at": ops.utc_stamp(now),
        "ends_at": ops.utc_stamp(now + timedelta(hours=2)),
    })
    assert item["suppress_notifications"] == 1 and item["exclude_sla"] == 1
    rec = ops.normalize_maintenance({"name": "Semanal", "kind": "recurring", "tag": "site:matriz",
                                     "weekdays": "6,7", "day_start": "01:00", "day_end": "05:00"})
    assert rec["weekdays"] == "6,7"
    with pytest.raises(ValueError):
        ops.normalize_maintenance({"name": "Semanal", "kind": "recurring", "tag": "x", "day_start": "25:00", "day_end": "26:00"})
    with pytest.raises(ValueError):
        ops.normalize_dependency({"name": "d", "parent_kind": "machine", "parent_value": 1, "child_kind": "machine", "child_value": "1"})
    dep = ops.normalize_dependency({"name": "RTR", "parent_kind": "machine", "parent_value": 1, "child_kind": "tag", "child_value": "uplink"})
    assert ops.dependency_matches_child(dep, {"tags": ["UPLINK"]})
    assert not ops.dependency_matches_child(dep, {"tags": ["outro"]})


# ---------------------------------------------------------------------------
# Integração PostgreSQL (schema telemetry)
# ---------------------------------------------------------------------------

@pytest.fixture()
def tconn():
    name = f"synapse_ops_{secrets.token_hex(4)}"
    admin = None
    error: Exception | None = None
    # Outros testes mexem em DATABASE_URL no processo inteiro; cai para o banco padrão se falhar.
    for admin_dsn in dict.fromkeys([os.environ.get("DATABASE_URL", ""), "host=/var/run/postgresql dbname=postgres"]):
        if not admin_dsn:
            continue
        try:
            admin = psycopg.connect(admin_dsn, autocommit=True)
            break
        except Exception as exc:  # pragma: no cover
            error = exc
    if admin is None:  # pragma: no cover
        pytest.skip(f"PostgreSQL indisponível: {error}")
    admin.execute(f'CREATE DATABASE "{name}"')
    dsn = re.sub(r"dbname=[^ ]+", f"dbname={name}", admin_dsn) if "dbname=" in admin_dsn else f"{admin_dsn} dbname={name}"
    from database import connect
    conn = connect(dsn, schema="telemetry")
    conn.execute("CREATE SCHEMA IF NOT EXISTS telemetry")
    try:
        yield conn
    finally:
        conn.close()
        admin.execute(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')
        admin.close()


def test_upsert_resolve_ack_and_annotate(tconn):
    ops.ensure_operations_schema(tconn)
    stamp = ops.utc_stamp()
    problem = {"problem_key": "m:1|metric|cpu", "machine_id": 1, "client_id": 10, "snmp_target_name": "",
               "item_key": "metric|cpu", "label": "SRV · CPU", "severity": "WARN", "code": "cpu_warn",
               "detail": "CPU 80%", "suggestion": "", "first_seen": stamp, "last_seen": stamp}
    assert ops.upsert_problems(tconn, [problem], stamp)["new"] == 1
    assert ops.upsert_or_resolve(tconn, "snmp:1|sw-1", {"machine_id": 1, "client_id": 10, "label": "SNMP · SW-1",
                                                        "severity": "CRIT", "item_key": "snmp|status"}, stamp) == "inserted"
    open_rows = ops.load_open_problems(tconn, [10])
    assert {r["problem_key"] for r in open_rows} == {"m:1|metric|cpu", "snmp:1|sw-1"}
    assert ops.upsert_or_resolve(tconn, "snmp:1|sw-1", None, stamp) == "resolved"
    assert [r["problem_key"] for r in ops.load_open_problems(tconn, [10])] == ["m:1|metric|cpu"]
    assert ops.load_open_problems(tconn, [99]) == []

    ack_id = ops.acknowledge_problem(tconn, machine_id=1, client_id=10, problem_key="m:1|metric|cpu",
                                     item_key="metric|cpu", snmp_target_name="", status="WARN", acked_by="ana",
                                     duration_hours=1, comment="em análise")
    maint_id = ops.save_maintenance(tconn, {"name": "Janela", "kind": "once", "client_id": 10,
                                            "starts_at": ops.utc_stamp(_utc(hours=1)),
                                            "ends_at": ops.utc_stamp(_utc(hours=-1))}, created_by="ana")
    annotated = ops.annotate_problems(
        ops.load_open_problems(tconn), acks=ops.list_acks(tconn), maintenance=ops.list_maintenance(tconn),
        dependencies=[], host_tags={1: ["site:x"]}, now=datetime.now().astimezone(),
    )
    row = annotated[0]
    assert row["ack"]["id"] == ack_id and row["maintenance"]["id"] == maint_id and row["tags"] == ["site:x"]
    ops.clear_ack(tconn, ack_id)
    assert ops.list_acks(tconn) == []
    ops.end_maintenance(tconn, maint_id)
    assert all(m["status"] == "ended" for m in ops.list_maintenance(tconn))


def test_dependency_annotation_and_suppression(tconn):
    ops.ensure_operations_schema(tconn)
    stamp = ops.utc_stamp()
    parent = {"problem_key": "m:1", "machine_id": 1, "client_id": 10, "item_key": "host|agente", "label": "RTR",
              "severity": "CRIT", "code": "agent_offline", "first_seen": stamp, "last_seen": stamp}
    child = {"problem_key": "m:2|svc|http", "machine_id": 2, "client_id": 10, "item_key": "service|http",
             "label": "SRV · Serviço · http", "severity": "CRIT", "code": "svc_down:http",
             "first_seen": stamp, "last_seen": stamp}
    ops.upsert_problems(tconn, [parent, child], stamp)
    dep_id = ops.save_dependency(tconn, {"name": "RTR-Filial", "parent_kind": "machine", "parent_value": 1,
                                         "child_kind": "tag", "child_value": "uplink"}, created_by="ana")
    annotated = ops.annotate_problems(ops.load_open_problems(tconn), dependencies=ops.list_dependencies(tconn),
                                      host_tags={1: ["uplink"], 2: ["uplink", "site:x"]})
    by_key = {r["problem_key"]: r for r in annotated}
    assert by_key["m:2|svc|http"]["suppressed_by"] == "RTR-Filial"
    assert by_key["m:1"]["suppressed_by"] == ""

    maint_id = ops.save_maintenance(tconn, {"name": "Mute", "kind": "once", "machine_id": 3, "client_id": 10,
                                            "starts_at": ops.utc_stamp(_utc(hours=1)),
                                            "ends_at": ops.utc_stamp(_utc(hours=-1))}, created_by="ana")
    ack_id = ops.acknowledge_problem(tconn, machine_id=4, client_id=10, problem_key="m:4|metric|cpu", item_key="metric|cpu",
                                     snmp_target_name="", status="WARN", acked_by="ana", duration_hours=2)
    host_ack_id = ops.acknowledge_problem(tconn, machine_id=5, client_id=10, problem_key="m:5", item_key="host|agente",
                                          snmp_target_name="", status="CRIT", acked_by="ana", duration_hours=1)
    assert ops.notification_suppression_reason(None, tconn, machine_id=4, client_id=10, target_kind="service",
                                               target_name="cpu", target_item_key="metric|cpu", new_status="WARN") == "ack"
    assert ops.notification_suppression_reason(None, tconn, machine_id=5, client_id=10, target_kind="machine",
                                               target_name="x", new_status="CRIT") == "ack"
    # Reconhecimento cobre o mesmo nível ou melhor (WARN depois de CRIT continua reconhecido)
    assert ops.notification_suppression_reason(None, tconn, machine_id=5, client_id=10, target_kind="machine",
                                               target_name="x", new_status="WARN") == "ack"
    assert ops.notification_suppression_reason(None, tconn, machine_id=6, client_id=10, target_kind="machine",
                                               target_name="x", new_status="CRIT") == ""
    assert ops.notification_suppression_reason(None, tconn, machine_id=3, client_id=10, target_kind="machine",
                                               target_name="x", new_status="CRIT") == "maintenance"
    assert ops.notification_suppression_reason(None, tconn, machine_id=2, client_id=10, target_kind="machine",
                                               target_name="x", new_status="OK") == ""
    ops.record_suppressed(tconn, machine_id=2, client_id=10, reason="dependency:RTR-Filial")
    assert tconn.execute("SELECT COUNT(*) FROM monitoring_suppressed_events").fetchone()[0] == 1
    assert ops.find_ack(ops.list_acks(tconn), {"machine_id": 4, "item_key": "metric|cpu", "severity": "CRIT",
                                               "snmp_target_name": ""}) is None
    ops.delete_dependency(tconn, dep_id)
    ops.end_maintenance(tconn, maint_id)
    ops.clear_ack(tconn, ack_id)
    ops.clear_ack(tconn, host_ack_id)


def test_threshold_rules_graphs_and_native_checks_crud(tconn):
    ops.ensure_operations_schema(tconn)
    rule_id = ops.save_threshold_rule(tconn, {"name": "Banco", "client_id": 10, "host_pattern": "DB-*",
                                              "item_pattern": "disk", "warn": 70, "crit": 92}, created_by="ana")
    assert ops.list_threshold_rules(tconn)[0]["id"] == rule_id
    ops.delete_threshold_rule(tconn, rule_id)
    assert ops.list_threshold_rules(tconn) == []

    graph_id = ops.save_saved_graph(tconn, {"name": "Banco", "scope": "host", "client_id": 10, "machine_id": 1,
                                            "window_hours": 6, "series": [{"source_kind": "system_metric",
                                                                           "source_key": "cpu_percent", "label": "CPU"}]},
                                    created_by="ana")
    graphs = ops.list_saved_graphs(tconn, [10])
    assert graphs[0]["id"] == graph_id and graphs[0]["series"][0]["source_key"] == "cpu_percent"
    assert ops.list_saved_graphs(tconn, [99]) == []
    with pytest.raises(ValueError):
        ops.save_saved_graph(tconn, {"name": "x", "series": []}, created_by="ana")
    ops.delete_saved_graph(tconn, graph_id)

    check_id = ops.save_native_check(tconn, machine_id=1, client_id=10, kind="certificates",
                                     spec={"name": "Site", "target": "site.com:443", "warn_days": 21, "crit_days": 7},
                                     created_by="ana")
    checks = ops.list_native_checks(tconn, 1)
    assert checks[0]["id"] == check_id and checks[0]["spec"]["warn_days"] == 21
    policy = ops.native_checks_for_policy([{"kind": c["kind"], "spec": c["spec"], "enabled": bool(c["enabled"])} for c in checks])
    assert policy["certificates"][0]["target"] == "site.com:443"
    ops.set_native_check_enabled(tconn, check_id, False)
    assert ops.list_native_checks(tconn, 1)[0]["enabled"] == 0
    with pytest.raises(ValueError):
        ops.save_native_check(tconn, machine_id=1, client_id=10, kind="ping", spec={"name": "x", "host": "bad host!"})
    ops.delete_native_check(tconn, check_id)
    assert ops.list_native_checks(tconn, 1) == []


def test_threshold_rule_by_system_items_spans_hosts_and_skips_hosts_without_item():
    problems = [
        {"problem_key": "a", "client_id": 1, "host_label": "PC-01", "item_key": "metric|ram", "code": "ram_warn",
         "severity": "WARN", "value": 91.0, "tags": []},
        {"problem_key": "b", "client_id": 2, "host_label": "DB-02", "item_key": "disk|/var", "code": "disk_warn:/var",
         "severity": "WARN", "value": 91.0, "tags": []},
        {"problem_key": "c", "client_id": 3, "host_label": "PC-03", "item_key": "metric|cpu", "code": "cpu_warn",
         "severity": "WARN", "value": 91.0, "tags": []},
    ]
    base = {"priority": 100, "client_id": None, "host_pattern": "", "tag": "", "direction": "max", "enabled": True}
    ram = dict(base, name="RAM 85/90", item_keys="metric|ram", item_pattern=".*", warn=85, crit=90)
    disk_all = dict(base, name="Discos 85/95", item_keys="disk|*", item_pattern=".*", warn=85, crit=95)
    out = ops.apply_threshold_rules(problems, [ram, disk_all])
    # PC-01 tem RAM → CRIT; DB-02 tem disco /var → WARN (91 < 95); PC-03 só tem CPU → regra ignorada
    assert [p["severity"] for p in out] == ["CRIT", "WARN", "WARN"]
    assert out[0]["threshold_source"] == "RAM 85/90" and out[1]["threshold_source"] == "Discos 85/95"
    assert "threshold_source" not in out[2]


def test_threshold_rule_selected_items_beat_generic_regex():
    problems = [{"problem_key": "a", "client_id": 1, "host_label": "PC-01", "item_key": "metric|ram", "code": "ram_warn",
                 "severity": "WARN", "value": 91.0, "tags": []}]
    base = {"priority": 100, "client_id": None, "host_pattern": "", "direction": "max", "enabled": True}
    generic = dict(base, name="qualquer métrica", item_pattern="metric", item_keys="", warn=99, crit=100)
    selected = dict(base, name="RAM escolhida", item_pattern=".*", item_keys=["metric|ram"], warn=85, crit=90)
    out = ops.apply_threshold_rules(problems, [generic, selected])
    assert out[0]["severity"] == "CRIT" and out[0]["threshold_source"] == "RAM escolhida"
    # Mesma prioridade, regra com cliente/host específico continua vencendo (precedência existente)
    host_rule = dict(base, name="host PC-*", host_pattern="PC-*", item_pattern="ram", item_keys="", warn=95, crit=99)
    assert ops.apply_threshold_rules(problems, [selected, host_rule])[0]["threshold_source"] == "host PC-*"


def test_threshold_item_keys_normalization_and_labels():
    rule = ops.normalize_threshold_rule({"name": "x", "warn": 80, "crit": 90,
                                         "item_keys": ["metric|RAM", "disk|/var", "metric|ram"]})
    assert rule["item_keys"] == "metric|RAM\ndisk|/var" and rule["item_pattern"] == ".*"
    assert ops.parse_threshold_item_keys(rule["item_keys"]) == ["metric|RAM", "disk|/var"]
    with pytest.raises(ValueError, match="Item monitorado inválido"):
        ops.normalize_threshold_rule({"name": "x", "warn": 1, "crit": 2, "item_keys": ["exe|x"]})
    with pytest.raises(ValueError, match="no máximo"):
        ops.normalize_threshold_rule({"name": "x", "warn": 1, "crit": 2, "item_keys": [f"disk|/d{i}" for i in range(51)]})
    assert ops.threshold_item_label("metric|cpu") == "CPU (%)"
    assert ops.threshold_item_label("disk|*") == "Todos os discos (qualquer ponto de montagem)"
    assert ops.threshold_item_label("service|nginx") == "Serviço nginx"
    assert ops.threshold_rule_item_text({"item_keys": "metric|ram\nmetric|cpu", "item_pattern": ".*"}) == "Itens: Memória RAM (%), CPU (%)"
    assert ops.threshold_rule_item_text({"item_keys": "", "item_pattern": "disk\\|.*"}) == "Regex: disk\\|.*"
    assert ops.item_key_selected("disk|/VAR", ["disk|/var"]) and not ops.item_key_selected("metric|ram", ["disk|*"])


def test_threshold_rules_item_keys_column_and_known_items(tconn):
    ops.ensure_operations_schema(tconn)
    tconn.execute("ALTER TABLE monitoring_threshold_rules DROP COLUMN IF EXISTS item_keys")
    ops.ensure_operations_schema(tconn)  # banco antigo: coluna recriada sem migração manual
    rule_id = ops.save_threshold_rule(tconn, {"name": "Toda RAM", "item_keys": ["metric|ram"], "warn": 85, "crit": 92}, created_by="ana")
    saved = next(r for r in ops.list_threshold_rules(tconn) if r["id"] == rule_id)
    assert saved["item_keys"] == "metric|ram" and saved["item_pattern"] == ".*"
    stamp = ops.utc_stamp()
    ops.upsert_problems(tconn, [{"problem_key": "m:1|disk|/srv", "machine_id": 1, "client_id": 1, "snmp_target_name": "",
                                 "item_key": "disk|/srv", "label": "SRV · Disco", "severity": "WARN", "code": "disk_warn:/srv",
                                 "detail": "Disco /srv em 85%", "suggestion": "", "first_seen": stamp, "last_seen": stamp}])
    tconn.execute("CREATE TABLE IF NOT EXISTS agent_registrations(machine_id INTEGER, monitoring_rules_json TEXT)")
    tconn.execute("INSERT INTO agent_registrations VALUES (1, %s)", ('{"service_rules":[{"name":"sshd","enabled":true}]}',))
    from telemetry import ensure_telemetry_schema
    ensure_telemetry_schema(tconn)
    plugins = [{"name": "Ping Local", "status": "OK", "metrics": [
        {"name": "ping_loss_percent", "value": 2, "unit": "%", "warn": 20, "crit": 50, "dir": "max"},
        {"name": "ping_rtt_ms", "value": 12, "unit": "ms"},
    ]}, {"name": "Backup", "status": "OK", "metrics": [
        {"name": "last_backup_hours", "value": 30, "unit": "h", "warn": 24, "crit": 48, "dir": "min"},
    ]}, {"name": "Texto", "status": "OK", "metrics": [{"name": "estado", "value": "ativo"}]}]
    tconn.execute("INSERT INTO telemetry_latest(machine_id,client_id,collected_at,received_at,payload_json) VALUES (1,1,'x','x',%s)",
                  (json.dumps({"local_plugins": plugins}),))
    keys = dict(ops.known_threshold_items(tconn))
    assert keys["metric|cpu"] == "CPU (%)" and keys["disk|*"].startswith("Todos os discos")
    assert keys["disk|/srv"] == "Disco /srv"
    # Só itens numéricos: serviços/processos (só estado) ficam fora; métricas de plugins/scripts entram.
    assert "service|sshd" not in keys
    assert keys["plugin|Ping Local::ping_loss_percent"] == "Plugin Ping Local · ping_loss_percent"
    assert keys["plugin|Backup::last_backup_hours"] == "Plugin Backup · last_backup_hours · menor é pior"
    assert "plugin|Ping Local::ping_rtt_ms" in keys and "plugin|Texto::estado" not in keys


def test_plugin_metric_rules_apply_to_any_host_and_skip_hosts_without_item():
    base = {"priority": 100, "client_id": None, "host_pattern": "", "tag": "", "direction": "max", "enabled": True}
    loss = dict(base, name="Perda ping 10/30", item_keys=["plugin|Ping Local::ping_loss_percent"], item_pattern=".*", warn=10, crit=30)
    plugins = [{"name": "Ping Local", "status": "WARN", "summary": "perda 12%", "metrics": [
        {"name": "ping_loss_percent", "value": 12, "warn": 5, "crit": 50, "dir": "max"},
        {"name": "ping_rtt_ms", "value": 20, "warn": 100, "crit": 500},
    ]}, {"name": "Outro", "status": "WARN", "summary": "x", "metrics": [
        {"name": "ping_loss_percent", "value": 12, "warn": 5, "crit": 50},
    ]}]
    stamp = ops.utc_stamp()
    p1 = ops.plugin_problem(1, 1, "Ping Local", "WARN", "perda 12%", host_label="PC-1", stamp=stamp, metrics=plugins[0]["metrics"])
    p2 = ops.plugin_problem(2, 1, "Outro", "WARN", "x", host_label="PC-2", stamp=stamp, metrics=plugins[1]["metrics"])
    assert p1["metric_keys"] == ["plugin|Ping Local::ping_loss_percent"] and p1["value"] == 12.0
    # Regex avançado também alcança a métrica do plugin
    regex_rule = dict(base, name="regex plugin", item_pattern="ping_loss", item_keys="", warn=1, crit=2)
    out = ops.apply_threshold_rules([p1], [regex_rule])
    assert out[0]["severity"] == "CRIT" and out[0]["threshold_source"] == "regex plugin"
    out = ops.apply_threshold_rules([p1, p2], [loss])
    # PC-1 tem a métrica (12 ≥ 10 → WARN); "Outro" é outro plugin → regra ignorada
    assert [p["severity"] for p in out] == ["WARN", "WARN"]
    assert out[0]["threshold_source"] == "Perda ping 10/30" and "threshold_source" not in out[1]
    # Regra do plugin inteiro ("plugin|Ping Local") vale para qualquer métrica numérica dele
    whole = dict(base, name="plugin todo", item_keys=["plugin|Ping Local"], item_pattern=".*", warn=99, crit=100)
    assert ops.apply_threshold_rules([p1], [whole])[0]["severity"] == "OK"
    # Métrica sem estado ruim não vira problema (direção e limiares do check respeitados)
    assert ops.plugin_driving_metrics("Ping Local", [{"name": "ok", "value": 1, "warn": 5, "crit": 10}]) == []


def test_threshold_rule_overrides_effective_limits_per_host(tconn):
    ops.ensure_operations_schema(tconn)
    ops.save_threshold_rule(tconn, {"name": "Discos 75/88", "item_keys": ["disk|*"], "warn": 75, "crit": 88}, created_by="ana")
    ops.save_threshold_rule(tconn, {"name": "Perda ping 10/30", "item_keys": ["plugin|Ping Local::ping_loss_percent"],
                                    "warn": 10, "crit": 30}, created_by="ana")
    ops.save_threshold_rule(tconn, {"name": "RAM 85/92", "item_keys": ["metric|ram"], "warn": 85, "crit": 92}, created_by="ana")
    payload = {
        "cpu": {"percent": 10}, "memory": {"percent": 50, "swap_percent": 0}, "tcp_connections": {"total": 10},
        "disks": [{"mountpoint": "/", "percent": 50}, {"mountpoint": "C:", "percent": 50}],
        "local_plugins": [{"name": "Ping Local", "status": "OK", "metrics": [
            {"name": "ping_loss_percent", "value": 12, "warn": 20, "crit": 50, "dir": "max"}]},
            {"name": "Backup", "status": "OK", "metrics": [{"name": "last_backup_hours", "value": 30}]}],
    }
    ov = ops.threshold_rule_overrides(tconn, payload, client_id=1, host_label="PC-1", tags=[])
    assert ov["item_rules"]["system:ram"] == {"warn": 85.0, "crit": 92.0}
    assert ov["item_rules"]["plugin_metric:Ping Local::ping_loss_percent"] == {"warn": 10.0, "crit": 30.0}
    assert ov["disk_thresholds"] == {"/": {"warn": 75.0, "crit": 88.0}, "C:": {"warn": 75.0, "crit": 88.0}}
    assert sorted(ov["sources"]) == ["Discos 75/88", "Perda ping 10/30", "RAM 85/92"]
    # Host sem CPU, disco e plugin: só o que ele reporta recebe a regra
    ov2 = ops.threshold_rule_overrides(tconn, {"memory": {"percent": 50}}, client_id=1, host_label="SRV", tags=[])
    assert set(ov2["item_rules"]) == {"system:ram"} and ov2["disk_thresholds"] == {}
    # Regra de cliente só vale para aquele cliente
    ops.save_threshold_rule(tconn, {"name": "Banco RAM", "client_id": 7, "item_keys": ["metric|ram"], "warn": 99, "crit": 99.9}, created_by="ana")
    assert ops.threshold_rule_overrides(tconn, {"memory": {"percent": 50}}, client_id=1, host_label="SRV", tags=[])["item_rules"]["system:ram"]["warn"] == 85.0
    assert ops.threshold_rule_overrides(tconn, {"memory": {"percent": 50}}, client_id=7, host_label="SRV", tags=[])["item_rules"]["system:ram"]["warn"] == 99.0


def test_global_threshold_rule_drives_health_disk_and_plugin(tconn):
    from telemetry import apply_agent_item_rules, apply_global_threshold_rules, evaluate_telemetry_health
    ops.ensure_operations_schema(tconn)
    ops.save_threshold_rule(tconn, {"name": "Discos 70/90", "item_keys": ["disk|*"], "warn": 70, "crit": 90}, created_by="ana")
    ops.save_threshold_rule(tconn, {"name": "Perda ping 10/30", "item_keys": ["plugin|Ping Local::ping_loss_percent"],
                                    "warn": 10, "crit": 30}, created_by="ana")
    payload = {
        "cpu": {"percent": 5}, "memory": {"percent": 30}, "tcp_connections": {"total": 5},
        "disks": [{"mountpoint": "/", "percent": 75, "device": "/dev/sda1"}],
        "local_plugins": [{"name": "Ping Local", "status": "OK", "summary": "ok", "metrics": [
            {"name": "ping_loss_percent", "value": 12, "warn": 20, "crit": 50, "dir": "max"}]}],
    }
    rules = {"disk_rules": [{"mountpoint": "/", "warn": 90, "crit": 95}]}  # máquina mais permissiva: a regra vence
    merged = apply_global_threshold_rules(tconn, None, payload, rules, 1, 1)
    filtered = apply_agent_item_rules(payload, merged)
    assert filtered["local_plugins"][0]["status"] == "WARN"
    assert filtered["local_plugins"][0]["metrics"][0]["warn"] == 10
    overall, alerts, _summary = evaluate_telemetry_health(
        payload, {"cpu_warn": 80, "cpu_crit": 95, "ram_warn": 80, "ram_crit": 95,
                  "disk_warn": 90, "disk_crit": 95, "tcp_warn": 1000, "tcp_crit": 5000}, [], [], merged)
    codes = {a["code"] for a in alerts}
    assert "disk_warn:/" in codes and overall == "WARN"
    # Sem regras, nada muda
    assert apply_global_threshold_rules(tconn, None, {"memory": {"percent": 1}}, {}, 1, 1) == {}
