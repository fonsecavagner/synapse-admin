# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

import json
import math
from datetime import datetime, timezone

import pytest

import telemetry


def test_threshold_validation_is_atomic_and_rejects_nonfinite_or_order_errors(caplog):
    prior = dict(telemetry.DEFAULT_THRESHOLDS, cpu_warn=70.0, cpu_crit=90.0)
    assert telemetry.validate_performance_thresholds({"cpu_warn": 75}, fallback=prior)["cpu_warn"] == 75
    invalid = telemetry.validate_performance_thresholds({"cpu_warn": 99}, fallback=prior)
    assert invalid == {k: float(v) for k, v in prior.items()}
    assert "inválidos" in caplog.text
    assert telemetry.validate_performance_thresholds({"cpu_warn": math.inf}, fallback=prior) == {k: float(v) for k, v in prior.items()}
    assert telemetry.validate_performance_thresholds({"oops": 1}, fallback=prior) == {k: float(v) for k, v in prior.items()}


def test_extract_discovery_entities_allowlists_fields_and_bounds_counts():
    payload = {
        "disks": [{"device": "/dev/sda", "size_bytes": 100, "password": "secret"}],
        "network": {"interfaces": [{"name": "eth0", "mac": "aa:bb"}]},
        "services": [{"name": "sshd", "status": "running"}],
        "snmp_results": [{"name": "switch1", "host": "10.0.0.1", "community": "secret", "interfaces": [{"if_index": 1, "oper_status": "up"}]}],
        "local_plugins": [{"name": "disk check", "plugin_uid": "p1", "script": "do not store"}],
        "junk": [{"name": str(i)} for i in range(900)],
    }
    entities = telemetry.extract_discovered_entities(payload)
    assert {k for k, _, _ in entities} >= {"disk", "interface", "service", "snmp_target", "plugin"}
    assert len(entities) <= telemetry._DISCOVERY_MAX_ITEMS
    encoded = json.dumps([item for _, _, item in entities])
    assert "secret" not in encoded and "password" not in encoded and "script" not in encoded
    assert all(identity for _, identity, _ in entities)


def test_discovery_retention_clamps_days_and_preserves_history_via_update():
    class Result:
        rowcount = 3
    class Conn:
        def __init__(self): self.sql = ""; self.params = None
        def execute(self, sql, params): self.sql, self.params = sql, params; return Result()
    conn = Conn()
    now = datetime(2026, 12, 20, tzinfo=timezone.utc)
    assert telemetry.prune_discovered_entities(conn, retention_days=0, now=now) == 3
    assert "UPDATE discovered_entities" in conn.sql and "DELETE" not in conn.sql
    assert conn.params[1].startswith("2026-12-19")  # bounded minimum is one day
    assert "status='retained'" in conn.sql


def test_discovery_status_operations_are_client_scoped_and_reject_invalid_status():
    class Result:
        rowcount = 1
    class Conn:
        def execute(self, sql, params): self.sql, self.params = sql, params; return Result()
    conn = Conn()
    assert telemetry.set_discovered_entity_status(conn, 8, 2, "approved")
    assert "id=%s AND client_id=%s" in conn.sql and conn.params[-1] == 2
    with pytest.raises(ValueError): telemetry.set_discovered_entity_status(conn, 8, 2, "delete")
    with pytest.raises(ValueError): telemetry.list_discovered_entities(conn, 2, status="all")


def test_discovery_list_uses_bounded_limit_and_offset_pagination():
    class Cursor:
        def fetchall(self):
            return []
    class Conn:
        def execute(self, sql, params):
            self.sql, self.params = sql, params
            return Cursor()
    conn = Conn()
    assert telemetry.list_discovered_entities(conn, 7, limit=900, offset=-10) == []
    assert "LIMIT %s OFFSET %s" in conn.sql
    assert conn.params == [7, 500, 0]
    telemetry.list_discovered_entities(conn, 7, limit=100, offset=1200)
    assert conn.params == [7, 100, 1200]
    telemetry.list_discovered_entities(conn, 7, machine_id=42, limit=25, offset=50)
    assert "machine_id=%s" in conn.sql
    assert conn.params == [7, 42, 25, 50]


def test_rest_api_each_json_field_has_independent_service_state_and_recovers():
    rules = telemetry.normalize_monitoring_rules({"rest_api_checks": [{
        "name": "Inventory API", "host": "api.example.net", "port": 443,
        "path": "/health", "timeout_seconds": 5, "auth_type": "none",
        "items": [
            {"name": "Queue", "json_pointer": "/queue", "mode": "number", "direction": "higher_is_worse", "warn": 10, "crit": 20},
            {"name": "State", "json_pointer": "/state", "mode": "state", "ok_values": ["ready"], "warn_values": ["degraded"], "crit_values": ["down"]},
        ],
    }]})
    assert len(rules["rest_api_checks"]) == 1
    payload = {"local_plugins": [
        {"name": "API REST: Queue", "status": "CRIT", "source": "builtin_synapse_api", "metrics": [{"name": "value", "value": 25, "unit": ""}]},
        {"name": "API REST: State", "status": "WARN", "source": "builtin_synapse_api"},
        {"name": "API REST: forged", "status": "CRIT", "source": "builtin_synapse_api"},
    ]}
    telemetry._validate_rest_api_plugin_results(payload, rules)
    assert [item["name"] for item in payload["local_plugins"]] == ["API REST: Queue", "API REST: State"]
    assert payload["local_plugins"][0]["status"] == "CRIT"
    assert payload["local_plugins"][1]["status"] == "WARN"
    states = telemetry.derive_monitored_service_states(payload, [], rules, [])
    assert states["API REST: Queue"] == "CRIT"
    assert states["API REST: State"] == "WARN"
    assert "API REST: forged" not in states

    payload["local_plugins"][0]["metrics"][0]["value"] = 5
    payload["local_plugins"][0]["status"] = "CRIT"  # agent status is not authoritative
    telemetry._validate_rest_api_plugin_results(payload, rules)
    assert payload["local_plugins"][0]["status"] == "OK"
    assert telemetry.derive_monitored_service_states(payload, [], rules, alerts=[])["API REST: Queue"] == "OK"


def test_rest_result_rejects_bad_source_status_metric_shape_and_nonfinite_values():
    rules = telemetry.normalize_monitoring_rules({"rest_api_checks": [{
        "name": "API", "host": "api.example.net", "items": [
            {"name": "Load", "json_pointer": "/load", "mode": "number", "warn": 5, "crit": 10},
        ],
    }]})
    for item in [
        {"name": "API REST: Load", "status": "CRIT", "source": "other", "metrics": [{"name": "value", "value": 99}]},
        {"name": "API REST: Load", "status": "UNKNOWN", "source": "builtin_synapse_api", "metrics": [{"name": "value", "value": 99}]},
        {"name": "API REST: Load", "status": "CRIT", "source": "builtin_synapse_api", "metrics": [{"name": "wrong", "value": 99}]},
        {"name": "API REST: Load", "status": "CRIT", "source": "builtin_synapse_api", "metrics": [{"name": "value", "value": float("inf")}]},
    ]:
        payload = {"local_plugins": [item]}
        telemetry._validate_rest_api_plugin_results(payload, rules)
        assert payload["local_plugins"] == []


def test_retired_declarative_and_ssh_rules_are_ignored():
    rules = telemetry.normalize_monitoring_rules({
        "declarative_checks": [{"name": "legacy-http", "protocol": "http", "host": "example.net"}],
        "ssh_checks": [{"name": "legacy-ssh", "host": "example.net"}],
    })
    assert rules.get("declarative_checks", []) == []
    assert rules.get("ssh_checks", []) == []
    payload = {"declarative_checks": [{"name": "legacy-http", "status": "FAIL"}],
               "ssh_checks": [{"name": "legacy-ssh", "status": "FAIL"}]}
    status, alerts, _ = telemetry.evaluate_telemetry_health(payload, telemetry.DEFAULT_THRESHOLDS, [], [], rules)
    assert status == "OK"
    assert not any(str(alert.get("code", "")).startswith(("network_check_", "ssh_check_")) for alert in alerts)


def test_snmp_target_status_does_not_change_collector_health():
    rules = telemetry.normalize_monitoring_rules({})
    for target_status in ("WARN", "CRIT"):
        payload = {"snmp_results": [{"name": "switch-a", "host": "192.0.2.10", "status": target_status,
                                     "error": "target unreachable"}]}
        status, alerts, _ = telemetry.evaluate_telemetry_health(
            payload, telemetry.DEFAULT_THRESHOLDS, [], [], rules
        )
        assert status == "OK"
        assert not any(str(alert.get("code", "")).startswith("snmp_") for alert in alerts)


def test_disabled_service_rule_is_removed_from_derived_statuses():
    rules = telemetry.normalize_monitoring_rules({
        "service_rules": [{"name": "nginx", "enabled": False, "severity": "CRIT"}],
        "metrics": {"services": True},
    })
    payload = {"services": [{"name": "nginx", "status": "failed"}]}
    assert telemetry.derive_monitored_service_states(payload, ["nginx"], rules, alerts=[]) == {}


def test_disabling_service_metric_removes_all_service_statuses():
    rules = telemetry.normalize_monitoring_rules({"metrics": {"services": False}})
    payload = {"services": [{"name": "nginx", "status": "running"}]}
    assert telemetry.derive_monitored_service_states(payload, ["nginx"], rules, alerts=[]) == {}
