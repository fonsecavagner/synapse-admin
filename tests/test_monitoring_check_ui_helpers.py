# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

import json
from contextlib import contextmanager

import pytest

from monitoring_check_templates import (
    build_rest_api_check,
    merge_rest_api_check,
    normalize_rest_api_checks,
)
from monitoring_discovery_ui import discovery_host_pairs, filter_discovered_entities, filter_unmonitored_entities


def test_discovery_selector_filters_client_then_host_and_rejects_out_of_scope_client():
    rows = [
        {"client_id": 1, "machine_id": 10, "identity": "eth0"},
        {"client_id": 1, "machine_id": 11, "identity": "sda"},
        {"client_id": 2, "machine_id": 20, "identity": "sshd"},
        {"client_id": 3, "machine_id": 30, "identity": "hidden"},
        {"client_id": "bad", "machine_id": 30, "identity": "bad"},
    ]
    accessible = {1, 2}
    client_rows = filter_discovered_entities(rows, accessible_client_ids=accessible, client_id=1)
    assert {r["identity"] for r in client_rows} == {"eth0", "sda"}
    host_rows = filter_discovered_entities(client_rows, accessible_client_ids=accessible, client_id=1, machine_id=11)
    assert [r["identity"] for r in host_rows] == ["sda"]
    assert filter_discovered_entities(rows, accessible_client_ids=accessible, client_id=3) == []
    assert discovery_host_pairs(client_rows) == [(1, 10), (1, 11)]


def test_discovery_shows_only_disabled_or_new_entities_not_active_items():
    rows = [
        {"kind": "service", "identity": "sshd"},
        {"kind": "service", "identity": "nginx"},
        {"kind": "disk", "identity": "/"},
        {"kind": "disk", "identity": "/data"},
        {"kind": "interface", "identity": "eth0"},
        {"kind": "plugin", "identity": "p-active", "payload": {"plugin_uid": "p-active"}},
        {"kind": "plugin", "identity": "p-new", "payload": {"plugin_uid": "p-new"}},
        {"kind": "snmp_target", "identity": "switch-a"},
        {"kind": "snmp_target", "identity": "switch-new"},
        {"kind": "network_check", "identity": "old-http"},
        {"kind": "ssh_check", "identity": "old-ssh"},
    ]
    rules = {
        "metrics": {"services": True, "disks": True, "network": True},
        "service_rules": [{"name": "nginx", "enabled": False}],
        "declarative_checks": [{"name": "old-http"}], "ssh_checks": [{"name": "old-ssh"}],
        "disk_rules": [{"mountpoint": "/data", "enabled": False}],
    }
    visible = filter_unmonitored_entities(
        rows, monitoring_rules=rules, monitored_services=["sshd"],
        active_plugin_ids=["p-active"], active_snmp_targets=["switch-a"],
    )
    assert {(row["kind"], row["identity"]) for row in visible} == {
        ("service", "nginx"), ("disk", "/data"), ("plugin", "p-new"), ("snmp_target", "switch-new"),
        ("network_check", "old-http"), ("ssh_check", "old-ssh"),
    }


def _rest_item(name="Latency"):
    return {"name": name, "json_pointer": "/data/latency_ms", "mode": "number", "warn": 250, "crit": 500, "direction": "higher_is_worse", "unit": "ms"}


def test_rest_builder_creates_independent_checks_and_keeps_credentials_out_of_persisted_policy():
    built = build_rest_api_check(
        name="Health API", host="api.example.net", path="/v1/health", auth_type="bearer",
        token="rest-secret", items=[_rest_item(), {
            "name": "Status", "json_pointer": "/data/status", "mode": "state",
            "ok_values": "ready,healthy", "warn_values": ["degraded"], "crit_values": "down",
        }],
    )
    assert built["allowed_hosts"] == ["api.example.net"]
    assert built["method"] == "GET" and built["protocol"] == "https"
    assert built["items"][0]["crit"] == 500.0
    assert built["items"][1]["ok_values"] == ["ready", "healthy"]
    assert built["credential"] == {"token": "rest-secret"}
    policy = dict(built)
    policy.pop("credential")
    policy["credential_encrypted"] = "ciphertext"
    assert "rest-secret" not in json.dumps(normalize_rest_api_checks([policy]))


@pytest.mark.parametrize("kwargs", [
    {"host": "https://api.example.net"},
    {"path": "/v1/health?token=secret"},
    {"port": True},
    {"allow_private": 1},
])
def test_rest_builder_rejects_unsafe_url_query_boolean_or_private_opt_in(kwargs):
    values = {"name": "API", "host": "api.example.net", "items": [_rest_item()]}
    values.update(kwargs)
    with pytest.raises(ValueError):
        build_rest_api_check(**values)


def test_rest_builder_rejects_invalid_pointer_limits_overlaps_and_duplicate_names():
    for item in [
        dict(_rest_item(), json_pointer="/bad~2pointer"),
        dict(_rest_item(), warn=True),
        dict(_rest_item(), warn=600, crit=500),
        {"name": "State", "json_pointer": "/status", "mode": "state", "ok_values": "up", "warn_values": "up", "crit_values": "down"},
    ]:
        with pytest.raises(ValueError):
            build_rest_api_check(name="API", host="api.example.net", items=[item])
    with pytest.raises(ValueError, match="exclusivo"):
        build_rest_api_check(name="API", host="api.example.net", items=[_rest_item(), _rest_item("latency")])


def test_rest_merge_is_idempotent_and_rejects_conflicting_group_names():
    policy = build_rest_api_check(name="API health", host="api.example.net", items=[_rest_item()])
    policy.pop("credential")
    policy["credential_encrypted"] = ""
    merged, added = merge_rest_api_check([], policy)
    assert added and len(merged) == 1
    assert merge_rest_api_check(merged, policy) == (merged, False)
    with pytest.raises(ValueError, match="Já existe"):
        merge_rest_api_check(merged, dict(policy, host="other.example.net", allowed_hosts=["other.example.net"]))
