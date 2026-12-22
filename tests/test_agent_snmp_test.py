# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

import pytest

from telemetry import validate_snmp_test_payload


def sample_payload():
    return {
        "snmp_test_only": True,
        "snmp_test_id": "snmp-test-1",
        "agent_version": "test",
        "os": "linux",
        "arch": "amd64",
        "collected_at": "2026-12-21T00:00:00Z",
        "snmp_results": [{"name": "diagnostico", "host": "192.0.2.10", "version": "v2c", "status": "OK", "sys_name": "switch-1"}],
    }


def test_accepts_exactly_one_real_snmp_result():
    test_id, result = validate_snmp_test_payload(sample_payload())
    assert test_id == "snmp-test-1"
    assert result["sys_name"] == "switch-1"


def test_accepts_web_result_as_boolean_without_any_measurements():
    payload = {
        "snmp_test_only": True,
        "snmp_test_id": "web-test-1",
        "snmp_test_success": False,
        "agent_version": "test",
        "os": "linux",
        "arch": "amd64",
        "collected_at": "2026-12-21T00:00:00Z",
    }
    test_id, result = validate_snmp_test_payload(payload)
    assert test_id == "web-test-1"
    assert result == {"status": "CRIT"}


@pytest.mark.parametrize("mutation", [
    lambda p: p.update(cpu={"percent": 25}),
    lambda p: p.update(snmp_results=p["snmp_results"] * 2),
    lambda p: p.update(snmp_test_id=""),
    lambda p: p["snmp_results"][0].update(status="UP"),
    lambda p: p["snmp_results"][0].update(host=""),
])
def test_rejects_mixed_or_invalid_one_shot_payload(mutation):
    payload = sample_payload()
    mutation(payload)
    with pytest.raises(ValueError):
        validate_snmp_test_payload(payload)
