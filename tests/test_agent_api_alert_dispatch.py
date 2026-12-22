# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from agent_api import _has_external_alert_transition


def test_persistent_alerts_without_state_transition_are_not_dispatchable():
    assert not _has_external_alert_transition({
        "previous_status": "WARN",
        "overall_status": "WARN",
        "alerts": [{"level": "WARN", "code": "cpu_warn", "message": "CPU elevada"}],
    })


def test_machine_service_and_snmp_transitions_remain_dispatchable():
    assert _has_external_alert_transition({"previous_status": "OK", "overall_status": "CRIT"})
    assert _has_external_alert_transition({"previous_status": "OK", "overall_status": "OK", "service_transitions": [{"new_status": "CRIT"}]})
    assert _has_external_alert_transition({"previous_status": "OK", "overall_status": "OK", "snmp_transitions": [{"new_status": "WARN"}]})
