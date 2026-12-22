# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from monitoring_ui import _build_configured_snmp_rows


def test_configured_snmp_row_inherits_client_metadata_from_its_collector():
    rows = _build_configured_snmp_rows(
        [{"machine_id": 7, "client_id": 41, "client_label": "Empresa Alfa"}],
        {7: [{"name": "switch-01", "host": "192.0.2.10", "target_machine_id": 90}]},
        [],
    )

    assert len(rows) == 1
    assert rows[0]["client_id"] == 41
    assert rows[0]["client_label"] == "Empresa Alfa"
    assert rows[0]["target_machine_id"] == 90
    assert rows[0]["status"] == "UNKNOWN"


def test_snmp_inventory_keeps_observed_values_and_fills_missing_client_metadata():
    rows = _build_configured_snmp_rows(
        [{"machine_id": 7, "client_id": 41, "client_label": "Empresa Alfa"}],
        {7: [{"name": "switch-01", "host": "192.0.2.10", "target_machine_id": 90}]},
        [{
            "collector_machine_id": 7,
            "target_name": "SWITCH-01",
            "target_host": "192.0.2.10",
            "status": "WARN",
            "cpu_percent": 82,
        }],
    )

    assert rows[0]["client_id"] == 41
    assert rows[0]["client_label"] == "Empresa Alfa"
    assert rows[0]["status"] == "WARN"
    assert rows[0]["cpu_percent"] == 82


def test_target_payload_cannot_override_the_registered_collectors_tenant():
    rows = _build_configured_snmp_rows(
        [{"machine_id": 7, "client_id": 41, "client_label": "Empresa Alfa"}],
        {7: [{
            "name": "switch-01", "host": "192.0.2.10", "target_machine_id": 90,
            "client_id": 42, "client_label": "Empresa Beta",
        }]},
        [],
    )

    assert rows[0]["client_id"] == 41
    assert rows[0]["client_label"] == "Empresa Alfa"
