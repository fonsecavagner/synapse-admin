# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

import json

from telemetry import discover_client_monitoring_items


def test_agent_network_interfaces_have_combined_rx_tx_item():
    machines = [
        {
            "machine_id": 12,
            "client_machine_number": 4,
            "machine_name": "edge-agent",
            "latest": {
                "payload_json": json.dumps(
                    {
                        "network": {
                            "interfaces": [
                                {"name": "eth0", "bytes_recv": 2_097_152, "bytes_sent": 3_145_728},
                                {"name": "wlan0", "bytes_recv": 1_048_576, "bytes_sent": 524_288},
                            ]
                        }
                    }
                ),
                "collected_at": "2026-12-18T12:00:00Z",
            },
        }
    ]

    items = discover_client_monitoring_items(machines, [])
    combined = [item for item in items if item["source_kind"] == "net_interface_traffic"]

    assert {item["source_key"] for item in combined} == {"eth0", "wlan0"}
    assert all(item["suggested_style"] == "line" for item in combined)
    assert all("RX + TX" in item["item_name"] for item in combined)


def test_snmp_interfaces_have_combined_rx_tx_item_disambiguated_by_ifindex():
    snmp_rows = [
        {
            "target_name": "switch-a",
            "target_host": "192.0.2.10",
            "status": "OK",
            "collector_machine_id": 12,
            "interfaces_json": json.dumps(
                [
                    {"name": "uplink", "index": 3, "oper_status": "up", "speed_mbps": 1000, "in_octets": 2_097_152, "out_octets": 3_145_728},
                    {"name": "uplink", "index": 7, "oper_status": "up", "speed_mbps": 1000, "in_octets": 4_194_304, "out_octets": 5_242_880},
                ]
            ),
        }
    ]

    items = discover_client_monitoring_items([], snmp_rows)
    combined = [item for item in items if item["source_kind"] == "snmp_interface_traffic"]

    assert {item["source_key"] for item in combined} == {"uplink|ifIndex=3", "uplink|ifIndex=7"}
    assert all(item["suggested_style"] == "line" for item in combined)
    assert all("RX + TX" in item["item_name"] for item in combined)
