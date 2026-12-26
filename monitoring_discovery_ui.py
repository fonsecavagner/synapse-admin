# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Pure helpers for the client → host → entity discovery-review selectors."""
from __future__ import annotations

from typing import Any
from collections.abc import Iterable


def filter_discovered_entities(
    rows: Iterable[dict[str, Any]],
    *,
    accessible_client_ids: set[int] | None,
    client_id: int | None = None,
    machine_id: int | None = None,
) -> list[dict[str, Any]]:
    """Filter only entities within caller scope and the currently selected path."""
    if client_id is not None and accessible_client_ids is not None and int(client_id) not in accessible_client_ids:
        return []
    filtered = []
    for row in rows:
        try:
            row_client = int(row.get("client_id") or 0)
            row_machine = int(row.get("machine_id") or 0)
        except (TypeError, ValueError, OverflowError):
            continue
        if accessible_client_ids is not None and row_client not in accessible_client_ids:
            continue
        if client_id is not None and row_client != int(client_id):
            continue
        if machine_id is not None and row_machine != int(machine_id):
            continue
        filtered.append(row)
    return filtered


def discovery_host_pairs(rows: Iterable[dict[str, Any]]) -> list[tuple[int, int]]:
    """Return distinct client/machine pairs which actually have discoveries."""
    pairs: set[tuple[int, int]] = set()
    for row in rows:
        try:
            client_id = int(row.get("client_id") or 0)
            machine_id = int(row.get("machine_id") or 0)
        except (TypeError, ValueError, OverflowError):
            continue
        if client_id > 0 and machine_id > 0:
            pairs.add((client_id, machine_id))
    return sorted(pairs)


def filter_unmonitored_entities(
    rows: Iterable[dict[str, Any]],
    *,
    monitoring_rules: dict[str, Any],
    monitored_services: Iterable[str] = (),
    active_plugin_ids: Iterable[str] = (),
    active_snmp_targets: Iterable[str] = (),
) -> list[dict[str, Any]]:
    """Return only discovered rows that are not currently included in a host policy."""
    metrics = monitoring_rules.get("metrics") if isinstance(monitoring_rules.get("metrics"), dict) else {}
    service_names = {str(name).strip().casefold() for name in monitored_services if str(name).strip()}
    service_rules = {
        str(item.get("name") or "").strip().casefold(): bool(item.get("enabled", True))
        for item in monitoring_rules.get("service_rules", []) if isinstance(item, dict)
    }
    disk_rules = {
        str(item.get("mountpoint") or "").strip().casefold(): bool(item.get("enabled", True))
        for item in monitoring_rules.get("disk_rules", []) if isinstance(item, dict)
    }
    active_checks = set()
    for group in monitoring_rules.get("rest_api_checks", []):
        if isinstance(group, dict) and group.get("enabled", True):
            active_checks.update(f"api rest: {str(item.get('name') or '').strip()}".casefold() for item in group.get("items", []) if isinstance(item, dict))
    plugins = {str(value).strip().casefold() for value in active_plugin_ids if str(value).strip()}
    snmp_targets = {str(value).strip().casefold() for value in active_snmp_targets if str(value).strip()}
    result: list[dict[str, Any]] = []
    for row in rows:
        kind = str(row.get("kind") or "").strip().casefold()
        identity = str(row.get("identity") or "").strip()
        key = identity.casefold()
        payload = row.get("payload") if isinstance(row.get("payload"), dict) else {}
        monitored = False
        if kind == "disk":
            monitored = bool(metrics.get("disks", True)) and disk_rules.get(key, True)
        elif kind == "interface":
            monitored = bool(metrics.get("network", True))
        elif kind == "service":
            monitored = bool(metrics.get("services", True)) and service_rules.get(key, key in service_names)
        elif kind == "plugin":
            plugin_name = str(payload.get("plugin_uid") or identity).casefold()
            monitored = plugin_name in plugins
        elif kind == "snmp_target":
            monitored = key in snmp_targets
        if not monitored:
            result.append(row)
    return result
