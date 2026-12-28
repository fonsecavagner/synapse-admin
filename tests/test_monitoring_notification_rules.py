# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

import unittest
from unittest.mock import patch
from pathlib import Path

from source_guard import squash_source
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from monitoring_notifications import (
    _alert_notification_item,
    _in_maintenance_window,
    _notification_batch_ready,
    _coalesce_notification_events,
    _notification_batch_matches_state,
    _send_event_batch,
    _should_notify_transition,
    _snmp_generic_item_keys,
    normalize_monitoring_alert_config,
    resolve_notification_rule,
    snmp_generic_item_rule_key,
)
from monitoring_ui import _build_agent_editor_machine_entries, _build_notification_rule_item_options, _pending_notification_duplicate_ids
from datetime import UTC


class MonitoringNotificationRuleTests(unittest.TestCase):
    def test_rule_ids_are_unique_five_digits_and_legacy_conversion_is_deterministic(self):
        cfg = normalize_monitoring_alert_config({"notification_rules": [
            {"id": "legacy-uuid-value", "scope": "host"},
            {"scope": "host"},
            {"scope": "host"},
        ]})
        ids = [rule["id"] for rule in cfg["notification_rules"]]
        self.assertEqual(len(set(ids)), len(ids))
        for rule_id in ids:
            self.assertRegex(rule_id, r"^\d{5}$")
        converted_again = normalize_monitoring_alert_config({"notification_rules": [{"id": "legacy-uuid-value", "scope": "host"}]})
        self.assertEqual(ids[0], converted_again["notification_rules"][0]["id"])

    def test_duplicate_rule_id_is_regenerated_and_dependencies_safely_validated(self):
        cfg = normalize_monitoring_alert_config({"notification_rules": [
            {"id": "same", "scope": "host"},
            {"id": "same", "scope": "host", "depends_on": ["same", "missing"]},
            {"id": "third", "scope": "host", "depends_on": ["same"]},
        ]})
        first, second, third = cfg["notification_rules"]
        self.assertNotEqual(first["id"], second["id"])
        self.assertEqual(second["depends_on"], [])
        self.assertEqual(third["depends_on"], [])

    def test_rule_auto_ticket_is_opt_in_and_persisted(self):
        defaults = normalize_monitoring_alert_config({"notification_rules": [{"scope": "host"}]})
        self.assertFalse(defaults["notification_rules"][0]["auto_ticket"])
        enabled = normalize_monitoring_alert_config({"notification_rules": [{"scope": "host", "auto_ticket": True}]})
        self.assertTrue(enabled["notification_rules"][0]["auto_ticket"])

    def test_dependency_cycle_is_ignored(self):
        cfg = normalize_monitoring_alert_config({"notification_rules": [
            {"id": "a", "scope": "host", "depends_on": ["b"]},
            {"id": "b", "scope": "host", "depends_on": ["a"]},
        ]})
        self.assertEqual([rule["depends_on"] for rule in cfg["notification_rules"]], [[], []])

    def test_maintenance_window_handles_normal_overnight_and_disabled(self):
        from datetime import datetime, timezone
        cfg = {"maintenance_enabled": True, "maintenance_start": "23:00", "maintenance_end": "01:00"}
        self.assertTrue(_in_maintenance_window(cfg, datetime(2026, 12, 20, 23, 30, tzinfo=UTC)))
        self.assertTrue(_in_maintenance_window(cfg, datetime(2026, 12, 20, 0, 30, tzinfo=UTC)))
        self.assertFalse(_in_maintenance_window(cfg, datetime(2026, 12, 20, 12, 0, tzinfo=UTC)))
        cfg["maintenance_enabled"] = False
        self.assertFalse(_in_maintenance_window(cfg, datetime(2026, 12, 20, 23, 30, tzinfo=UTC)))

    def test_legacy_service_rule_migrates_in_memory_to_generic_item(self):
        cfg = normalize_monitoring_alert_config({
            "notification_rules": [{
                "id": "legacy-1", "scope": "service", "service_name": "nginx",
                "machine_id": 12, "delivery_mode": "immediate",
            }]
        })
        rule = cfg["notification_rules"][0]
        self.assertEqual(rule["scope"], "item")
        self.assertEqual(rule["selected_items"], ["service|nginx"])
        resolved = resolve_notification_rule(
            cfg, machine_id=12, target_kind="service", target_name="nginx", service_name="nginx"
        )
        self.assertEqual(resolved["id"], rule["id"])
        self.assertRegex(rule["id"], r"^\d{5}$")

    def test_one_rule_can_match_multiple_distinct_items(self):
        cfg = normalize_monitoring_alert_config({
            "notification_rules": [{
                "id": "multi", "scope": "item", "machine_id": 4,
                "selected_items": ["metric|cpu", "disk|/data"],
            }]
        })
        for item_key in ("metric|cpu", "disk|/data"):
            self.assertEqual(
                resolve_notification_rule(
                    cfg, machine_id=4, target_kind="item", target_name=item_key,
                    service_name=item_key, target_item_key=item_key,
                )["id"],
                cfg["notification_rules"][0]["id"],
            )
        self.assertEqual(
            resolve_notification_rule(
                cfg, machine_id=4, target_kind="item", target_name="metric|ram",
                service_name="metric|ram", target_item_key="metric|ram",
            )["id"],
            "default",
        )

    def test_selected_items_for_all_hosts_apply_only_to_matching_item_key(self):
        cfg = normalize_monitoring_alert_config({
            "notification_rules": [{
                "id": "all-hosts", "scope": "item", "machine_id": 0,
                "selected_items": ["metric|cpu", "service|nginx"],
            }]
        })
        cpu_rule = resolve_notification_rule(
            cfg, machine_id=88, target_kind="item", target_name="CPU",
            service_name="metric|cpu", target_item_key="metric|cpu",
        )
        self.assertEqual(cpu_rule["id"], cfg["notification_rules"][0]["id"])
        self.assertEqual(
            resolve_notification_rule(
                cfg, machine_id=88, target_kind="item", target_name="RAM",
                service_name="metric|ram", target_item_key="metric|ram",
            )["id"],
            "default",
        )

    def test_snmp_target_key_matches_collector_and_object_label(self):
        target = "Switch-01 (192.0.2.10)"
        key = f"snmp|7|{target}"
        cfg = normalize_monitoring_alert_config({
            "notification_rules": [{
                "id": "snmp-rule", "scope": "snmp", "machine_id": 7,
                "selected_items": [key],
            }]
        })
        self.assertEqual(
            resolve_notification_rule(
                cfg, machine_id=7, target_kind="snmp", target_name=target,
            )["id"],
            cfg["notification_rules"][0]["id"],
        )
        self.assertEqual(
            resolve_notification_rule(
                cfg, machine_id=8, target_kind="snmp", target_name=target,
            )["id"],
            "default",
        )

    def test_snmp_catalog_item_selection_routes_to_its_device_transition(self):
        target = "Switch-01 (192.0.2.10)"
        key = f"snmp|7|{target}::snmp:sw1:if:uplink:status"
        cfg = normalize_monitoring_alert_config({
            "notification_rules": [{
                "id": "snmp-interface", "scope": "snmp", "machine_id": 7,
                "selected_items": [key],
            }]
        })
        self.assertEqual(
            resolve_notification_rule(
                cfg, machine_id=7, target_kind="snmp", target_name=target,
            )["id"],
            cfg["notification_rules"][0]["id"],
        )

    def test_generic_agent_rule_matches_same_item_on_any_host(self):
        cfg = normalize_monitoring_alert_config({
            "notification_rules": [{"id": "all-cpu", "scope": "item", "machine_id": 0, "selected_items": ["metric|cpu"]}]
        })
        for machine_id in (7, 88):
            self.assertEqual(resolve_notification_rule(
                cfg, machine_id=machine_id, target_kind="item", target_name="CPU",
                service_name="metric|cpu", target_item_key="metric|cpu",
            )["id"], cfg["notification_rules"][0]["id"])

    def test_generic_snmp_rule_resolves_on_other_and_future_targets(self):
        generic = snmp_generic_item_rule_key("snmp_interface", "Interface uplink status")
        cfg = normalize_monitoring_alert_config({
            "notification_rules": [{"id": "all-uplinks", "scope": "snmp", "machine_id": 0, "selected_items": [generic]}]
        })
        for collector_id, target in ((7, "switch-01 (192.0.2.10)"), (88, "router-new (192.0.2.20)")):
            self.assertEqual(resolve_notification_rule(
                cfg, machine_id=collector_id, target_kind="snmp", target_name=target,
                target_item_keys=[generic],
            ) ["id"], cfg["notification_rules"][0]["id"])

    def test_host_rule_matches_multiple_host_ids_client_tags_and_name_regex(self):
        cfg = normalize_monitoring_alert_config({"notification_rules": [{
            "id": "host-scope", "scope": "host", "machine_id": 0,
            "host_ids": [12, 13], "client_ids": [4], "host_tags": ["os:linux"],
            "host_name_regex": "^web-.*",
        }]})
        self.assertEqual(cfg["notification_rules"][0]["client_ids"], [4])
        contexts = [
            {"machine_id": 80, "client_id": 4, "name": "db-1", "tags": []},
            {"machine_id": 12, "client_id": 9, "name": "db-2", "tags": []},
            {"machine_id": 90, "client_id": 9, "name": "srv", "tags": ["os:linux"]},
            {"machine_id": 91, "client_id": 9, "name": "web-01", "tags": []},
        ]
        for context in contexts:
            self.assertEqual(resolve_notification_rule(
                cfg, machine_id=700, target_kind="machine", target_name=context["name"],
                host_context=context,
            ) ["id"], cfg["notification_rules"][0]["id"])
        self.assertEqual(resolve_notification_rule(
            cfg, machine_id=700, target_kind="machine", target_name="db-no-match",
            host_context={"machine_id": 99, "client_id": 99, "name": "db-no-match", "tags": []},
        )["id"], "default")

    def test_host_regex_is_normalized_fail_closed_when_invalid_or_unsafe(self):
        cfg = normalize_monitoring_alert_config({"notification_rules": [{
            "id": "bad-regex", "scope": "host", "host_name_regex": "(?=x)(a+)+$",
        }]})
        self.assertEqual(cfg["notification_rules"][0]["host_name_regex"], "(?!)")
        self.assertEqual(resolve_notification_rule(
            cfg, machine_id=1, target_kind="machine", target_name="xaaaa",
            host_context={"machine_id": 1, "name": "xaaaa"},
        )["id"], "default")

    def test_dynamic_host_rule_respects_authorized_client_boundary(self):
        cfg = normalize_monitoring_alert_config({"notification_rules": [{
            "id": "scoped", "scope": "host", "host_tags": ["tipo:server"],
            "scope_client_ids": [5],
        }]})
        self.assertEqual(resolve_notification_rule(
            cfg, machine_id=1, target_kind="machine", target_name="srv-a",
            host_context={"machine_id": 1, "client_id": 5, "tags": ["tipo:server"]},
        ) ["id"], cfg["notification_rules"][0]["id"])
        self.assertEqual(resolve_notification_rule(
            cfg, machine_id=2, target_kind="machine", target_name="srv-b",
            host_context={"machine_id": 2, "client_id": 6, "tags": ["tipo:server"]},
        )["id"], "default")

    def test_host_tag_rule_matches_snmp_target_context_separate_from_collector(self):
        cfg = normalize_monitoring_alert_config({"notification_rules": [{
            "id": "switches", "scope": "host", "host_tags": ["tipo:switch"],
        }]})
        self.assertEqual(resolve_notification_rule(
            cfg, machine_id=7, target_kind="snmp", target_name="switch-01",
            host_context={"machine_id": 90, "client_id": 3, "tags": ["tipo:switch"]},
        ) ["id"], cfg["notification_rules"][0]["id"])

    def test_host_rule_can_select_snmp_device_independently_of_its_collector(self):
        cfg = normalize_monitoring_alert_config({"notification_rules": [{
            "id": "snmp-host", "scope": "host", "host_ids": [90],
        }]})
        matched = resolve_notification_rule(
            cfg, machine_id=7, target_kind="snmp", target_name="switch-01",
            host_context={"machine_id": 90, "client_id": 3, "name": "switch-01", "tags": []},
        )
        other = resolve_notification_rule(
            cfg, machine_id=7, target_kind="snmp", target_name="switch-02",
            host_context={"machine_id": 91, "client_id": 3, "name": "switch-02", "tags": []},
        )
        self.assertEqual(matched["id"], cfg["notification_rules"][0]["id"])
        self.assertEqual(other["id"], "default")

    def test_group_delivery_sends_one_representative_alert_not_a_batch_report(self):
        event = {
            "target_kind": "snmp", "client_label": "Cliente A", "target_name": "switch-01",
            "previous_status": "OK", "new_status": "CRIT", "created_at": "2026-12-21T12:00:00Z",
            "alerts": [{"message": "Falha do enlace"}, {"message": "Outra ocorrência repetida"}],
            "occurrence_count": 99,
        }
        messages = []
        with patch("monitoring_notifications.list_available_telegram_configs", return_value=[{
            "id": "telegram-1", "enabled": True, "bot_token": "token", "chat_id": "chat", "name": "NOC",
        }]):
            result = _send_event_batch(
                None, None, {"send_telegram": True, "telegram_setting_ids": ["telegram-1"]},
                [event], telegram_sender=lambda token, chat, body: messages.append(body),
            )
        self.assertEqual(result["sent_telegram"], 1)
        self.assertEqual(len(messages), 1)
        self.assertIn("Mudança de estado: OK → CRIT", messages[0])
        self.assertIn("Falha do enlace", messages[0])
        self.assertNotIn("Outra ocorrência repetida", messages[0])
        self.assertNotIn("ocorrência(s)", messages[0])

    def test_host_scope_selector_labels_snmp_targets_and_limits_agent_options(self):
        source = (ROOT / "monitoring_ui.py").read_text(encoding="utf-8")
        self.assertIn("SNMP · {target_label}", source)
        self.assertIn("registered_agent_ids = {int(item.get(\"machine_id\") or 0) for item in management_enriched}", source)
        self.assertIn('"host_ids": [machine_options[label] for label in selected_host_labels]', source)

    def test_dispatch_lookup_builds_generic_keys_from_current_snmp_catalog(self):
        class Cursor:
            def fetchone(self):
                return {"collector_machine_id": 9, "target_name": "new-switch", "interfaces_json": "[]"}

        class Connection:
            def __init__(self):
                self.query = None

            def execute(self, query, params):
                self.query = (query, params)
                return Cursor()

        conn = Connection()
        with patch("telemetry.discover_client_monitoring_items", return_value=[
            {"category": "snmp_interface", "item_name": "Interface uplink — Status"},
            {"category": "snmp_metric", "item_name": "CPU SNMP (%)"},
        ]) as catalog:
            keys = _snmp_generic_item_keys(conn, 9, "new-switch")
        self.assertEqual(keys, [
            snmp_generic_item_rule_key("snmp_interface", "Interface uplink — Status"),
            snmp_generic_item_rule_key("snmp_metric", "CPU SNMP (%)"),
        ])
        self.assertEqual(conn.query[1], (9, "new-switch"))
        catalog.assert_called_once()

    def test_item_option_helper_groups_generic_items_and_preserves_specific_keys(self):
        catalog = [
            {"machine_id": 7, "category": "system_metric", "category_label": "Métrica", "source_key": "cpu_percent", "item_name": "CPU", "target_label": "server-a", "current_display": "12%"},
            {"machine_id": 8, "category": "system_metric", "category_label": "Métrica", "source_key": "cpu_percent", "item_name": "CPU", "target_label": "server-b", "current_display": "30%"},
            {"machine_id": 7, "category": "snmp_interface", "category_label": "Interface", "snmp_target_name": "switch-a", "uid": "uid-a", "item_name": "uplink status", "source_key": "ifOperStatus", "current_display": "up"},
            {"machine_id": 8, "category": "snmp_interface", "category_label": "Interface", "snmp_target_name": "switch-b", "uid": "uid-b", "item_name": "uplink status", "source_key": "ifOperStatus", "current_display": "down"},
        ]
        targets = {(7, "switch-a"): {"target_host": "192.0.2.10"}, (8, "switch-b"): {"target_host": "192.0.2.20"}}
        agent_options, _, _ = _build_notification_rule_item_options(catalog, "item", 0, targets)
        self.assertEqual(list(agent_options), ["metric|cpu"])
        self.assertNotIn("server-a", agent_options["metric|cpu"])
        specific_options, _, _ = _build_notification_rule_item_options(catalog, "item", 7, targets)
        self.assertIn("host|7|metric|cpu", specific_options)
        self.assertIn("server-a", specific_options["host|7|metric|cpu"])

        snmp_options, storage_keys, _ = _build_notification_rule_item_options(catalog, "snmp", 0, targets)
        generic = snmp_generic_item_rule_key("snmp_interface", "uplink status")
        self.assertEqual(list(snmp_options), [generic])
        self.assertNotIn("switch-a", snmp_options[generic])
        self.assertNotIn(" — up", snmp_options[generic])
        self.assertIn(generic, storage_keys[generic])
        self.assertEqual(len(storage_keys[generic]), 3)
        specific_snmp, _, _ = _build_notification_rule_item_options(catalog, "snmp", 7, targets)
        self.assertEqual(len(specific_snmp), 1)
        self.assertIn("switch-a", next(iter(specific_snmp.values())))
        self.assertIn("up", next(iter(specific_snmp.values())))

    def test_host_qualified_item_selection_does_not_match_same_item_on_another_host(self):
        cfg = normalize_monitoring_alert_config({
            "notification_rules": [{
                "id": "host-specific", "scope": "item", "machine_id": 0,
                "selected_items": ["host|4|service|nginx"],
            }]
        })
        match = resolve_notification_rule(
            cfg, machine_id=4, target_kind="service", target_name="nginx",
            service_name="nginx",
        )
        other = resolve_notification_rule(
            cfg, machine_id=5, target_kind="service", target_name="nginx",
            service_name="nginx",
        )
        self.assertEqual(match["id"], cfg["notification_rules"][0]["id"])
        self.assertEqual(other["id"], "default")

    def test_alert_codes_map_to_generic_item_keys(self):
        expected = {
            "cpu_high": "metric|cpu",
            "ram_warn": "metric|ram",
            "tcp_high": "metric|tcp",
            "disk_warn:/var": "disk|/var",
            "svc_down:sshd": "service|sshd",
            "proc_down:worker": "process|worker",
            "plugin_crit:custom check": "plugin|custom check",
        }
        for code, key in expected.items():
            with self.subTest(code=code):
                self.assertEqual(_alert_notification_item({"code": code})[0], key)

    def test_count_window_is_ready_at_threshold_or_deadline(self):
        self.assertFalse(_notification_batch_ready("count_window", 4, 5, "2026-12-19T23:54:00Z", "2026-12-19T23:53:00Z"))
        self.assertTrue(_notification_batch_ready("count_window", 5, 5, "2026-12-19T23:54:00Z", "2026-12-19T23:53:00Z"))
        self.assertTrue(_notification_batch_ready("count_window", 1, 5, "2026-12-19T23:53:00Z", "2026-12-19T23:53:00Z"))
        self.assertFalse(_notification_batch_ready("count", 1, 5, "2026-12-19T23:52:00Z", "2026-12-19T23:53:00Z"))
        self.assertTrue(_notification_batch_ready("window", 1, 5, "2026-12-19T23:53:00Z", "2026-12-19T23:53:00Z"))

    def test_repeated_same_state_is_coalesced_and_stale_state_is_discarded(self):
        rows = [
            {"id": 1, "new_status": "CRIT", "occurrence_count": 3, "alerts": [{"message": "antigo"}]},
            {"id": 2, "new_status": "CRIT", "occurrence_count": 2, "alerts": [{"message": "atual"}]},
        ]
        consolidated = _coalesce_notification_events(rows)
        self.assertEqual(len(consolidated), 1)
        self.assertEqual(consolidated[0]["id"], 2)
        self.assertEqual(consolidated[0]["occurrence_count"], 1)
        self.assertEqual(consolidated[0]["alerts"][0]["message"], "atual")
        self.assertTrue(_notification_batch_matches_state(rows, "CRIT"))
        self.assertFalse(_notification_batch_matches_state(rows, "OK"))
        self.assertFalse(_notification_batch_matches_state(rows, None))

    def test_same_state_repeats_are_never_notifications_even_for_grouped_policies(self):
        cfg = {"notify_crit": True}
        self.assertFalse(_should_notify_transition(cfg, "CRIT", "CRIT"))
        self.assertFalse(_should_notify_transition(cfg, "CRIT", "CRIT", allow_repeat=True))
        self.assertFalse(_should_notify_transition(cfg, "warn", " WARN ", allow_repeat=True))
        self.assertTrue(_should_notify_transition(cfg, "WARN", "CRIT"))

    def test_editor_uses_scope_specific_item_widget_key_and_authorized_inventory(self):
        source = (ROOT / "monitoring_ui.py").read_text(encoding="utf-8")
        source = squash_source(source)
        editor = source[source.index('_exp_6 = st.expander("Regra de notificação'):source.index('if is_admin_user and MON_ADMIN_GROUP_SECURITY in mon_adm_groups and _tab_is_open(mon_adm_groups[MON_ADMIN_GROUP_SECURITY]):', source.index('_exp_6 = st.expander("Regra de notificação'))]
        self.assertIn('item_widget_key = f"{rule_key}_{r_scope}_selected_items"', editor)
        self.assertIn("key=item_widget_key", editor)
        self.assertRegex(editor, r"discover_client_monitoring_items\(\s+management_enriched, snmp_rows,")
        helper = source[source.index("def _build_notification_rule_item_options"):source.index("def _dashboard_edit_fingerprint")]
        self.assertIn("for entry in discovered_catalog:", helper)
        self.assertIn("if selected_host_id and mid != int(selected_host_id):", helper)
        self.assertIn('option_key = f"host|{mid}|{item_key}" if host_scoped else item_key', helper)
        self.assertIn('elif category == "local_plugin_metric":', helper)
        self.assertIn('stored_key = f"{target_key}::{uid}"', helper)
        self.assertIn("_build_notification_rule_item_options(", editor)
        self.assertIn("item_storage_keys.get(option_key, [option_key])", editor)
        self.assertIn('"Agrupar por quantidade e tempo"', editor)
        self.assertIn('"count_window":', editor)

    def test_agent_snmp_editor_filters_by_client_and_includes_snmp_devices(self):
        agents = [
            {"machine_id": 11, "client_label": "Alpha", "machine_name": "agent-a", "effective_status": "OK"},
            {"machine_id": 22, "client_label": "Beta", "machine_name": "agent-b", "effective_status": "WARN"},
        ]
        snmp_only = [{
            "collector_machine_id": 11, "client_id": 1,
            "target_name": "switch-01", "target_host": "192.0.2.10", "status": "OK",
        }]

        clients, all_entries = _build_agent_editor_machine_entries(agents, snmp_only)
        self.assertEqual(clients, ["Alpha", "Beta"])
        self.assertEqual(set(all_entries), {"agent:11", "agent:22", "snmp:11:switch-01:192.0.2.10"})
        self.assertEqual(all_entries["snmp:11:switch-01:192.0.2.10"]["kind"], "snmp")
        self.assertIn("SNMP via agent-a", all_entries["snmp:11:switch-01:192.0.2.10"]["label"])

        _, alpha_entries = _build_agent_editor_machine_entries(agents, snmp_only, "Alpha")
        self.assertEqual(set(alpha_entries), {"agent:11", "snmp:11:switch-01:192.0.2.10"})
        _, beta_entries = _build_agent_editor_machine_entries(agents, snmp_only, "Beta")
        self.assertEqual(set(beta_entries), {"agent:22"})

    def test_multiple_host_item_options_are_host_qualified_and_snmp_targets_individual(self):
        catalog = [
            {"machine_id": 11, "category": "system_metric", "source_key": "cpu_percent", "category_label": "Métrica", "item_name": "CPU", "target_label": "agent-a"},
            {"machine_id": 22, "category": "system_metric", "source_key": "cpu_percent", "category_label": "Métrica", "item_name": "CPU", "target_label": "agent-b"},
            {"machine_id": 11, "category": "snmp_metric", "source_key": "status", "uid": "status", "snmp_target_name": "switch-a", "category_label": "SNMP", "item_name": "Status", "target_label": "switch-a"},
            {"machine_id": 11, "category": "snmp_metric", "source_key": "status", "uid": "status", "snmp_target_name": "switch-b", "category_label": "SNMP", "item_name": "Status", "target_label": "switch-b"},
        ]
        agent_options, _, _ = _build_notification_rule_item_options(catalog, "item", 0, {}, selected_host_ids={11, 22})
        self.assertEqual(set(agent_options), {"host|11|metric|cpu", "host|22|metric|cpu"})
        lookup = {
            (11, "switch-a"): {"target_host": "192.0.2.1"},
            (11, "switch-b"): {"target_host": "192.0.2.2"},
        }
        snmp_options, _, _ = _build_notification_rule_item_options(
            catalog, "snmp", 0, lookup,
            selected_snmp_targets={(11, "switch-b", "192.0.2.2")},
        )
        self.assertEqual(len(snmp_options), 1)
        self.assertIn("switch-b", next(iter(snmp_options)))
        self.assertNotIn("switch-a", str(snmp_options))

    def test_duplicate_cleanup_only_removes_exact_pending_alert_repeats(self):
        rows = [
            {"id": 1, "status": "pending", "target_kind": "snmp", "machine_id": 7, "notification_host_id": 0, "target_name": "switch", "service_name": "if1", "new_status": "CRIT"},
            {"id": 2, "status": "pending", "target_kind": "SNMP", "machine_id": 7, "notification_host_id": 0, "target_name": "SWITCH", "service_name": "IF1", "new_status": "crit"},
            {"id": 3, "status": "pending", "target_kind": "snmp", "machine_id": 7, "notification_host_id": 0, "target_name": "switch", "service_name": "if1", "new_status": "OK"},
            {"id": 4, "status": "sent", "target_kind": "snmp", "machine_id": 7, "notification_host_id": 0, "target_name": "switch", "service_name": "if1", "new_status": "CRIT"},
            {"id": 5, "status": "pending", "target_kind": "snmp", "machine_id": 8, "notification_host_id": 0, "target_name": "switch", "service_name": "if1", "new_status": "CRIT"},
            {"id": 6, "status": "sending", "target_kind": "snmp", "machine_id": 7, "notification_host_id": 0, "target_name": "SWITCH", "service_name": "IF1", "new_status": "CRIT"},
        ]
        # Same target/state is grouped even when service_name differs (SNMP leaves it empty).
        self.assertEqual(_pending_notification_duplicate_ids(rows), [1, 2])


if __name__ == "__main__":
    unittest.main()
