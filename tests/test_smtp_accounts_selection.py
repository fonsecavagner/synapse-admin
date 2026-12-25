# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.
"""1.6.27 · uma única tela de contas SMTP, ativação por conta e seleção no servidor."""
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import monitoring_notifications
from smtp_settings import normalize_accounts_payload, pick_active_smtp_account


class AccountsNormalizationTests(unittest.TestCase):
    def test_saved_list_wins_over_legacy(self):
        payload = {"accounts": [{"id": "a", "name": "A", "enabled": True}]}
        self.assertEqual([a["id"] for a in normalize_accounts_payload(payload, {"enabled": True})], ["a"])

    def test_saved_empty_list_does_not_resurrect_legacy(self):
        self.assertEqual(normalize_accounts_payload({"accounts": []}, {"enabled": True, "smtp_host": "x"}), [])

    def test_legacy_singleton_is_mapped_when_nothing_saved(self):
        legacy = {"enabled": True, "configuration_name": "Envio principal", "smtp_host": "smtp.example.test"}
        accounts = normalize_accounts_payload({}, legacy)
        self.assertEqual(len(accounts), 1)
        self.assertEqual(accounts[0]["id"], "legacy-smtp")
        self.assertEqual(accounts[0]["assigned_users"], [])

    def test_invalid_entries_are_ignored(self):
        self.assertEqual(normalize_accounts_payload({"accounts": ["x", None, {"id": "b"}]}, None), [{"id": "b"}])


class AccountSelectionTests(unittest.TestCase):
    def setUp(self):
        self.accounts = [
            {"id": "off", "enabled": False, "name": "Desligada"},
            {"id": "team", "enabled": True, "name": "Equipe", "assigned_users": ["ana"]},
            {"id": "todos", "enabled": True, "name": "Todos", "assigned_users": []},
        ]

    def test_prefers_account_assigned_to_user(self):
        self.assertEqual(pick_active_smtp_account(self.accounts, "ana")["id"], "team")

    def test_falls_back_to_everyone_account(self):
        self.assertEqual(pick_active_smtp_account(self.accounts, "bia")["id"], "todos")
        self.assertEqual(pick_active_smtp_account(self.accounts)["id"], "todos")

    def test_disabled_only_returns_nothing(self):
        self.assertEqual(pick_active_smtp_account([{"id": "off", "enabled": False}], "ana"), {})

    def test_monitoring_alert_loader_uses_active_named_account(self):
        stored = {
            "smtp_accounts": {"accounts": [{"id": "x", "enabled": False}, {"id": "y", "enabled": True, "smtp_host": "smtp.y.test"}]},
            "smtp": {"enabled": True, "smtp_host": "legacy.test"},
        }
        with mock.patch.object(monitoring_notifications, "_read_setting", side_effect=lambda conn, fernet, key: stored.get(key, {})):
            self.assertEqual(monitoring_notifications.load_smtp_config(object(), object())["smtp_host"], "smtp.y.test")

    def test_monitoring_loader_returns_empty_without_active_accounts(self):
        stored = {"smtp_accounts": {"accounts": [{"id": "x", "enabled": False}]}, "smtp": {"enabled": True, "smtp_host": "legacy.test"}}
        with mock.patch.object(monitoring_notifications, "_read_setting", side_effect=lambda conn, fernet, key: stored.get(key, {})):
            self.assertEqual(monitoring_notifications.load_smtp_config(object(), object()), {})


class SingleConfigurationScreenTests(unittest.TestCase):
    def test_only_one_smtp_account_section_remains(self):
        source = (ROOT / "app.py").read_text(encoding="utf-8")
        self.assertIn('st.expander("Contas SMTP e ativação"', source)
        self.assertIn('key="smtp_accounts_editor"', source)
        self.assertIn('key="smtp_test_send"', source)
        for removed in ('st.form("smtp_settings_form")', 'st.form("delete_smtp_settings_form")', 'save_integration_setting("smtp", merged)', 'smtp_auth_mode_selection'):
            self.assertNotIn(removed, source)
        self.assertNotIn('load_integration_setting("smtp").get', source)


if __name__ == "__main__":
    unittest.main()
