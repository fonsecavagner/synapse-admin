# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.
import unittest

from finance_integrations import SMTP_AUTH_ORDER, SMTP_AUTH_PRESETS, smtp_auth_preset, smtp_auth_provider_from_config


class SmtpAuthPresetTests(unittest.TestCase):
    def test_order_lists_all_presets(self):
        self.assertEqual(set(SMTP_AUTH_ORDER), set(SMTP_AUTH_PRESETS))
        self.assertEqual(SMTP_AUTH_ORDER, ("password", "oauth2", "microsoft365", "google"))

    def test_microsoft365_defaults(self):
        preset = smtp_auth_preset("microsoft365")
        self.assertEqual(preset["auth_mode"], "oauth2")
        self.assertEqual(preset["host"], "smtp.office365.com")
        self.assertEqual(preset["port"], 587)
        self.assertEqual(preset["security"], "starttls")
        self.assertTrue(preset["token_url"].startswith("https://login.microsoftonline.com/"))
        self.assertIn("SMTP.Send", preset["scope"])
        self.assertIn("offline_access", preset["scope"])

    def test_google_defaults(self):
        preset = smtp_auth_preset("google")
        self.assertEqual(preset["auth_mode"], "oauth2")
        self.assertEqual(preset["host"], "smtp.gmail.com")
        self.assertEqual(preset["port"], 587)
        self.assertEqual(preset["token_url"], "https://oauth2.googleapis.com/token")
        self.assertIn("https://mail.google.com/", preset["scope"])
        self.assertIn("offline_access", preset["scope"])

    def test_preset_copy_is_isolated(self):
        preset = smtp_auth_preset("google")
        preset["host"] = "alterado"
        self.assertEqual(smtp_auth_preset("google")["host"], "smtp.gmail.com")

    def test_unknown_provider_falls_back_to_password(self):
        self.assertEqual(smtp_auth_preset("desconhecido")["auth_mode"], "password")
        self.assertEqual(smtp_auth_preset(None)["auth_mode"], "password")

    def test_provider_from_saved_config(self):
        self.assertEqual(smtp_auth_provider_from_config({"smtp_provider": "google", "smtp_auth_mode": "oauth2"}), "google")
        self.assertEqual(smtp_auth_provider_from_config({"smtp_auth_mode": "oauth2"}), "oauth2")
        self.assertEqual(smtp_auth_provider_from_config({"smtp_auth_mode": "password"}), "password")
        self.assertEqual(smtp_auth_provider_from_config({"smtp_provider": "invalido"}), "password")
        self.assertEqual(smtp_auth_provider_from_config(None), "password")


if __name__ == "__main__":
    unittest.main()
