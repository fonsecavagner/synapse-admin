# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from ticket_events import dispatch_internal_ticket_event


class TicketEventDispatchTests(unittest.TestCase):
    def setUp(self):
        self.ticket = {"id": 42, "subject": "Falha sintética", "status": "Em andamento"}
        self.telegram_calls = []
        self.email_calls = []

    def telegram_sender(self, token, chat_id, message):
        self.telegram_calls.append((token, chat_id, message))

    def email_sender(self, config, recipient, subject, message):
        self.email_calls.append((recipient, subject, message))

    def test_assignment_notifies_internal_channels_and_responsible(self):
        result = dispatch_internal_ticket_event(
            self.ticket,
            "assignment",
            "Responsável designado",
            telegram_config={"enabled": True, "bot_token": "fake-token", "chat_id": "-100123"},
            notification_config={"channels": ["telegram", "email"], "email_recipients": ["team@example.test"], "notify_movement": True, "notify_assignment": True},
            smtp_config={"enabled": True},
            assignee_email="assignee@example.test",
            assignee_telegram_chat_id="-100456789",
            telegram_sender=self.telegram_sender,
            email_sender=self.email_sender,
        )
        self.assertTrue(result["telegram"])
        self.assertEqual(result["email_count"], 1)
        self.assertTrue(result["assignee_email"])
        self.assertTrue(result["assignee_telegram"])
        self.assertEqual([call[0] for call in self.email_calls], ["team@example.test", "assignee@example.test"])
        self.assertEqual(self.telegram_calls[0][1], "-100123")
        self.assertEqual(self.telegram_calls[1][1], "-100456789")

    def test_assignee_email_can_be_notified_even_when_team_movement_is_disabled(self):
        result = dispatch_internal_ticket_event(
            self.ticket,
            "assignment",
            "Responsável designado",
            telegram_config={"enabled": True, "bot_token": "fake-token", "chat_id": "-100123"},
            notification_config={"channels": ["telegram", "email"], "email_recipients": ["team@example.test"], "notify_movement": False, "notify_assignment": True},
            smtp_config={"enabled": True},
            assignee_email="assignee@example.test",
            assignee_telegram_chat_id="-100456789",
            telegram_sender=self.telegram_sender,
            email_sender=self.email_sender,
        )
        self.assertFalse(result["telegram"])
        self.assertEqual(result["email_count"], 0)
        self.assertTrue(result["assignee_email"])
        self.assertTrue(result["assignee_telegram"])
        self.assertEqual([call[0] for call in self.email_calls], ["assignee@example.test"])
        self.assertEqual([call[1] for call in self.telegram_calls], ["-100456789"])

    def test_only_selected_named_telegram_configurations_are_used(self):
        configurations = [
            {"id": "ticket_telegram:one", "name": "Plantão", "enabled": True, "bot_token": "fake-1", "chat_id": "-1001"},
            {"id": "ticket_telegram:two", "name": "Infra", "enabled": True, "bot_token": "fake-2", "chat_id": "-1002"},
        ]
        dispatch_internal_ticket_event(
            self.ticket, "opening", telegram_configs=configurations,
            notification_config={"channels": ["telegram"], "telegram_setting_ids": ["ticket_telegram:two"]},
            telegram_sender=self.telegram_sender,
        )
        self.assertEqual([(call[0], call[1]) for call in self.telegram_calls], [("fake-2", "-1002")])
        self.telegram_calls.clear()
        dispatch_internal_ticket_event(
            self.ticket, "opening", telegram_configs=configurations,
            notification_config={"channels": ["telegram"], "telegram_setting_ids": []},
            telegram_sender=self.telegram_sender,
        )
        self.assertEqual(self.telegram_calls, [])


if __name__ == "__main__":
    unittest.main()
