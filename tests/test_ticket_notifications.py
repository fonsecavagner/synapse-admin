# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

import json
import sys
import unittest
from io import BytesIO
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from ticket_notifications import format_ticket_notification, send_telegram_message, validate_telegram_settings


TOKEN = "123456789:" + "A" * 35


class FakeResponse:
    def __init__(self, payload):
        self.data = json.dumps(payload).encode()

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def read(self, _limit):
        return self.data


class TicketNotificationTests(unittest.TestCase):
    def test_send_to_private_or_group_id_uses_https_post_and_no_external_call(self):
        requests = []

        def fake_open(request, timeout):
            requests.append((request, timeout))
            return FakeResponse({"ok": True, "result": {"message_id": 1}})

        send_telegram_message(TOKEN, "-10012345", "teste", opener=fake_open)
        request, timeout = requests[0]
        self.assertEqual(request.full_url, f"https://api.telegram.org/bot{TOKEN}/sendMessage")
        self.assertEqual(timeout, 10)
        self.assertEqual(json.loads(request.data)["chat_id"], "-10012345")
        self.assertEqual(json.loads(request.data)["text"], "teste")

    def test_invalid_chat_and_failed_response_never_expose_bot_token(self):
        with self.assertRaises(ValueError):
            validate_telegram_settings(TOKEN, "https://attacker.example")
        with self.assertRaises(RuntimeError) as caught:
            send_telegram_message(TOKEN, "1234", "teste", opener=lambda *_args, **_kwargs: FakeResponse({"ok": False, "description": TOKEN}))
        self.assertNotIn(TOKEN, str(caught.exception))

    def test_notification_format_omits_requester_and_message_body(self):
        text = format_ticket_notification(42, "Falha\nurgente", "Novo", "opening", "Origem: e-mail")
        self.assertIn("Chamado: #42", text)
        self.assertIn("Assunto: Falha urgente", text)
        self.assertRegex(text, r"Data e hora do sistema: \d{2}/\d{2}/\d{4} \d{2}:\d{2}:\d{2}")
        self.assertNotIn("<script", text)
        self.assertLessEqual(len(text), 4096)


if __name__ == "__main__":
    unittest.main()
