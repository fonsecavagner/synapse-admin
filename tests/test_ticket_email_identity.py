# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

import sys
import unittest
from email.message import EmailMessage
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from ticket_email import parse_email, persist_incoming_tickets


class FakeRow(dict):
    def __getitem__(self, key):
        if isinstance(key, int):
            return list(self.values())[key]
        return super().__getitem__(key)


class FakeCursor:
    def __init__(self, rows=None, row=None):
        self.rows = rows or []
        self.row = row

    def fetchall(self):
        return self.rows

    def fetchone(self):
        return self.row

    def __iter__(self):
        return iter(self.rows)


class FakeTicketConnection:
    """Capture the ticket insert without connecting to any database."""

    def __init__(self):
        self.calls = []

    def execute(self, query, params=()):
        self.calls.append((query, params))
        if "information_schema.columns" in query:
            if params[0] == "ticket_history":
                return FakeCursor([FakeRow(column_name="entry_kind")])
            if params[0] == "tickets":
                return FakeCursor([FakeRow(column_name="updated_at")])
        if "SELECT 1 FROM ticket_email_messages" in query:
            return FakeCursor(row=None)
        if "INSERT INTO tickets" in query:
            return FakeCursor(row=FakeRow(id=501))
        return FakeCursor()


class TicketEmailIdentityTests(unittest.TestCase):
    def make_raw_email(self):
        message = EmailMessage()
        message["From"] = "CEO <ceo@trusted.example.test>"
        message["To"] = "support@example.test"
        message["Subject"] = "[Acme] incidente urgente"
        message["Message-ID"] = "<forged-identity@example.test>"
        # This is supplied by the sender and is not a trusted provider verdict.
        message["Authentication-Results"] = "trusted.example.test; dkim=pass; spf=pass"
        message.set_content("Acme relata incidente urgente. Authentication-Results: dkim=pass")
        return message.as_bytes()

    def test_parser_does_not_expose_external_authentication_results_as_identity_signal(self):
        parsed = parse_email(self.make_raw_email())
        self.assertEqual(parsed["sender_email"], "ceo@trusted.example.test")
        self.assertNotIn("authentication_results", parsed)
        self.assertNotIn("authenticated", parsed)

    def test_ingestion_applies_admin_classification_rule_not_sender_claimed_auth_header(self):
        parsed = parse_email(self.make_raw_email())
        conn = FakeTicketConnection()
        audit = []
        clients = [{"id": 17, "domains": ["trusted.example.test"]}]
        configured_rules = [{
            "id": "urgent-acme", "name": "Acme urgente", "match_type": "subject_contains",
            "value": "acme", "client_id": 17, "enabled": True,
        }]

        result = persist_incoming_tickets(
            conn,
            [parsed],
            "mailbox-key",
            clients,
            "2026-12-20T13:00:00+00:00",
            "email-worker",
            lambda *args: audit.append(args),
            classification_rules=configured_rules,
        )

        inserted = next(params for query, params in conn.calls if "INSERT INTO tickets" in query)
        # client_id is first; categorization and note follow the message fields.
        self.assertEqual(inserted[0], 17)
        self.assertEqual(inserted[5], "Automática por regra")
        self.assertIn("Regra administrativa", inserted[6])
        self.assertEqual(result["created"], 1)
        self.assertEqual(audit[0][1], 17)

    def test_ingestion_does_not_assign_from_subject_or_body_when_no_rules_exist(self):
        parsed = parse_email(self.make_raw_email())
        conn = FakeTicketConnection()
        persist_incoming_tickets(
            conn, [parsed], "mailbox-key", [], "2026-12-20T13:00:00+00:00",
            "email-worker", lambda *args: None,
        )
        inserted = next(params for query, params in conn.calls if "INSERT INTO tickets" in query)
        self.assertIsNone(inserted[0])
        self.assertEqual(inserted[5], "Sem categorização")


if __name__ == "__main__":
    unittest.main()
