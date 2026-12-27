# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from ticket_email import extract_ticket_id_from_subject, format_ticket_reply_subject, persist_incoming_tickets


class Cursor:
    def __init__(self, rows=None, row=None):
        self.rows = rows or []
        self.row = row

    def fetchall(self):
        return self.rows

    def fetchone(self):
        return self.row

    def __iter__(self):
        return iter(self.rows)


class SubjectThreadDB:
    def __init__(self, candidates):
        self.candidates = candidates
        self.calls = []

    def execute(self, sql, params=()):
        self.calls.append((sql, params))
        if "information_schema.columns" in sql and params[0] == "ticket_history":
            return Cursor([{"column_name": "entry_kind"}])
        if "information_schema.columns" in sql and params[0] == "tickets":
            return Cursor([{"column_name": "updated_at"}])
        if "SELECT 1 FROM ticket_email_messages" in sql:
            return Cursor()
        if "SELECT ticket_id FROM ticket_email_messages" in sql:
            return Cursor()
        if "SELECT id,subject,status FROM tickets" in sql:
            return Cursor(self.candidates)
        if "SELECT id,description,status,requester_email FROM tickets WHERE id=%s" in sql:
            ticket_id = params[0]
            row = next((item for item in self.candidates if item["id"] == ticket_id), None)
            if row:
                result = {**row, "description": "Relato inicial"}
                result.setdefault("requester_email", "requester@example.test")
                return Cursor(row=result)
            return Cursor()
        if "SELECT description,status FROM tickets" in sql:
            ticket_id = params[0]
            row = next((item for item in self.candidates if item["id"] == ticket_id), None)
            return Cursor(row={"description": "Relato inicial", "status": row["status"]} if row else None)
        if "SELECT new_value FROM ticket_history" in sql:
            return Cursor()
        if "INSERT INTO tickets" in sql:
            return Cursor(row={"id": 900})
        return Cursor()


class SubjectThreadingTests(unittest.TestCase):
    def ingest(self, subject, candidates, **headers):
        conn = SubjectThreadDB(candidates)
        result = persist_incoming_tickets(
            conn,
            [{"message_id": "<new@example.test>", "sender_email": "requester@example.test", "subject": subject, "body": "Detalhe adicional", **headers}],
            "mailbox", [], "2026-12-21T12:00:00+00:00", "worker", lambda *args: None,
        )
        return conn, result

    def test_unique_open_reply_subject_attaches_only_new_comment(self):
        conn, result = self.ingest(
            "Re: Falha no servidor",
            [{"id": 42, "subject": "Falha no servidor", "status": "Em andamento"}],
        )
        self.assertEqual(result["moved"], 1)
        self.assertEqual(result["created"], 0)
        comment = next(params for sql, params in conn.calls if "INSERT INTO ticket_history" in sql)
        self.assertEqual(comment[0], 42)
        self.assertEqual(comment[1], "Detalhe adicional")

    def test_automatic_ticket_update_subject_attaches_to_original_ticket(self):
        conn, result = self.ingest(
            "Atualização do chamado #42: Falha no servidor",
            [{"id": 42, "subject": "Falha no servidor", "status": "Em andamento"}],
        )
        self.assertEqual(result["moved"], 1)
        self.assertEqual(result["created"], 0)
        comment = next(params for sql, params in conn.calls if "INSERT INTO ticket_history" in sql)
        self.assertEqual(comment[0], 42)

    def test_multiple_matching_open_subjects_create_ambiguous_new_ticket(self):
        conn, result = self.ingest(
            "Re: Falha no servidor",
            [
                {"id": 41, "subject": "Falha no servidor", "status": "Em andamento"},
                {"id": 42, "subject": "Re: Falha no servidor", "status": "Novo"},
            ],
        )
        self.assertEqual(result["created"], 1)
        self.assertEqual(result["moved"], 0)
        ticket = next(params for sql, params in conn.calls if "INSERT INTO tickets" in sql)
        self.assertIsNone(ticket[0])
        self.assertEqual(ticket[5], "Ambígua")
        self.assertIn("#41", ticket[6])
        self.assertIn("#42", ticket[6])

    def test_same_subject_without_reply_prefix_is_suggested_not_auto_linked(self):
        conn, result = self.ingest(
            "Falha no servidor",
            [{"id": 41, "subject": "Falha no servidor", "status": "Em andamento"}],
        )
        self.assertEqual(result["created"], 1)
        self.assertEqual(result["moved"], 0)
        ticket = next(params for sql, params in conn.calls if "INSERT INTO tickets" in sql)
        self.assertIsNone(ticket[0])
        self.assertEqual(ticket[5], "Ambígua")
        self.assertIn("#41", ticket[6])

    def test_reply_to_resolved_subject_does_not_append_to_closed_ticket(self):
        conn, result = self.ingest(
            "Re: Falha no servidor",
            [{"id": 41, "subject": "Falha no servidor", "status": "Resolvido"}],
        )
        self.assertEqual(result["created"], 1)
        self.assertEqual(result["moved"], 0)
        ticket = next(params for sql, params in conn.calls if "INSERT INTO tickets" in sql)
        self.assertNotEqual(ticket[0], 41)
        self.assertFalse(any("INSERT INTO ticket_history" in sql and params[0] == 41 for sql, params in conn.calls))

    def test_explicit_id_attaches_when_subject_text_changes_and_headers_are_unknown(self):
        conn, result = self.ingest(
            "Re: [Chamado #42] A rede caiu novamente",
            [{"id": 42, "subject": "Falha no servidor", "status": "Em andamento"}],
            in_reply_to="<unknown-parent@example.test>", references=["<unknown-parent@example.test>"],
        )
        self.assertEqual(result["moved"], 1)
        self.assertEqual(result["created"], 0)
        comment = next(params for sql, params in conn.calls if "INSERT INTO ticket_history" in sql)
        self.assertEqual(comment[0], 42)

    def test_explicit_id_requires_matching_requester(self):
        conn = SubjectThreadDB([{"id": 42, "subject": "Falha", "status": "Em andamento", "requester_email": "other@example.test"}])
        result = persist_incoming_tickets(
            conn,
            [{"message_id": "<new@example.test>", "sender_email": "requester@example.test", "subject": "[Chamado #42] Texto alterado", "body": "Detalhe"}],
            "mailbox", [], "2026-12-21T12:00:00+00:00", "worker", lambda *args: None,
        )
        self.assertEqual(result["created"], 1)
        self.assertEqual(result["moved"], 0)

    def test_subject_token_and_reply_subject_keep_id_even_for_long_subject(self):
        generated = format_ticket_reply_subject(42, "x" * 500)
        self.assertLessEqual(len(generated), 250)
        self.assertTrue(generated.startswith("[SA-#42]"))
        self.assertEqual(extract_ticket_id_from_subject("[Chamado #42] A rede caiu"), 42)  # legado pt-BR
        self.assertEqual(extract_ticket_id_from_subject("Re: [sa-#7] English reply"), 7)
        self.assertEqual(extract_ticket_id_from_subject(generated), 42)
        self.assertEqual(extract_ticket_id_from_subject("Atualização do chamado #42: assunto antigo"), 42)
        # dois identificadores diferentes = ambíguo, não anexa
        self.assertIsNone(extract_ticket_id_from_subject("[SA-#42] Re: [SA-#43] assunto"))
        self.assertIsNone(extract_ticket_id_from_subject("Falha no host 42"))
        self.assertIsNone(extract_ticket_id_from_subject("[Chamado #42] Re: [Chamado #43] assunto"))


if __name__ == "__main__":
    unittest.main()
