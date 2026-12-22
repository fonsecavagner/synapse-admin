# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from ticket_email import extract_new_reply_content, persist_incoming_tickets
from ticket_retention import RETENTION_PERIODS, count_expired_tickets, delete_expired_tickets, retention_cutoff, validate_retention_config


class TicketReplyContentTests(unittest.TestCase):
    def test_removes_standard_original_message_block(self):
        body = "Obrigado, vou verificar.\n\nEm terça-feira, Alice escreveu:\n> Mensagem antiga\n> mais texto antigo"
        self.assertEqual(extract_new_reply_content(body, ["Mensagem antiga"]), "Obrigado, vou verificar.")

    def test_removes_quoted_lines_and_known_old_paragraph(self):
        body = "Nova atualização: resolvido.\n\nStatus anterior: aguardando\n> comentário citado"
        result = extract_new_reply_content(body, ["Status anterior: aguardando", "comentário citado"])
        self.assertEqual(result, "Nova atualização: resolvido.")

    def test_identical_or_only_quoted_content_returns_empty(self):
        prior = "A máquina voltou a responder."
        self.assertEqual(extract_new_reply_content(prior, [prior]), "")
        self.assertEqual(extract_new_reply_content("On Tuesday, Alice wrote:\n> resposta anterior", ["resposta anterior"]), "")

    def test_keeps_independent_new_paragraphs_and_drops_duplicate_paragraph(self):
        body = "Novo detalhe\n\nDiagnóstico conhecido\n\nOutro dado novo"
        self.assertEqual(
            extract_new_reply_content(body, ["Diagnóstico conhecido"]),
            "Novo detalhe\n\nOutro dado novo",
        )

    def test_thread_reply_persists_only_new_text(self):
        conn = FakeTicketConnection(["Texto original", "Comentário anterior"])
        result = persist_incoming_tickets(
            conn,
            [{"message_id": "<reply@example.test>", "in_reply_to": "<root@example.test>", "body": "Nova informação.\n\nOn Tue, Alice wrote:\n> Comentário anterior"}],
            "mailbox", [], "2026-12-18T12:00:00+00:00", "worker", lambda *args: None,
        )
        inserted = [params[1] for query, params in conn.calls if "INSERT INTO ticket_history" in query]
        self.assertEqual(result["moved"], 1)
        self.assertEqual(inserted, ["Nova informação."])

    def test_quote_only_reply_is_indexed_without_creating_comment(self):
        conn = FakeTicketConnection(["Texto original"])
        result = persist_incoming_tickets(
            conn,
            [{"message_id": "<reply@example.test>", "in_reply_to": "<root@example.test>", "body": "On Tue, Alice wrote:\n> Texto original"}],
            "mailbox", [], "2026-12-18T12:00:00+00:00", "worker", lambda *args: None,
        )
        self.assertEqual(result["empty_replies"], 1)
        self.assertEqual(result["moved"], 0)
        self.assertTrue(any("INSERT INTO ticket_email_messages" in query for query, _ in conn.calls))
        self.assertFalse(any("INSERT INTO ticket_history" in query for query, _ in conn.calls))

    def test_reply_to_resolved_ticket_creates_new_ticket_without_mutating_terminal_ticket(self):
        conn = FakeTicketConnection(["Texto original", "Comentário anterior"], ticket_status="Resolvido")
        result = persist_incoming_tickets(
            conn,
            [{"message_id": "<followup@example.test>", "in_reply_to": "<root@example.test>", "subject": "Re: chamado", "body": "Nova informação.\n\nOn Tue, Alice wrote:\n> Comentário anterior"}],
            "mailbox", [], "2026-12-18T12:00:00+00:00", "worker", lambda *args: None,
        )
        ticket_insert = next((params for query, params in conn.calls if "INSERT INTO tickets" in query), None)
        self.assertEqual(result["created"], 1)
        self.assertEqual(result["moved"], 0)
        self.assertEqual(ticket_insert[4], "Nova informação.")
        self.assertFalse(any("INSERT INTO ticket_history" in query and params[0] == 7 for query, params in conn.calls))
        self.assertTrue(any("INSERT INTO ticket_email_messages" in query and params[2] != 7 for query, params in conn.calls))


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
    def __init__(self, prior_contents, ticket_status="Em andamento"):
        self.prior_contents = prior_contents
        self.ticket_status = ticket_status
        self.calls = []

    def execute(self, query, params=()):
        self.calls.append((query, params))
        if "information_schema.columns" in query and params[0] == "ticket_history":
            return FakeCursor([FakeRow(column_name="entry_kind")])
        if "information_schema.columns" in query and params[0] == "tickets":
            return FakeCursor([FakeRow(column_name="updated_at")])
        if "SELECT 1 FROM ticket_email_messages" in query:
            return FakeCursor(row=None)
        if "SELECT ticket_id FROM ticket_email_messages" in query:
            return FakeCursor(row=FakeRow(ticket_id=7))
        if "SELECT description,status FROM tickets" in query:
            return FakeCursor(row=FakeRow(description=self.prior_contents[0], status=self.ticket_status))
        if "SELECT new_value FROM ticket_history" in query:
            return FakeCursor([FakeRow(new_value=value) for value in self.prior_contents[1:]])
        if "INSERT INTO tickets" in query:
            return FakeCursor(row=FakeRow(id=99))
        return FakeCursor()


class FakeDeleteConnection:
    def __init__(self, batch_sizes):
        self.batch_sizes = list(batch_sizes)
        self.queries = []
        self.commits = 0

    def execute(self, query, params):
        self.queries.append((query, params))
        count = self.batch_sizes.pop(0) if self.batch_sizes else 0
        return FakeRows(count)

    def commit(self):
        self.commits += 1


class FakeRows:
    def __init__(self, count):
        self.count = count

    def fetchall(self):
        return [{"id": index + 1} for index in range(self.count)]


class FakeCountConnection:
    def __init__(self, count):
        self.count = count
        self.queries = []

    def execute(self, query, params):
        self.queries.append((query, params))
        return FakeCountResult(self.count)


class FakeCountResult:
    def __init__(self, count):
        self.count = count

    def fetchone(self):
        return {"total": self.count}


class TicketRetentionTests(unittest.TestCase):
    def test_exact_admin_period_options_and_invalid_config_default_off(self):
        self.assertEqual(set(RETENTION_PERIODS), {"6_months", "1_year", "3_years", "5_years", "10_years"})
        self.assertEqual(validate_retention_config(None), {"enabled": False, "period": "1_year"})
        self.assertEqual(validate_retention_config({"enabled": True, "period": "unknown"}), {"enabled": False, "period": "1_year"})
        self.assertFalse(validate_retention_config({"enabled": 1, "period": "6_months"})["enabled"])

    def test_six_month_cutoff_is_calendar_accurate_for_end_of_month(self):
        reference = datetime(2024, 8, 31, 12, 0, tzinfo=timezone.utc)
        self.assertEqual(retention_cutoff("6_months", reference), datetime(2024, 2, 29, 12, 0, tzinfo=timezone.utc))

    def test_preview_counts_only_without_deleting_and_uses_cutoff_for_recent_updates(self):
        conn = FakeCountConnection(7)
        result = count_expired_tickets(conn, "1_year", now=datetime(2026, 12, 18, tzinfo=timezone.utc))
        self.assertEqual(result["eligible"], 7)
        self.assertEqual(result["cutoff"], "2025-12-18T00:00:00+00:00")
        self.assertEqual(len(conn.queries), 1)
        query, params = conn.queries[0]
        self.assertIn("SELECT COUNT(*)", query)
        self.assertIn("updated_at", query)
        self.assertNotIn("DELETE", query.upper())
        self.assertEqual(params, (result["cutoff"], result["cutoff"]))

    def test_deletion_runs_in_bounded_batches_and_commits_progress(self):
        conn = FakeDeleteConnection([2, 1, 0])
        result = delete_expired_tickets(
            conn,
            "1_year",
            now=datetime(2026, 12, 18, tzinfo=timezone.utc),
            batch_size=2,
        )
        self.assertEqual(result["deleted"], 3)
        self.assertEqual(result["cutoff"], "2025-12-18T00:00:00+00:00")
        self.assertEqual(conn.commits, 2)
        self.assertEqual(len(conn.queries), 2)
        self.assertTrue(all("DELETE FROM tickets" in query for query, _ in conn.queries))
        self.assertTrue(all("updated_at" in query for query, _ in conn.queries))
        self.assertTrue(all(params[2] == 2 for _, params in conn.queries))

    def test_invalid_period_and_batch_size_fail_closed(self):
        with self.assertRaises(ValueError):
            delete_expired_tickets(FakeDeleteConnection([]), "forever")
        with self.assertRaises(ValueError):
            delete_expired_tickets(FakeDeleteConnection([]), "1_year", batch_size=0)


if __name__ == "__main__":
    unittest.main()
