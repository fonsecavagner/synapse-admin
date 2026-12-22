# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

import unittest
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from ticket_history import (
    administrator_can_reopen_ticket,
    operator_can_triage,
    ticket_display_predicate,
    ticket_history_query,
    ticket_is_read_only,
)


class TicketHistoryVisibilityTests(unittest.TestCase):
    def test_resolved_and_closed_are_read_only_for_every_profile(self):
        for status in ("Resolvido", "Fechado"):
            self.assertTrue(ticket_is_read_only(status))
            self.assertFalse(administrator_can_reopen_ticket(status, False))
            self.assertTrue(administrator_can_reopen_ticket(status, True))
        for status in ("Novo", "Em andamento", "Cancelado"):
            self.assertFalse(ticket_is_read_only(status))
            self.assertFalse(administrator_can_reopen_ticket(status, True))

    def test_display_selector_separates_active_archived_resolved_and_closed(self):
        self.assertIn("t.status NOT IN ('Resolvido','Fechado','Cancelado')", ticket_display_predicate("Ativos"))
        self.assertEqual(ticket_display_predicate("Excluídos"), "t.is_archived=1")
        self.assertEqual(ticket_display_predicate("Resolvidos"), "t.is_archived=0 AND t.status='Resolvido'")
        self.assertEqual(ticket_display_predicate("Fechados"), "t.is_archived=0 AND t.status='Fechado'")
        self.assertEqual(ticket_display_predicate("Todos"), "")

    def test_operator_triage_hides_only_after_client_and_machine_are_associated(self):
        self.assertTrue(operator_can_triage(None, None, False))
        self.assertTrue(operator_can_triage(1, None, False))
        self.assertFalse(operator_can_triage(1, 2, False))
        self.assertTrue(operator_can_triage(1, 2, True))

    def test_administrator_query_can_retrieve_complete_history(self):
        query = ticket_history_query(is_admin=True)
        self.assertIn("FROM ticket_history WHERE ticket_id=%s", query)
        self.assertNotIn("entry_kind='comment'", query)
        self.assertNotIn("LIMIT", query)
        self.assertIn("ORDER BY created_at DESC,id DESC", query)

    def test_non_administrator_query_is_limited_to_comments(self):
        query = ticket_history_query(is_admin=False)
        self.assertIn("WHERE ticket_id=%s AND entry_kind='comment'", query)
        self.assertIn("ORDER BY created_at DESC,id DESC LIMIT 100", query)


if __name__ == "__main__":
    unittest.main()
