# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

import sys
import unittest
from datetime import timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from ticket_sla import ticket_sla_deadline, visible_overdue_ticket_ids


class TicketSlaRenderScopeTests(unittest.TestCase):
    def test_hours_are_elapsed_across_calendar_boundary(self):
        created = "2026-12-20T23:00:00-03:00"
        deadline = ticket_sla_deadline(created, "4 horas")
        self.assertEqual(deadline.isoformat(), "2026-12-21T03:00:00-03:00")
        self.assertEqual(deadline - ticket_sla_deadline(created, "0.5 horas"), timedelta(hours=3.5))

    def test_due_evaluation_is_limited_to_visible_page_and_respects_clear(self):
        page_rows = [
            {"id": 12, "created_at": "2026-12-20T08:00:00-03:00", "client_sla": "4 horas", "status": "Em andamento", "is_archived": 0, "sla_overdue_cleared_at": ""},
            {"id": 13, "created_at": "2026-12-20T08:00:00-03:00", "client_sla": "4 horas", "status": "Em andamento", "is_archived": 0, "sla_overdue_cleared_at": "admin-cleared"},
            {"id": 14, "created_at": "2026-12-20T08:00:00-03:00", "client_sla": "4 horas", "status": "Fechado", "is_archived": 0, "sla_overdue_cleared_at": ""},
        ]
        # The helper receives only the already-selected page; an overdue ticket outside
        # this list cannot be scanned, counted, or updated by this render path.
        self.assertEqual(visible_overdue_ticket_ids(page_rows, "2026-12-20T13:00:00-03:00"), {12})


if __name__ == "__main__":
    unittest.main()
