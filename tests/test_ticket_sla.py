# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

import sys
import unittest
from datetime import timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from ticket_sla import sla_duration, ticket_sla_deadline, ticket_is_sla_overdue


class TicketSlaTests(unittest.TestCase):
    def test_explicit_hours_minutes_and_days(self):
        self.assertEqual(sla_duration("Atendimento em 4 horas"), timedelta(hours=4))
        self.assertEqual(sla_duration("30 minutos"), timedelta(minutes=30))
        self.assertEqual(sla_duration("2 dias"), timedelta(days=2))

    def test_coverage_label_is_not_a_deadline(self):
        self.assertIsNone(sla_duration("24x7"))
        self.assertIsNone(sla_duration("VIP"))
        self.assertIsNone(sla_duration("4 horas úteis"))
        self.assertIsNone(sla_duration(""))

    def test_zero_or_unreasonably_large_duration_is_ignored(self):
        self.assertIsNone(sla_duration("0 horas"))
        self.assertIsNone(sla_duration("9000 horas"))

    def test_deadline_and_overdue_use_timezone_aware_server_timestamps(self):
        created = "2026-12-18T08:00:00-03:00"
        deadline = ticket_sla_deadline(created, "4 horas")
        self.assertEqual(deadline.isoformat(), "2026-12-18T12:00:00-03:00")
        self.assertFalse(ticket_is_sla_overdue(created, "4 horas", "2026-12-18T11:59:59-03:00"))
        self.assertTrue(ticket_is_sla_overdue(created, "4 horas", "2026-12-18T12:00:00-03:00"))
        self.assertFalse(ticket_is_sla_overdue("bad date", "4 horas", "2026-12-18T12:00:00-03:00"))


if __name__ == "__main__":
    unittest.main()
