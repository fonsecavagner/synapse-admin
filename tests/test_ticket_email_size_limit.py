# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from ticket_email import MAX_MESSAGE_BYTES, parse_email


class TicketEmailSizeLimitTests(unittest.TestCase):
    def test_limit_is_at_least_sixteen_mebibytes(self):
        self.assertGreaterEqual(MAX_MESSAGE_BYTES, 16 * 1024 * 1024)

    def test_empty_message_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "vazia"):
            parse_email(b"")

    def test_message_exactly_at_limit_is_accepted(self):
        header = b"From: User <u@example.test>\r\nSubject: large\r\n\r\n"
        raw = header + b"x" * (MAX_MESSAGE_BYTES - len(header))
        parsed = parse_email(raw)
        self.assertEqual(parsed["subject"], "large")

    def test_message_over_limit_is_rejected(self):
        header = b"From: User <u@example.test>\r\n\r\n"
        raw = header + b"x" * (MAX_MESSAGE_BYTES + 1 - len(header))
        with self.assertRaisesRegex(ValueError, "16 MiB"):
            parse_email(raw)


if __name__ == "__main__":
    unittest.main()
