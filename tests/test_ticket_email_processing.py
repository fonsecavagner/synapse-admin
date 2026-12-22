# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from ticket_email import move_processed_emails


class FakeIMAP:
    def __init__(self, capabilities=(), folders=None):
        self.capabilities = tuple(capabilities)
        self.folders = list(folders or [b'(\\HasNoChildren) "/" "INBOX"'])
        self.calls = []
        self.logged_out = False

    def select(self, folder, readonly=False):
        self.calls.append(("select", folder, readonly))
        return "OK", [b"2"]

    def list(self):
        self.calls.append(("list",))
        return "OK", self.folders

    def create(self, folder):
        self.calls.append(("create", folder))
        self.folders.append(b'(\\HasNoChildren) "/" "Chamados Processados"')
        return "OK", [b"created"]

    def _quote(self, value):
        return f'"{value}"'

    def uid(self, command, *args):
        self.calls.append(("uid", command, *args))
        return "OK", [b"OK"]

    def logout(self):
        self.logged_out = True
        return "BYE", [b"logout"]


class TicketEmailProcessingTests(unittest.TestCase):
    def setUp(self):
        self.config = {"host": "imap.invalid", "port": 993, "username": "tickets@example.test", "password": "fake", "folder": "INBOX"}
        self.messages = [{"uid": "41"}]

    def run_with_fake(self, fake):
        with patch("ticket_email._connect", return_value=fake):
            return move_processed_emails(self.config, self.messages)

    def test_creates_processed_folder_marks_seen_and_uses_uid_move(self):
        fake = FakeIMAP(capabilities=(b"IMAP4rev1", b"MOVE"))
        result = self.run_with_fake(fake)
        self.assertEqual(result, {"moved": 1, "copied": 0, "deferred": 0})
        self.assertIn(("create", '"Chamados Processados"'), fake.calls)
        self.assertIn(("uid", "store", "41", "+FLAGS.SILENT", r"(\Seen)"), fake.calls)
        self.assertIn(("uid", "move", "41", '"Chamados Processados"'), fake.calls)
        self.assertTrue(fake.logged_out)

    def test_uidplus_fallback_copies_marks_deleted_and_uid_expunge(self):
        fake = FakeIMAP(capabilities=(b"UIDPLUS",))
        result = self.run_with_fake(fake)
        self.assertEqual(result, {"moved": 1, "copied": 1, "deferred": 0})
        self.assertIn(("uid", "copy", "41", '"Chamados Processados"'), fake.calls)
        self.assertIn(("uid", "store", "41", "+FLAGS.SILENT", r"(\Deleted)"), fake.calls)
        self.assertIn(("uid", "expunge", "41"), fake.calls)

    def test_without_uidplus_copies_but_never_runs_global_expunge(self):
        fake = FakeIMAP(capabilities=(b"IMAP4rev1",))
        result = self.run_with_fake(fake)
        self.assertEqual(result, {"moved": 0, "copied": 1, "deferred": 1})
        self.assertFalse(any(call[0] == "uid" and call[1] == "expunge" for call in fake.calls))

    def test_does_not_reprocess_the_processed_folder(self):
        self.config["folder"] = "Chamados Processados"
        with patch("ticket_email._connect") as connect:
            with self.assertRaises(ValueError):
                move_processed_emails(self.config, self.messages)
        connect.assert_not_called()

    def test_invalid_uids_are_ignored_without_network_access(self):
        with patch("ticket_email._connect") as connect:
            result = move_processed_emails(self.config, [{"uid": "*"}, {"uid": ""}])
        self.assertEqual(result, {"moved": 0, "copied": 0, "deferred": 0})
        connect.assert_not_called()


if __name__ == "__main__":
    unittest.main()
