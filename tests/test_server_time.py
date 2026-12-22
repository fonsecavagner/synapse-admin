# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

import sys
import unittest
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from server_time import format_server_datetime, parse_timestamp, server_now_iso


class ServerTimeTests(unittest.TestCase):
    def test_formats_offset_timestamp_in_host_server_timezone(self):
        value = "2026-12-18T20:15:30-03:00"
        expected = datetime.fromisoformat(value).astimezone().strftime("%d/%m/%Y %H:%M:%S")
        self.assertEqual(format_server_datetime(value), expected)

    def test_naive_legacy_value_is_treated_as_utc(self):
        value = "2026-12-18T23:15:30"
        expected = datetime.fromisoformat(value).astimezone().strftime("%d/%m/%Y %H:%M:%S")
        self.assertEqual(format_server_datetime(value), expected)

    def test_server_now_has_local_offset_and_formats(self):
        value = server_now_iso()
        self.assertEqual(parse_timestamp(value).astimezone().strftime("%d/%m/%Y %H:%M:%S"), format_server_datetime(value))

    def test_missing_and_invalid_values_are_safe(self):
        self.assertEqual(format_server_datetime(None), "—")
        self.assertEqual(format_server_datetime(""), "—")
        self.assertEqual(format_server_datetime("not a timestamp"), "not a timestamp")


if __name__ == "__main__":
    unittest.main()
