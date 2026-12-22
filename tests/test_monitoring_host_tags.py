# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from monitoring_host_tags import normalize_monitoring_host_tags, replace_monitoring_host_tags


class MonitoringHostTagTests(unittest.TestCase):
    def test_normalizes_deduplicates_and_accepts_supported_delimiters(self):
        self.assertEqual(
            normalize_monitoring_host_tags(" OS:Linux, tipo:server; REGIAO:sp\nos:linux "),
            ["os:linux", "tipo:server", "regiao:sp"],
        )

    def test_invalid_or_overlong_tags_are_rejected(self):
        for value in ("sem-separador", "os:linux/../../etc", ":linux", "tipo:", "x" * 102):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    normalize_monitoring_host_tags(value)

    def test_empty_tags_are_allowed_and_input_is_bounded(self):
        self.assertEqual(normalize_monitoring_host_tags(" , ; \n"), [])
        many = [f"key:{i}" for i in range(101)]
        self.assertEqual(len(normalize_monitoring_host_tags(many)), 100)

    def test_replace_uses_parameterized_sql_inside_callers_transaction(self):
        class FakeConnection:
            def __init__(self):
                self.calls = []

            def execute(self, sql, params=()):
                self.calls.append((sql, params))

        conn = FakeConnection()
        replace_monitoring_host_tags(conn, 42, ["OS:Linux", "tipo:server"])
        self.assertEqual(conn.calls[0], ("DELETE FROM monitoring_host_tags WHERE machine_id=%s", (42,)))
        self.assertEqual(conn.calls[1][1], (42, "os:linux"))
        self.assertEqual(conn.calls[2][1], (42, "tipo:server"))
        self.assertTrue(all("%s" in sql for sql, _ in conn.calls))


if __name__ == "__main__":
    unittest.main()
