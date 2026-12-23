# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.
import unittest

from agent_api import build_ingest_rejection_body


class IngestRejectionBodyTests(unittest.TestCase):
    def test_replay_includes_server_last_seq(self):
        exc = PermissionError("replay_detected")
        exc.server_last_seq = 4973
        self.assertEqual(
            build_ingest_rejection_body(exc),
            {"error": "replay_detected", "server_last_seq": 4973},
        )

    def test_clock_skew_includes_times(self):
        exc = PermissionError("timestamp_out_of_window")
        exc.server_time = 1766000000
        exc.agent_time = 1766010000
        exc.tolerance_seconds = 300
        self.assertEqual(
            build_ingest_rejection_body(exc),
            {
                "error": "timestamp_out_of_window",
                "server_time": 1766000000,
                "agent_time": 1766010000,
                "tolerance_seconds": 300,
            },
        )

    def test_plain_rejection_has_only_error(self):
        self.assertEqual(
            build_ingest_rejection_body(PermissionError("Agente desconhecido.")),
            {"error": "Agente desconhecido."},
        )


if __name__ == "__main__":
    unittest.main()
