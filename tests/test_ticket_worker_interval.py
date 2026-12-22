# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import ticket_worker


class FakeConnection:
    def close(self):
        pass


class StopAfterWait:
    def __init__(self):
        self.waits = []
        self.stopped = False

    def is_set(self):
        return self.stopped

    def wait(self, seconds):
        self.waits.append(seconds)
        self.stopped = True
        return True


class TicketWorkerIntervalTests(unittest.TestCase):
    def test_run_forever_uses_configured_interval_and_polls_once(self):
        stop = StopAfterWait()
        calls = []
        with patch.object(ticket_worker, "_connect", return_value=FakeConnection()), patch.object(
            ticket_worker, "_load_mailbox", return_value={"enabled": True, "poll_interval_minutes": 2}
        ), patch.object(
            ticket_worker, "_load_ticket_retention", return_value={"enabled": False, "period": "1_year"}
        ):
            ticket_worker.run_forever(
                db_path="isolated-test-target",
                stop_event=stop,
                poller=lambda **kwargs: calls.append(kwargs),
            )
        self.assertEqual(len(calls), 1)
        self.assertEqual(stop.waits, [120])


if __name__ == "__main__":
    unittest.main()
