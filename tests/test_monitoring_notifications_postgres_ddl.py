# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from monitoring_notifications import _ensure_notification_tables


class PsycopgLikeConnection:
    """Expose psycopg3 execute while omitting the legacy script API."""

    def __init__(self):
        self.statements = []

    def execute(self, sql, params=None):
        self.statements.append(" ".join(sql.split()))
        return self


def test_notification_schema_bootstrap_uses_execute_for_each_postgres_statement():
    conn = PsycopgLikeConnection()

    _ensure_notification_tables(conn)

    assert len(conn.statements) == 10
    assert any("idx_monitoring_notification_transitions_time" in st for st in conn.statements)
    assert any("idx_monitoring_notification_queue_status_time" in st for st in conn.statements)
    assert all(statement.startswith(("CREATE TABLE", "CREATE INDEX", "ALTER TABLE")) for statement in conn.statements)
    assert any("monitoring_notification_queue" in statement for statement in conn.statements)
    assert any("monitoring_notification_transitions" in statement for statement in conn.statements)
    assert any("occurrence_count" in statement for statement in conn.statements)
