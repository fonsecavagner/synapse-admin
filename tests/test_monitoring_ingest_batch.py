# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from telemetry import _load_monitoring_service_statuses, _prune_monitoring_service_statuses


class FakeConnection:
    def __init__(self, rows=()):
        self.rows = list(rows)
        self.calls = []

    def execute(self, sql, params=()):
        self.calls.append((" ".join(sql.split()), params))
        return self

    def fetchall(self):
        return self.rows


def test_service_statuses_are_loaded_in_one_machine_scoped_query():
    conn = FakeConnection([
        {"service_name": "CPU", "status": "OK"},
        {"service_name": "Memória", "status": "WARN"},
    ])

    assert _load_monitoring_service_statuses(conn, 42) == {"CPU": "OK", "Memória": "WARN"}
    assert len(conn.calls) == 1
    assert conn.calls[0] == (
        "SELECT service_name, status FROM monitoring_service_latest WHERE machine_id=%s",
        (42,),
    )


def test_stale_sample_never_deletes_current_service_states():
    conn = FakeConnection()

    _prune_monitoring_service_statuses(
        conn, 42, {"CPU": "WARN"}, current_is_newer=False
    )

    assert conn.calls == []


def test_newest_sample_prunes_services_missing_from_current_payload():
    conn = FakeConnection()

    _prune_monitoring_service_statuses(
        conn, 42, {"CPU": "OK", "Memória": "WARN"}, current_is_newer=True
    )

    assert len(conn.calls) == 1
    sql, params = conn.calls[0]
    assert sql == (
        "DELETE FROM monitoring_service_latest WHERE machine_id=%s "
        "AND service_name NOT IN (%s,%s) "
        "AND service_name NOT LIKE %s AND service_name NOT LIKE %s"
    )
    # Itens SCA/VULN vêm das avaliações de segurança e não são podados pela telemetria.
    assert params == [42, "CPU", "Memória", "SCA%", "VULN%"]


def test_newest_sample_with_no_services_clears_machine_state():
    conn = FakeConnection()

    _prune_monitoring_service_statuses(conn, 42, {}, current_is_newer=True)

    assert conn.calls == [
        (
            "DELETE FROM monitoring_service_latest WHERE machine_id=%s "
            "AND service_name NOT LIKE %s AND service_name NOT LIKE %s",
            (42, "SCA%", "VULN%"),
        )
    ]
