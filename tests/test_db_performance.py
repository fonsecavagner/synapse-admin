# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Otimizações de banco: índices de retenção, exclusão em lotes, SLA em lote e cache de regras."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

import monitoring_behavior_rules as bh
import monitoring_notifications
import monitoring_operations as ops
import telemetry
from test_sca_catalog_store import pg  # noqa: F401 - fixture PostgreSQL temporário


@pytest.fixture
def tdb(pg):
    telemetry.ensure_telemetry_schema(pg)
    pg.commit()
    return pg


def _stamp(delta_days: float) -> str:
    return (datetime.now(timezone.utc) + timedelta(days=delta_days)).strftime("%Y-%m-%dT%H:%M:%SZ")


RETENTION_INDEXES = (
    "idx_telemetry_samples_time", "idx_snmp_samples_time", "idx_telemetry_events_time",
    "idx_security_alert_events_time", "idx_service_count_samples_time",
    "idx_monitoring_service_events_time", "idx_monitoring_service_events_machine_time",
)


def test_retention_indexes_created(tdb):
    names = {r["indexname"] for r in tdb.execute("SELECT indexname FROM pg_indexes").fetchall()}
    assert set(RETENTION_INDEXES) <= names


def test_notification_retention_indexes_created(tdb):
    monitoring_notifications._create_notification_tables(tdb)
    names = {r["indexname"] for r in tdb.execute("SELECT indexname FROM pg_indexes").fetchall()}
    assert {"idx_monitoring_notification_transitions_time",
            "idx_monitoring_notification_queue_status_time"} <= names


def test_ensure_notification_tables_runs_once(tdb, monkeypatch):
    calls = []
    monkeypatch.setattr(monitoring_notifications, "_create_notification_tables", lambda conn: calls.append(1))
    monitoring_notifications._NOTIFICATION_SCHEMA_READY.discard(monitoring_notifications._schema_key(tdb))
    monitoring_notifications._ensure_notification_tables(tdb)
    monitoring_notifications._ensure_notification_tables(tdb)
    assert calls == [1]


def test_prune_deletes_in_chunks_and_only_expired_rows(tdb, monkeypatch):
    monkeypatch.setattr(telemetry, "PRUNE_CHUNK_ROWS", 2)
    for delta in (-100, -90, -80, -70, 1):
        tdb.execute("INSERT INTO telemetry_samples(machine_id,client_id,collected_at) VALUES(1,1,%s)", (_stamp(delta),))
        tdb.execute("INSERT INTO snmp_samples(collector_machine_id,client_id,target_name,collected_at) VALUES(1,1,'sw',%s)",
                    (_stamp(delta),))
    tdb.execute("INSERT INTO telemetry_events(machine_id,client_id,new_status,created_at) VALUES(1,1,'WARN',%s)", (_stamp(-40),))
    tdb.execute("INSERT INTO monitoring_service_count_samples(machine_id,client_id,collected_at) VALUES(1,1,%s)", (_stamp(-40),))
    tdb.commit()
    deleted = telemetry.prune_old_telemetry(tdb, retention_days=30)
    tdb.commit()
    assert deleted == 4 + 4 + 1 + 1
    left = tdb.execute("SELECT collected_at FROM telemetry_samples").fetchall()
    assert [r["collected_at"] for r in left] == [_stamp(1)]
    assert tdb.execute("SELECT count(*) AS n FROM telemetry_events").fetchone()["n"] == 0


def test_delete_before_rejects_unknown_table(tdb):
    with pytest.raises(ValueError):
        telemetry._delete_before(tdb, "users; DROP TABLE x", "created_at", "2020")


def test_sla_many_matches_single(tdb):
    start = datetime.now(timezone.utc) - timedelta(days=1)
    end = start + timedelta(days=1)
    for mid in (1, 2):
        tdb.execute("INSERT INTO monitoring_service_latest(machine_id,service_name,status,updated_at) VALUES(%s,'CPU','CRIT',%s)",
                    (mid, ops.utc_stamp(start + timedelta(hours=12))))
        tdb.execute("INSERT INTO monitoring_service_events(machine_id,client_id,service_name,previous_status,new_status,created_at) "
                    "VALUES(%s,1,'CPU','OK','CRIT',%s)", (mid, ops.utc_stamp(start + timedelta(hours=6))))
        tdb.execute("INSERT INTO monitoring_service_count_samples(machine_id,client_id,collected_at,ok_count,crit_count,total_count) "
                    "VALUES(%s,1,%s,4,1,5)", (mid, ops.utc_stamp(start + timedelta(hours=6))))
    tdb.commit()
    many_items = ops.load_item_availability_many(tdb, [1, 2, 1, 0], start, end)
    many_hosts = ops.host_availability_from_counts_many(tdb, [1, 2], start, end)
    assert set(many_items) == {1, 2} and set(many_hosts) == {1, 2}
    for mid in (1, 2):
        assert many_items[mid] == ops.load_item_availability(tdb, mid, start, end)
        assert many_hosts[mid] == ops.host_availability_from_counts(tdb, mid, start, end)
        assert many_items[mid][0]["service_name"] == "CPU"
    assert abs(many_hosts[1]["availability"] - 25.0) < 0.5  # OK 0h-6h, CRIT a partir de 6h


def test_behavior_rules_cache_invalidated_on_save(tdb):
    bh.invalidate_cache()
    bh.save_rule(tdb, {"name": "r1", "actions": {"notify": False}}, created_by="admin", now="2026-01-01T00:00:00Z")
    assert [r["name"] for r in bh.load_behavior_rules(tdb)] == ["r1"]
    bh.save_rule(tdb, {"name": "r2", "priority": 5, "actions": {"notify": True}}, created_by="admin", now="2026-01-01T00:00:00Z")
    assert [r["name"] for r in bh.load_behavior_rules(tdb)] == ["r2", "r1"]
    rule_id = bh.list_rules(tdb)[0]["id"]
    bh.delete_rule(tdb, rule_id)
    assert [r["name"] for r in bh.load_behavior_rules(tdb)] == ["r1"]
    bh.invalidate_cache()
