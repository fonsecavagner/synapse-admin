# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""PostgreSQL integration checks for the monitoring notification queue.

Covers the duplicate-delivery regressions: a recent claim on an old row must
never be released, an already delivered batch must never be sent again, and
the admin cleanups must remove pending rows.
"""
from __future__ import annotations

import json
import os
import secrets
from datetime import datetime, timedelta, timezone

import psycopg
import pytest
from cryptography.fernet import Fernet

from database import connect
from monitoring_notifications import (
    MONITORING_ALERT_SETTING_KEY,
    _ensure_notification_tables,
    clear_pending_monitoring_notifications,
    flush_pending_monitoring_notifications,
)

TARGET = "HP-2774 (192.168.68.175)"
STATE_KEY = TARGET


def _stamp(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@pytest.fixture()
def pg_env():
    admin_dsn = os.environ.get("DATABASE_URL", "host=/var/run/postgresql dbname=postgres")
    name = f"synapse_notif_{secrets.token_hex(4)}"
    try:
        admin = psycopg.connect(admin_dsn, autocommit=True)
    except Exception as exc:  # pragma: no cover - environment dependent
        pytest.skip(f"PostgreSQL indisponível: {exc}")
    admin.execute(f'CREATE DATABASE "{name}"')
    dsn = admin_dsn + ("" if "dbname=" in admin_dsn else " ") + f"dbname={name}" if "dbname=" not in admin_dsn else None
    if dsn is None:
        import re
        dsn = re.sub(r"dbname=[^ ]+", f"dbname={name}", admin_dsn)
    try:
        yield dsn
    finally:
        admin.execute(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')
        admin.close()


def _store(conn, key, payload, fernet):
    conn.execute(
        "CREATE TABLE IF NOT EXISTS integration_settings (setting_key TEXT PRIMARY KEY, value_encrypted BYTEA NOT NULL, updated_at TEXT NOT NULL)"
    )
    conn.execute(
        "INSERT INTO integration_settings(setting_key,value_encrypted,updated_at) VALUES(%s,%s,%s) "
        "ON CONFLICT(setting_key) DO UPDATE SET value_encrypted=excluded.value_encrypted",
        (key, fernet.encrypt(json.dumps(payload).encode()), "2026-12-23T00:00:00Z"),
    )
    conn.commit()


def _insert_row(tconn, *, status, created_at, due_at, batch_key, claimed_at="", previous="CRIT", new="OK"):
    _ensure_notification_tables(tconn)
    tconn.execute(
        """INSERT INTO monitoring_notification_queue
        (batch_key,machine_id,client_id,client_label,notification_host_id,target_kind,target_name,service_name,
         previous_status,new_status,alerts_json,summary_json,created_at,due_at,delivery_mode,batch_count,status,claimed_at)
        VALUES(%s,1,1,'Cliente',1,'snmp',%s,'',%s,%s,'[]','{}',%s,%s,'window',5,%s,%s)""",
        (batch_key, TARGET, previous, new, created_at, due_at, status, claimed_at),
    )


def _statuses(tconn):
    return {int(r["id"]): str(r["status"]) for r in tconn.execute("SELECT id,status FROM monitoring_notification_queue").fetchall()}


def test_flush_never_resends_delivered_batch_and_never_releases_recent_claims(pg_env):
    fernet = Fernet(Fernet.generate_key())
    sent: list[str] = []

    def fake_telegram(token, chat_id, body):
        sent.append(body)

    now = datetime.now(timezone.utc)
    old = now - timedelta(hours=2)
    with connect(pg_env, schema="app") as main_conn, connect(pg_env, schema="telemetry") as tconn:
        main_conn.execute("CREATE TABLE IF NOT EXISTS clients (id INTEGER PRIMARY KEY, name TEXT, company TEXT)")
        main_conn.execute("CREATE TABLE IF NOT EXISTS machines (id INTEGER PRIMARY KEY, client_id INTEGER, name TEXT, hostname TEXT, category TEXT, operating_system TEXT)")
        main_conn.execute("CREATE TABLE IF NOT EXISTS monitoring_host_tags (machine_id INTEGER, tag TEXT)")
        main_conn.commit()
        _store(main_conn, "ticket_telegram", {"enabled": True, "bot_token": "t", "chat_id": "c"}, fernet)
        _store(main_conn, MONITORING_ALERT_SETTING_KEY, {
            "enabled": True, "send_telegram": True, "telegram_setting_ids": ["ticket_telegram"],
            "send_email": False, "cooldown_minutes": 15,
        }, fernet)
        tconn.execute(
            "CREATE TABLE IF NOT EXISTS monitoring_notification_transitions (id BIGSERIAL PRIMARY KEY, machine_id INTEGER, client_id INTEGER, "
            "target_kind TEXT, target_name TEXT, previous_status TEXT, new_status TEXT, created_at TEXT)"
        )
        tconn.execute(
            "INSERT INTO monitoring_notification_transitions(machine_id,client_id,target_kind,target_name,previous_status,new_status,created_at) VALUES(1,1,'snmp',%s,'CRIT','OK',%s)",
            (STATE_KEY, _stamp(now - timedelta(minutes=20))),
        )
        _insert_row(tconn, status="pending", created_at=_stamp(old), due_at=_stamp(old + timedelta(minutes=1)), batch_key="bk-delivered")
        tconn.commit()

        flush_pending_monitoring_notifications(main_conn, tconn, fernet, now=now, telegram_sender=fake_telegram)
        assert len(sent) == 1
        row_id = next(iter(_statuses(tconn)))
        assert _statuses(tconn)[row_id] == "sent"

        # Simulate a lost status update: the delivered batch returns to pending.
        tconn.execute("UPDATE monitoring_notification_queue SET status='pending', claimed_at='' WHERE id=%s", (row_id,))
        tconn.commit()
        flush_pending_monitoring_notifications(main_conn, tconn, fernet, now=now + timedelta(seconds=10), telegram_sender=fake_telegram)
        assert len(sent) == 1, "batch já entregue não pode ser reenviado"
        assert _statuses(tconn)[row_id] == "sent"

        # An old row claimed a second ago is being delivered now: keep the claim.
        _insert_row(tconn, status="sending", created_at=_stamp(old), due_at=_stamp(old), batch_key="bk-inflight",
                    claimed_at=_stamp(now - timedelta(seconds=2)), previous="WARN", new="CRIT")
        tconn.execute(
            "INSERT INTO monitoring_notification_transitions(machine_id,client_id,target_kind,target_name,previous_status,new_status,created_at) VALUES(1,1,'snmp',%s,'WARN','CRIT',%s)",
            (STATE_KEY, _stamp(now - timedelta(minutes=15))),
        )
        tconn.commit()
        flush_pending_monitoring_notifications(main_conn, tconn, fernet, now=now + timedelta(seconds=20), telegram_sender=fake_telegram)
        assert sorted(_statuses(tconn).values()).count("sending") == 1
        assert len(sent) == 1

        # A claim older than the stale window is released and delivered once.
        tconn.execute("UPDATE monitoring_notification_queue SET claimed_at=%s WHERE batch_key='bk-inflight'",
                      (_stamp(now - timedelta(hours=1)),))
        tconn.commit()
        flush_pending_monitoring_notifications(main_conn, tconn, fernet, now=now + timedelta(seconds=30), telegram_sender=fake_telegram)
        assert len(sent) == 2


def test_admin_cleanup_removes_duplicates_and_all_pending(pg_env):
    now = datetime.now(timezone.utc)
    stamp = _stamp(now)
    with connect(pg_env, schema="telemetry") as tconn:
        _ensure_notification_tables(tconn)
        for index in range(3):
            _insert_row(tconn, status="pending", created_at=stamp, due_at=stamp, batch_key=f"bk-{index}", previous="OK", new="CRIT")
        _insert_row(tconn, status="pending", created_at=stamp, due_at=stamp, batch_key="bk-ok", previous="CRIT", new="OK")
        _insert_row(tconn, status="sent", created_at=stamp, due_at=stamp, batch_key="bk-sent", previous="CRIT", new="WARN")
        tconn.commit()

        result = clear_pending_monitoring_notifications(tconn, duplicate_only=True, now=now)
        assert result == {"pending": 4, "removed": 2, "kept": 2}
        result = clear_pending_monitoring_notifications(tconn, duplicate_only=False, now=now)
        assert result == {"pending": 2, "removed": 2, "kept": 0}
        states = sorted(_statuses(tconn).values())
        assert states == ["discarded", "discarded", "discarded", "discarded", "sent"]
