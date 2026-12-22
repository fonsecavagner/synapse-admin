# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Disposable-database integration tests for PostgreSQL backup/restore.

Set SYNAPSE_TEST_PG_DSN to a dedicated, disposable database. This suite never
creates or drops databases and must not be pointed at a production database.
"""
import datetime as dt
import json
import os
from pathlib import Path

import pytest

DSN = os.getenv("SYNAPSE_TEST_PG_DSN", "").strip()
pytestmark = pytest.mark.skipif(not DSN, reason="SYNAPSE_TEST_PG_DSN not set (requires disposable PostgreSQL database)")


def _connect():
    import psycopg
    return psycopg.connect(DSN)


def _value():
    with _connect() as conn:
        return conn.execute("SELECT value FROM app.backup_fixture").fetchone()[0], conn.execute(
            "SELECT value FROM telemetry.backup_fixture"
        ).fetchone()[0]


def _set_value(schema, value):
    with _connect() as conn:
        conn.execute(f"UPDATE {schema}.backup_fixture SET value=%s", (value,))


def test_postgres_backup_round_trip_and_failed_finalize_rolls_back(tmp_path: Path):
    from postgres_backup import create_encrypted_postgres_backup, restore_encrypted_postgres_backup

    with _connect() as conn:
        conn.execute("CREATE SCHEMA IF NOT EXISTS app")
        conn.execute("CREATE SCHEMA IF NOT EXISTS telemetry")
        conn.execute("CREATE TABLE IF NOT EXISTS app.users(id integer primary key)")
        conn.execute("CREATE TABLE IF NOT EXISTS app.clients(id integer primary key)")
        conn.execute("CREATE TABLE IF NOT EXISTS app.machines(id integer primary key)")
        conn.execute("CREATE TABLE IF NOT EXISTS app.audit_logs(id integer primary key)")
        conn.execute("CREATE TABLE IF NOT EXISTS telemetry.telemetry_latest(id integer primary key)")
        conn.execute("CREATE TABLE IF NOT EXISTS telemetry.telemetry_samples(id integer primary key)")
        conn.execute("CREATE TABLE IF NOT EXISTS app.backup_fixture(value text not null)")
        conn.execute("CREATE TABLE IF NOT EXISTS telemetry.backup_fixture(value text not null)")
        conn.execute("CREATE TABLE IF NOT EXISTS app.integration_settings(setting_key text primary key, value_encrypted bytea not null, updated_at text, updated_by text)")
        conn.execute("TRUNCATE app.backup_fixture, telemetry.backup_fixture")
        conn.execute("INSERT INTO app.backup_fixture VALUES ('before-app')")
        conn.execute("INSERT INTO telemetry.backup_fixture VALUES ('before-telemetry')")

    password = "temporary-backup-test-password"
    encrypted = create_encrypted_postgres_backup(tmp_path / "test.enc", password, DSN)
    assert encrypted.is_file() and encrypted.stat().st_size > 0
    _set_value("app", "after-app")
    _set_value("telemetry", "after-telemetry")
    restore_encrypted_postgres_backup(encrypted, password, DSN)
    assert _value() == ("before-app", "before-telemetry")

    _set_value("app", "keep-app")
    _set_value("telemetry", "keep-telemetry")
    with pytest.raises(RuntimeError, match="intentional finalize failure"):
        restore_encrypted_postgres_backup(
            encrypted, password, DSN,
            after_restore=lambda: (_ for _ in ()).throw(RuntimeError("intentional finalize failure")),
        )
    assert _value() == ("keep-app", "keep-telemetry")

    # Exercise the same PostgreSQL connector path used by the automatic worker.
    from cryptography.fernet import Fernet
    import backup_worker
    worker_key = Fernet.generate_key().decode("ascii")
    auto_config = {
        "enabled": True, "schedule": "weekly", "weekday": 6, "month_day": 1,
        "time": "02:00", "destination": str(tmp_path / "automatic"),
        "max_copies": 4, "retention_years": 1, "storage_limit_mb": 100,
        "encryption_password": password,
    }
    encrypted_config = Fernet(worker_key.encode()).encrypt(json.dumps(auto_config).encode())
    with _connect() as conn:
        conn.execute("INSERT INTO app.integration_settings(setting_key,value_encrypted,updated_at,updated_by) VALUES('automatic_backup',%s,%s,%s) ON CONFLICT(setting_key) DO UPDATE SET value_encrypted=excluded.value_encrypted", (encrypted_config, "now", "test"))
    assert backup_worker.load_config(DSN, worker_key)["enabled"] is True
    assert backup_worker.run_once(DSN, worker_key, now=dt.datetime(2026, 12, 17, 23, 0, 0)) is True
    assert list((tmp_path / "automatic").glob("synapse_auto_backup_*.enc"))
    assert backup_worker.load_state(DSN, worker_key)["last_run"] == "2026-12-17T23:00:00"
