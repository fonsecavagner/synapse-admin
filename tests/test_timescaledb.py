# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""TimescaleDB opcional e backup portátil (hypertables ⇄ tabelas comuns).

Os testes de integração usam um banco descartável criado a partir de
``DATABASE_URL`` e são pulados quando o usuário não pode criar a extensão.
"""
from __future__ import annotations

import gzip
import os
import re
import secrets
from pathlib import Path

import psycopg
import pytest

import postgres_backup as pb
import telemetry_timescale as ts


# ---------------------------------------------------------------- unitários
def test_configured_mode_and_intervals(monkeypatch):
    monkeypatch.delenv("SYNAPSE_TIMESCALEDB", raising=False)
    assert ts.configured_mode() == "auto"
    for value in ("off", "0", "false", "desligado"):
        monkeypatch.setenv("SYNAPSE_TIMESCALEDB", value)
        assert ts.configured_mode() == "off"
    monkeypatch.setenv("SYNAPSE_TIMESCALEDB_COMPRESS_AFTER", "7 days")
    assert ts.compress_after() == "7 days"
    monkeypatch.setenv("SYNAPSE_TIMESCALEDB_COMPRESS_AFTER", "0")
    assert ts.compress_after() == ""
    monkeypatch.setenv("SYNAPSE_TIMESCALEDB_COMPRESS_AFTER", "1 day; DROP TABLE x")
    assert ts.compress_after() == "1 day"
    monkeypatch.setenv("SYNAPSE_TIMESCALEDB_MAX_ROWS", "abc")
    assert ts.max_auto_rows() == 5_000_000


def test_disabled_mode_never_queries(monkeypatch):
    class Conn:
        def execute(self, *args, **kwargs):
            raise AssertionError("não deve consultar o banco")

    ts.reset_state()
    monkeypatch.setenv("SYNAPSE_TIMESCALEDB", "off")
    try:
        assert ts.ensure_timescale(Conn()) == "disabled"
        assert ts.is_active() is False
        assert ts.drop_expired_chunks(Conn(), 30) is False
    finally:
        ts.reset_state()


def test_psql_script_strips_meta_commands_and_keeps_sequences():
    script = pb._psql_script("\\restrict token\nCREATE SEQUENCE telemetry.telemetry_samples_id_seq\n\\unrestrict token\n")
    assert "\\restrict" not in script and "\\unrestrict" not in script
    assert "CREATE SEQUENCE IF NOT EXISTS telemetry.telemetry_samples_id_seq" in script


def test_bundle_pack_index_and_detect(tmp_path: Path):
    members = []
    for name in ("base.dump", "tables.sql", "telemetry_samples.copy.gz", "telemetry_events.copy.gz"):
        path = tmp_path / f"src-{name}"
        path.write_bytes(gzip.compress(b"COPY telemetry.telemetry_samples FROM stdin;\n1\t2\n\\.") if name.endswith(".gz")
                         else (b"PGDMP" + b"0" * 60 if name == "base.dump" else b"CREATE TABLE telemetry.telemetry_samples(id bigint);\n"))
        members.append((name, path))
    bundle = pb._pack_bundle(tmp_path / "bundle", members)
    assert pb.is_bundle(bundle)
    index = pb._bundle_index(bundle)
    assert set(index) == {name for name, _ in members}
    extracted = pb._extract_member(bundle, index, "tables.sql", tmp_path)
    assert extracted.read_bytes().startswith(b"CREATE TABLE telemetry.telemetry_samples")


def test_bundle_index_rejects_unknown_member(tmp_path: Path):
    bundle = tmp_path / "bad"
    with open(bundle, "wb") as fh:
        fh.write(pb.BUNDLE_MAGIC + pb._HEADER.pack(4, 0) + b"evil")
    with pytest.raises(ValueError):
        pb._bundle_index(bundle)


def test_prune_uses_drop_chunks_for_hypertables(monkeypatch):
    import telemetry

    calls = []
    monkeypatch.setattr(ts, "drop_expired_chunks", lambda conn, days: calls.append(days) or True)
    ts.STATE.update({"mode": "ready", "ready": True, "reason": "", "version": "2"})
    deleted_tables = []
    monkeypatch.setattr(telemetry, "_delete_before", lambda conn, table, column, cutoff, chunked=True: deleted_tables.append(table) or 0)

    class Conn:
        def execute(self, *args, **kwargs):
            class Row:
                def fetchone(self_inner):
                    return None
            return Row()

    telemetry.prune_old_telemetry(Conn(), retention_days=30)
    assert calls == [30]
    assert "telemetry_samples" not in deleted_tables and "telemetry_events" not in deleted_tables
    assert "snmp_samples" in deleted_tables
    ts.reset_state()


# ------------------------------------------------------------ integração
def _admin_dsn() -> str:
    return os.environ.get("DATABASE_URL", "host=/var/run/postgresql dbname=postgres")


@pytest.fixture()
def ts_env(monkeypatch):
    admin_dsn = _admin_dsn()
    try:
        admin = psycopg.connect(admin_dsn, autocommit=True)
    except Exception as exc:  # pragma: no cover
        pytest.skip(f"PostgreSQL indisponível: {exc}")
    name = f"synapse_ts_{secrets.token_hex(4)}"
    admin.execute(f'CREATE DATABASE "{name}"')
    dsn = re.sub(r"dbname=[^ ]+", f"dbname={name}", admin_dsn) if "dbname=" in admin_dsn else admin_dsn + f" dbname={name}"
    try:
        with psycopg.connect(dsn, autocommit=True) as conn:
            try:
                conn.execute("CREATE EXTENSION IF NOT EXISTS timescaledb")
            except psycopg.Error as exc:  # pragma: no cover - depende do ambiente
                pytest.skip(f"TimescaleDB indisponível: {exc}")
        ts.reset_state()
        monkeypatch.setenv("SYNAPSE_TIMESCALEDB", "auto")
        yield dsn
    finally:
        admin.execute(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')
        admin.close()
        ts.reset_state()


def _seed_minimal(dsn: str, samples: int = 50) -> None:
    with psycopg.connect(dsn) as conn:
        conn.execute("CREATE SCHEMA IF NOT EXISTS app")
        conn.execute("CREATE SCHEMA IF NOT EXISTS telemetry")
        conn.execute("CREATE TABLE IF NOT EXISTS app.users(id integer primary key)")
        conn.execute("CREATE TABLE IF NOT EXISTS app.clients(id integer primary key)")
        conn.execute("CREATE TABLE IF NOT EXISTS app.machines(id integer primary key)")
        conn.execute("CREATE TABLE IF NOT EXISTS app.audit_logs(id integer primary key)")
        conn.execute("CREATE TABLE IF NOT EXISTS telemetry.telemetry_latest(machine_id integer primary key, client_id integer not null)")
        conn.execute("CREATE TABLE IF NOT EXISTS telemetry.telemetry_samples("
                     "id BIGSERIAL PRIMARY KEY, machine_id INTEGER NOT NULL, client_id INTEGER NOT NULL,"
                     "collected_at TEXT NOT NULL, overall_status TEXT NOT NULL DEFAULT 'OK')")
        conn.execute("CREATE TABLE IF NOT EXISTS telemetry.telemetry_events("
                     "id BIGSERIAL PRIMARY KEY, machine_id INTEGER NOT NULL, client_id INTEGER NOT NULL,"
                     "previous_status TEXT NOT NULL DEFAULT '', new_status TEXT NOT NULL,"
                     "summary TEXT NOT NULL DEFAULT '', changes_json TEXT NOT NULL DEFAULT '[]', created_at TEXT NOT NULL)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_telemetry_samples_machine_time "
                     "ON telemetry.telemetry_samples(machine_id, collected_at DESC)")
        conn.execute("INSERT INTO app.users VALUES (1)")
        for i in range(samples):
            conn.execute("INSERT INTO telemetry.telemetry_samples(machine_id, client_id, collected_at) VALUES (7, 1, %s)",
                         (f"2026-12-0{1 + i % 9}T10:{i % 60:02d}:00Z",))
        conn.execute("INSERT INTO telemetry.telemetry_events(machine_id, client_id, new_status, summary, created_at) "
                     "VALUES (7, 1, 'WARN', 'CPU alta', '2026-12-05T10:00:00Z')")


def _counts(dsn: str) -> tuple[int, int]:
    with psycopg.connect(dsn) as conn:
        return (conn.execute("SELECT count(*) FROM telemetry.telemetry_samples").fetchone()[0],
                conn.execute("SELECT count(*) FROM telemetry.telemetry_events").fetchone()[0])


def test_ensure_converts_plain_tables_and_backfills_time_column(ts_env, monkeypatch):
    _seed_minimal(ts_env)
    import telemetry
    monkeypatch.setenv("DATABASE_URL", ts_env)
    telemetry.reset_telemetry_schema_state()
    with telemetry.open_telemetry_db(ts_env) as conn:
        assert conn.execute("SELECT count(*) FROM telemetry_samples WHERE collected_ts IS NULL").fetchone()[0] == 0
    assert ts.is_active(), ts.status()
    with psycopg.connect(ts_env) as conn:
        assert ts.hypertable_exists(conn, "telemetry_samples") and ts.hypertable_exists(conn, "telemetry_events")
        jobs = conn.execute("SELECT count(*) FROM timescaledb_information.jobs WHERE hypertable_name='telemetry_samples'").fetchone()[0]
        assert jobs == 1
        assert conn.execute("SELECT count(*) FROM pg_indexes WHERE indexname='telemetry_samples_id_ts_key'").fetchone()[0] == 1
    assert _counts(ts_env) == (50, 1)
    # Idempotente numa segunda inicialização (ex.: após reinício do processo).
    telemetry.reset_telemetry_schema_state()
    with telemetry.open_telemetry_db(ts_env):
        pass
    assert ts.is_active()


def test_retention_drops_expired_chunks_without_delete(ts_env):
    _seed_minimal(ts_env)
    with psycopg.connect(ts_env) as conn:
        assert ts.ensure_timescale(conn, force=True) == "ready"
    assert ts.compress_now(psycopg.connect(ts_env)) >= 1
    import telemetry
    with telemetry.open_telemetry_db(ts_env) as conn:
        telemetry.prune_old_telemetry(conn, retention_days=1)
    assert _counts(ts_env)[0] == 0


def test_bundle_backup_round_trip_keeps_data_and_hypertables(ts_env, tmp_path: Path):
    _seed_minimal(ts_env, samples=200)
    with psycopg.connect(ts_env) as conn:
        assert ts.ensure_timescale(conn, force=True) == "ready"
    password = "timescale-backup-password"
    encrypted = pb.create_encrypted_postgres_backup(tmp_path / "ts.enc", password, ts_env)
    from backup_streaming import decrypt_file
    from backup_streaming import MAGIC_POSTGRES
    plain = decrypt_file(encrypted, tmp_path / "plain.bundle", password, magic=MAGIC_POSTGRES)
    assert pb.is_bundle(plain)
    members = pb._bundle_index(plain)
    assert "base.dump" in members and "telemetry_samples.copy.gz" in members and "telemetry_events.copy.gz" in members

    with psycopg.connect(ts_env, autocommit=True) as conn:
        conn.execute("INSERT INTO telemetry.telemetry_samples(machine_id, client_id, collected_at, collected_ts) "
                     "VALUES (9, 1, '2026-12-20T10:00:00Z', '2026-12-20T10:00:00Z')")
    pb.restore_encrypted_postgres_backup(encrypted, password, ts_env)
    assert _counts(ts_env) == (200, 1)
    assert ts.is_active(), ts.status()
    with psycopg.connect(ts_env) as conn:
        assert ts.hypertable_exists(conn, "telemetry_samples") and ts.hypertable_exists(conn, "telemetry_events")
        jobs = conn.execute("SELECT count(*) FROM timescaledb_information.jobs WHERE hypertable_name='telemetry_samples'").fetchone()[0]
        assert jobs == 1  # a política de compressão é recriada após a restauração
        next_id = conn.execute("INSERT INTO telemetry.telemetry_samples(machine_id, client_id, collected_at, collected_ts) "
                               "VALUES (1, 1, '2026-12-21T00:00:00Z', '2026-12-21T00:00:00Z') RETURNING id").fetchone()[0]
    assert next_id > 200  # a sequência continua de onde parou


def test_old_plain_backup_restores_into_timescale_install(ts_env, tmp_path: Path, monkeypatch):
    """Backup feito antes do TimescaleDB volta e é reconvertido em hypertable."""
    _seed_minimal(ts_env, samples=30)
    password = "legacy-backup-password"
    monkeypatch.setenv("SYNAPSE_TIMESCALEDB", "off")
    legacy = pb.create_encrypted_postgres_backup(tmp_path / "legacy.enc", password, ts_env)
    from backup_streaming import decrypt_file, MAGIC_POSTGRES
    assert not pb.is_bundle(decrypt_file(legacy, tmp_path / "legacy.dump", password, magic=MAGIC_POSTGRES))
    monkeypatch.setenv("SYNAPSE_TIMESCALEDB", "auto")
    with psycopg.connect(ts_env) as conn:
        assert ts.ensure_timescale(conn, force=True) == "ready"
        conn.execute("INSERT INTO telemetry.telemetry_samples(machine_id, client_id, collected_at, collected_ts) "
                     "VALUES (5, 1, '2026-12-20T10:00:00Z', '2026-12-20T10:00:00Z')")
    pb.restore_encrypted_postgres_backup(legacy, password, ts_env)
    assert _counts(ts_env) == (30, 1)
    assert ts.is_active(), ts.status()
    with psycopg.connect(ts_env) as conn:
        assert ts.hypertable_exists(conn, "telemetry_samples")


def test_restore_legacy_over_existing_plain_tables_unchanged(ts_env, tmp_path: Path, monkeypatch):
    """Sem TimescaleDB o fluxo antigo (archive único + --clean) continua igual."""
    _seed_minimal(ts_env, samples=10)
    password = "plain-password"
    monkeypatch.setenv("SYNAPSE_TIMESCALEDB", "off")
    backup = pb.create_encrypted_postgres_backup(tmp_path / "plain.enc", password, ts_env)
    with psycopg.connect(ts_env, autocommit=True) as conn:
        conn.execute("INSERT INTO telemetry.telemetry_samples(machine_id, client_id, collected_at) VALUES (1, 1, '2026-12-30T00:00:00Z')")
    pb.restore_encrypted_postgres_backup(backup, password, ts_env)
    assert _counts(ts_env) == (10, 1)
    assert not ts.is_active()


def test_settings_menu_starts_with_company_then_users():
    """Minha Empresa fica dentro de Configurações, acima de Usuários, só para admin."""
    source = Path(__file__).resolve().parent.parent.joinpath("app.py").read_text(encoding="utf-8")
    block = source[source.index("groups[MENU_GROUP_SETTINGS].extend(["):]
    block = block[:block.index("])")]
    assert block.index('("Minha Empresa", NAV_COMPANY)') < block.index('("Usuários", NAV_USERS)')
    assert 'key="menu_company"' not in source  # não há mais botão avulso na barra lateral
    company_page = source[source.index("elif page == NAV_COMPANY:"):]
    assert company_page[:200].count("is_admin()") == 1
