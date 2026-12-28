# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""TimescaleDB opcional para o histórico de telemetria.

Quando a extensão ``timescaledb`` existe no banco (criada pelo administrador do
PostgreSQL), as tabelas ``telemetry.telemetry_samples`` e
``telemetry.telemetry_events`` passam a ser *hypertables* particionadas por
tempo com compressão por coluna nos chunks fechados. Sem a extensão, ou com
``SYNAPSE_TIMESCALEDB=off``, tudo continua como antes (tabelas comuns).

Conversão de dados existentes (instalação antiga ou backup restaurado):
as linhas já gravadas recebem a coluna de tempo (``collected_ts`` /
``created_ts``), a chave primária por ``id`` é trocada por ``UNIQUE(id, ts)``
e ``create_hypertable(migrate_data => true)`` move os dados para chunks.
Acima de ``SYNAPSE_TIMESCALEDB_MAX_ROWS`` linhas (padrão 5 milhões) a
conversão automática é adiada: rode ``python telemetry_timescale.py --migrate``
numa janela de manutenção.

Variáveis de ambiente:
- ``SYNAPSE_TIMESCALEDB``: ``auto`` (padrão) usa a extensão quando presente;
  ``off`` desliga a integração (retenção volta ao DELETE em lotes).
- ``SYNAPSE_TIMESCALEDB_MAX_ROWS``: limite de linhas para conversão automática.
- ``SYNAPSE_TIMESCALEDB_COMPRESS_AFTER``: intervalo antes de comprimir
  (padrão ``1 day``; ``0`` desliga a compressão automática).
"""
from __future__ import annotations

import argparse
import logging
import os
import re
from typing import Any

LOGGER = logging.getLogger("synapse_telemetry")

SAMPLES = "telemetry_samples"
EVENTS = "telemetry_events"

# (tabela, coluna de tempo, coluna de origem, PK antiga, intervalo do chunk)
TABLES: tuple[tuple[str, str, str, str, str], ...] = (
    (SAMPLES, "collected_ts", "collected_at", "telemetry_samples_pkey", "1 day"),
    (EVENTS, "created_ts", "created_at", "telemetry_events_pkey", "7 days"),
)
TRACKED_TABLES = (SAMPLES, EVENTS)
SEGMENT_BY = "machine_id"
BACKFILL_BATCH = 50_000
_INTERVAL_RE = re.compile(r"\d{1,4}\s+(second|minute|hour|day)s?")

STATE: dict[str, Any] = {"mode": "", "version": "", "ready": False, "reason": ""}


def configured_mode() -> str:
    """``auto`` (padrão) ou ``off``; valores booleanos antigos são aceitos."""
    raw = str(os.environ.get("SYNAPSE_TIMESCALEDB", "auto")).strip().lower()
    return "off" if raw in {"0", "off", "no", "false", "disabled", "desligado"} else "auto"


def max_auto_rows() -> int:
    try:
        return max(0, int(os.environ.get("SYNAPSE_TIMESCALEDB_MAX_ROWS", "5000000")))
    except ValueError:
        return 5_000_000


def compress_after() -> str:
    raw = " ".join(str(os.environ.get("SYNAPSE_TIMESCALEDB_COMPRESS_AFTER", "1 day")).split()).lower()
    if raw in {"0", "off", "none", "never"}:
        return ""
    if not _INTERVAL_RE.fullmatch(raw):
        return "1 day"
    return raw


def reset_state() -> None:
    STATE.update({"mode": "", "version": "", "ready": False, "reason": ""})


def is_active() -> bool:
    """True quando esta instalação usa hypertables com compressão."""
    return bool(STATE["ready"])


def status() -> dict[str, Any]:
    return dict(STATE)


def _row_value(row: Any, index: int = 0) -> Any:
    if row is None:
        return None
    if hasattr(row, "keys"):
        return list(row.values())[index]
    return row[index]


def timescaledb_version(conn: Any) -> str | None:
    """Versão da extensão instalada, ou ``None`` quando ela não existe."""
    try:
        row = conn.execute("SELECT extversion FROM pg_extension WHERE extname='timescaledb'").fetchone()
    except Exception:
        try:
            conn.rollback()
        except Exception:
            pass
        return None
    version = _row_value(row)
    return str(version) if version else None


def hypertable_exists(conn: Any, table: str) -> bool:
    if table not in TRACKED_TABLES:
        raise ValueError("tabela não permitida")
    row = conn.execute(
        "SELECT 1 FROM timescaledb_information.hypertables "
        "WHERE hypertable_schema='telemetry' AND hypertable_name=%s",
        (table,),
    ).fetchone()
    return row is not None


def hypertables_present(conn: Any) -> list[str]:
    """Hypertables Synapse existentes (vazio quando a extensão não existe)."""
    if timescaledb_version(conn) is None:
        return []
    present = []
    for table in TRACKED_TABLES:
        try:
            if hypertable_exists(conn, table):
                present.append(table)
        except Exception:
            conn.rollback()
    return present


def _column_exists(conn: Any, table: str, column: str) -> bool:
    row = conn.execute(
        "SELECT 1 FROM information_schema.columns "
        "WHERE table_schema='telemetry' AND table_name=%s AND column_name=%s",
        (table, column),
    ).fetchone()
    return row is not None


def _backfill(conn: Any, table: str, ts_column: str, source_column: str) -> int:
    """Preenche a coluna de tempo das linhas antigas em lotes curtos."""
    total = 0
    for _ in range(10_000):
        if not _column_exists(conn, table, source_column):
            break
        removed = conn.execute(
            f"UPDATE telemetry.{table} SET {ts_column}=({source_column}::timestamptz AT TIME ZONE 'UTC') "
            f"WHERE id IN (SELECT id FROM telemetry.{table} WHERE {ts_column} IS NULL "
            f"AND {source_column} ~ '^\\d{{4}}-\\d{{2}}-\\d{{2}}' LIMIT {BACKFILL_BATCH})"
        ).rowcount
        conn.commit()
        total += removed
        if removed < BACKFILL_BATCH:
            break
    return total


def _row_count(conn: Any, table: str) -> int:
    row = conn.execute(f"SELECT count(*) FROM telemetry.{table}").fetchone()
    return int(_row_value(row) or 0)


def _convert(conn: Any, table: str, ts_column: str, source_column: str, pk: str, chunk: str) -> None:
    LOGGER.warning("timescaledb_convert_start table=%s", table)
    if not _column_exists(conn, table, ts_column):
        conn.execute(f"ALTER TABLE telemetry.{table} ADD COLUMN IF NOT EXISTS {ts_column} TIMESTAMPTZ")
        conn.commit()
    _backfill(conn, table, ts_column, source_column)
    conn.execute(f"ALTER TABLE telemetry.{table} DROP CONSTRAINT IF EXISTS {pk}")
    conn.commit()
    conn.execute(
        "SELECT create_hypertable(%s, %s, chunk_time_interval => %s::interval, migrate_data => true)",
        (f"telemetry.{table}", ts_column, chunk),
    )
    conn.commit()
    conn.execute(
        f"CREATE UNIQUE INDEX IF NOT EXISTS {table}_id_ts_key ON telemetry.{table}(id, {ts_column})"
    )
    conn.commit()
    LOGGER.warning("timescaledb_convert_done table=%s rows=%s", table, _row_count(conn, table))


def _apply_compression(conn: Any, table: str, ts_column: str) -> None:
    conn.execute(
        f"ALTER TABLE telemetry.{table} SET ("
        f"timescaledb.compress, "
        f"timescaledb.compress_segmentby = '{SEGMENT_BY}', "
        f"timescaledb.compress_orderby = '{ts_column} DESC')"
    )
    conn.commit()
    interval = compress_after()
    if interval:
        conn.execute(
            "SELECT add_compression_policy(%s, %s::interval, if_not_exists => true)",
            (f"telemetry.{table}", interval),
        )
        conn.commit()


def ensure_timescale(conn: Any, *, force: bool = False) -> str:
    """Idempotente. Devolve ``ready``, ``absent``, ``disabled``, ``deferred`` ou ``error``.

    Nunca levanta exceção para não impedir a inicialização do sistema.
    """
    if not force and STATE["mode"]:
        return str(STATE["mode"])
    mode = configured_mode()
    if mode == "off":
        STATE.update({"mode": "disabled", "ready": False, "reason": "SYNAPSE_TIMESCALEDB=off"})
        return "disabled"
    try:
        version = timescaledb_version(conn)
    except Exception:
        version = None
    if not version:
        STATE.update({"mode": "absent", "version": "", "ready": False, "reason": "extensão timescaledb ausente"})
        return "absent"
    STATE["version"] = version
    result = "ready"
    lock_key = 5971943218128469  # chave fixa de trava consultiva do Synapse/TimescaleDB
    locked = False
    try:
        # Vários processos (painel, API de agentes, workers) rodam o ensure ao mesmo tempo.
        conn.execute("SELECT pg_advisory_lock(%s)", (lock_key,))
        conn.commit()
        locked = True
        for table, ts_column, source_column, pk, chunk in TABLES:
            if not hypertable_exists(conn, table):
                rows = _row_count(conn, table) if _table_exists(conn, table) else 0
                if rows > max_auto_rows() and not force:
                    LOGGER.warning(
                        "timescaledb_conversion_deferred table=%s rows=%s limit=%s (rode python telemetry_timescale.py --migrate)",
                        table, rows, max_auto_rows())
                    STATE.update({"ready": False, "reason": f"conversão de {table} pendente ({rows} linhas)"})
                    result = "deferred"
                    continue
                try:
                    _convert(conn, table, ts_column, source_column, pk, chunk)
                except Exception:
                    conn.rollback()
                    if not hypertable_exists(conn, table):
                        raise
                    LOGGER.warning("timescaledb_convert_race table=%s", table)
            _apply_compression(conn, table, ts_column)
        if result == "ready":
            STATE.update({"mode": "ready", "ready": True, "reason": ""})
    except Exception as exc:
        try:
            conn.rollback()
        except Exception:
            pass
        STATE.update({"mode": "error", "ready": False, "reason": f"{type(exc).__name__}: {exc}"[:300]})
        LOGGER.exception("timescaledb_ensure_failed")
        return "error"
    finally:
        if locked:
            try:
                conn.execute("SELECT pg_advisory_unlock(%s)", (lock_key,))
                conn.commit()
            except Exception:
                conn.rollback()
    if result == "deferred":
        STATE["mode"] = "deferred"
    return result


def _table_exists(conn: Any, table: str) -> bool:
    row = conn.execute("SELECT to_regclass(%s) AS reg", (f"telemetry.{table}",)).fetchone()
    return _row_value(row) is not None


def drop_expired_chunks(conn: Any, days: int) -> bool:
    """Retenção de hypertables via ``drop_chunks`` (não exige descompressão)."""
    if not is_active():
        return False
    try:
        for table in TRACKED_TABLES:
            conn.execute("SELECT drop_chunks(%s, make_interval(days => %s))", (f"telemetry.{table}", int(days)))
        conn.commit()
        return True
    except Exception:
        try:
            conn.rollback()
        except Exception:
            pass
        LOGGER.exception("timescaledb_drop_chunks_failed")
        return False


def compress_now(conn: Any) -> int:
    """Comprime chunks já fechados fora do agendador (usado pelo --migrate)."""
    compressed = 0
    for table, ts_column, _src, _pk, _chunk in TABLES:
        if not hypertable_exists(conn, table):
            continue
        _apply_compression(conn, table, ts_column)
        for _ in range(10_000):
            rows = conn.execute(
                "SELECT quote_ident(chunk_schema) || '.' || quote_ident(chunk_name) "
                "FROM timescaledb_information.chunks "
                "WHERE hypertable_schema='telemetry' AND hypertable_name=%s AND NOT is_compressed "
                "AND range_end < now() - %s::interval LIMIT 1",
                (table, compress_after() or "1 day"),
            ).fetchall()
            if not rows:
                break
            conn.execute("SELECT compress_chunk(%s::regclass)", (str(_row_value(rows[0])),))
            conn.commit()
            compressed += 1
    return compressed


def migration_report(conn: Any) -> dict[str, Any]:
    """Situação usada pelo CLI e pela auditoria."""
    version = timescaledb_version(conn)
    report: dict[str, Any] = {"enabled": configured_mode() == "auto", "version": version or "",
                              "mode": configured_mode(), "tables": {}}
    for table, _ts, _src, _pk, _chunk in TABLES:
        info = {"hypertable": False, "rows": None, "chunks": 0, "compressed_chunks": 0}
        if version:
            try:
                info["hypertable"] = hypertable_exists(conn, table)
                if info["hypertable"]:
                    info["rows"] = _row_count(conn, table)
                    rows = conn.execute(
                        "SELECT is_compressed, count(*) FROM timescaledb_information.chunks "
                        "WHERE hypertable_schema='telemetry' AND hypertable_name=%s GROUP BY 1",
                        (table,),
                    ).fetchall()
                    for row in rows:
                        flag, count = _row_value(row, 0), int(_row_value(row, 1) or 0)
                        info["chunks"] += count
                        if flag:
                            info["compressed_chunks"] += count
            except Exception:
                conn.rollback()
        report["tables"][table] = info
    return report


def main(argv: list[str] | None = None) -> int:
    """``python telemetry_timescale.py --status|--migrate`` (DSN em DATABASE_URL)."""
    parser = argparse.ArgumentParser(description="Integração opcional do Synapse com o TimescaleDB")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--status", action="store_true", help="mostra a situação atual")
    group.add_argument("--migrate", action="store_true", help="converte, comprime chunks fechados e agenda a compressão")
    parser.add_argument("--dsn", default=os.environ.get("DATABASE_URL", ""), help="DSN PostgreSQL (padrão DATABASE_URL)")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    if not args.dsn:
        parser.error("defina DATABASE_URL ou use --dsn")
    import psycopg
    with psycopg.connect(args.dsn, connect_timeout=15) as conn:
        if not args.migrate:
            for key, value in migration_report(conn).items():
                if key == "tables":
                    for table, info in value.items():
                        print(f"{table}: {info}")
                else:
                    print(f"{key}: {value}")
            return 0
        if not timescaledb_version(conn):
            print("A extensão timescaledb não está instalada neste banco.")
            return 2
        outcome = ensure_timescale(conn, force=True)
        compressed = compress_now(conn) if outcome == "ready" else 0
        print(f"resultado: {outcome} {STATE['reason']} chunks_comprimidos={compressed}")
        return 0 if outcome == "ready" else 1


if __name__ == "__main__":
    raise SystemExit(main())
