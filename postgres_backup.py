# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Encrypted PostgreSQL backup and restore helpers.

Archives are produced with pg_dump's custom format and include only the Synapse
application schemas (app and telemetry). Temporary plaintext archives are kept
in private directories and restored in a single PostgreSQL transaction.

TimescaleDB (opcional): um pg_dump com filtro de schema NÃO exporta os dados
de hypertables (os dados vivem nos chunks de ``_timescaledb_internal``). Por
isso, quando ``telemetry_samples`` ou ``telemetry_events`` são hypertables, o
backup vira um *bundle* portátil: ``base.dump`` (pg_dump sem as hypertables) +
``tables.sql`` (DDL delas como tabelas comuns) + ``<tabela>.copy.gz`` (dados
por COPY). A restauração recria tabelas comuns e a aplicação as reconverte em
hypertables; backups antigos e novos continuam compatíveis nos dois sentidos.
"""
from __future__ import annotations

import gzip
import logging
import os
import re
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path
from collections.abc import Callable

from backup_streaming import MAGIC_POSTGRES, decrypt_file, encrypt_file
from database import default_database_target, is_postgresql

SCHEMAS = ("app", "telemetry")
BUNDLE_MAGIC = b"SYNAPSE-PG-BUNDLE-v1\n"
BUNDLE_TABLES = ("telemetry_samples", "telemetry_events")
_MEMBER_RE = re.compile(r"(base\.dump|tables\.sql|telemetry_samples\.copy\.gz|telemetry_events\.copy\.gz)")
_HEADER = struct.Struct(">HQ")
COPY_BLOCK = 1024 * 1024
LOGGER = logging.getLogger("synapse_backup")


def _dsn(database: str | Path | None = None) -> str:
    target = str(database or default_database_target())
    if not is_postgresql(target):
        raise ValueError("O backup PostgreSQL exige o backend PostgreSQL.")
    return target


def _pg_environment(dsn: str) -> dict[str, str]:
    env = os.environ.copy()
    try:
        from psycopg.conninfo import conninfo_to_dict
        values = conninfo_to_dict(dsn)
    except Exception as exc:
        raise ValueError("Não foi possível interpretar a configuração de conexão PostgreSQL.") from exc
    mapping = {
        "host": "PGHOST", "port": "PGPORT", "dbname": "PGDATABASE",
        "user": "PGUSER", "password": "PGPASSWORD", "passfile": "PGPASSFILE",
        "sslmode": "PGSSLMODE", "sslrootcert": "PGSSLROOTCERT",
        "sslcert": "PGSSLCERT", "sslkey": "PGSSLKEY",
        "application_name": "PGAPPNAME", "connect_timeout": "PGCONNECT_TIMEOUT",
        "service": "PGSERVICE", "servicefile": "PGSERVICEFILE",
        "target_session_attrs": "PGTARGETSESSIONATTRS", "channel_binding": "PGCHANNELBINDING",
        "gssencmode": "PGGSSENCMODE",
    }
    for key, variable in mapping.items():
        if values.get(key) is not None:
            env[variable] = str(values[key])
    if values.get("options"):
        env["PGOPTIONS"] = str(values["options"])
    return env


def _safe_conninfo(dsn: str) -> str:
    """Return libpq conninfo without password material for the process argument list."""
    try:
        from psycopg.conninfo import conninfo_to_dict, make_conninfo
        values = conninfo_to_dict(dsn)
        values.pop("password", None)
        values.pop("sslpassword", None)
        return make_conninfo(**values)
    except Exception as exc:
        raise ValueError("Não foi possível preparar a conexão PostgreSQL para os utilitários.") from exc


def _run(args: list[str], env: dict[str, str], *, timeout: int = 1800) -> subprocess.CompletedProcess:
    executable = shutil.which(args[0])
    if not executable:
        raise RuntimeError(f"Utilitário PostgreSQL ausente: {args[0]}.")
    try:
        result = subprocess.run([executable, *args[1:]], env=env, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout,
                                check=False)
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f"{args[0]} excedeu o tempo limite da operação.") from exc
    if result.returncode:
        # Do not expose command arguments, DSN or process environment in UI/logs.
        detail = result.stderr.decode("utf-8", "replace")[-1000:].strip()
        detail = re.sub(r"(?i)(password\s*=\s*)[^\s]+", r"\1[oculto]", detail)
        raise RuntimeError(f"{args[0]} falhou (código {result.returncode}): {detail or 'erro não detalhado'}")
    return result


def _connect(dsn: str, timeout: int = 15):
    import psycopg
    return psycopg.connect(dsn, connect_timeout=timeout)


def _telemetry_hypertables(dsn: str) -> list[str]:
    """Hypertables Synapse existentes; vazio sem TimescaleDB ou sem permissão."""
    try:
        with _connect(dsn) as conn:
            if conn.execute("SELECT 1 FROM pg_extension WHERE extname='timescaledb'").fetchone() is None:
                return []
            rows = conn.execute(
                "SELECT hypertable_name FROM timescaledb_information.hypertables "
                "WHERE hypertable_schema='telemetry' AND hypertable_name = ANY(%s) ORDER BY 1",
                (list(BUNDLE_TABLES),),
            ).fetchall()
            return [str(row[0]) for row in rows if str(row[0]) in BUNDLE_TABLES]
    except Exception:
        return []


def _chmod_private(path: Path) -> None:
    if os.name == "posix":
        os.chmod(path, 0o600)


def is_bundle(path: str | Path) -> bool:
    try:
        with open(path, "rb") as fh:
            return fh.read(len(BUNDLE_MAGIC)) == BUNDLE_MAGIC
    except OSError:
        return False


def _bundle_index(path: Path) -> dict[str, tuple[int, int]]:
    """Mapa nome → (offset, tamanho) sem carregar o bundle em memória."""
    index: dict[str, tuple[int, int]] = {}
    with open(path, "rb") as fh:
        if fh.read(len(BUNDLE_MAGIC)) != BUNDLE_MAGIC:
            raise ValueError("Bundle de backup PostgreSQL inválido.")
        while True:
            head = fh.read(_HEADER.size)
            if not head:
                break
            if len(head) != _HEADER.size:
                raise ValueError("Bundle de backup PostgreSQL truncado.")
            name_len, size = _HEADER.unpack(head)
            name = fh.read(name_len).decode("ascii", "replace")
            if not _MEMBER_RE.fullmatch(name) or name in index:
                raise ValueError("Bundle de backup PostgreSQL com membro inválido.")
            index[name] = (fh.tell(), int(size))
            fh.seek(int(size), os.SEEK_CUR)
    return index


def _extract_member(bundle: Path, index: dict[str, tuple[int, int]], name: str, directory: Path) -> Path:
    offset, size = index[name]
    target = directory / name
    with open(bundle, "rb") as src, open(target, "xb") as dst:
        src.seek(offset)
        remaining = size
        while remaining > 0:
            block = src.read(min(COPY_BLOCK, remaining))
            if not block:
                raise ValueError("Bundle de backup PostgreSQL truncado.")
            dst.write(block)
            remaining -= len(block)
    _chmod_private(target)
    return target


def _pack_bundle(destination: Path, members: list[tuple[str, Path]]) -> Path:
    with open(destination, "xb") as out:
        out.write(BUNDLE_MAGIC)
        for name, path in members:
            encoded = name.encode("ascii")
            out.write(_HEADER.pack(len(encoded), path.stat().st_size))
            out.write(encoded)
            with open(path, "rb") as src:
                shutil.copyfileobj(src, out, COPY_BLOCK)
    _chmod_private(destination)
    return destination


def _dump_archive(destination: Path, dsn: str) -> Path:
    destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if destination.exists() or destination.is_symlink():
        raise FileExistsError(destination)
    hypertables = _telemetry_hypertables(dsn)
    if hypertables:
        _dump_bundle(destination, dsn, hypertables)
    else:
        args = ["pg_dump", "--format=custom", "--no-owner", "--no-privileges",
                "--schema=app", "--schema=telemetry", "--file", str(destination),
                "--dbname", _safe_conninfo(dsn)]
        _run(args, _pg_environment(dsn))
        _chmod_private(destination)
    validate_archive(destination, _pg_environment(dsn))
    return destination


def _dump_bundle(destination: Path, dsn: str, hypertables: list[str]) -> Path:
    """Backup portátil: hypertables exportadas como tabelas comuns + dados via COPY."""
    with tempfile.TemporaryDirectory(prefix="synapse-pg-bundle-") as directory:
        work = Path(directory)
        if os.name == "posix":
            os.chmod(directory, 0o700)
        base = work / "base.dump"
        _run(["pg_dump", "--format=custom", "--no-owner", "--no-privileges",
              "--schema=app", "--schema=telemetry",
              *[f"--exclude-table=telemetry.{table}" for table in hypertables],
              "--file", str(base), "--dbname", _safe_conninfo(dsn)], _pg_environment(dsn))
        tables_sql = work / "tables.sql"
        _run(["pg_dump", "--schema-only", "--no-owner", "--no-privileges",
              *[f"--table=telemetry.{table}" for table in hypertables],
              "--file", str(tables_sql), "--dbname", _safe_conninfo(dsn)], _pg_environment(dsn))
        members: list[tuple[str, Path]] = [("base.dump", base), ("tables.sql", tables_sql)]
        with _connect(dsn, 30) as conn:
            for table in hypertables:
                data_path = work / f"{table}.copy.gz"
                with gzip.open(data_path, "wb", compresslevel=6) as fh, conn.cursor() as cur:
                    with cur.copy(f"COPY (SELECT * FROM telemetry.{table}) TO STDOUT") as copy:
                        for block in copy:
                            fh.write(block)
                conn.commit()
                _chmod_private(data_path)
                members.append((f"{table}.copy.gz", data_path))
        _pack_bundle(destination, members)
    return destination


def validate_archive(path: str | Path, env: dict[str, str] | None = None) -> None:
    archive = Path(path)
    if archive.is_symlink() or not archive.is_file() or archive.stat().st_size < 64:
        raise ValueError("Arquivo de backup PostgreSQL ausente, inválido ou vazio.")
    if is_bundle(archive):
        _validate_bundle(archive, env)
        return
    _validate_listing(archive, env or os.environ.copy())


def _validate_bundle(archive: Path, env: dict[str, str] | None) -> None:
    with tempfile.TemporaryDirectory(prefix="synapse-pg-check-") as directory:
        index = _bundle_index(archive)
        if "base.dump" not in index or "tables.sql" not in index:
            raise ValueError("O backup PostgreSQL portátil está incompleto.")
        base = _extract_member(archive, index, "base.dump", Path(directory))
        script = _extract_member(archive, index, "tables.sql", Path(directory)).read_text(encoding="utf-8")
        # As hypertables são exportadas como tabelas comuns em tables.sql.
        _validate_listing(base, env or os.environ.copy(), extra=_bundle_listing(script))
        for table in BUNDLE_TABLES:
            if re.search(rf"CREATE TABLE (?:telemetry\.)?{table}\b", script) and f"{table}.copy.gz" not in index:
                raise ValueError(f"O backup PostgreSQL portátil não contém os dados de {table}.")


def _bundle_listing(script: str) -> str:
    """Entradas de TOC para as tabelas exportadas como tabelas comuns."""
    return "\n".join(
        f"1; 0 0 TABLE telemetry {m.group(1)} sts"
        for m in re.finditer(r"CREATE TABLE (?:telemetry\.)?(telemetry_samples|telemetry_events)\b", script))


def _validate_listing(archive: Path, env: dict[str, str], extra: str = "") -> None:
    listing = _run(["pg_restore", "--list", str(archive)], env).stdout.decode("utf-8", "replace")
    if extra:
        listing = listing + "\n" + extra
    for schema in SCHEMAS:
        if not re.search(rf"\bSCHEMA\s+-\s+{re.escape(schema)}\b", listing):
            raise ValueError(f"O backup PostgreSQL não contém o schema obrigatório {schema}.")
    required = (r"\bTABLE\s+app\s+users\b", r"\bTABLE\s+app\s+clients\b",
                r"\bTABLE\s+app\s+machines\b", r"\bTABLE\s+app\s+audit_logs\b",
                r"\bTABLE\s+telemetry\s+telemetry_latest\b",
                r"\bTABLE\s+telemetry\s+telemetry_samples\b")
    if not all(re.search(pattern, listing) for pattern in required):
        raise ValueError("O backup PostgreSQL não contém o conjunto mínimo de tabelas Synapse.")


def create_encrypted_postgres_backup(destination: str | Path, password: str,
                                      database: str | Path | None = None) -> Path:
    dsn = _dsn(database)
    encrypted = Path(destination)
    if encrypted.exists() or encrypted.is_symlink():
        raise FileExistsError(encrypted)
    encrypted.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="synapse-pg-backup-") as directory:
        if os.name == "posix":
            os.chmod(directory, 0o700)
        archive = _dump_archive(Path(directory) / "synapse.dump", dsn)
        return encrypt_file(archive, encrypted, password, magic=MAGIC_POSTGRES)


def _pg_restore(archive: Path, dsn: str) -> None:
    args = ["pg_restore", "--exit-on-error", "--single-transaction", "--clean", "--if-exists",
            "--no-owner", "--no-privileges", "--schema=app", "--schema=telemetry",
            "--dbname", _safe_conninfo(dsn), str(archive)]
    _run(args, _pg_environment(dsn), timeout=3600)


def _drop_target_hypertables(dsn: str) -> None:
    """pg_restore --clean usa ALTER TABLE ONLY, que hypertables não aceitam.

    Remover antes (em transação própria) evita o erro
    "ONLY option not supported on hypertable operations".
    """
    hypertables = _telemetry_hypertables(dsn)
    if not hypertables:
        return
    with _connect(dsn, 30) as conn:
        for table in hypertables:
            conn.execute(f"DROP TABLE IF EXISTS telemetry.{table} CASCADE")
        conn.commit()


def _restore_archive(archive: Path, dsn: str, *, recovering: bool = False) -> None:
    if is_bundle(archive):
        _restore_bundle(archive, dsn, recovering=recovering)
        return
    if not recovering:
        _drop_target_hypertables(dsn)
    validate_archive(archive, _pg_environment(dsn))
    _pg_restore(archive, dsn)


def _psql_script(text: str) -> str:
    """DDL do pg_dump (schema-only) para psycopg: sem metacomandos \\ e com IF NOT EXISTS."""
    lines = [line for line in text.splitlines() if not line.lstrip().startswith("\\")]
    script = "\n".join(lines)
    return re.sub(r"(?m)^CREATE SEQUENCE ", "CREATE SEQUENCE IF NOT EXISTS ", script)


def _restore_bundle(archive: Path, dsn: str, *, recovering: bool = False) -> None:
    with tempfile.TemporaryDirectory(prefix="synapse-pg-restore-") as directory:
        work = Path(directory)
        if os.name == "posix":
            os.chmod(directory, 0o700)
        index = _bundle_index(archive)
        if "base.dump" not in index or "tables.sql" not in index:
            raise ValueError("O backup PostgreSQL portátil está incompleto.")
        base = _extract_member(archive, index, "base.dump", work)
        tables_sql = _extract_member(archive, index, "tables.sql", work)
        _validate_listing(base, _pg_environment(dsn), extra=_bundle_listing(tables_sql.read_text(encoding="utf-8")))
        if not recovering:
            _drop_target_hypertables(dsn)
        _pg_restore(base, dsn)
        script = _psql_script(tables_sql.read_text(encoding="utf-8"))
        with _connect(dsn, 60) as conn:
            conn.execute(script)
            for table in BUNDLE_TABLES:
                if f"{table}.copy.gz" not in index:
                    continue
                data_path = _extract_member(archive, index, f"{table}.copy.gz", work)
                with gzip.open(data_path, "rb") as fh, conn.cursor() as cur:
                    with cur.copy(f"COPY telemetry.{table} FROM STDIN") as copy:
                        while block := fh.read(COPY_BLOCK):
                            copy.write(block)
                data_path.unlink()
                conn.execute(
                    f"SELECT setval(pg_get_serial_sequence('telemetry.{table}','id'), "
                    f"COALESCE((SELECT max(id) FROM telemetry.{table}),0)+1, false)")
            conn.commit()


def _after_restore_timescale(dsn: str) -> None:
    """Reconverte as tabelas de telemetria em hypertables (se o TimescaleDB existir)."""
    try:
        import telemetry_timescale as ts
        import telemetry
        ts.reset_state()
        telemetry.reset_telemetry_schema_state()
        with _connect(dsn, 60) as conn:
            outcome = ts.ensure_timescale(conn, force=True)
        if outcome not in ("ready", "absent", "disabled"):
            LOGGER.warning("post_restore_timescaledb outcome=%s reason=%s", outcome, ts.STATE.get("reason", ""))
    except Exception:
        LOGGER.exception("post_restore_timescaledb_failed")


def restore_encrypted_postgres_backup(source: str | Path, password: str,
                                       database: str | Path | None = None,
                                       after_restore: Callable[[], None] | None = None) -> None:
    dsn = _dsn(database)
    encrypted = Path(source)
    if encrypted.is_symlink() or not encrypted.is_file():
        raise ValueError("O arquivo de backup PostgreSQL não é válido.")
    with tempfile.TemporaryDirectory(prefix="synapse-pg-restore-") as directory:
        if os.name == "posix":
            os.chmod(directory, 0o700)
        candidate = Path(directory) / "candidate.dump"
        decrypt_file(encrypted, candidate, password, magic=MAGIC_POSTGRES)
        validate_archive(candidate, _pg_environment(dsn))
        safety = _dump_archive(Path(directory) / "pre-restore.dump", dsn)
        try:
            _restore_archive(candidate, dsn)
        except Exception:
            # pg_restore é transacional, mas a limpeza de hypertables prévia não:
            # devolve o estado exato anterior e propaga o erro original.
            try:
                _restore_archive(safety, dsn, recovering=True)
            except Exception:
                LOGGER.exception("post_restore_safety_restore_failed")
            raise
        if after_restore is not None:
            try:
                after_restore()
            except Exception:
                # Restore the exact pre-operation schemas if session/audit
                # finalization fails after pg_restore committed.
                _restore_archive(safety, dsn, recovering=True)
                raise
        _after_restore_timescale(dsn)
