# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Encrypted PostgreSQL backup and restore helpers.

Archives are produced with pg_dump's custom format and include only the Synapse
application schemas (app and telemetry). Temporary plaintext archives are kept
in private directories and restored in a single PostgreSQL transaction.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from collections.abc import Callable

from backup_streaming import MAGIC_POSTGRES, decrypt_file, encrypt_file
from database import default_database_target, is_postgresql

SCHEMAS = ("app", "telemetry")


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


def _dump_archive(destination: Path, dsn: str) -> Path:
    destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if destination.exists() or destination.is_symlink():
        raise FileExistsError(destination)
    args = ["pg_dump", "--format=custom", "--no-owner", "--no-privileges",
            "--schema=app", "--schema=telemetry", "--file", str(destination),
            "--dbname", _safe_conninfo(dsn)]
    _run(args, _pg_environment(dsn))
    if os.name == "posix":
        os.chmod(destination, 0o600)
    validate_archive(destination, _pg_environment(dsn))
    return destination


def validate_archive(path: str | Path, env: dict[str, str] | None = None) -> None:
    archive = Path(path)
    if archive.is_symlink() or not archive.is_file() or archive.stat().st_size < 64:
        raise ValueError("Arquivo de backup PostgreSQL ausente, inválido ou vazio.")
    listing = _run(["pg_restore", "--list", str(archive)], env or os.environ.copy()).stdout.decode("utf-8", "replace")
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


def _restore_archive(archive: Path, dsn: str) -> None:
    validate_archive(archive, _pg_environment(dsn))
    args = ["pg_restore", "--exit-on-error", "--single-transaction", "--clean", "--if-exists",
            "--no-owner", "--no-privileges", "--schema=app", "--schema=telemetry",
            "--dbname", _safe_conninfo(dsn), str(archive)]
    _run(args, _pg_environment(dsn), timeout=3600)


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
        _restore_archive(candidate, dsn)
        if after_restore is not None:
            try:
                after_restore()
            except Exception:
                # Restore the exact pre-operation schemas if session/audit
                # finalization fails after pg_restore committed.
                _restore_archive(safety, dsn)
                raise
