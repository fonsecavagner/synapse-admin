# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""PostgreSQL connector for Synapse Admin."""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import re

import psycopg
from psycopg import sql
from psycopg import (  # reexportados: módulos e testes importam daqui
    DatabaseError as DatabaseError,
    Error as Error,
    IntegrityError as IntegrityError,
    OperationalError as OperationalError,
)
from psycopg.rows import tuple_row

SCHEMA_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,62}")
DEFAULT_POSTGRES_DSN = "host=/var/run/postgresql dbname=synapse_admin user=synapse_admin"


class HybridRow(dict):
    """Mapping row that also preserves PostgreSQL result-column positions."""

    def __init__(self, names, values):
        super().__init__(zip(names, values))
        self._ordered_values = tuple(values)

    def __getitem__(self, key):
        if isinstance(key, int):
            return self._ordered_values[key]
        return super().__getitem__(key)


def _row_factory(cursor):
    if cursor.description is None:
        return tuple_row(cursor)
    names = tuple(column.name for column in cursor.description)
    return lambda values: HybridRow(names, values)


def database_backend(database: Any = None) -> str:
    """Return the sole supported database backend."""
    return "postgresql"


def default_database_target() -> str:
    """Return the configured PostgreSQL DSN (DATABASE_URL) or local default."""
    return os.getenv("DATABASE_URL", DEFAULT_POSTGRES_DSN).strip() or DEFAULT_POSTGRES_DSN


def connect(database=None, *args, **kwargs):
    """Open a psycopg connection with the requested PostgreSQL schema selected."""
    schema = kwargs.pop("schema", "app")
    timeout = kwargs.pop("timeout", None)
    if timeout is not None and "connect_timeout" not in kwargs:
        kwargs["connect_timeout"] = max(1, int(timeout))
    kwargs.pop("isolation_level", None)
    kwargs.pop("uri", None)
    supplied = str(database).strip() if isinstance(database, (str, Path)) else ""
    dsn = supplied or default_database_target()
    if not SCHEMA_RE.fullmatch(str(schema or "")):
        raise ValueError("Nome de schema inválido.")
    conn = psycopg.connect(dsn, *args, row_factory=_row_factory, **kwargs)
    try:
        conn.execute(sql.SQL("CREATE SCHEMA IF NOT EXISTS {}").format(sql.Identifier(schema)))
        conn.execute(sql.SQL("SET search_path TO {}, public").format(sql.Identifier(schema)))
        conn.commit()
    except Exception:
        conn.rollback()
        conn.close()
        raise
    return conn


def is_postgresql(database=None) -> bool:
    """Compatibility predicate: PostgreSQL is the only supported backend."""
    return True
