# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Persisted per-record edit leases backed by PostgreSQL."""
from __future__ import annotations

import time
from typing import Any

from database import connect

_ALLOWED_ENTITY_TYPES = frozenset({
    "client", "machine", "access", "machine_activity", "ticket",
    "financial_invoice", "financial_entry",
})
MIN_EDIT_LOCK_TIMEOUT_MINUTES = 1
MAX_EDIT_LOCK_TIMEOUT_MINUTES = 15
DEFAULT_EDIT_LOCK_TIMEOUT_MINUTES = 15


def validate_edit_lock_timeout_minutes(value: Any) -> int:
    """Validate configurable edit-abandonment timeout (1 to 15 minutes)."""
    if isinstance(value, bool):
        raise ValueError("O tempo de abandono de edição deve ser um número inteiro entre 1 e 15 minutos.")
    try:
        minutes = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError("O tempo de abandono de edição deve ser um número inteiro entre 1 e 15 minutos.") from exc
    if minutes < MIN_EDIT_LOCK_TIMEOUT_MINUTES or minutes > MAX_EDIT_LOCK_TIMEOUT_MINUTES:
        raise ValueError(
            f"O tempo de abandono de edição deve ficar entre {MIN_EDIT_LOCK_TIMEOUT_MINUTES} "
            f"e {MAX_EDIT_LOCK_TIMEOUT_MINUTES} minutos."
        )
    return minutes


def normalize_edit_lock_timeout_minutes(value: Any) -> int:
    """Return a valid timeout in [1, 15], falling back to the default when unset/invalid."""
    try:
        return validate_edit_lock_timeout_minutes(value)
    except ValueError:
        return DEFAULT_EDIT_LOCK_TIMEOUT_MINUTES


def _validate_key(entity_type: str, record_id: Any) -> None:
    if entity_type not in _ALLOWED_ENTITY_TYPES:
        raise ValueError("unsupported entity_type")
    if record_id is None or str(record_id) == "":
        raise ValueError("record_id must not be empty")


def ensure_lock_schema(conn) -> None:
    """Create lock storage idempotently; caller owns the connection/transaction."""
    conn.execute(
        """CREATE TABLE IF NOT EXISTS record_edit_locks (
            entity_type TEXT NOT NULL,
            record_id TEXT NOT NULL,
            owner_session_hash TEXT NOT NULL,
            owner_user_id TEXT,
            acquired_at DOUBLE PRECISION NOT NULL,
            renewed_at DOUBLE PRECISION NOT NULL,
            expires_at DOUBLE PRECISION NOT NULL,
            PRIMARY KEY (entity_type, record_id)
        )"""
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_record_edit_locks_expires_at "
        "ON record_edit_locks (expires_at)"
    )


def _connect(db_path: str):
    return connect(db_path, schema="app")


def _lock_dict(row: Any | None) -> dict[str, Any] | None:
    if row is None:
        return None
    return {
        "entity_type": row["entity_type"], "record_id": row["record_id"],
        "owner_user_id": row["owner_user_id"], "owner_session_hash": row["owner_session_hash"], "acquired_at": row["acquired_at"],
        "renewed_at": row["renewed_at"], "expires_at": row["expires_at"],
    }


def _lock_key(conn, entity_type: str, record_id: str) -> None:
    """Serialize operations for a key, including first-time creation of its row."""
    conn.execute(
        "SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))",
        (f"record-edit-lock:{entity_type}:{record_id}",),
    )


def _in_transaction(conn) -> bool:
    return conn.info.transaction_status.name != "IDLE"


def acquire_record_lock(db_path: str, entity_type: str, record_id: Any,
                        session_hash: str, user_id: Any, now_epoch: float | None = None,
                        lease_seconds: float = 900) -> dict[str, Any]:
    """Acquire or idempotently renew an unexpired lock owned by this session."""
    _validate_key(entity_type, record_id)
    if not session_hash:
        raise ValueError("session_hash must be a non-empty hash")
    if lease_seconds <= 0:
        raise ValueError("lease_seconds must be positive")
    now = time.time() if now_epoch is None else float(now_epoch)
    expires = now + float(lease_seconds)
    conn = _connect(db_path)
    try:
        ensure_lock_schema(conn)
        _lock_key(conn, entity_type, str(record_id))
        conn.execute("DELETE FROM record_edit_locks WHERE expires_at <= %s", (now,))
        row = conn.execute(
            "SELECT * FROM record_edit_locks WHERE entity_type=%s AND record_id=%s",
            (entity_type, str(record_id)),
        ).fetchone()
        if row is not None and row["owner_session_hash"] != session_hash:
            result = {"acquired": False, "owner_user_id": row["owner_user_id"], "expires_at": row["expires_at"]}
            conn.commit()
            return result
        normalized_user_id = None if user_id is None else str(user_id)
        if row is None:
            conn.execute(
                "INSERT INTO record_edit_locks "
                "(entity_type,record_id,owner_session_hash,owner_user_id,acquired_at,renewed_at,expires_at) "
                "VALUES (%s,%s,%s,%s,%s,%s,%s)",
                (entity_type, str(record_id), session_hash, normalized_user_id, now, now, expires),
            )
        else:
            conn.execute(
                "UPDATE record_edit_locks SET owner_user_id=%s, renewed_at=%s, expires_at=%s "
                "WHERE entity_type=%s AND record_id=%s",
                (normalized_user_id, now, expires, entity_type, str(record_id)),
            )
        conn.commit()
        return {"acquired": True, "owner_user_id": normalized_user_id, "expires_at": expires}
    except Exception:
        if _in_transaction(conn):
            conn.rollback()
        raise
    finally:
        conn.close()


def renew_record_lock(db_path: str, entity_type: str, record_id: Any,
                      session_hash: str, now_epoch: float | None = None,
                      lease_seconds: float = 900) -> dict[str, Any]:
    """Extend an active lease if held by session_hash; expired leases cannot renew."""
    _validate_key(entity_type, record_id)
    if lease_seconds <= 0:
        raise ValueError("lease_seconds must be positive")
    now = time.time() if now_epoch is None else float(now_epoch)
    expires = now + float(lease_seconds)
    conn = _connect(db_path)
    try:
        ensure_lock_schema(conn)
        _lock_key(conn, entity_type, str(record_id))
        row = conn.execute(
            "SELECT owner_session_hash, owner_user_id FROM record_edit_locks "
            "WHERE entity_type=%s AND record_id=%s AND expires_at>%s",
            (entity_type, str(record_id), now),
        ).fetchone()
        if row is None or row["owner_session_hash"] != session_hash:
            conn.commit()
            return {"renewed": False}
        conn.execute(
            "UPDATE record_edit_locks SET renewed_at=%s, expires_at=%s WHERE entity_type=%s AND record_id=%s",
            (now, expires, entity_type, str(record_id)),
        )
        conn.commit()
        return {"renewed": True, "owner_user_id": row["owner_user_id"], "expires_at": expires}
    except Exception:
        if _in_transaction(conn):
            conn.rollback()
        raise
    finally:
        conn.close()


def check_record_lock(db_path: str, entity_type: str, record_id: Any,
                      session_hash: str, now_epoch: float | None = None) -> dict[str, Any]:
    """Report an active lock and whether the supplied session owns it."""
    _validate_key(entity_type, record_id)
    now = time.time() if now_epoch is None else float(now_epoch)
    conn = _connect(db_path)
    try:
        ensure_lock_schema(conn)
        row = conn.execute(
            "SELECT * FROM record_edit_locks WHERE entity_type=%s AND record_id=%s AND expires_at>%s",
            (entity_type, str(record_id), now),
        ).fetchone()
        if row is None:
            result = {"locked": False, "owned": False}
        else:
            result = {"locked": True, "owned": row["owner_session_hash"] == session_hash,
                      "owner_user_id": row["owner_user_id"], "expires_at": row["expires_at"]}
        conn.commit()
        return result
    except Exception:
        if _in_transaction(conn):
            conn.rollback()
        raise
    finally:
        conn.close()


def release_record_lock(db_path: str, entity_type: str, record_id: Any,
                        session_hash: str) -> dict[str, Any]:
    """Release only when the supplied session owns the key."""
    _validate_key(entity_type, record_id)
    conn = _connect(db_path)
    try:
        ensure_lock_schema(conn)
        _lock_key(conn, entity_type, str(record_id))
        cur = conn.execute(
            "DELETE FROM record_edit_locks WHERE entity_type=%s AND record_id=%s AND owner_session_hash=%s",
            (entity_type, str(record_id), session_hash),
        )
        conn.commit()
        return {"released": cur.rowcount > 0}
    except Exception:
        if _in_transaction(conn):
            conn.rollback()
        raise
    finally:
        conn.close()


def get_record_lock(db_path: str, entity_type: str, record_id: Any) -> dict[str, Any] | None:
    """Return stored lock metadata (including an expired row), or None."""
    _validate_key(entity_type, record_id)
    conn = _connect(db_path)
    try:
        ensure_lock_schema(conn)
        row = conn.execute(
            "SELECT * FROM record_edit_locks WHERE entity_type=%s AND record_id=%s",
            (entity_type, str(record_id)),
        ).fetchone()
        result = _lock_dict(row)
        conn.commit()
        return result
    except Exception:
        if _in_transaction(conn):
            conn.rollback()
        raise
    finally:
        conn.close()


def release_session_locks(db_path: str, session_hash: str) -> dict[str, int]:
    """Release every lock owned by the given session hash."""
    conn = _connect(db_path)
    try:
        ensure_lock_schema(conn)
        cur = conn.execute("DELETE FROM record_edit_locks WHERE owner_session_hash=%s", (session_hash,))
        conn.commit()
        return {"released": cur.rowcount}
    except Exception:
        if _in_transaction(conn):
            conn.rollback()
        raise
    finally:
        conn.close()


def purge_expired_locks(db_path: str, now_epoch: float | None = None) -> dict[str, int]:
    """Remove expired edit locks from PostgreSQL."""
    now = time.time() if now_epoch is None else float(now_epoch)
    conn = _connect(db_path)
    try:
        ensure_lock_schema(conn)
        cur = conn.execute("DELETE FROM record_edit_locks WHERE expires_at <= %s", (now,))
        conn.commit()
        return {"purged": cur.rowcount}
    except Exception:
        if _in_transaction(conn):
            conn.rollback()
        raise
    finally:
        conn.close()
