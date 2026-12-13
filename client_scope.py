"""Per-user client access scoping helpers for Synapse Admin."""
from __future__ import annotations

import sqlite3
from typing import Iterable


def ensure_client_scope_schema(conn: sqlite3.Connection) -> None:
    """Apply additive schema migrations for per-user client scoping."""
    user_columns = {row[1] for row in conn.execute("PRAGMA table_info(users)")}
    if "restrict_clients" not in user_columns:
        conn.execute(
            "ALTER TABLE users ADD COLUMN restrict_clients INTEGER NOT NULL DEFAULT 0 CHECK(restrict_clients IN (0,1))"
        )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS user_client_scopes (
            user_id INTEGER NOT NULL,
            client_id INTEGER NOT NULL,
            created_at TEXT NOT NULL,
            PRIMARY KEY (user_id, client_id),
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
            FOREIGN KEY (client_id) REFERENCES clients(id) ON DELETE CASCADE
        )
        """
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_user_client_scopes_client ON user_client_scopes(client_id)"
    )


def get_user_client_scope(conn: sqlite3.Connection, user_id: int) -> tuple[bool, list[int]]:
    """Return (restrict_clients, sorted_client_ids) for a user id."""
    row = conn.execute(
        "SELECT role, restrict_clients FROM users WHERE id=?",
        (int(user_id),),
    ).fetchone()
    if not row or row["role"] == "admin" or not row["restrict_clients"]:
        return False, []
    ids = [
        int(item["client_id"])
        for item in conn.execute(
            "SELECT client_id FROM user_client_scopes WHERE user_id=? ORDER BY client_id",
            (int(user_id),),
        ).fetchall()
    ]
    return True, ids


def set_user_client_scope(
    conn: sqlite3.Connection,
    user_id: int,
    restrict_clients: bool,
    client_ids: Iterable[int],
    created_at: str,
) -> tuple[bool, list[int]]:
    """Persist per-user client scope atomically inside an open transaction."""
    row = conn.execute("SELECT role FROM users WHERE id=?", (int(user_id),)).fetchone()
    if not row:
        raise ValueError("Usuário não encontrado.")
    effective_restrict = bool(restrict_clients) and row["role"] != "admin"
    clean_ids: list[int] = []
    if effective_restrict:
        candidate_ids = sorted({int(cid) for cid in client_ids if cid is not None})
        if candidate_ids:
            placeholders = ",".join("?" for _ in candidate_ids)
            existing = {
                int(r[0])
                for r in conn.execute(
                    f"SELECT id FROM clients WHERE id IN ({placeholders})",
                    candidate_ids,
                ).fetchall()
            }
            clean_ids = [cid for cid in candidate_ids if cid in existing]
    conn.execute(
        "UPDATE users SET restrict_clients=? WHERE id=?",
        (int(effective_restrict), int(user_id)),
    )
    conn.execute("DELETE FROM user_client_scopes WHERE user_id=?", (int(user_id),))
    for cid in clean_ids:
        conn.execute(
            "INSERT OR IGNORE INTO user_client_scopes(user_id, client_id, created_at) VALUES(?,?,?)",
            (int(user_id), cid, created_at),
        )
    return effective_restrict, clean_ids


def get_allowed_client_ids(conn: sqlite3.Connection, user: dict | None) -> set[int] | None:
    """Return None when unrestricted (admin or restrict_clients=0), or allowed client IDs set."""
    if not user or not user.get("id"):
        return set()
    row = conn.execute(
        "SELECT id, role, active, restrict_clients FROM users WHERE id=?",
        (int(user["id"]),),
    ).fetchone()
    if not row or not row["active"]:
        return set()
    if row["role"] == "admin" or not row["restrict_clients"]:
        return None
    return {
        int(item[0])
        for item in conn.execute(
            "SELECT client_id FROM user_client_scopes WHERE user_id=?",
            (int(row["id"]),),
        ).fetchall()
    }


def is_client_allowed(conn: sqlite3.Connection, user: dict | None, client_id: int | None) -> bool:
    """Check whether a user can access records belonging to client_id."""
    allowed = get_allowed_client_ids(conn, user)
    if allowed is None:
        return True
    if client_id is None:
        return False
    try:
        return int(client_id) in allowed
    except (TypeError, ValueError):
        return False


def sql_client_filter(column_sql: str, allowed_ids: set[int] | None) -> tuple[str, list[int]]:
    """Return a parameterized SQL predicate for filtering by allowed client IDs."""
    if allowed_ids is None:
        return "", []
    if not allowed_ids:
        return "1=0", []
    ordered = sorted(int(cid) for cid in allowed_ids)
    placeholders = ",".join("?" for _ in ordered)
    return f"{column_sql} IN ({placeholders})", ordered
