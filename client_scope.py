# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Per-user client access scoping helpers for Synapse Admin."""
from __future__ import annotations

from typing import Any
from collections.abc import Iterable


def client_selector_label(client) -> str:
    """Return a human-readable client name without exposing internal IDs."""
    company = (client["company"] or "").strip() if "company" in client.keys() else ""
    name = (company or client["name"] or "Cliente").strip()
    return name


def client_selector_options(clients) -> dict[str, int]:
    """Build unique selector labels; disambiguate duplicate names without IDs."""
    records = list(clients)
    base_names = [client_selector_label(client) for client in records]
    counts: dict[str, int] = {}
    for label in base_names:
        counts[label] = counts.get(label, 0) + 1
    options: dict[str, int] = {}
    duplicate_ordinals: dict[str, int] = {}
    for client, label in zip(records, base_names):
        if counts[label] > 1:
            duplicate_ordinals[label] = duplicate_ordinals.get(label, 0) + 1
            secondary = (client["name"] or "").strip() if "name" in client.keys() else ""
            if secondary and secondary != label:
                candidate = f"{label} · {secondary}"
            else:
                candidate = f"{label} · {duplicate_ordinals[label] + 1}"
            # Secondary labels can themselves collide with a base name or with
            # another disambiguated entry, so uniqueness is enforced globally.
            ordinal = 2
            unique = candidate
            while unique in options:
                unique = f"{candidate} · {ordinal}"
                ordinal += 1
            label = unique
        elif label in options:
            ordinal = 2
            unique = f"{label} · {ordinal}"
            while unique in options:
                ordinal += 1
                unique = f"{label} · {ordinal}"
            label = unique
        options[label] = int(client["id"])
    return options


def ensure_client_scope_schema(conn: Any) -> None:
    """Create the per-user client-scope relation for a fresh installation.

    Requires a PostgreSQL connection with ``execute`` and mapping/positional row
    access (as provided by the project's database adapter).
    """
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS user_client_scopes (
            user_id BIGINT NOT NULL,
            client_id BIGINT NOT NULL,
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


def get_user_client_scope(conn: Any, user_id: int) -> tuple[bool, list[int]]:
    """Return (restrict_clients, sorted_client_ids) for a user id."""
    row = conn.execute(
        "SELECT role, restrict_clients FROM users WHERE id = %s",
        (int(user_id),),
    ).fetchone()
    if not row or row["role"] == "admin" or not row["restrict_clients"]:
        return False, []
    ids = [
        int(item["client_id"])
        for item in conn.execute(
            "SELECT client_id FROM user_client_scopes WHERE user_id = %s ORDER BY client_id",
            (int(user_id),),
        ).fetchall()
    ]
    return True, ids


def set_user_client_scope(
    conn: Any,
    user_id: int,
    restrict_clients: bool,
    client_ids: Iterable[int],
    created_at: str,
) -> tuple[bool, list[int]]:
    """Persist per-user client scope atomically inside an open transaction."""
    row = conn.execute("SELECT role FROM users WHERE id = %s", (int(user_id),)).fetchone()
    if not row:
        raise ValueError("Usuário não encontrado.")
    effective_restrict = bool(restrict_clients) and row["role"] != "admin"
    clean_ids: list[int] = []
    if effective_restrict:
        candidate_ids = sorted({int(cid) for cid in client_ids if cid is not None})
        if candidate_ids:
            placeholders = ",".join("%s" for _ in candidate_ids)
            existing = {
                int(r[0])
                for r in conn.execute(
                    f"SELECT id FROM clients WHERE id IN ({placeholders})",
                    candidate_ids,
                ).fetchall()
            }
            clean_ids = [cid for cid in candidate_ids if cid in existing]
    conn.execute(
        "UPDATE users SET restrict_clients = %s WHERE id = %s",
        (int(effective_restrict), int(user_id)),
    )
    conn.execute("DELETE FROM user_client_scopes WHERE user_id = %s", (int(user_id),))
    for cid in clean_ids:
        conn.execute(
            "INSERT INTO user_client_scopes(user_id, client_id, created_at) "
            "VALUES (%s, %s, %s) ON CONFLICT (user_id, client_id) DO NOTHING",
            (int(user_id), cid, created_at),
        )
    return effective_restrict, clean_ids


def get_allowed_client_ids(conn: Any, user: dict | None) -> set[int] | None:
    """Return None when unrestricted (admin or restrict_clients=0), or allowed client IDs set."""
    if not user or not user.get("id"):
        return set()
    row = conn.execute(
        "SELECT id, role, active, restrict_clients FROM users WHERE id = %s",
        (int(user["id"]),),
    ).fetchone()
    if not row or not row["active"]:
        return set()
    if row["role"] == "admin" or not row["restrict_clients"]:
        return None
    return {
        int(item[0])
        for item in conn.execute(
            "SELECT client_id FROM user_client_scopes WHERE user_id = %s",
            (int(row["id"]),),
        ).fetchall()
    }


def is_client_allowed(conn: Any, user: dict | None, client_id: int | None) -> bool:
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
    """Return a parameterized predicate compatible with both project database backends."""
    if allowed_ids is None:
        return "", []
    if not allowed_ids:
        return "1=0", []
    ordered = sorted(int(cid) for cid in allowed_ids)
    placeholders = ",".join("%s" for _ in ordered)
    return f"{column_sql} IN ({placeholders})", ordered
