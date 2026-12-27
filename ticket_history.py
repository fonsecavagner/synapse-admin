# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Queries that enforce visibility rules for ticket history."""
from __future__ import annotations

from domain_codes import TICKET_STATUS_READ_ONLY


HISTORY_COLUMNS = (
    "event_type,old_value,new_value,actor,created_at,"
    "COALESCE(entry_kind,'system') AS entry_kind"
)

READ_ONLY_TICKET_STATUSES = frozenset(TICKET_STATUS_READ_ONLY)  # códigos fixos (domain_codes); nunca traduzir


def ticket_is_read_only(status) -> bool:
    """Resolved and closed tickets cannot be edited or interacted with."""
    return str(status or "") in READ_ONLY_TICKET_STATUSES


def administrator_can_reopen_ticket(status, is_admin: bool) -> bool:
    """Only an administrator may reopen a resolved or closed ticket."""
    return bool(is_admin) and ticket_is_read_only(status)


def ticket_display_predicate(display_mode: str) -> str:
    """SQL predicate for the main ticket display selector (alias t)."""
    predicates = {
        "Ativos": "t.is_archived=0 AND t.status NOT IN ('Resolvido','Fechado','Cancelado')",
        # These are reversible archives. Permanently deleted rows no longer exist.
        "Excluídos": "t.is_archived=1",
        "Resolvidos": "t.is_archived=0 AND t.status='Resolvido'",
        "Fechados": "t.is_archived=0 AND t.status='Fechado'",
        "Todos": "",
    }
    return predicates.get(str(display_mode or ""), "")


def ticket_history_query(is_admin: bool) -> str:
    """Admins see all events; other profiles see only comments, newest first."""
    visibility_filter = "" if is_admin else " AND entry_kind='comment'"
    limit_clause = "" if is_admin else " LIMIT 100"
    return (
        f"SELECT {HISTORY_COLUMNS} FROM ticket_history "
        f"WHERE ticket_id=%s{visibility_filter} "
        f"ORDER BY created_at DESC,id DESC{limit_clause}"
    )


def operator_can_triage(client_id, machine_id, is_admin: bool) -> bool:
    """Operators may triage only until both client and machine are associated."""
    return bool(is_admin) or not (client_id and machine_id)
