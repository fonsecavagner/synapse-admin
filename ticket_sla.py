# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""SLA deadline helpers for ticket due indicators.

Only explicit numeric durations are interpreted. SLA coverage labels such as
"24x7" are not deadlines and therefore do not create an automatic due time.
Durations are elapsed server-clock time; a business-hours calendar is not
currently part of the client SLA model.
"""
from __future__ import annotations

import re
from datetime import timedelta
from typing import Any

from server_time import parse_timestamp

_DURATION = re.compile(
    r"(?<![\w])(?P<amount>\d+(?:[.,]\d+)?)\s*"
    r"(?P<unit>minutos?|mins?|m|horas?|hrs?|h|dias?|days?|d)\b",
    re.IGNORECASE,
)


def sla_duration(sla_text: Any) -> timedelta | None:
    """Parse an explicit minute/hour/day target, ignoring coverage-only text."""
    text = str(sla_text or "").strip()
    if not text or re.search(r"\b(?:úteis|uteis|business\s+hours?)\b", text, re.IGNORECASE):
        # A business-hours SLA requires an explicit calendar, not a guessed clock.
        return None
    match = _DURATION.search(text)
    if not match:
        return None
    amount = float(match.group("amount").replace(",", "."))
    unit = match.group("unit").casefold()
    if amount <= 0:
        return None
    if unit in {"m", "min", "mins", "minuto", "minutos"}:
        delta = timedelta(minutes=amount)
    elif unit in {"d", "dia", "dias", "day", "days"}:
        delta = timedelta(days=amount)
    else:
        delta = timedelta(hours=amount)
    if delta > timedelta(days=365):
        return None
    return delta


def ticket_sla_deadline(created_at: Any, sla_text: Any):
    """Return the aware SLA deadline, or ``None`` if either input is unusable."""
    created = parse_timestamp(created_at)
    duration = sla_duration(sla_text)
    return created + duration if created is not None and duration is not None else None


def ticket_is_sla_overdue(created_at: Any, sla_text: Any, now: Any) -> bool:
    """Whether the configured explicit SLA duration has elapsed."""
    deadline = ticket_sla_deadline(created_at, sla_text)
    current = parse_timestamp(now)
    return bool(deadline is not None and current is not None and current >= deadline)


def visible_overdue_ticket_ids(rows: list[dict], now: Any) -> set[int]:
    """Return due, uncleared ticket IDs from the already-selected visible page only."""
    result = set()
    for row in rows:
        if row.get("is_archived") or row.get("status") in {"Resolvido", "Fechado", "Cancelado"}:
            continue
        if row.get("sla_overdue_cleared_at"):
            continue
        if ticket_is_sla_overdue(row.get("created_at"), row.get("client_sla"), now):
            result.add(int(row["id"]))
    return result
