# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Opt-in PostgreSQL ticket retention helpers.

The helper only deletes tickets when called with an explicitly enabled policy.
Ticket-related dependent records are removed by the existing database cascades.
"""
from __future__ import annotations

import calendar
from datetime import datetime, timezone

RETENTION_PERIODS = {
    "6_months": ("6 meses", 6),
    "1_year": ("1 ano", 12),
    "3_years": ("3 anos", 36),
    "5_years": ("5 anos", 60),
    "10_years": ("10 anos", 120),
}
BATCH_SIZE = 500
ELIGIBLE_WHERE = (
    "created_at::timestamptz < %s::timestamptz AND "
    "COALESCE(NULLIF(updated_at::text, '')::timestamptz, created_at::timestamptz) < %s::timestamptz"
)


def validate_retention_config(value: object) -> dict:
    """Return a normalized policy; malformed values always remain disabled."""
    if not isinstance(value, dict):
        return {"enabled": False, "period": "1_year"}
    period = str(value.get("period", "1_year"))
    if period not in RETENTION_PERIODS:
        return {"enabled": False, "period": "1_year"}
    return {"enabled": value.get("enabled") is True, "period": period}


def retention_cutoff(period: str, now: datetime | None = None) -> datetime:
    """Calculate a calendar-accurate cutoff, including the six-month option."""
    if period not in RETENTION_PERIODS:
        raise ValueError("Período de retenção inválido.")
    reference = now or datetime.now(timezone.utc)
    if reference.tzinfo is None:
        reference = reference.replace(tzinfo=timezone.utc)
    months = RETENTION_PERIODS[period][1]
    month_index = reference.year * 12 + reference.month - 1 - months
    year, month = divmod(month_index, 12)
    month += 1
    day = min(reference.day, calendar.monthrange(year, month)[1])
    return reference.replace(year=year, month=month, day=day)


def count_expired_tickets(conn, period: str, *, now: datetime | None = None) -> dict:
    """Count candidates without deleting; recent ticket updates reset eligibility."""
    if period not in RETENTION_PERIODS:
        raise ValueError("Período de retenção inválido.")
    cutoff_value = retention_cutoff(period, now=now).isoformat()
    row = conn.execute(
        f"SELECT COUNT(*) AS total FROM tickets WHERE {ELIGIBLE_WHERE}",
        (cutoff_value, cutoff_value),
    ).fetchone()
    return {"eligible": int(row["total"] if row else 0), "cutoff": cutoff_value, "period": period}


def delete_expired_tickets(conn, period: str, *, now: datetime | None = None, batch_size: int = BATCH_SIZE) -> dict:
    """Delete old and inactive tickets in bounded, independently committed batches.

    Both `created_at` and the latest `updated_at` must be before the cutoff.
    These are ISO-8601 values; PostgreSQL casts them to timestamptz so offsets
    are compared chronologically rather than lexicographically.
    """
    if period not in RETENTION_PERIODS:
        raise ValueError("Período de retenção inválido.")
    if not 1 <= int(batch_size) <= 5000:
        raise ValueError("Tamanho de lote inválido.")
    cutoff = retention_cutoff(period, now=now)
    cutoff_value = cutoff.isoformat()
    deleted = 0
    while True:
        rows = conn.execute(
            "WITH expired AS ("
            f" SELECT id FROM tickets WHERE {ELIGIBLE_WHERE}"
            " ORDER BY created_at::timestamptz, id LIMIT %s"
            ") DELETE FROM tickets WHERE id IN (SELECT id FROM expired) RETURNING id",
            (cutoff_value, cutoff_value, int(batch_size)),
        ).fetchall()
        count = len(rows or [])
        if count == 0:
            break
        deleted += count
        # Keep locks and WAL bounded for installations with a large backlog.
        conn.commit()
        if count < int(batch_size):
            break
    return {"deleted": deleted, "cutoff": cutoff_value, "period": period}
