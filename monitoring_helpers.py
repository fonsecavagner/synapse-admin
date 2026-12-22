# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Shared formatting helpers for monitoring UI and reports."""
from __future__ import annotations

from typing import Any


def format_uptime(seconds: int | float | None) -> str:
    """Format a duration in seconds using the dashboard's concise uptime style."""
    sec = max(0, int(seconds or 0))
    days, rem = divmod(sec, 86400)
    hours, rem = divmod(rem, 3600)
    mins, _ = divmod(rem, 60)
    if days > 0:
        return f"{days}d {hours}h {mins}m"
    if hours > 0:
        return f"{hours}h {mins}m"
    return f"{mins}m"


def proc_mem_pct(proc: dict[str, Any]) -> float:
    """Read either supported process-memory percentage field and normalize it."""
    val = proc.get("mem_percent")
    if val is None:
        val = proc.get("memory_percent")
    return round(float(val or 0.0), 2)
