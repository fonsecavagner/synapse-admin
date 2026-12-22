# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Shared server-clock and timestamp presentation helpers.

Database timestamps may be stored as UTC (with Z/offset) or as local-aware
ISO values. They are rendered in the operating system timezone of the server.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any


def server_now() -> datetime:
    """Return the current instant with the server's configured local timezone."""
    return datetime.now().astimezone()


def server_now_iso(*, timespec: str = "seconds") -> str:
    """Return a timestamp string carrying the server's local UTC offset."""
    return server_now().isoformat(timespec=timespec)


def parse_timestamp(value: Any) -> datetime | None:
    """Parse an ISO timestamp and interpret legacy naive values as UTC.

    All current app-generated timestamps carry an offset, while telemetry and
    agent API timestamps use UTC/Z. Treating legacy naive values as UTC matches
    the existing monitoring/report conversion behavior.
    """
    if value is None:
        return None
    if isinstance(value, datetime):
        parsed = value
    else:
        raw = str(value).strip()
        if not raw:
            return None
        try:
            parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        except (TypeError, ValueError):
            return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def format_server_datetime(value: Any, *, seconds: bool = True, missing: str = "—") -> str:
    """Format a timestamp as DD/MM/YYYY HH:MM[:SS] in the server timezone."""
    parsed = parse_timestamp(value)
    if parsed is None:
        return missing if value is None or not str(value).strip() else str(value)[:19]
    fmt = "%d/%m/%Y %H:%M:%S" if seconds else "%d/%m/%Y %H:%M"
    return parsed.astimezone().strftime(fmt)
