# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Pure helpers for unified ticket timelines, work-time totals, and reply suggestions."""
from __future__ import annotations

from datetime import date, datetime, time
from typing import Iterable, Mapping, Any

SERVICE_MODES = ("Remoto", "Presencial", "Telefone", "E-mail")
WORK_CAUSES = ("Incidente", "Solicitação", "Manutenção preventiva", "Configuração", "Orientação", "Outro")
WORK_RESULTS = ("Solução aplicada", "Orientação fornecida", "Ajuste realizado", "Encaminhamento realizado", "Aguardando ação externa", "Sem solução", "Outro")


def activity_kind_for_status(status: str, *, has_machine: bool, machine_activity_exists: bool) -> str:
    """Terminal resolution/closure records machine work when available; otherwise ticket work."""
    if status in {"Resolvido", "Fechado"} and has_machine and not machine_activity_exists:
        return "machine"
    return "ticket"


def _time_minutes(value: Any) -> int | None:
    try:
        parsed = value if isinstance(value, time) else time.fromisoformat(str(value))
        return parsed.hour * 60 + parsed.minute
    except (TypeError, ValueError):
        return None


def activity_duration_minutes(activity: Mapping[str, Any]) -> int:
    """Return nonnegative recorded minutes; invalid or missing ranges contribute zero."""
    start, end = _time_minutes(activity.get("start_time")), _time_minutes(activity.get("end_time"))
    if start is None or end is None or end <= start:
        return 0
    return end - start


def total_activity_minutes(activities: Iterable[Mapping[str, Any]]) -> int:
    return sum(activity_duration_minutes(item) for item in activities)


def format_duration(minutes: int) -> str:
    minutes = max(0, int(minutes))
    hours, remainder = divmod(minutes, 60)
    if hours and remainder:
        return f"{hours} h {remainder} min"
    if hours:
        return f"{hours} h"
    return f"{remainder} min"


def format_local_activity_datetime(activity_date: Any, activity_time: Any) -> str:
    """Format DATE + TIME fields as server-local wall time, never as UTC."""
    try:
        if isinstance(activity_date, datetime):
            day = activity_date.date()
        elif isinstance(activity_date, date):
            day = activity_date
        else:
            day = date.fromisoformat(str(activity_date).strip()[:10])
        if isinstance(activity_time, datetime):
            clock = activity_time.time()
        elif isinstance(activity_time, time):
            clock = activity_time
        else:
            clock = time.fromisoformat(str(activity_time).strip())
        return datetime.combine(day, clock.replace(tzinfo=None)).strftime("%d/%m/%Y %H:%M:%S")
    except (TypeError, ValueError):
        return f"{str(activity_date or '').strip()} {str(activity_time or '').strip()}".strip() or "—"


def _timeline_datetime(value: Any) -> datetime:
    text = str(value or "").strip()
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        if parsed.tzinfo is not None:
            parsed = parsed.astimezone().replace(tzinfo=None)
        return parsed
    except (TypeError, ValueError):
        return datetime.min


def build_timeline(*sources: Iterable[Mapping[str, Any]], limit: int = 500) -> list[dict]:
    """Combine event sources newest-to-oldest; the newest entries win the limit."""
    events: list[dict] = []
    for source in sources:
        for raw in source:
            item = dict(raw)
            item.setdefault("event_type", "Evento")
            item.setdefault("actor", "")
            item.setdefault("description", "")
            item.setdefault("source_id", 0)
            stamp = str(item.get("created_at") or item.get("activity_date") or "")
            item["_sort_stamp"] = _timeline_datetime(stamp)
            events.append(item)
    events.sort(key=lambda item: (item["_sort_stamp"], str(item.get("event_type", "")), int(item.get("source_id") or 0)), reverse=True)
    for item in events:
        item.pop("_sort_stamp", None)
    return events[:max(1, int(limit))]


def visible_timeline_events(events: Iterable[Mapping[str, Any]], *, is_admin: bool) -> list[dict]:
    """Admins see every event; other profiles see only comments and work activities."""
    if is_admin:
        return [dict(event) for event in events]
    visible_categories = {"comment", "activity", "machine_activity"}
    return [dict(event) for event in events if str(event.get("category") or "").lower() in visible_categories]


def matching_reply_templates(templates: Iterable[Mapping[str, Any]], *, status: str, service_mode: str = "", cause: str = "") -> list[dict]:
    """Return templates whose optional conditions match exactly; empty rule fields are wildcards."""
    matched = []
    for raw in templates:
        item = dict(raw)
        if item.get("status") and item["status"] != status:
            continue
        if item.get("service_mode") and item["service_mode"] != service_mode:
            continue
        if item.get("cause") and item["cause"] != cause:
            continue
        matched.append(item)
    return matched
