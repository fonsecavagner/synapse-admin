# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Pure helpers for unified ticket timelines, work-time totals, and reply suggestions."""
from __future__ import annotations
from ui_labels import TIME_MODE_RANGE, TIME_MODE_STOPWATCH, time_mode_code

import re
from datetime import date, datetime, time
from typing import Any
from collections.abc import Iterable, Mapping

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


# ---------------------------------------------------------------------------
# 1.6.21 · Redesenho da tela de chamados
# ---------------------------------------------------------------------------

CLIENT_SENT_EVENTS = (
    "Resposta por e-mail enviada",
    "Tentativa de resposta por e-mail",
    "Falha no envio da resposta por e-mail",
    "Aviso ao cliente enviado",
)
CLIENT_SENT_PREFIXES = ("Resposta ao cliente", "Anexo enviado")
RECEIVED_EVENT_PREFIXES = ("E-mail recebido", "Comentário recebido", "Resposta recebida", "Anexo recebido")
INTERNAL_PREFIXES = ("Atividade", "Comentário", "Anexo interno", "Nota")

TIMELINE_KIND_LABELS = {
    "client": "Enviado ao cliente",
    "recv": "Recebido",
    "internal": "Interno",
    "system": "Sistema",
}


def timeline_kind(event: Mapping[str, Any]) -> str:
    """Classify one timeline event for the visibility badge (never changes stored data).

    client   → e-mail/aviso que saiu para o solicitante ou para o cliente
    recv     → e-mail que chegou do solicitante
    internal → nota interna e atividade (sem envio ao cliente)
    system   → mudanças de status, prioridade, responsável e classificação
    """
    event_type = str(event.get("event_type") or "").strip()
    category = str(event.get("category") or "").strip().lower()
    if event_type in CLIENT_SENT_EVENTS:
        return "client"
    if event_type.startswith(CLIENT_SENT_PREFIXES):
        return "client"
    if event_type.startswith(RECEIVED_EVENT_PREFIXES) or category in {"email", "received", "recv"}:
        return "recv"
    if event_type.startswith(INTERNAL_PREFIXES):
        return "internal"
    if event_type.startswith(("Aviso", "Envio", "E-mail enviado")):
        return "client"
    if category in {"comment", "activity", "machine_activity", "attachment", "internal"}:
        return "internal"
    return "system"


def timeline_visibility(entry_kind: Any, event_type: Any = "") -> str:
    """Same rule as timeline_kind(), from raw ticket_history columns."""
    return timeline_kind({"category": str(entry_kind or "system").strip().lower(), "event_type": event_type})


def filter_timeline(events: Iterable[Mapping[str, Any]], kinds: Iterable[str] | None = None) -> list[dict]:
    """Return events whose badge kind is in `kinds` (None/empty keeps everything)."""
    wanted = {str(kind) for kind in (kinds or []) if kind}
    result = []
    for event in events:
        item = dict(event)
        item["kind"] = timeline_kind(item)
        if not wanted or item["kind"] in wanted:
            result.append(item)
    return result


_SIGNATURE_LINE = re.compile(
    r"^\s*(?:--|—|-{3,}|_{3,}|={3,}"
    r"|(?:atenciosamente|cordialmente|abraços|abracos|att\.?|sinceros\s+cumprimentos|cumprimentos|obrigad[oa]s?"
    r"|saudações|saudacoes|um\s+abraço|um\s+abraco|best\s+regards|kind\s+regards|regards|thanks|thank\s+you)[,\.!]*)\s*$",
    re.IGNORECASE,
)
_SIGNATURE_DEVICE = re.compile(
    r"^\s*(sent\s+from\s+my\s+|enviado\s+do\s+meu\s+|get\s+outlook\s+for\s+|obtido\s+do\s+)", re.IGNORECASE
)
MIN_BODY_CHARS = 30


def split_signature(text: Any) -> tuple[str, str]:
    """Split a message body into (visible body, collapsed signature).

    Heuristic for display only: a separator line ("--"), a closing greeting
    (Atenciosamente/Att/Regards/…) or a device footer near the end of the text.
    The first such marker is searched from the bottom; it is accepted only when
    the body above it keeps at least MIN_BODY_CHARS non-space characters.
    """
    body = str(text or "").replace("\r\n", "\n").replace("\r", "\n").strip()
    if not body:
        return "", ""
    lines = body.split("\n")
    if len(lines) < 3:
        return body, ""
    start_search = max(2, int(len(lines) * 0.5))
    for index in range(len(lines) - 1, start_search - 1, -1):
        line = lines[index]
        if not (_SIGNATURE_LINE.match(line) or _SIGNATURE_DEVICE.match(line)):
            continue
        head = "\n".join(lines[:index]).strip()
        tail = "\n".join(lines[index:]).strip()
        if len(head) >= MIN_BODY_CHARS and tail and head != body:
            return head, tail
    return body, ""


def format_elapsed(total_seconds: float) -> str:
    """Stopwatch label: 00:00:07 / 01:02:03."""
    seconds = max(0, int(total_seconds))
    hours, remainder = divmod(seconds, 3600)
    minutes, secs = divmod(remainder, 60)
    return f"{hours:02d}:{minutes:02d}:{secs:02d}"


def activity_time_fields(mode: str, start: Any = None, end: Any = None) -> tuple[str, str]:
    """Return stored start/end texts for the selected time mode.

    "Não informado" grava textos vazios (colunas NOT NULL aceitam '').
    "Início e fim" usa os horários informados; "Cronômetro" usa os horários gravados ao parar.
    Raises ValueError when an incomplete or inverted range is sent.
    """
    mode = time_mode_code(mode)  # aceita código interno e rótulos antigos
    if mode == TIME_MODE_RANGE:
        if start is None or end is None:
            raise ValueError("Informe a hora de início e a hora de fim da atividade.")
        start_text, end_text = start.strftime("%H:%M"), end.strftime("%H:%M")
        if end_text <= start_text:
            raise ValueError("A hora de fim deve ser posterior à hora de início no mesmo dia.")
        return start_text, end_text
    if mode == TIME_MODE_STOPWATCH:
        if not start or not end:
            raise ValueError("Use o cronômetro para registrar o tempo desta atividade.")
        return str(start)[:5], str(end)[:5]
    return "", ""


def activity_time_label(activity: Mapping[str, Any]) -> str:
    """'sem tempo informado' for empty ranges; otherwise start–end (and minutes)."""
    start, end = _time_minutes(activity.get("start_time")), _time_minutes(activity.get("end_time"))
    if start is None or end is None:
        return "sem tempo informado"
    if end <= start:
        return f"{activity.get('start_time')}–{activity.get('end_time')}"
    return f"{activity.get('start_time')}–{activity.get('end_time')} · {format_duration(end - start)}"
