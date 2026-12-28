# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Dashboard statistics and queue categories for the ticket module."""
from __future__ import annotations

from datetime import datetime
from typing import Any
from collections.abc import Callable, Iterable


TICKET_QUEUE_CATEGORIES = (
    "Todos",
    "Em aberto",
    "Meus chamados",
    "Na fila",
    "Aguardando atendimento",
    "Em andamento",
    "Resolvidos",
    "Fechados",
    "Excluídos",
    "Cancelados",
)

# Somente administradores veem estas categorias na lista de chamados.
ADMIN_ONLY_TICKET_QUEUE_CATEGORIES = ("Fechados", "Excluídos", "Cancelados")


def visible_ticket_queue_categories(is_admin_user: bool) -> tuple[str, ...]:
    """Return the queue tabs available to the current role (order preserved)."""
    if is_admin_user:
        return TICKET_QUEUE_CATEGORIES
    return tuple(category for category in TICKET_QUEUE_CATEGORIES if category not in ADMIN_ONLY_TICKET_QUEUE_CATEGORIES)

# A fila de chamados abre sempre em "Em aberto" (sem Resolvido/Fechado/Cancelado/arquivados).
DEFAULT_TICKET_QUEUE_CATEGORY = "Em aberto"


def ticket_chart_style(palette: dict[str, str], dark_mode: bool) -> dict[str, Any]:
    """Return transparent Plotly layout colors with readable theme-aware labels."""
    text = palette.get("text", "#E6EDF3" if dark_mode else "#1B2935")
    muted = palette.get("muted", "#A7B3C2" if dark_mode else "#536575")
    surface = palette.get("surface", "#161B22" if dark_mode else "#FFFFFF")
    border = palette.get("border", "#303B49" if dark_mode else "#CBD7E2")
    grid = "rgba(210,220,235,0.18)" if dark_mode else "rgba(40,55,70,0.16)"
    return {
        "template": "plotly_dark" if dark_mode else "plotly_white",
        "paper_bgcolor": "rgba(0,0,0,0)",
        "plot_bgcolor": "rgba(0,0,0,0)",
        "font": {"color": text, "size": 12},
        "xaxis": {"color": text, "tickfont": {"color": muted, "size": 11}, "gridcolor": grid, "linecolor": border, "zerolinecolor": border},
        "yaxis": {"color": text, "tickfont": {"color": muted, "size": 11}, "gridcolor": grid, "linecolor": border, "zerolinecolor": border, "rangemode": "tozero", "dtick": 1},
        "legend": {"font": {"color": text, "size": 11}},
        "hoverlabel": {"bgcolor": surface, "bordercolor": border, "font": {"color": text, "size": 12}},
        "modebar": {"bgcolor": "rgba(0,0,0,0)", "color": muted, "activecolor": text},
        "hoverlabel": {"bgcolor": surface, "bordercolor": border, "font": {"color": text, "size": 12}},
    }


def ticket_queue_predicate(category: str, user_id: int | None = None) -> tuple[str, list[Any]]:
    """Return a bound-parameter SQL predicate for the selected queue tab."""
    active = "t.is_archived=0"
    open_statuses = "t.status NOT IN ('Resolvido','Fechado','Cancelado')"
    predicates: dict[str, tuple[str, list[Any]]] = {
        "Todos": (active, []),
        "Em aberto": (f"{active} AND {open_statuses}", []),
        "Meus chamados": (f"{active} AND t.assigned_to=%s", [int(user_id or 0)]),
        "Na fila": (f"{active} AND t.assigned_to IS NULL AND {open_statuses}", []),
        "Aguardando atendimento": (f"{active} AND t.status IN ('Novo','Em triagem')", []),
        "Em andamento": (f"{active} AND t.status='Em andamento'", []),
        "Resolvidos": (f"{active} AND t.status='Resolvido'", []),
        "Fechados": (f"{active} AND t.status='Fechado'", []),
        "Excluídos": ("t.is_archived=1", []),
        "Cancelados": (f"{active} AND t.status='Cancelado'", []),
    }
    return predicates.get(str(category or DEFAULT_TICKET_QUEUE_CATEGORY), predicates[DEFAULT_TICKET_QUEUE_CATEGORY])


def ticket_month_labels(now: datetime, count: int = 12) -> list[tuple[int, int]]:
    """Return year/month pairs from oldest to newest, including the current month."""
    count = max(1, min(int(count), 36))
    year, month = now.year, now.month
    result = []
    for offset in range(count - 1, -1, -1):
        absolute = year * 12 + month - 1 - offset
        result.append((absolute // 12, absolute % 12 + 1))
    return result


def aggregate_ticket_activity_by_month(
    rows: Iterable[dict[str, Any]],
    months: list[tuple[int, int]],
    parse_timestamp: Callable[[Any], datetime | None],
) -> list[dict[str, int | str]]:
    """Count ticket creations and resolutions by server-local month."""
    labels = {f"{year:04d}-{month:02d}": {"Mês": f"{month:02d}/{year % 100:02d}", "Criados": 0, "Finalizados": 0} for year, month in months}
    for row in rows:
        created_at = parse_timestamp(row.get("created_at"))
        if created_at:
            key = created_at.strftime("%Y-%m")
            if key in labels:
                labels[key]["Criados"] += 1
        if str(row.get("status") or "") in {"Resolvido", "Fechado"}:
            resolved_at = parse_timestamp(row.get("resolved_at"))
            if resolved_at:
                key = resolved_at.strftime("%Y-%m")
                if key in labels:
                    labels[key]["Finalizados"] += 1
    return list(labels.values())


def clear_ticket_selection(session_state: Any) -> None:
    """Forget the opened ticket and dataframe selection before changing views."""
    session_state.pop("ticket_open_id", None)
    session_state.pop("ticket_list_table", None)
