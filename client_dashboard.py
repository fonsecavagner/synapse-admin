# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Helpers for the required per-client monitoring dashboard."""
from __future__ import annotations

import json
from typing import Any

FULLSCREEN_ASPECT_RATIOS = {
    "16:9": 16 / 9,
    "16:10": 16 / 10,
    "21:9": 21 / 9,
    "Full": 1.0,
}


CLIENT_DASHBOARD_WIDGETS = (
    {"id": "host_state_counts", "title": "Estatísticas de hosts por estado", "x": 0, "y": 0, "w": 6, "h": 2, "chart_style": "pie"},
    {"id": "host_problem_history", "title": "Histórico de problemas de hosts", "x": 6, "y": 0, "w": 6, "h": 2, "chart_style": "line"},
    {"id": "service_state_counts", "title": "Estatísticas de itens monitorados por estado", "x": 0, "y": 2, "w": 6, "h": 2, "chart_style": "pie"},
    {"id": "service_problem_history", "title": "Histórico de problemas de itens monitorados", "x": 6, "y": 2, "w": 6, "h": 2, "chart_style": "line"},
    {"id": "problem_notification_history", "title": "Histórico de notificações de problemas", "x": 0, "y": 4, "w": 6, "h": 2, "chart_style": "line"},
    {"id": "total_service_history", "title": "Histórico total de itens monitorados", "x": 6, "y": 4, "w": 6, "h": 2, "chart_style": "line"},
    {"id": "host_overview", "title": "Visão geral de hosts por estado", "x": 0, "y": 6, "w": 6, "h": 2, "chart_style": "traffic_light"},
    {"id": "top_alerts", "title": "Principais alertas", "x": 6, "y": 6, "w": 6, "h": 2, "chart_style": "table"},
)

CLIENT_DASHBOARD_CHART_STYLES = {
    "gauge": "Gauge (medidor)",
    "line": "Linear / histórico",
    "bar": "Barras",
    "bar_gauge": "Barras comparativas",
    "traffic_light": "Semáforos de estado",
    "kpi": "Indicador numérico",
    "stat": "Valor principal",
    "pie": "Pizza / proporção",
    "histogram": "Histograma",
    "heatmap": "Heatmap",
    "table": "Tabela",
    "logs": "Eventos / tabela",
}

CLIENT_DASHBOARD_CHART_OPTIONS = {
    "host_state_counts": ("pie", "bar", "bar_gauge", "traffic_light", "kpi", "stat", "gauge", "table"),
    "host_problem_history": ("line", "bar", "histogram", "heatmap", "kpi", "pie", "table", "logs"),
    "service_state_counts": ("pie", "bar", "bar_gauge", "traffic_light", "kpi", "stat", "gauge", "table"),
    "service_problem_history": ("line", "bar", "histogram", "heatmap", "kpi", "pie", "table", "logs"),
    "problem_notification_history": ("line", "bar", "histogram", "heatmap", "kpi", "pie", "table", "logs"),
    "total_service_history": ("line", "bar", "histogram", "heatmap", "kpi", "pie", "table", "logs"),
    "host_overview": ("traffic_light", "table", "kpi"),
    "top_alerts": ("table", "bar", "traffic_light", "kpi"),
}


def default_client_dashboard_layout() -> list[dict[str, Any]]:
    return [dict(item) for item in CLIENT_DASHBOARD_WIDGETS]


def normalize_client_dashboard_layout(raw: Any) -> list[dict[str, Any]]:
    """Keep all required widgets while validating user-editable chart/layout values."""
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except (TypeError, json.JSONDecodeError):
            raw = None
    if not isinstance(raw, list):
        return default_client_dashboard_layout()
    by_id = {str(item.get("id")): item for item in raw if isinstance(item, dict)}
    cleaned = []
    for default in CLIENT_DASHBOARD_WIDGETS:
        candidate = by_id.get(default["id"], {})
        try:
            x = int(candidate.get("x", default["x"]))
            y = int(candidate.get("y", default["y"]))
            w = int(candidate.get("w", default["w"]))
            h = int(candidate.get("h", default["h"]))
        except (TypeError, ValueError, OverflowError):
            x, y, w, h = default["x"], default["y"], default["w"], default["h"]
        w = max(2, min(12, w))
        h = max(1, min(8, h))
        x = max(0, min(12 - w, x))
        style = str(candidate.get("chart_style") or default["chart_style"]).strip()
        if style not in CLIENT_DASHBOARD_CHART_OPTIONS[default["id"]]:
            style = default["chart_style"]
        cleaned.append({**default, "x": x, "y": max(0, min(100, y)), "w": w, "h": h, "chart_style": style})
    return cleaned


def normalize_state(value: Any) -> str:
    status = str(value or "UNKNOWN").strip().upper()
    if status in {"OK", "UP", "ONLINE", "RUNNING", "ACTIVE"}:
        return "OK"
    if status in {"WARN", "WARNING", "DEGRADED"}:
        return "WARN"
    if status in {"CRIT", "CRITICAL", "DOWN", "OFFLINE", "FAILED", "ERROR"}:
        return "CRIT"
    return "UNKNOWN"


def state_counts(values: list[Any]) -> dict[str, int]:
    counts = {"OK": 0, "WARN": 0, "CRIT": 0, "UNKNOWN": 0}
    for value in values:
        counts[normalize_state(value)] += 1
    return counts


def chart_kind(style: str) -> str:
    return {
        "gauge": "gauge", "line": "line", "bar": "bars", "bar_gauge": "bars",
        "traffic_light": "lights", "kpi": "kpi", "stat": "kpi", "pie": "pie",
        "histogram": "histogram", "heatmap": "heatmap", "table": "table",
        "timeline": "timeline", "logs": "logs",
    }.get(style, "line")
