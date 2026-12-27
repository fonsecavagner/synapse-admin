# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.
"""Alertas estruturados de saúde e descrição dos itens que mudaram de estado.

Cada alerta gerado pelo servidor leva, além de ``level``/``code``/``message`` (compatíveis com
notificações e telas existentes), os campos ``category``, ``item`` (item específico da checagem),
``detail`` (valor/limiar/resultado informado pelo agente) e ``suggestion`` (ação recomendada).
``describe_state_changes`` compara os alertas da coleta anterior com os atuais e devolve somente os
itens que provocaram (ou resolveram) uma mudança de estado, para que a tela da máquina mostre qual
item específico falhou, e não apenas uma mensagem genérica.
"""
from __future__ import annotations

from domain_codes import METRIC_BREACH_CRIT, METRIC_BREACH_WARN

import math
from typing import Any
from collections.abc import Iterable

RANK = {"OK": 0, "INFO": 0, "UNKNOWN": 0, "WARN": 1, "CRIT": 2, "OFFLINE": 2}
MAX_TEXT = 400
MAX_CHANGES = 80


def _clean(value: Any, limit: int = MAX_TEXT) -> str:
    return " ".join(str(value or "").split())[:limit]


def format_bytes_short(num_bytes: Any) -> str:
    """Human-readable size without external dependencies (never raises)."""
    try:
        value = float(num_bytes or 0)
    except (TypeError, ValueError):
        return "0 B"
    units = ("B", "KB", "MB", "GB", "TB", "PB")
    idx = 0
    while value >= 1024 and idx < len(units) - 1:
        value /= 1024.0
        idx += 1
    return f"{value:.0f} {units[idx]}" if idx == 0 else f"{value:.1f} {units[idx]}"


def build_health_alert(
    level: str,
    code: str,
    message: str,
    *,
    category: str = "Geral",
    item: str = "",
    detail: str = "",
    suggestion: str = "",
) -> dict[str, str]:
    """Structured health alert; ``message`` is kept exactly as before for compatibility."""
    level_up = str(level or "OK").upper()
    alert = {"level": level_up, "code": _clean(code, 200), "message": _clean(message, 500)}
    alert["category"] = _clean(category or "Geral", 60)
    alert["item"] = _clean(item, 200) or _clean(code, 200).replace(":", " · ")
    alert["detail"] = _clean(detail)
    alert["suggestion"] = _clean(suggestion, 500)
    return alert


def _service_fix_hint(name: str, agent_os: str, *, missing: bool = False) -> str:
    os_name = str(agent_os or "").lower()
    if "win" in os_name:
        if missing:
            return (f"Confirmar o nome exato do serviço no Windows (services.msc, aba Padrão) e "
                    f"corrigir a regra de monitoração ou reinstalar o serviço '{name}'.")
        return (f"Abrir services.msc (ou 'sc query {name}'), verificar o serviço '{name}' e os Logs de Eventos "
                f"do Windows; iniciar o serviço e investigar a causa da parada.")
    if "bsd" in os_name:
        return f"Verificar com 'service {name} status' e os logs em /var/log/messages; iniciar com 'service {name} start'."
    if missing:
        return (f"Confirmar o nome unit exato ('systemctl list-unit-files | grep -i {name}') e corrigir a "
                f"regra de monitoração ou reinstalar o serviço '{name}'.")
    return (f"Executar 'systemctl status {name}' e 'journalctl -u {name} -n 50' na máquina, corrigir a causa "
            f"e iniciar com 'systemctl start {name}'.")


def _fmt_number(value: float) -> str:
    if value == int(value):
        return str(int(value))
    return f"{value:.2f}".rstrip("0").rstrip(".")


def _metric_limit(value: Any) -> float | None:
    """Limiar finito ou ``None`` (ausente/inválido)."""
    if value is None or isinstance(value, bool):
        return None
    try:
        num = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return num if math.isfinite(num) else None


def metric_direction(metric: dict[str, Any]) -> str:
    """``min`` (alerta no limiar ou abaixo) ou ``max`` (no limiar ou acima).

    Usa ``dir`` enviado pelo agente; sem ele, aplica a convenção do performance data
    (crit < warn = limiar mínimo). Limiar ``0`` isolado não transforma qualquer valor
    em violação: só é avaliado o limiar efetivamente configurado."""
    metric = metric if isinstance(metric, dict) else {}
    raw = str(metric.get("dir") or "").strip().lower()
    if raw in ("min", "lower", "<"):
        return "min"
    if raw in ("max", "upper", ">"):
        return "max"
    warn_f = _metric_limit(metric.get("warn"))
    crit_f = _metric_limit(metric.get("crit"))
    if warn_f is not None and crit_f is not None and crit_f < warn_f:
        return "min"
    return "max"


def _breaches(value: float, limit: float | None, direction: str) -> bool:
    if limit is None:
        return False
    return value <= limit if direction == "min" else value >= limit


def _metric_breached(metric: dict[str, Any]) -> str:
    """Return 'crítico'/'alerta'/'' when a plugin metric violates its crit/warn threshold."""
    try:
        value = float(metric.get("value"))
    except (TypeError, ValueError, OverflowError):
        return ""
    if not math.isfinite(value):
        return ""
    warn_f = _metric_limit(metric.get("warn"))
    crit_f = _metric_limit(metric.get("crit"))
    direction = metric_direction(metric)
    if _breaches(value, crit_f, direction):
        return METRIC_BREACH_CRIT
    if _breaches(value, warn_f, direction):
        return METRIC_BREACH_WARN
    return ""


def _plugin_broken_metrics(plugin: dict[str, Any], level: str) -> list[str]:
    """Describe the specific plugin metrics outside the configured thresholds."""
    out: list[str] = []
    metrics = plugin.get("metrics") if isinstance(plugin.get("metrics"), list) else []
    wanted = {METRIC_BREACH_CRIT} if str(level).upper() == "CRIT" else {METRIC_BREACH_WARN}
    for metric in metrics[:24]:
        if not isinstance(metric, dict):
            continue
        kind = _metric_breached(metric)
        if not kind or kind not in wanted:
            continue
        try:
            value = _fmt_number(float(metric.get("value")))
        except (TypeError, ValueError):
            continue
        unit = _clean(metric.get("unit"), 12)
        name = _clean(metric.get("name"), 60) or "métrica"
        limit_key = "crit" if kind == METRIC_BREACH_CRIT else "warn"
        try:
            limit = _fmt_number(float(metric.get(limit_key)))
        except (TypeError, ValueError):
            limit = "?"
        symbol = "≤" if metric_direction(metric) == "min" else "≥"
        out.append(f"{name}={value}{(' ' + unit) if unit else ''} ({kind} {symbol} {limit})")
    if not out and str(level).upper() == "CRIT":
        return _plugin_broken_metrics(plugin, "WARN")
    return out


def alert_identity(alert: dict[str, Any]) -> str:
    code = _clean(alert.get("code"), 200).casefold()
    return code or _clean(alert.get("message"), 200).casefold()


def describe_state_changes(
    previous_alerts: Iterable[Any] | None,
    current_alerts: Iterable[Any] | None,
    *,
    limit: int = MAX_CHANGES,
) -> list[dict[str, str]]:
    """Items that caused (or resolved) a state change between two collections.

    Only transitions are returned: an item that appears for the first time in WARN/CRIT, one whose
    level changed (OK → WARN, WARN → CRIT, CRIT → WARN) and one that returned to OK. Items that
    remain in the same state are not part of the change list.
    """
    prev_map: dict[str, dict[str, Any]] = {}
    for alert in previous_alerts or []:
        if isinstance(alert, dict):
            prev_map[alert_identity(alert)] = alert
    cur_map: dict[str, dict[str, Any]] = {}
    for alert in current_alerts or []:
        if isinstance(alert, dict):
            cur_map[alert_identity(alert)] = alert

    changes: list[dict[str, str]] = []
    for key, alert in cur_map.items():
        level = str(alert.get("level") or "").upper()
        if level not in ("WARN", "CRIT"):
            continue
        old = prev_map.get(key)
        old_level = str(old.get("level") or "").upper() if old else ""
        if old_level == level:
            continue
        transition = f"{old_level or 'OK'} → {level}"
        changes.append({
            "level": level,
            "previous": old_level or "OK",
            "transition": transition,
            "change": "piorou" if old_level and RANK.get(level, 0) > RANK.get(old_level, 0) else ("novo" if not old else "estado alterado"),
            "code": _clean(alert.get("code"), 200),
            "category": _clean(alert.get("category") or "Geral", 60),
            "item": _clean(alert.get("item") or alert.get("code"), 200),
            "detail": _clean(alert.get("detail") or alert.get("message"), MAX_TEXT),
            "message": _clean(alert.get("message"), 500),
            "suggestion": _clean(alert.get("suggestion"), 500),
        })
    for key, old in prev_map.items():
        old_level = str(old.get("level") or "").upper()
        if old_level not in ("WARN", "CRIT") or key in cur_map:
            continue
        new_level = str((cur_map.get(key) or {}).get("level") or "OK").upper()
        if new_level == old_level:
            continue
        changes.append({
            "level": "OK",
            "previous": old_level,
            "transition": f"{old_level} → OK",
            "change": "resolvido",
            "code": _clean(old.get("code"), 200),
            "category": _clean(old.get("category") or "Geral", 60),
            "item": _clean(old.get("item") or old.get("code"), 200),
            "detail": "voltou ao normal",
            "message": _clean(old.get("message"), 500),
            "suggestion": "",
        })
    # O mesmo item físico pode trocar de código (ex.: disk_high:/var → disk_warn:/var): junta em uma
    # linha só ("CRIT → WARN") para não exibir o item como "resolvido" e "novo" ao mesmo tempo.
    grouped: dict[str, list[dict[str, str]]] = {}
    for change in changes:
        grouped.setdefault(f"{change['category'].casefold()}|{change['item'].casefold()}", []).append(change)
    merged_changes: list[dict[str, str]] = []
    for entries in grouped.values():
        active = [e for e in entries if e["change"] != "resolvido"]
        resolved = [e for e in entries if e["change"] == "resolvido"]
        if active:
            best = max(active, key=lambda e: (RANK.get(e["level"], 0), RANK.get(e["previous"], 0)))
            merged = dict(best)
            worst_previous = max((e["previous"] for e in resolved), key=lambda lvl: RANK.get(lvl, 0), default="")
            if worst_previous and RANK.get(worst_previous, 0) > RANK.get(merged["previous"], 0):
                merged["previous"] = worst_previous
                merged["transition"] = f"{worst_previous} → {merged['level']}"
                merged["change"] = "piorou" if RANK.get(merged["level"], 0) > RANK.get(worst_previous, 0) else "melhorou"
            merged_changes.append(merged)
        else:
            merged_changes.append(dict(resolved[0]))
    changes = merged_changes
    changes.sort(key=lambda c: (-RANK.get(c["level"], 0), c["change"] != "piorou", c["item"].casefold()))
    return changes[:limit]


def state_changes_summary(changes: list[dict[str, str]], *, limit: int = 3) -> str:
    """Short, prioritized summary (CRIT first) used in the state-transition history."""
    if not changes:
        return ""
    parts = []
    for change in changes[:limit]:
        if change["level"] == "OK":
            parts.append(f"Resolvido: {change['item']} ({change['previous']} → OK)")
            continue
        detail = change["detail"] or change["message"]
        parts.append(f"[{change['level']}] {change['item']}: {detail}")
    remaining = len(changes) - limit
    text = "; ".join(parts)
    if remaining > 0:
        text += f" (+{remaining} outro(s) item(ns) alterado(s))"
    return text
