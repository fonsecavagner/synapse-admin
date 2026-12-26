# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Painel padrão de monitoração por cliente (visão geral de clientes)."""
from __future__ import annotations
from ui_labels import NAV_MONITORING, DASH_FILTER_OPTIONS, DASH_FILTER_LABELS, DASH_FILTER_EXCLUDE, dashboard_filter_code, label_func

import fnmatch
import json
from datetime import timedelta
from typing import Any

from client_dashboard import (
    FULLSCREEN_ASPECT_RATIOS,
    CLIENT_DASHBOARD_CHART_STYLES,
    CLIENT_DASHBOARD_CHART_OPTIONS,
    chart_kind,
    normalize_client_dashboard_layout,
    normalize_state,
    state_counts,
)
from dashboard_components import get_dashboard_grid_component
from server_time import format_server_datetime, server_now


from monitoring_filter import status_label

_STATUS_COLORS = {"OK": "#22C55E", "WARN": "#F59E0B", "CRIT": "#EF4444", "UNKNOWN": "#94A3B8"}
_WINDOWS = {
    "1 hora": 1,
    "6 horas": 6,
    "24 horas": 24,
    "7 dias": 24 * 7,
    "30 dias": 24 * 30,
    "60 dias": 24 * 60,
    "120 dias": 24 * 120,
    "365 dias": 24 * 365,
}
_REFRESH = {"Desativada": 0, "1 minuto": 60, "2 minutos": 120, "5 minutos": 300, "10 minutos": 600}


def _bucket_expr(hours: int) -> str:
    return "date_trunc('hour', collected_at::timestamptz)" if hours <= 24 * 7 else "date_trunc('day', collected_at::timestamptz)"


def _empty_history() -> dict[str, list[Any]]:
    return {"labels": [], "total": [], "problem": [], "warning": [], "critical": [], "unknown": []}


def _history_query(conn: Any, table: str, client_id: int, machine_ids: list[int], cutoff: str, hours: int) -> dict[str, list[Any]]:
    out = _empty_history()
    if not machine_ids:
        return out
    if table not in {"telemetry_events", "monitoring_service_events"}:
        return out
    bucket = _bucket_expr(hours)
    placeholders = ",".join("%s" for _ in machine_ids)
    status_col = "new_status"
    bucket = bucket.replace("collected_at", "created_at")
    query = f"""SELECT {bucket} AS bucket,
          COUNT(*) AS total,
          COUNT(*) FILTER (WHERE upper({status_col}) IN ('WARN','WARNING')) AS warning,
          COUNT(*) FILTER (WHERE upper({status_col}) IN ('CRIT','CRITICAL','OFFLINE','DOWN')) AS critical,
          COUNT(*) FILTER (WHERE upper({status_col}) NOT IN ('OK','UP','ONLINE','RUNNING','ACTIVE','INFO','WARN','WARNING','CRIT','CRITICAL','OFFLINE','DOWN')) AS unknown
        FROM {table}
        WHERE client_id=%s AND created_at >= %s AND machine_id IN ({placeholders})
        GROUP BY bucket ORDER BY bucket LIMIT 400"""
    rows = conn.execute(query, [int(client_id), cutoff, *machine_ids]).fetchall()
    for row in rows:
        stamp = row["bucket"]
        out["labels"].append(stamp.strftime("%d/%m %H:%M") if hasattr(stamp, "strftime") else str(stamp)[:16])
        out["total"].append(int(row["total"] or 0))
        out["warning"].append(int(row["warning"] or 0))
        out["critical"].append(int(row["critical"] or 0))
        out["unknown"].append(int(row["unknown"] or 0))
        out["problem"].append(int(row["warning"] or 0) + int(row["critical"] or 0))
    return out


def _service_count_history(conn: Any, client_id: int, machine_ids: list[int], cutoff: str, hours: int) -> dict[str, list[Any]]:
    out = _empty_history()
    if not machine_ids:
        return out
    bucket = _bucket_expr(hours)
    placeholders = ",".join("%s" for _ in machine_ids)
    query = f"""SELECT bucket, SUM(total_count) AS total, SUM(ok_count) AS ok,
                    SUM(warn_count) AS warning, SUM(crit_count) AS critical, SUM(unknown_count) AS unknown
        FROM (
          SELECT DISTINCT ON (machine_id, {bucket}) machine_id, {bucket} AS bucket,
                 total_count, ok_count, warn_count, crit_count, unknown_count
          FROM monitoring_service_count_samples
          WHERE client_id=%s AND collected_at >= %s AND machine_id IN ({placeholders})
          ORDER BY machine_id, bucket, collected_at DESC
        ) latest_per_machine
        GROUP BY bucket ORDER BY bucket LIMIT 400"""
    rows = conn.execute(query, [int(client_id), cutoff, *machine_ids]).fetchall()
    for row in rows:
        stamp = row["bucket"]
        out["labels"].append(stamp.strftime("%d/%m %H:%M") if hasattr(stamp, "strftime") else str(stamp)[:16])
        out["total"].append(int(row["total"] or 0))
        out["warning"].append(int(row["warning"] or 0))
        out["critical"].append(int(row["critical"] or 0))
        out["unknown"].append(int(row["unknown"] or 0))
        out["problem"].append(int(row["warning"] or 0) + int(row["critical"] or 0))
    return out


def _notification_history(conn: Any, client_id: int, machine_ids: list[int], cutoff: str, hours: int) -> dict[str, list[Any]]:
    out = _empty_history()
    if not machine_ids:
        return out
    exists = conn.execute("SELECT to_regclass('monitoring_notification_queue')").fetchone()
    if not exists or not exists[0]:
        return out
    bucket = _bucket_expr(hours).replace("collected_at", "created_at")
    placeholders = ",".join("%s" for _ in machine_ids)
    rows = conn.execute(
        f"SELECT {bucket} AS bucket, COUNT(*) AS total FROM monitoring_notification_queue "
        f"WHERE client_id=%s AND created_at >= %s AND machine_id IN ({placeholders}) GROUP BY bucket ORDER BY bucket LIMIT 400",
        [int(client_id), cutoff, *machine_ids],
    ).fetchall()
    for row in rows:
        stamp = row["bucket"]
        out["labels"].append(stamp.strftime("%d/%m %H:%M") if hasattr(stamp, "strftime") else str(stamp)[:16])
        out["total"].append(int(row["total"] or 0))
        out["problem"].append(int(row["total"] or 0))
    return out


def _history_payload(style: str, history: dict[str, list[Any]], series_name: str, note: str = "") -> dict[str, Any]:
    labels = history["labels"]
    values = history["total"] if series_name == "total" else history["problem"]
    kind = chart_kind(style)
    if kind == "line":
        return {"kind": "line", "labels": labels, "x_title": "Horário do servidor", "series": [
            {"name": "Total monitorado" if series_name == "total" else "Eventos problemáticos", "color": "#38BDF8", "values": values},
            *([{"name": "CRIT", "color": _STATUS_COLORS["CRIT"], "values": history["critical"]},
               {"name": "WARN", "color": _STATUS_COLORS["WARN"], "values": history["warning"]}] if series_name == "problem" else []),
        ], "subtitle": note}
    if kind == "bars":
        return {"kind": "bars", "items": [{"label": label, "value": value, "display": str(value), "color": _STATUS_COLORS["CRIT"] if series_name == "problem" else "#38BDF8"} for label, value in zip(labels, values)][-8:]}
    if kind in ("heatmap", "histogram"):
        return {"kind": kind, "labels": labels, "values": values, "unit": "eventos"}
    if kind == "kpi":
        return {"kind": "kpi", "value": sum(values), "display": str(sum(values)), "subtitle": "no período selecionado"}
    if kind == "pie":
        return {"kind": "pie", "items": [
            {"label": "CRIT", "value": sum(history["critical"]), "color": _STATUS_COLORS["CRIT"]},
            {"label": "WARN", "value": sum(history["warning"]), "color": _STATUS_COLORS["WARN"]},
            {"label": "OK/outros", "value": max(0, sum(history["total"]) - sum(history["problem"])), "color": _STATUS_COLORS["OK"]},
        ]}
    if kind in ("table", "logs"):
        rows = [{"cells": [label, value]} for label, value in list(zip(labels, values))[-30:]]
        return {"kind": "table", "columns": ["Horário", "Contagem"], "rows": rows, "max_rows": 30}
    if kind == "lights":
        return {"kind": "lights", "items": [{"label": f"{label}: {value}", "color": _STATUS_COLORS["CRIT"] if value else _STATUS_COLORS["OK"]} for label, value in list(zip(labels, values))[-24:] ]}
    return {"kind": "line", "labels": labels, "series": [{"name": "Eventos", "color": "#38BDF8", "values": values}], "x_title": "Horário do servidor"}


def _category_payload(style: str, counts: dict[str, int]) -> dict[str, Any]:
    items = [{"label": key, "value": value, "display": str(value), "color": _STATUS_COLORS[key]} for key, value in counts.items()]
    kind = chart_kind(style)
    if kind == "pie":
        return {"kind": "pie", "items": items}
    if kind == "bars":
        return {"kind": "bars", "items": items}
    if kind == "kpi":
        return {"kind": "kpi", "value": sum(counts.values()), "display": str(sum(counts.values())), "subtitle": "itens no escopo atual"}
    if kind == "lights":
        return {"kind": "lights", "items": [{"label": f"{k}: {v}", "color": _STATUS_COLORS[k]} for k, v in counts.items()]}
    if kind == "gauge":
        return {"kind": "gauge", "value": counts.get("CRIT", 0), "max_val": max(1, sum(counts.values())), "unit": "", "warn": max(1, sum(counts.values()) * .2), "crit": max(1, sum(counts.values()) * .4), "subtitle": "itens CRIT"}
    return {"kind": "table", "columns": ["Estado", "Quantidade"], "rows": [{"cells": [{"text": k, "status": k}, v]} for k, v in counts.items()]}


_STATE_DRILLDOWN_WIDGETS = {"host_state_counts", "service_state_counts"}
_STATE_DRILLDOWN_STATES = {"OK", "WARN", "CRIT", "UNKNOWN"}


def _normalize_client_dashboard_drilldown(value: Any) -> dict[str, str] | None:
    """Validate the small state/widget envelope returned by the browser component."""
    if not isinstance(value, dict):
        return None
    widget_id = str(value.get("widget_id") or "")
    state = normalize_state(value.get("state"))
    nonce = str(value.get("nonce") or "")
    if widget_id not in _STATE_DRILLDOWN_WIDGETS or state not in _STATE_DRILLDOWN_STATES or not nonce or len(nonce) > 80:
        return None
    return {"widget_id": widget_id, "state": state, "nonce": nonce}


def _category_payload_with_drilldown(style: str, counts: dict[str, int], widget_id: str) -> dict[str, Any]:
    """Attach drill-down metadata only to the two fixed state-count widgets."""
    if widget_id not in _STATE_DRILLDOWN_WIDGETS:
        return _category_payload(style, counts)
    payload = _category_payload(style, counts)
    states = [
        {"label": state, "value": int(counts.get(state, 0)), "color": _STATUS_COLORS[state],
         "drilldown": {"widget_id": widget_id, "state": state}}
        for state in ("OK", "WARN", "CRIT", "UNKNOWN")
    ]
    payload["drilldown_enabled"] = True
    payload["drilldown_states"] = states
    for item in payload.get("items", []):
        state = str(item.get("label") or "").split(":", 1)[0].strip().upper()
        if state in _STATE_DRILLDOWN_STATES:
            item["drilldown"] = {"widget_id": widget_id, "state": state}
    for row in payload.get("rows", []):
        cells = row.get("cells") if isinstance(row, dict) else None
        if isinstance(cells, list) and cells:
            first = cells[0]
            state = str(first.get("text") if isinstance(first, dict) else first or "").upper()
            if state in _STATE_DRILLDOWN_STATES:
                cells[0] = {"text": state, "status": state, "drilldown": {"widget_id": widget_id, "state": state}}
    return payload


def _decode_alerts(latest: dict[str, Any] | None) -> list[dict[str, Any]]:
    """Uma única implementação (``monitoring_operations._decode_alerts``)."""
    if not isinstance(latest, dict):
        return []
    from monitoring_operations import _decode_alerts as _decode
    return _decode(latest)


def _alert_messages(alerts: list[dict[str, Any]], state: str, item_name: str | None = None) -> list[str]:
    token = str(item_name or "").strip().casefold()
    messages = []
    for alert in alerts:
        if normalize_state(alert.get("level")) != state:
            continue
        code = str(alert.get("code") or "").strip()
        message = str(alert.get("message") or "").strip()
        if token and token not in (code + " " + message).casefold():
            continue
        text = f"{code}: {message}" if code and message else (message or code)
        if text:
            messages.append(text[:500])
    return list(dict.fromkeys(messages))[:5]


def _agent_item_cause(item_name: str, state: str, machine: dict[str, Any] | None) -> str:
    latest = machine.get("latest") if isinstance(machine, dict) and isinstance(machine.get("latest"), dict) else {}
    causes = _alert_messages(_decode_alerts(latest), state, item_name)
    if causes:
        return " · ".join(causes)
    if state == "UNKNOWN" and machine:
        pending = _alert_messages(_decode_alerts(latest), "WARN", "check_policy_pending")
        if pending:
            try:
                from telemetry import normalize_monitoring_rules
                normalize_monitoring_rules(machine.get("monitoring_rules_json"))
                configured = set()
                if str(item_name or "").strip().casefold() in configured:
                    return " · ".join(pending)
            except (TypeError, ValueError):
                pass
    if state == "OK":
        return "Item reportado como OK na última coleta do agente."
    return f"Item reportado como {state}; a última coleta não incluiu uma causa específica para este item."


def _agent_metric_rows(machine: dict[str, Any]) -> list[dict[str, Any]]:
    """Expose reported agent metrics/checks as state-counted items without adding thresholds."""
    latest = machine.get("latest") if isinstance(machine.get("latest"), dict) else {}
    if not latest:
        return []
    try:
        payload = json.loads(latest.get("payload_json") or "{}")
    except (TypeError, json.JSONDecodeError):
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    alerts = _decode_alerts(latest)
    # Import lazily: monitoring_ui imports this module, while telemetry owns the
    # authoritative metric switches and disk/service/process rules.
    from telemetry import normalize_monitoring_rules

    rules = normalize_monitoring_rules(machine.get("monitoring_rules_json"))
    metric_switches = rules.get("metrics") or {}
    machine_id = int(machine.get("machine_id") or 0)
    host_name = str(machine.get("machine_name") or "Host monitorado")
    stamp = format_server_datetime(latest.get("collected_at") or latest.get("received_at"))
    rows: list[dict[str, Any]] = []

    def matching_alerts(predicate) -> list[dict[str, Any]]:
        return [a for a in alerts if predicate(str(a.get("code") or "").casefold())]

    def status_from_alerts(matches: list[dict[str, Any]], default: str = "OK") -> tuple[str, str]:
        rank = {"OK": 0, "WARN": 1, "CRIT": 2}
        chosen = default
        messages: list[str] = []
        for alert in matches:
            level = normalize_state(alert.get("level"))
            if level in rank and rank[level] > rank.get(chosen, -1):
                chosen = level
            text = str(alert.get("message") or "").strip()
            if text:
                messages.append(text[:500])
        return chosen, " · ".join(dict.fromkeys(messages))

    def add(label: str, status: Any, cause: str, kind: str = "Agente · métrica") -> None:
        rows.append({
            "machine_id": machine_id,
            "host_name": host_name,
            "service_name": label,
            "status": normalize_state(status),
            "kind": kind,
            "cause": str(cause or "Estado reportado sem detalhe adicional.")[:500],
            "collected_at": stamp,
        })

    def decode_names(value: Any) -> list[str]:
        if isinstance(value, str):
            try:
                value = json.loads(value or "[]")
            except (TypeError, json.JSONDecodeError):
                value = []
        return [str(x).strip() for x in value if str(x).strip()] if isinstance(value, list) else []

    cpu = payload.get("cpu") if isinstance(payload.get("cpu"), dict) else {}
    if metric_switches.get("cpu", True):
        if "percent" in cpu:
            state, cause = status_from_alerts(matching_alerts(lambda c: c in {"cpu_warn", "cpu_high"}))
            add("CPU", state, cause or f"Uso de CPU: {float(latest.get('cpu_percent') or 0):.1f}%; estado calculado pelas regras atuais.")
        else:
            add("CPU", "UNKNOWN", "Métrica de CPU não reportada na última telemetria.")

    memory = payload.get("memory") if isinstance(payload.get("memory"), dict) else {}
    if metric_switches.get("ram", True):
        if "percent" in memory:
            state, cause = status_from_alerts(matching_alerts(lambda c: c in {"ram_warn", "ram_high"}))
            add("RAM", state, cause or f"Uso de RAM: {float(latest.get('ram_percent') or 0):.1f}%; estado calculado pelas regras atuais.")
        else:
            add("RAM", "UNKNOWN", "Métrica de RAM não reportada na última telemetria.")

    disks = payload.get("disks") if isinstance(payload.get("disks"), list) else []
    if metric_switches.get("disks", True):
        disk_rules = {str(r.get("mountpoint") or "").casefold(): r for r in rules.get("disk_rules", [])}
        enabled_disks = []
        for disk in disks:
            if not isinstance(disk, dict):
                continue
            mount = str(disk.get("mountpoint") or disk.get("device") or "Disco").strip()
            disk_rule = disk_rules.get(mount.casefold())
            if disk_rule and (not disk_rule.get("enabled", True) or disk_rule.get("severity") == "INFO"):
                continue
            enabled_disks.append((disk, mount))
        if enabled_disks:
            for disk, mount in enabled_disks:
                code_prefix = ("disk_warn:", "disk_high:")
                matches = matching_alerts(lambda c, m=mount.casefold(), prefixes=code_prefix: any(
                    c.startswith(prefix) and c[len(prefix):].strip().casefold() == m for prefix in prefixes
                ))
                state, cause = status_from_alerts(matches)
                pct = float(disk.get("percent") or 0)
                add(f"Disco · {mount}", state, cause or f"Uso reportado: {pct:.1f}%; limiares conforme a regra configurada para este disco.")
    if metric_switches.get("network", True):
        network = payload.get("network") if isinstance(payload.get("network"), dict) else {}
        for key, label, summary_key in (("rx_bytes_per_sec", "Rede RX", "net_rx_bps"), ("tx_bytes_per_sec", "Rede TX", "net_tx_bps")):
            value = network.get(key, latest.get(summary_key))
            if value is None:
                add(label, "UNKNOWN", f"Métrica {label} ausente na última telemetria.")
            else:
                add(label, "OK", f"Taxa reportada: {float(value or 0):.2f} B/s; sem limiar de estado configurado para tráfego.")
        interfaces = network.get("interfaces") if isinstance(network.get("interfaces"), list) else []
        for iface in interfaces[:256]:
            if not isinstance(iface, dict):
                continue
            name = str(iface.get("name") or iface.get("if_name") or iface.get("index") or "Interface")
            errors = int(iface.get("errin") or 0) + int(iface.get("errout") or 0)
            add(f"Rede · interface {name}", "WARN" if errors else "OK", f"{errors} erro(s) de interface reportados." if errors else "Interface reportada sem erros de entrada/saída.")

    if metric_switches.get("uptime", True):
        if "uptime_seconds" in payload:
            uptime = max(0, int(payload.get("uptime_seconds") or 0))
            add("Uptime", "OK", f"Tempo ligado reportado: {uptime} s; valor informativo, sem limiar de estado configurado.")
        else:
            add("Uptime", "UNKNOWN", "Uptime ausente na última telemetria.")

    if metric_switches.get("load", True):
        if "load_1m" in cpu:
            add("Load average · 1 min", "OK", f"Load 1m: {float(latest.get('cpu_load_1m') or cpu.get('load_1m') or 0):.2f}; valor informativo, sem limiar de estado configurado.")
        else:
            add("Load average · 1 min", "UNKNOWN", "Load average de 1 minuto ausente na última telemetria.")

    if metric_switches.get("tcp", True):
        tcp = payload.get("tcp_connections") if isinstance(payload.get("tcp_connections"), dict) else None
        if tcp is not None:
            state, cause = status_from_alerts(matching_alerts(lambda c: c in {"tcp_warn", "tcp_high"}))
            add("Conexões TCP", state, cause or f"{int(latest.get('tcp_total') or tcp.get('total') or 0)} conexões; estado calculado pelos limiares atuais.")
        else:
            add("Conexões TCP", "UNKNOWN", "Contadores TCP não reportados na última telemetria.")

    if metric_switches.get("processes", True):
        process_data = payload.get("processes") if isinstance(payload.get("processes"), dict) else None
        if process_data is not None:
            count = int(latest.get("process_count") or process_data.get("total_count") or 0)
            add("Processos", "OK", f"{count} processo(s) reportados; contagem informativa.")
        else:
            add("Processos", "UNKNOWN", "Dados de processos não reportados na última telemetria.")
        configured_processes = {name.casefold(): name for name in decode_names(machine.get("monitored_processes_json"))}
        for rule in rules.get("process_rules", []):
            if rule.get("enabled", True) and rule.get("severity") != "INFO":
                configured_processes[str(rule.get("name") or "").casefold()] = str(rule.get("name") or "")
        for process_name in configured_processes.values():
            key = process_name.casefold()
            matches = matching_alerts(lambda c, k=key: c.startswith("proc_down:") and c[len("proc_down:"):].strip().casefold() == k)
            state, cause = status_from_alerts(matches, default="OK" if process_data is not None else "UNKNOWN")
            fallback = f"Processo obrigatório '{process_name}' presente na coleta." if process_data is not None else "Não há dados de processos para validar este item nesta telemetria."
            add(f"Processo monitorado · {process_name}", state, cause or fallback)

    for plugin in payload.get("local_plugins") if isinstance(payload.get("local_plugins"), list) else []:
        if not isinstance(plugin, dict):
            continue
        name = str(plugin.get("name") or "Plugin local").strip()
        status = str(plugin.get("status") or "UNKNOWN").upper()
        if status == "FAIL":
            status = "CRIT"
        add(name, status, str(plugin.get("summary") or "Resultado do plugin local sem resumo."), "Agente · plugin")

    pending = next((a for a in alerts if str(a.get("code") or "").casefold() == "check_policy_pending"), None)
    if pending:
        add("Política atual de checks", "WARN", str(pending.get("message") or "Aguardando confirmação da política pelo agente."), "Agente · política")
    return rows


def _host_cause(host: dict[str, Any], state: str) -> str:
    record = host.get("record") if isinstance(host.get("record"), dict) else {}
    if host.get("kind") == "Agente":
        raw_status = str(record.get("effective_status") or "").upper()
        latest = record.get("latest") if isinstance(record.get("latest"), dict) else {}
        if raw_status == "OFFLINE":
            stamp = record.get("last_seen_at") or latest.get("received_at")
            return f"Agente sem comunicação desde {format_server_datetime(stamp)}; limite offline configurado: {int(record.get('offline_after_seconds') or 0)} s."
        if raw_status == "PENDING":
            return "Agente aguardando pareamento e primeira comunicação."
        if raw_status == "REVOKED":
            return "Chaves do agente revogadas; a comunicação está bloqueada."
        causes = _alert_messages(_decode_alerts(latest), state)
        if causes:
            return " · ".join(causes)
        if state == "OK":
            return "Agente comunicando; nenhuma causa WARN/CRIT foi reportada na última coleta."
        return f"Estado geral {raw_status or state} reportado pelo agente; sem detalhe adicional na última coleta."

    error = str(record.get("error_message") or "").strip()
    if error:
        return error[:500]
    try:
        interfaces = json.loads(record.get("interfaces_json") or "[]")
    except (TypeError, json.JSONDecodeError):
        interfaces = []
    down_names = [
        str(i.get("name") or i.get("index") or "Interface")
        for i in interfaces[:256]
        if isinstance(i, dict) and str(i.get("oper_status") or i.get("status") or "").casefold() not in {"up", "ok", "active"}
    ] if isinstance(interfaces, list) else []
    if down_names:
        return "Interfaces não operacionais: " + ", ".join(down_names[:12])
    if state == "OK":
        return "Alvo SNMP respondendo; sem erro de coleta ou interface não operacional reportada."
    return "Estado informado pelo coletor SNMP; sem mensagem de erro detalhada disponível."


def _save_client_dashboard_layout(
    db_path: Any, client_id: int, layout: list[dict[str, Any]], window_hours: int, refresh_seconds: int, user: dict[str, Any]
) -> None:
    """Grava layout, janela e atualização deste cliente (somente quando o usuário salva)."""
    with __import__("telemetry").open_telemetry_db(db_path) as tconn:
        tconn.execute(
            """INSERT INTO monitoring_client_dashboard_preferences(client_id,layout_json,time_window_hours,refresh_seconds,updated_by,updated_at)
               VALUES(%s,%s,%s,%s,%s,%s) ON CONFLICT(client_id) DO UPDATE SET
               layout_json=excluded.layout_json,time_window_hours=excluded.time_window_hours,
               refresh_seconds=excluded.refresh_seconds,updated_by=excluded.updated_by,updated_at=excluded.updated_at""",
            (int(client_id), json.dumps(layout, ensure_ascii=False), int(window_hours), int(refresh_seconds),
             str(user.get("username") or user.get("name") or ""), server_now().isoformat()),
        )


def _build_state_drilldown_rows(widget_id: str, state: str, hosts: list[dict[str, Any]], items: list[dict[str, Any]]) -> list[dict[str, str]]:
    """Return current matching hosts or monitored items, including a best available cause."""
    if widget_id == "host_state_counts":
        return [
            {"Host": str(host.get("name") or "Host"), "Origem": str(host.get("kind") or "—"),
             "Estado": status_label(state), "Causa / detalhe": _host_cause(host, state),
             "Última coleta": str(host.get("collected_at") or "—")}
            for host in hosts if str(host.get("status")) == state
        ]
    if widget_id == "service_state_counts":
        return [
            {"Host": str(item.get("host_name") or "Host"), "Item monitorado": str(item.get("service_name") or "Item"),
             "Origem": str(item.get("kind") or "—"), "Estado": status_label(state),
             "Causa / detalhe": str(item.get("cause") or "Estado reportado sem detalhe adicional.")[:500],
             "Última coleta": str(item.get("collected_at") or "—")}
            for item in items if str(item.get("status")) == state
        ]
    return []


def render_client_dashboard(
    st: Any, db_path: Any, client_id: int, client_label: str, machines: list[dict[str, Any]],
    snmp_rows: list[dict[str, Any]], palette: dict[str, str], can_edit: bool, user: dict[str, Any],
    allowed_client_ids: set[int] | None = None,
    fullscreen_mode: bool = False,
) -> None:
    """Render a client-isolated dashboard; all required widgets are preserved by normalization."""
    if allowed_client_ids is not None and int(client_id) not in {int(cid) for cid in allowed_client_ids}:
        st.error("O cliente selecionado está fora do escopo de acesso.")
        return
    if not fullscreen_mode:
        st.markdown(f"### Visão Geral de Clientes · {client_label}")
    st.caption(
        "Modelo padrão por cliente. Os oito painéis são obrigatórios e não podem ser removidos. "
        "Clique em **Editar layout** para arrastar e redimensionar os cartões; as alterações só são gravadas em **Salvar layout**."
    )
    if not fullscreen_mode:
        with st.expander("Filtros de hosts", expanded=False):
            fc1, fc2 = st.columns([1, 2], vertical_alignment="bottom")
            mode_key = f"clientdash_filter_mode_{client_id}"
            if dashboard_filter_code(st.session_state.get(mode_key)) != st.session_state.get(mode_key):
                st.session_state[mode_key] = dashboard_filter_code(st.session_state.get(mode_key))
            mode = fc1.selectbox("Filtro de hostname", list(DASH_FILTER_OPTIONS), key=mode_key, persist_state="page", format_func=label_func(DASH_FILTER_LABELS))
            pattern = fc2.text_input("Expressão de hostname (ex.: máquina*)", value="*", key=f"clientdash_filter_pattern_{client_id}", persist_state="page") or "*"
            st.caption("Use * e ? como curingas. O filtro é aplicado às máquinas do cliente em todos os painéis.")
    else:
        mode = st.session_state.get(f"clientdash_filter_mode_{client_id}", "Incluir correspondências")
        pattern = st.session_state.get(f"clientdash_filter_pattern_{client_id}", "*") or "*"

    with __import__("telemetry").open_telemetry_db(db_path) as tconn:
        pref = tconn.execute(
            """SELECT p.layout_json,p.time_window_hours,p.refresh_seconds,COALESCE(f.aspect_ratio,'16:9') AS fullscreen_aspect_ratio
               FROM monitoring_client_dashboard_preferences p FULL OUTER JOIN monitoring_client_dashboard_fullscreen_preferences f USING(client_id)
               WHERE COALESCE(p.client_id,f.client_id)=%s""",
            (int(client_id),),
        ).fetchone()
        layout = normalize_client_dashboard_layout(pref["layout_json"] if pref else None)
        saved_hours = int(pref["time_window_hours"] or 24) if pref else 24
        saved_refresh = int(pref["refresh_seconds"] or 60) if pref else 60
        saved_aspect = str(pref["fullscreen_aspect_ratio"] or "16:9") if pref else "16:9"
    if saved_aspect not in FULLSCREEN_ASPECT_RATIOS:
        saved_aspect = "16:9"

    # Host filtering is applied uniformly to agent machines and SNMP targets.
    def matches(name: Any) -> bool:
        return fnmatch.fnmatchcase(str(name or "").casefold(), pattern.casefold())
    visible_machines = [m for m in machines if matches(m.get("machine_name")) != (mode == DASH_FILTER_EXCLUDE)]
    visible_snmp = [s for s in snmp_rows if matches(s.get("target_name")) != (mode == DASH_FILTER_EXCLUDE)]
    machine_ids = sorted({int(m["machine_id"]) for m in visible_machines if m.get("machine_id")})
    hours_options = list(_WINDOWS.values())
    hours_labels = list(_WINDOWS.keys())
    try:
        window_idx = hours_options.index(saved_hours)
    except ValueError:
        window_idx = hours_options.index(24)
    refresh_labels = list(_REFRESH.keys())
    refresh_vals = list(_REFRESH.values())
    try:
        refresh_idx = refresh_vals.index(saved_refresh)
    except ValueError:
        refresh_idx = refresh_vals.index(60)
    if fullscreen_mode:
        fs_controls = st.container(key="dash_fullscreen_controls")
        fs_cols = fs_controls.columns([1.0, 1.6, 1.0, 1.2, 1.1], vertical_alignment="center")
        fs_cols[0].markdown("**Synapse Admin**")
        fs_cols[1].markdown(f"**Cliente:** {client_label}")
        aspect_idx = list(FULLSCREEN_ASPECT_RATIOS).index(saved_aspect)
        if can_edit:
            selected_aspect = fs_cols[2].selectbox(
                "Formato de tela", list(FULLSCREEN_ASPECT_RATIOS), index=aspect_idx,
                key=f"clientdash_fullscreen_aspect_{client_id}", label_visibility="collapsed",
                help="A proporção é salva somente para este cliente. Full usa toda a janela.", persist_state="page",
            )
            if selected_aspect != saved_aspect:
                with __import__("telemetry").open_telemetry_db(db_path) as tconn:
                    tconn.execute(
                        """INSERT INTO monitoring_client_dashboard_fullscreen_preferences(client_id,aspect_ratio,updated_by,updated_at)
                           VALUES(%s,%s,%s,%s) ON CONFLICT(client_id) DO UPDATE SET
                           aspect_ratio=excluded.aspect_ratio,updated_by=excluded.updated_by,updated_at=excluded.updated_at""",
                        (int(client_id), selected_aspect,
                         str(user.get("username") or user.get("name") or ""), server_now().isoformat()),
                    )
                saved_aspect = selected_aspect
                st.toast(f"Formato {saved_aspect} salvo para este cliente.")
        else:
            selected_aspect = saved_aspect
            fs_cols[2].markdown(f"**{saved_aspect}**")
        fs_cols[3].markdown(f"**Atualização:** {refresh_labels[refresh_idx]}")
        if fs_cols[4].button("Sair da tela cheia", key=f"clientdash_exit_fullscreen_{client_id}", type="primary", width="stretch"):
            st.session_state["dash_fullscreen_active"] = False
            st.session_state["dash_fullscreen_trigger_js"] = "exit"
            # Sair roda dentro do fragmento aninhado da tela cheia: um rerun de
            # fragmento só redesenha esse trecho e a página de monitoração fica
            # vazia. O rerun do app remonta a rota normal (página e aba anteriores).
            st.rerun(scope="app")
        window_label = st.session_state.get(f"clientdash_window_{client_id}", hours_labels[window_idx])
        refresh_label = st.session_state.get(f"clientdash_refresh_{client_id}", refresh_labels[refresh_idx])
    else:
        selected_aspect = saved_aspect
        controls = st.columns([1.2, 1.0, 1.2, 1.0, 1.2], vertical_alignment="bottom")
        window_label = controls[0].selectbox("Janela temporal", hours_labels, index=window_idx, key=f"clientdash_window_{client_id}", persist_state="page")
        refresh_label = controls[1].selectbox("Atualização", refresh_labels, index=refresh_idx, key=f"clientdash_refresh_{client_id}", persist_state="page")
        if can_edit and controls[2].button(
            "Salvar janela e atualização", key=f"clientdash_controls_save_{client_id}", width="stretch",
            help="Grava a janela temporal e o intervalo de atualização deste cliente.",
        ):
            _save_client_dashboard_layout(
                db_path, client_id, normalize_client_dashboard_layout(layout),
                int(_WINDOWS[window_label]), int(_REFRESH[refresh_label]), user,
            )
            st.success("Janela e atualização salvas para este cliente.")
        if controls[3].button("Tela cheia", key=f"clientdash_enter_fullscreen_{client_id}", width="stretch"):
            st.session_state["dash_fullscreen_active"] = True
            st.session_state["dash_fullscreen_kind"] = "client_overview"
            st.session_state["dash_fullscreen_return_page"] = st.session_state.get("current_page", NAV_MONITORING)
            st.session_state["dash_fullscreen_return_tab"] = st.session_state.get("monitoring_main_tabs", "Visão Geral")
            st.session_state["dash_fullscreen_client_id"] = int(client_id)
            st.session_state["dash_fullscreen_trigger_js"] = "enter"
            st.rerun(scope="app")
        controls[4].caption(f"Servidor: {format_server_datetime(server_now())}")

    window_hours = _WINDOWS[window_label]
    refresh_seconds = _REFRESH[refresh_label]
    if can_edit and not fullscreen_mode:
        with st.expander("Personalizar os oito painéis (tipo de gráfico, largura e altura)", expanded=False):
            st.caption("Modo avançado: escolha o tipo de gráfico e as dimensões exatas de cada painel. Nenhum painel obrigatório pode ser removido. Para arrastar na grade, use Editar layout.")
            changed_layout = [dict(w) for w in layout]
            for i, widget in enumerate(changed_layout):
                c1, c2, c3, c4 = st.columns([2.5, 2, 1, 1])
                c1.write(widget["title"])
                style_options = list(CLIENT_DASHBOARD_CHART_OPTIONS[widget["id"]])
                chosen_style = c2.selectbox("Tipo", style_options, index=style_options.index(widget["chart_style"]), format_func=lambda v: CLIENT_DASHBOARD_CHART_STYLES[v], key=f"clientdash_style_{client_id}_{widget['id']}", persist_state="page")
                chosen_w = c3.number_input("Largura", 2, 12, int(widget["w"]), key=f"clientdash_w_{client_id}_{widget['id']}", persist_state="page")
                chosen_h = c4.number_input("Altura", 1, 8, int(widget["h"]), key=f"clientdash_h_{client_id}_{widget['id']}", persist_state="page")
                changed_layout[i].update(chart_style=chosen_style, w=int(chosen_w), h=int(chosen_h), x=min(int(widget["x"]), 12-int(chosen_w)))
            if st.button("Salvar personalização dos painéis", type="primary", key=f"clientdash_layout_form_save_{client_id}"):
                layout = normalize_client_dashboard_layout(changed_layout)
                _save_client_dashboard_layout(db_path, client_id, layout, int(window_hours), int(refresh_seconds), user)
                st.session_state.pop(f"clientdash_layout_draft_{client_id}", None)
                st.success("Personalização dos painéis salva para este cliente.")

    # Live data region: only this fragment refreshes; the surrounding monitoring page stays in place.
    # Durante o modo de edição a atualização automática fica pausada: uma
    # re-renderização periódica não deve interromper um arrasto. Ao sair da
    # edição (Salvar ou Descartar) o fragmento recarrega e o timer volta.
    editing_layout = bool(can_edit and not fullscreen_mode and st.session_state.get(f"clientdash_edit_layout_{client_id}"))
    run_every = timedelta(seconds=refresh_seconds) if (refresh_seconds and not editing_layout) else None

    @st.fragment(run_every=run_every)
    def _dashboard_data_region():
        nonlocal layout  # Salvar/Descartar layout atualizam a grade sem recarregar a página
        current_hosts = [{
            "name": str(m.get("machine_name") or "Máquina"),
            "status": normalize_state(m.get("effective_status")),
            "machine_id": int(m.get("machine_id") or 0), "kind": "Agente", "record": m,
            "collected_at": format_server_datetime((m.get("latest") or {}).get("collected_at")),
        } for m in visible_machines]
        for item in visible_snmp:
            current_hosts.append({
                "name": str(item.get("target_name") or item.get("target_host") or "Alvo SNMP"),
                "status": normalize_state(item.get("status")),
                # target_machine_id is the monitored device identity; never
                # substitute the collector's agent ID for an SNMP target.
                "machine_id": int(item.get("target_machine_id") or 0),
                "kind": "SNMP", "record": item,
                "collected_at": format_server_datetime(item.get("collected_at")),
            })
        host_counts = state_counts([h["status"] for h in current_hosts])
        service_states: list[str] = []
        service_rows: list[dict[str, Any]] = []
        current_time = server_now()
        cutoff = (current_time - timedelta(hours=window_hours)).isoformat()
        history_hosts = _empty_history()
        history_services = _empty_history()
        history_notifications = _empty_history()
        total_services = _empty_history()
        notifications_total = 0
        if machine_ids:
            with __import__("telemetry").open_telemetry_db(db_path) as tconn:
                has_services = tconn.execute("SELECT to_regclass('monitoring_service_latest')").fetchone()
                if has_services and has_services[0]:
                    ph = ",".join("%s" for _ in machine_ids)
                    service_rows = [dict(r) for r in tconn.execute(
                        f"SELECT machine_id,service_name,status,updated_at FROM monitoring_service_latest WHERE machine_id IN ({ph}) ORDER BY lower(service_name)", machine_ids
                    ).fetchall()]
                history_hosts = _history_query(tconn, "telemetry_events", client_id, machine_ids, cutoff, window_hours)
                history_services = _history_query(tconn, "monitoring_service_events", client_id, machine_ids, cutoff, window_hours)
                total_services = _service_count_history(tconn, client_id, machine_ids, cutoff, window_hours)
                history_notifications = _notification_history(tconn, client_id, machine_ids, cutoff, window_hours)
                notifications_total = sum(history_notifications["total"])
        machines_by_id = {int(m.get("machine_id") or 0): m for m in visible_machines}
        for row in service_rows:
            machine = machines_by_id.get(int(row.get("machine_id") or 0), {})
            state = normalize_state(row.get("status"))
            row.update({
                "host_name": str(machine.get("machine_name") or "Host monitorado"),
                "kind": "Agente · item monitorado",
                "client_label": str(machine.get("client_label") or client_label),
                "cause": _agent_item_cause(str(row.get("service_name") or "Item"), state, machine),
                "collected_at": format_server_datetime(row.get("updated_at") or (machine.get("latest") or {}).get("collected_at")),
            })
            service_states.append(state)
        existing_item_keys = {
            (int(row.get("machine_id") or 0), str(row.get("service_name") or "").casefold())
            for row in service_rows
        }
        for machine in visible_machines:
            extra_rows = _agent_metric_rows(machine)
            for extra in extra_rows:
                key = (int(extra.get("machine_id") or 0), str(extra.get("service_name") or "").casefold())
                if key in existing_item_keys:
                    continue
                existing_item_keys.add(key)
                service_rows.append(extra)
                service_states.append(normalize_state(extra.get("status")))
        # SNMP targets and interfaces are monitored items too. Apply the same
        # per-item policy used by ingestion so disabled rows cannot leak into
        # counts, totals, or the state drill-down.
        from telemetry import snmp_enabled_monitoring_items
        for snmp in visible_snmp:
            target_name = str(snmp.get("target_name") or snmp.get("target_host") or "Alvo SNMP")
            try:
                interfaces = json.loads(snmp.get("interfaces_json") or "[]")
            except (TypeError, json.JSONDecodeError):
                interfaces = []
            try:
                extra_oids = json.loads(snmp.get("extra_oids_json") or "{}")
            except (TypeError, json.JSONDecodeError):
                extra_oids = {}
            result = {**snmp, "name": target_name, "interfaces": interfaces, "extra_oids": extra_oids}
            for monitored_item in snmp_enabled_monitoring_items(result, snmp.get("monitoring_policy")):
                item_state = normalize_state(monitored_item["status"])
                service_rows.append({
                    "machine_id": int(snmp.get("target_machine_id") or 0),
                    "host_name": target_name, "service_name": monitored_item["label"],
                    "status": item_state, "kind": "SNMP · item monitorado",
                    "cause": monitored_item["cause"] or _host_cause({"kind": "SNMP", "record": snmp}, item_state),
                    "collected_at": format_server_datetime(snmp.get("collected_at")),
                })
                service_states.append(item_state)
        service_counts = state_counts(service_states)

        drilldown_key = f"clientdash_state_drilldown_{client_id}"
        active_drilldown = _normalize_client_dashboard_drilldown(st.session_state.get(drilldown_key))
        if active_drilldown:
            state = active_drilldown["state"]
            if active_drilldown["widget_id"] == "host_state_counts":
                title = "Hosts"
            else:
                title = "Itens monitorados"
            st.markdown(f"### {title} em estado {status_label(state)} · {client_label}")
            st.caption("A tabela contém todos os hosts ou itens contabilizados no estado selecionado, com a causa/detalhe disponível na última coleta.")
            if st.button("Voltar à Visão Geral de Clientes", key=f"clientdash_state_drilldown_back_{client_id}"):
                st.session_state.pop(drilldown_key, None)
                st.rerun(scope="fragment")
            detail_rows = _build_state_drilldown_rows(active_drilldown["widget_id"], state, current_hosts, service_rows)
            if detail_rows:
                st.dataframe(detail_rows, width="stretch", hide_index=True)
            else:
                st.info(f"Nenhum host ou item monitorado está atualmente em estado {status_label(state)}.")
            return

        crit_hosts = host_counts["CRIT"]
        critical_items = service_counts["CRIT"]
        # Indicadores de estado (agentes + alvos SNMP no mesmo critério).
        # Na tela cheia a grade ocupa a viewport inteira e ficava por baixo
        # destes cartões; eles não são desenhados nesse modo.
        if not fullscreen_mode:
            kpi_cols = st.columns(5)
            kpi_cols[0].metric("OK", host_counts["OK"])
            kpi_cols[1].metric("Atenção", host_counts["WARN"])
            kpi_cols[2].metric("Crítico / offline", crit_hosts)
            kpi_cols[3].metric("Itens monitorados críticos", critical_items)
            kpi_cols[4].metric("Notificações no período", notifications_total)

        # Layout: visualização fixa por padrão; arrastar só no modo "Editar layout".
        # Durante a edição o layout fica como rascunho em session_state e só é
        # gravado quando o usuário clica em "Salvar layout".
        edit_key = f"clientdash_edit_layout_{client_id}"
        draft_key = f"clientdash_layout_draft_{client_id}"
        editing = bool(can_edit and not fullscreen_mode and st.session_state.get(edit_key))
        draft_layout = st.session_state.get(draft_key)
        # Rascunho (modo de edição) tem prioridade; senão usa o layout salvo.
        current_layout = (
            normalize_client_dashboard_layout(draft_layout)
            if editing and isinstance(draft_layout, list) and draft_layout
            else layout
        )
        if can_edit and not fullscreen_mode:
            edit_cols = st.columns([1.3, 1.3, 3.4], vertical_alignment="center", gap="small")
            if not editing:
                if edit_cols[0].button(
                    "Editar layout", key=f"clientdash_edit_start_{client_id}", width="stretch",
                    help="Libera arrastar e redimensionar os cartões da grade.",
                ):
                    st.session_state[edit_key] = True
                    st.rerun(scope="fragment")
                edit_cols[1].caption("Visualização: os cartões ficam fixos até você clicar em Editar layout.")
            else:
                if edit_cols[0].button(
                    "Salvar layout", key=f"clientdash_edit_save_{client_id}", type="primary", width="stretch",
                ):
                    saved_layout = normalize_client_dashboard_layout(current_layout)
                    _save_client_dashboard_layout(db_path, client_id, saved_layout, int(window_hours), int(refresh_seconds), user)
                    # O layout é lido fora deste fragmento; sem isto a grade logo
                    # após salvar mostraria o arranjo anterior até recarregar a página.
                    layout = saved_layout
                    st.session_state.pop(draft_key, None)
                    st.session_state[edit_key] = False
                    st.toast("Layout salvo para este cliente.")
                    st.rerun(scope="fragment")
                if edit_cols[1].button(
                    "Descartar alterações", key=f"clientdash_edit_discard_{client_id}", width="stretch",
                ):
                    st.session_state.pop(draft_key, None)
                    st.session_state[edit_key] = False
                    # volta ao layout salvo no banco (não ao que ficou em memória)
                    with __import__("telemetry").open_telemetry_db(db_path) as tconn:
                        disc = tconn.execute("SELECT layout_json FROM monitoring_client_dashboard_preferences WHERE client_id=%s", (int(client_id),)).fetchone()
                    layout = normalize_client_dashboard_layout(disc["layout_json"] if disc else None)
                    st.toast("Alterações do layout descartadas.")
                    st.rerun(scope="fragment")
                edit_cols[2].caption("Modo de edição: arraste e redimensione os cartões. Nada é gravado até clicar em Salvar layout.")

        render_layout = current_layout

        # Oito painéis obrigatórios, persistentes e redimensionáveis.
        hosts_by_mid = {int(m.get("machine_id") or 0): str(m.get("machine_name") or "Máquina") for m in visible_machines}
        top_rows = []
        for row in sorted(service_rows, key=lambda r: (0 if normalize_state(r.get("status")) == "CRIT" else 1, str(r.get("service_name") or "").casefold())):
            state = normalize_state(row.get("status"))
            if state in ("CRIT", "WARN", "UNKNOWN"):
                top_rows.append({"cells": [1, str(row.get("host_name") or hosts_by_mid.get(int(row.get("machine_id") or 0), "Host monitorado")), {"text": row.get("service_name") or "Item", "title": row.get("service_name") or ""}, {"text": state, "status": state}]})
        for host in current_hosts:
            if host["status"] in ("CRIT", "WARN", "UNKNOWN"):
                top_rows.append({"cells": [1, host["name"], "Status do host", {"text": host["status"], "status": host["status"]}]})
        top_rows = top_rows[:100]
        history_note = "Contagem de mudanças registradas no período."
        snapshot_note = "Histórico exato de contagem disponível a partir da versão que registra snapshots; sem reconstrução retroativa."
        data_map: dict[str, dict[str, Any]] = {}
        for widget in render_layout:
            wid, style = widget["id"], widget["chart_style"]
            if wid == "host_state_counts":
                data_map[wid] = _category_payload_with_drilldown(style, host_counts, wid)
            elif wid == "service_state_counts":
                data_map[wid] = _category_payload_with_drilldown(style, service_counts, wid)
            elif wid == "host_problem_history":
                data_map[wid] = _history_payload(style, history_hosts, "problem", history_note)
            elif wid == "service_problem_history":
                data_map[wid] = _history_payload(style, history_services, "problem", history_note)
            elif wid == "problem_notification_history":
                payload = _history_payload(style, history_notifications, "problem", "Itens enfileirados para notificação; não representa confirmação de entrega do canal.")
                if payload.get("kind") == "line":
                    payload["series"][0]["name"] = "Notificações enfileiradas"
                data_map[wid] = payload
            elif wid == "total_service_history":
                data_map[wid] = _history_payload(style, total_services, "total", snapshot_note)
            elif wid == "host_overview":
                kind = chart_kind(style)
                if kind == "table":
                    data_map[wid] = {"kind": "table", "columns": ["Host", "Origem", "Estado"], "rows": [{"cells": [h["name"], h["kind"], {"text": h["status"], "status": h["status"]}]} for h in current_hosts], "max_rows": 100}
                elif kind == "kpi":
                    data_map[wid] = {"kind": "kpi", "value": len(current_hosts), "display": str(len(current_hosts)), "subtitle": "hosts e alvos SNMP"}
                else:
                    data_map[wid] = {"kind": "lights", "items": [{"label": h["name"], "color": _STATUS_COLORS[h["status"]], "tooltip": f"{h['kind']} · {status_label(h['status'])}"} for h in current_hosts[:250]], "empty_text": "Nenhum host corresponde ao filtro."}
            elif wid == "top_alerts":
                kind = chart_kind(style)
                if kind == "table" or kind == "logs":
                    data_map[wid] = {"kind": "table", "columns": ["Qtd.", "Host", "Item", "Estado"], "rows": top_rows, "max_rows": 100}
                elif kind == "lights":
                    data_map[wid] = {"kind": "lights", "items": [{"label": f"{r['cells'][1]} · {r['cells'][2]}", "color": _STATUS_COLORS[normalize_state(r['cells'][3].get('text') if isinstance(r['cells'][3], dict) else r['cells'][3])], "tooltip": str(r['cells'][3])} for r in top_rows[:100]], "empty_text": "Nenhum alerta ativo."}
                elif kind == "kpi":
                    data_map[wid] = {"kind": "kpi", "value": len(top_rows), "display": str(len(top_rows)), "subtitle": "alertas: atenção, crítico ou sem dado"}
                else:
                    data_map[wid] = {"kind": "bars", "items": [{"label": f"{r['cells'][1]} · {r['cells'][2]}", "value": 1, "display": str(r['cells'][3].get('text') if isinstance(r['cells'][3], dict) else r['cells'][3]), "color": _STATUS_COLORS[normalize_state(r['cells'][3].get('text') if isinstance(r['cells'][3], dict) else r['cells'][3])]} for r in top_rows[:8]]}

        widgets_payload = [{**w, "type": "traffic_light_client", "window_hours": window_hours, "data": data_map.get(w["id"], {"kind": "kpi", "value": 0})} for w in render_layout]
        grid_result = get_dashboard_grid_component()(
            data={"editable": bool(editing), "allow_delete": False, "palette": palette, "widgets": widgets_payload,
                  "dashboard_key": f"client_dashboard_grid_{client_id}",
                  "fullscreen": bool(fullscreen_mode), "fullscreen_full": bool(fullscreen_mode and selected_aspect == "Full"),
                  "fullscreen_aspect_ratio": FULLSCREEN_ASPECT_RATIOS.get(selected_aspect, 16 / 9)},
            key=f"client_dashboard_grid_{client_id}",
            on_layout_saved_change=lambda: None,
            height="stretch" if fullscreen_mode else "content",
        )
        requested_drilldown = _normalize_client_dashboard_drilldown(getattr(grid_result, "state_drilldown", None))
        nonce_key = f"clientdash_state_drilldown_nonce_{client_id}"
        if requested_drilldown and requested_drilldown["nonce"] != st.session_state.get(nonce_key):
            st.session_state[nonce_key] = requested_drilldown["nonce"]
            st.session_state[drilldown_key] = requested_drilldown
            st.rerun(scope="fragment")
        saved = getattr(grid_result, "layout_saved", None)
        if saved is not None and editing:
            # Apenas rascunho: o banco só muda em "Salvar layout".
            st.session_state[draft_key] = normalize_client_dashboard_layout(saved)
        if not fullscreen_mode:
            st.caption(
                "Clique em um estado nos gráficos de hosts ou itens monitorados para abrir a tabela com a causa/detalhe. "
                "Histórico de problemas conta transições de estado; notificações mostram itens enfileirados (não a entrega); "
                "o total de itens é registrado a cada coleta."
            )

    _dashboard_data_region()
