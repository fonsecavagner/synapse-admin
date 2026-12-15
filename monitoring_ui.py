"""Interactive Monitoring, Configurable Grafana-style Dashboards, NagVis Maps, SNMP & Asymmetric Agent Keys UI."""
from __future__ import annotations

import html
import json
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

import plotly.graph_objects as go

from dashboard_components import get_grafana_grid_component, get_nagvis_map_component
from monitoring_reports import render_monitoring_reports_ui
from monitoring_notifications import (
    dispatch_monitoring_alerts,
    list_available_telegram_configs,
    load_monitoring_alert_config,
    load_smtp_config,
    save_monitoring_alert_config,
)
from telemetry import (
    AGENT_INTERVAL_LABELS,
    AGENT_INTERVAL_OPTIONS,
    BUILTIN_SYNAPSE_PLUGIN_TEMPLATES,
    BUILTIN_MIB_TEMPLATES,
    CUSTOM_CHART_STYLES,
    DEFAULT_INTERVAL_SECONDS,
    DEFAULT_OFFLINE_AFTER_SECONDS,
    RULE_SEVERITIES,
    SNMP_V3_AUTH_PROTOCOLS,
    SNMP_V3_PRIV_PROTOCOLS,
    SNMP_V3_SECURITY_LEVELS,
    SNMP_VERSIONS,
    SYSTEM_METRIC_CATALOG,
    VALID_PLUGIN_INTERPRETERS,
    VALID_PLUGIN_OS,
    WIDGET_TYPES,
    build_default_grid_layout,
    create_client_dashboard,
    decrypt_snmp_targets,
    delete_agent_plugin,
    delete_client_dashboard,
    delete_mib_profile,
    discover_client_monitoring_items,
    effective_machine_status,
    ensure_monitoring_schema,
    format_bytes_human,
    format_hardware_disks_display,
    get_plugin_machine_ids,
    list_agent_plugins,
    list_client_dashboards,
    list_mib_profiles,
    normalize_dashboard_layout,
    normalize_monitoring_rules,
    normalize_nagvis_markers,
    normalize_thresholds,
    open_telemetry_db,
    parse_checkmk_mkp_package,
    parse_mib_file,
    provision_agent_registration,
    reissue_agent_enrollment,
    resolve_critical_disk,
    resolve_effective_collector_snmp_targets,
    revoke_agent_keys,
    set_plugin_machines,
    update_agent_policy,
    update_client_dashboard,
    update_machine_monitoring_preferences,
    upsert_agent_plugin,
    upsert_mib_profile,
    validate_background_image,
    validate_agent_plugin_script,
)

STATUS_META = {
    "OK": ("Saudável", "#22C55E", "#14532D"),
    "WARN": ("Atenção", "#F59E0B", "#78350F"),
    "CRIT": ("Crítico", "#EF4444", "#7F1D1D"),
    "OFFLINE": ("Offline", "#94A3B8", "#334155"),
    "PENDING": ("Aguardando pareamento", "#3B82F6", "#1E3A8A"),
    "REVOKED": ("Chave revogada", "#A855F7", "#581C87"),
}

WINDOW_OPTIONS = {
    "Última 1 hora": 1,
    "Últimas 6 horas": 6,
    "Últimas 24 horas": 24,
    "Últimos 7 dias": 24 * 7,
    "Últimos 30 dias": 24 * 30,
}

ROTATION_OPTIONS = (10, 15, 30, 60, 120, 300)

PANEL_REFRESH_OPTIONS: dict[str, int | None] = {
    "Desativada": None,
    "15 segundos": 15,
    "30 segundos": 30,
    "1 minuto (padrão)": 60,
    "2 minutos": 120,
    "5 minutos": 300,
    "10 minutos": 600,
}
DEFAULT_PANEL_REFRESH_LABEL = "1 minuto (padrão)"


def _select_panel_refresh_delta(container, key: str, label: str = "Atualização automática") -> tuple[str, timedelta | None]:
    """Render a refresh-interval selectbox (default 1 minute) and return (label, timedelta | None)."""
    opts = list(PANEL_REFRESH_OPTIONS.keys())
    default_idx = opts.index(DEFAULT_PANEL_REFRESH_LABEL)
    chosen = container.selectbox(label, opts, index=default_idx, key=key)
    sec = PANEL_REFRESH_OPTIONS[chosen]
    return chosen, (timedelta(seconds=int(sec)) if sec else None)


def _format_bytes(num_bytes: int | float) -> str:
    return format_bytes_human(num_bytes)


def _proc_mem_pct(proc: dict[str, Any]) -> float:
    val = proc.get("mem_percent")
    if val is None:
        val = proc.get("memory_percent")
    return round(float(val or 0.0), 2)


def _utc_iso_to_local_dt(iso_str: str | None) -> datetime | None:
    raw = str(iso_str or "").strip()
    if not raw:
        return None
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone()
    except ValueError:
        return None


def _format_local_time_label(iso_str: str | None, window_hours: int = 24) -> str:
    dt = _utc_iso_to_local_dt(iso_str)
    if dt is None:
        return str(iso_str or "")[:16]
    return dt.strftime("%d/%m %H:%M") if int(window_hours) > 24 else dt.strftime("%H:%M")


def _format_local_datetime(iso_str: str | None) -> str:
    dt = _utc_iso_to_local_dt(iso_str)
    if dt is None:
        return str(iso_str or "—")
    return dt.strftime("%d/%m/%Y %H:%M:%S")


def _build_traffic_light_options(
    tl_target: dict[str, Any],
    tl_client_snmp: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Build selectable traffic-light item options from agent & SNMP discovered items."""
    discovered_for_m = discover_client_monitoring_items([tl_target], tl_client_snmp)
    tl_options: list[dict[str, Any]] = [
        {
            "display": "Status geral da máquina (padrão)",
            "source_kind": "overall",
            "source_key": "",
            "snmp_target_name": "",
            "label": "Status geral da máquina",
        }
    ]
    for ci in discovered_for_m:
        if not isinstance(ci, dict):
            continue
        cat_name = str(ci.get("category_label") or ci.get("category") or "Item").strip()
        item_name = str(ci.get("item_name") or ci.get("label") or ci.get("source_key") or "Item").strip()
        curr_disp = str(ci.get("current_display") or "").strip()
        display_txt = f"[{cat_name}] {item_name}" + (f" ({curr_disp})" if curr_disp else "")
        tl_options.append({
            "display": display_txt,
            "source_kind": str(ci.get("source_kind") or "system_metric"),
            "source_key": str(ci.get("source_key") or ""),
            "snmp_target_name": str(ci.get("snmp_target_name") or ""),
            "label": item_name,
        })
    return tl_options


def _resolve_machine_traffic_light(
    item: dict[str, Any],
    client_snmp: list[dict[str, Any]],
    db_path,
) -> dict[str, Any]:
    """Resolve effective traffic light status, label and display value for a machine."""
    rules = normalize_monitoring_rules(item.get("monitoring_rules_json"))
    tl = rules.get("traffic_light_item") or {"source_kind": "overall"}
    eff = item.get("effective_status", "OFFLINE")
    source_kind = str(tl.get("source_kind") or "overall")
    if source_kind == "overall" or eff in ("OFFLINE", "PENDING", "REVOKED"):
        base_label = STATUS_META.get(eff, (eff, "#94A3B8", ""))[0]
        item_desc = "Status geral da máquina" if source_kind == "overall" else (tl.get("label") or tl.get("source_key") or "Item personalizado")
        return {
            "status": eff,
            "badge_text": base_label,
            "item_label": item_desc,
            "detail_value": "",
            "is_custom": source_kind != "overall",
        }

    fake_widget = {
        "chart_style": "kpi",
        "source_kind": source_kind,
        "source_key": tl.get("source_key", ""),
        "snmp_target_name": tl.get("snmp_target_name", ""),
        "title": tl.get("label") or tl.get("source_key") or "Item",
        "window_hours": 1,
    }
    res = _build_custom_metric_render_data(fake_widget, item, client_snmp, db_path)
    badge = str(res.get("badge") or "").upper()
    if badge not in STATUS_META:
        badge = eff
    disp = str(res.get("display") or "").strip()
    item_desc = str(tl.get("label") or tl.get("source_key") or "Item monitorado")
    badge_text = f"{STATUS_META.get(badge, (badge, '', ''))[0]} · {disp}" if disp and disp != "-" else STATUS_META.get(badge, (badge, "", ""))[0]
    return {
        "status": badge,
        "badge_text": badge_text,
        "item_label": item_desc,
        "detail_value": disp,
        "is_custom": True,
    }


def _select_network_rate_unit(bps_values: list[float | int | None]) -> tuple[str, float]:
    """Select KB/s, MB/s, GB/s or TB/s based on the peak rate using a >1000 threshold at each step."""
    peak = max((abs(float(v or 0.0)) for v in bps_values), default=0.0)
    if (peak / 1024.0) <= 1000.0:
        return "KB/s", 1024.0
    if (peak / (1024.0 ** 2)) <= 1000.0:
        return "MB/s", 1024.0 ** 2
    if (peak / (1024.0 ** 3)) <= 1000.0:
        return "GB/s", 1024.0 ** 3
    return "TB/s", 1024.0 ** 4


def _format_bps(bps: float) -> str:
    val = abs(float(bps or 0.0))
    if val < 1024.0:
        return f"{int(round(val))} B/s"
    unit, div = _select_network_rate_unit([val])
    return f"{val / div:.2f} {unit}"


def _format_uptime(seconds: int) -> str:
    sec = max(0, int(seconds or 0))
    days, rem = divmod(sec, 86400)
    hours, rem = divmod(rem, 3600)
    mins, _ = divmod(rem, 60)
    if days > 0:
        return f"{days}d {hours}h {mins}m"
    if hours > 0:
        return f"{hours}h {mins}m"
    return f"{mins}m"


def _status_badge_html(status: str, label_override: str | None = None) -> str:
    label, dot_color, _ = STATUS_META.get(status, ("Desconhecido", "#94A3B8", "#334155"))
    text = html.escape(label_override or label)
    return (
        f'<span style="display:inline-flex;align-items:center;gap:6px;padding:3px 10px;'
        f'border-radius:999px;font-size:0.82rem;font-weight:600;'
        f'border:1px solid {dot_color};background:{dot_color}22;">'
        f'<span style="width:9px;height:9px;border-radius:50%;background:{dot_color};display:inline-block;"></span>'
        f"{text}</span>"
    )


def _adaptive_kpi_cards_html(
    items: list[tuple[str, str]],
    palette: dict[str, str],
    *,
    compact: bool = False,
) -> str:
    """Build responsive KPI boxes that size proportionally to their content and scale font size to avoid truncation."""
    cards: list[str] = []
    pad = "7px 9px" if compact else "10px 12px"
    gap = "6px" if compact else "10px"
    margin_css = "8px 0 6px 0" if compact else "6px 0 12px 0"
    for raw_label, raw_value in items:
        label_s = str(raw_label or "")
        value_s = str(raw_value or "")
        vlen = len(value_s)
        llen = len(label_s)
        content_len = max(vlen, int(llen * 0.85))
        if compact:
            if vlen <= 6:
                val_font = "clamp(0.92rem, 1.15vw, 1.08rem)"
            elif vlen <= 11:
                val_font = "clamp(0.84rem, 1.0vw, 0.98rem)"
            else:
                val_font = "clamp(0.76rem, 0.88vw, 0.88rem)"
            lbl_font = "clamp(0.66rem, 0.78vw, 0.75rem)" if llen > 12 else "clamp(0.72rem, 0.85vw, 0.80rem)"
            min_w = min(170, max(68, int(content_len * 7.2 + 22)))
            grow = max(10, min(32, content_len + 4))
        else:
            if vlen <= 8:
                val_font = "clamp(1.08rem, 1.55vw, 1.42rem)"
            elif vlen <= 15:
                val_font = "clamp(0.94rem, 1.25vw, 1.18rem)"
            elif vlen <= 22:
                val_font = "clamp(0.84rem, 1.05vw, 1.04rem)"
            else:
                val_font = "clamp(0.76rem, 0.92vw, 0.94rem)"
            lbl_font = "clamp(0.72rem, 0.88vw, 0.84rem)"
            min_w = min(260, max(105, int(content_len * 8.2 + 30)))
            grow = max(10, min(36, content_len + 4))
        cards.append(
            f'<div style="flex:{grow} 1 {min_w}px;min-width:0;box-sizing:border-box;'
            f'background:{palette["surface"]};border:1px solid {palette["border"]};'
            f'border-radius:10px;padding:{pad};display:flex;flex-direction:column;'
            f'justify-content:center;gap:3px;">'
            f'<div style="font-size:{lbl_font};color:{palette["muted"]};line-height:1.2;'
            f'overflow-wrap:anywhere;word-break:break-word;">{html.escape(label_s)}</div>'
            f'<div style="font-size:{val_font};font-weight:700;color:{palette["text"]};'
            f'line-height:1.25;overflow-wrap:anywhere;word-break:break-word;">{html.escape(value_s)}</div>'
            f"</div>"
        )
    return (
        f'<div style="display:flex;flex-wrap:wrap;gap:{gap};align-items:stretch;'
        f'width:100%;margin:{margin_css};">'
        + "".join(cards)
        + "</div>"
    )


def _theme_layout(palette: dict[str, str], height: int = 260, title: str = "") -> dict[str, Any]:
    return {
        "height": height,
        "margin": {"l": 24, "r": 24, "t": 40 if title else 20, "b": 28},
        "paper_bgcolor": "rgba(0,0,0,0)",
        "plot_bgcolor": "rgba(0,0,0,0)",
        "font": {"color": palette["text"], "size": 12},
        "title": {"text": title, "font": {"size": 14, "color": palette["text"]}, "x": 0.02} if title else None,
        "xaxis": {"gridcolor": palette["border"], "zerolinecolor": palette["border"]},
        "yaxis": {"gridcolor": palette["border"], "zerolinecolor": palette["border"]},
        "legend": {"orientation": "h", "yanchor": "bottom", "y": 1.02, "xanchor": "right", "x": 1},
    }


def _make_gauge(title: str, value: float, warn: float, crit: float, palette: dict[str, str]) -> go.Figure:
    bar_color = "#EF4444" if value >= crit else "#F59E0B" if value >= warn else "#22C55E"
    val_f = round(float(value or 0), 1)
    fig = go.Figure(
        go.Indicator(
            mode="gauge",
            value=val_f,
            domain={"x": [0.06, 0.94], "y": [0.08, 0.82]},
            gauge={
                "axis": {"range": [0, 100], "tickcolor": palette["muted"]},
                "bar": {"color": bar_color, "thickness": 0.72},
                "bgcolor": palette["surface"],
                "borderwidth": 1,
                "bordercolor": palette["border"],
                "steps": [
                    {"range": [0, warn], "color": "rgba(34,197,94,0.16)"},
                    {"range": [warn, crit], "color": "rgba(245,158,11,0.20)"},
                    {"range": [crit, 100], "color": "rgba(239,68,68,0.22)"},
                ],
                "threshold": {"line": {"color": "#EF4444", "width": 3}, "thickness": 0.8, "value": crit},
            },
        )
    )
    fig.update_layout(
        height=240,
        margin={"l": 18, "r": 18, "t": 42, "b": 16},
        paper_bgcolor="rgba(0,0,0,0)",
        font={"color": palette["text"]},
        title={"text": title, "x": 0.5, "xanchor": "center", "y": 0.96, "yanchor": "top", "font": {"size": 14, "color": palette["text"]}},
        annotations=[
            {
                "text": f"<b>{val_f:.1f}%</b>",
                "x": 0.5,
                "y": 0.24,
                "xref": "paper",
                "yref": "paper",
                "xanchor": "center",
                "yanchor": "middle",
                "showarrow": False,
                "font": {"size": 24, "color": palette["text"]},
            }
        ],
    )
    return fig


def _make_gauge_html(
    title: str,
    value: float,
    warn: float,
    crit: float,
    palette: dict[str, str],
    *,
    unit: str = "%",
    max_val: float | None = None,
    display_text: str | None = None,
    subtitle: str = "",
) -> str:
    """Render a responsive SVG gauge whose value stays centered in the arc and legends never overlap at any zoom."""
    import math

    raw_val = float(value or 0.0)
    max_v = float(max_val) if max_val is not None and float(max_val) > 0 else (100.0 if unit == "%" else max(raw_val * 1.25, float(crit or 100.0), 10.0))
    pct = max(0.0, min(100.0, (raw_val / max_v) * 100.0))
    warn_v = float(warn)
    crit_v = float(crit)
    bar_color = "#EF4444" if raw_val >= crit_v else "#F59E0B" if raw_val >= warn_v else "#22C55E"

    cx, cy, r, sw = 120.0, 110.0, 84.0, 16.0

    def _arc_pt(p: float) -> tuple[float, float]:
        clamped = max(0.0, min(100.0, p))
        ang = math.pi * (1.0 - clamped / 100.0)
        return (cx + r * math.cos(ang), cy - r * math.sin(ang))

    def _arc_path(p0: float, p1: float) -> str:
        x0, y0 = _arc_pt(p0)
        x1, y1 = _arc_pt(p1)
        return f"M {x0:.1f} {y0:.1f} A {r:.0f} {r:.0f} 0 0 1 {x1:.1f} {y1:.1f}"

    warn_pct = max(0.0, min(100.0, (warn_v / max_v) * 100.0))
    crit_pct = max(warn_pct, min(100.0, (crit_v / max_v) * 100.0))

    svg_parts = [
        f'<path d="{_arc_path(0, 100)}" fill="none" stroke="{palette["border"]}" stroke-width="{sw:.0f}" stroke-linecap="round"/>',
    ]
    if warn_pct > 0.5:
        svg_parts.append(f'<path d="{_arc_path(0, warn_pct)}" fill="none" stroke="rgba(34,197,94,0.18)" stroke-width="{sw:.0f}"/>')
    if crit_pct > warn_pct + 0.5:
        svg_parts.append(f'<path d="{_arc_path(warn_pct, crit_pct)}" fill="none" stroke="rgba(245,158,11,0.22)" stroke-width="{sw:.0f}"/>')
    if crit_pct < 99.5:
        svg_parts.append(f'<path d="{_arc_path(crit_pct, 100)}" fill="none" stroke="rgba(239,68,68,0.22)" stroke-width="{sw:.0f}"/>')
    if pct > 0.2:
        svg_parts.append(f'<path d="{_arc_path(0, pct)}" fill="none" stroke="{bar_color}" stroke-width="{sw:.0f}" stroke-linecap="round"/>')
    if 1.0 < crit_pct < 99.0:
        c_ang = math.pi * (1.0 - crit_pct / 100.0)
        x_in = cx + (r - sw / 2.0 - 2.0) * math.cos(c_ang)
        y_in = cy - (r - sw / 2.0 - 2.0) * math.sin(c_ang)
        x_out = cx + (r + sw / 2.0 + 2.0) * math.cos(c_ang)
        y_out = cy - (r + sw / 2.0 + 2.0) * math.sin(c_ang)
        svg_parts.append(
            f'<line x1="{x_in:.1f}" y1="{y_in:.1f}" x2="{x_out:.1f}" y2="{y_out:.1f}" '
            f'stroke="#EF4444" stroke-width="2.4" stroke-linecap="round"/>'
        )

    max_lbl = f"{int(max_v)}%" if unit == "%" and max_v.is_integer() else (f"{max_v:.0f}" if max_v >= 10 else f"{max_v:.1f}")
    svg_parts.append(f'<text x="26" y="127" text-anchor="middle" fill="{palette["muted"]}" font-size="9.5">0</text>')
    svg_parts.append(f'<text x="214" y="127" text-anchor="middle" fill="{palette["muted"]}" font-size="9.5">{html.escape(max_lbl)}</text>')

    if display_text is not None and str(display_text).strip():
        val_str = str(display_text).strip()
    else:
        val_str = f"{raw_val:.1f}%" if unit == "%" else (f"{raw_val:.1f} {unit}".strip() if unit else f"{raw_val:.1f}")
    d_len = len(val_str)
    font_sz = 26 if d_len <= 5 else (22 if d_len <= 7 else (18 if d_len <= 10 else (14.5 if d_len <= 14 else 12)))
    len_attr = ' textLength="124" lengthAdjust="spacingAndGlyphs"' if (d_len * font_sz * 0.62 > 124) else ""
    svg_parts.append(
        f'<text x="{cx:.0f}" y="86" text-anchor="middle" dominant-baseline="middle" '
        f'fill="{palette["text"]}" font-size="{font_sz}" font-weight="800"{len_attr}>{html.escape(val_str)}</text>'
    )

    sub_final = subtitle.strip() or f"Atenção {warn_v:.0f}{unit if unit == '%' else (' ' + unit if unit else '')} · Crítico {crit_v:.0f}{unit if unit == '%' else (' ' + unit if unit else '')}"
    return (
        f'<div style="background:{palette["surface"]};border:1px solid {palette["border"]};'
        f'border-radius:12px;padding:12px 14px;display:flex;flex-direction:column;'
        f'align-items:center;justify-content:space-between;gap:6px;width:100%;'
        f'box-sizing:border-box;min-height:218px;margin:0 0 8px 0;">'
        f'<div style="font-size:13.5px;font-weight:700;color:{palette["text"]};'
        f'text-align:center;line-height:1.25;overflow-wrap:anywhere;width:100%;">{html.escape(title)}</div>'
        f'<div style="flex:1 1 auto;width:100%;display:flex;align-items:center;justify-content:center;min-height:126px;">'
        f'<svg viewBox="0 0 240 132" preserveAspectRatio="xMidYMid meet" '
        f'style="width:100%;max-width:260px;height:auto;display:block;">'
        + "".join(svg_parts)
        + "</svg></div>"
        f'<div style="font-size:11.5px;color:{palette["muted"]};text-align:center;'
        f'line-height:1.3;overflow-wrap:anywhere;width:100%;">{html.escape(sub_final)}</div>'
        f"</div>"
    )


def _load_scoped_registrations(
    db_ctx,
    db_path,
    allowed_client_ids: set[int] | None,
) -> tuple[list[dict[str, Any]], dict[int, dict[str, Any]], dict[int, dict[str, Any]], list[dict[str, Any]]]:
    with db_ctx() as conn:
        ensure_monitoring_schema(conn)
        query = """
            SELECT ar.*, m.name AS machine_name, m.client_machine_number, m.ip_address,
                   m.operating_system, m.category AS machine_type,
                   COALESCE(NULLIF(c.company,''), c.name) AS client_label
            FROM agent_registrations ar
            JOIN machines m ON m.id = ar.machine_id
            JOIN clients c ON c.id = ar.client_id
        """
        params: list[Any] = []
        if allowed_client_ids is not None:
            if not allowed_client_ids:
                return [], {}, {}, []
            ordered = sorted(allowed_client_ids)
            placeholders = ",".join("?" for _ in ordered)
            query += f" WHERE ar.client_id IN ({placeholders})"
            params.extend(ordered)
        query += " ORDER BY client_label COLLATE NOCASE, m.name COLLATE NOCASE"
        regs = [dict(r) for r in conn.execute(query, params).fetchall()]

    machine_ids = [int(r["machine_id"]) for r in regs]
    latest_map: dict[int, dict[str, Any]] = {}
    hw_map: dict[int, dict[str, Any]] = {}
    snmp_rows: list[dict[str, Any]] = []
    if machine_ids:
        with open_telemetry_db(db_path) as tconn:
            placeholders = ",".join("?" for _ in machine_ids)
            for row in tconn.execute(
                f"SELECT * FROM telemetry_latest WHERE machine_id IN ({placeholders})",
                machine_ids,
            ).fetchall():
                latest_map[int(row["machine_id"])] = dict(row)
            for row in tconn.execute(
                f"SELECT * FROM hardware_inventory WHERE machine_id IN ({placeholders})",
                machine_ids,
            ).fetchall():
                hw_map[int(row["machine_id"])] = dict(row)
            for row in tconn.execute(
                f"SELECT * FROM snmp_latest WHERE collector_machine_id IN ({placeholders}) ORDER BY target_name COLLATE NOCASE",
                machine_ids,
            ).fetchall():
                snmp_rows.append(dict(row))
    return regs, latest_map, hw_map, snmp_rows


def _load_enriched_monitoring_data(
    db_ctx,
    db_path,
    allowed_client_ids: set[int] | None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Load fresh scoped registrations enriched with latest telemetry, hardware inventory, and effective status."""
    regs, latest_map, hw_map, snmp_rows = _load_scoped_registrations(db_ctx, db_path, allowed_client_ids)
    now_dt = datetime.now(timezone.utc)
    enriched: list[dict[str, Any]] = []
    for reg in regs:
        mid = int(reg["machine_id"])
        latest = latest_map.get(mid)
        eff_status = effective_machine_status(reg, latest, now_dt=now_dt)
        enriched.append({**reg, "latest": latest, "hardware": hw_map.get(mid), "effective_status": eff_status})
    return enriched, snmp_rows


def _extract_numeric(val: Any) -> float | None:
    if isinstance(val, (int, float)):
        return float(val)
    if isinstance(val, dict) and "value" in val:
        return _extract_numeric(val.get("value"))
    if isinstance(val, str):
        try:
            return float(val.strip().split()[0].replace(",", "."))
        except (ValueError, IndexError):
            return None
    return None


def _build_custom_metric_render_data(
    widget: dict[str, Any],
    target: dict[str, Any] | None,
    client_snmp: list[dict[str, Any]],
    db_path,
) -> dict[str, Any]:
    style = str(widget.get("chart_style") or "gauge")
    source_kind = str(widget.get("source_kind") or "system_metric")
    source_key = str(widget.get("source_key") or "").strip()
    snmp_tname = str(widget.get("snmp_target_name") or "").strip()
    unit = str(widget.get("unit") or "").strip()
    warn_th = widget.get("warn_threshold")
    crit_th = widget.get("crit_threshold")
    win_hours = int(widget.get("window_hours") or 24)
    since_iso = (datetime.now(timezone.utc) - timedelta(hours=win_hours)).strftime("%Y-%m-%dT%H:%M:%SZ")

    # Resolve value, color, label, status, and optional historical series
    value: float | None = None
    display_text = "-"
    status_color = "#38BDF8"
    subtitle = ""
    status_badge = ""
    max_val = 100.0
    series_labels: list[str] = []
    series_vals: list[float] = []
    bar_items: list[dict[str, Any]] = []

    if source_kind == "system_metric":
        if not target or not target.get("latest"):
            return {"kind": "lights", "empty_text": "Sem telemetria para a máquina selecionada.", "items": []}
        latest = target["latest"]
        meta = SYSTEM_METRIC_CATALOG.get(source_key, {"label": source_key, "unit": unit, "max": 0.0})
        scale = float(meta.get("scale", 1.0))
        raw = latest.get(source_key)
        rows = []
        if style == "line" and source_key in SYSTEM_METRIC_CATALOG:
            with open_telemetry_db(db_path) as tconn:
                rows = tconn.execute(
                    f"SELECT collected_at, {source_key} AS v FROM telemetry_samples WHERE machine_id=? AND collected_at>=? ORDER BY collected_at ASC LIMIT 240",
                    (int(target["machine_id"]), since_iso),
                ).fetchall()
        if source_key in ("net_rx_bps", "net_tx_bps"):
            bps_pool = [float(r["v"] or 0) for r in rows] + [float(raw or 0)]
            net_unit, net_div = _select_network_rate_unit(bps_pool)
            scale = 1.0 / net_div
            unit = net_unit
            metric_label = f"{'Rede RX' if source_key == 'net_rx_bps' else 'Rede TX'} ({net_unit})"
        else:
            if not unit:
                unit = str(meta.get("unit", ""))
            metric_label = str(meta["label"])
        value = round(float(raw or 0) * scale, 2)
        max_val = float(meta.get("max", 0.0) or 0.0) or max(value * 1.3, float(crit_th or 0), 10.0)
        w_v = float(warn_th) if warn_th is not None else (80.0 if unit == "%" else max_val * 0.75)
        c_v = float(crit_th) if crit_th is not None else (95.0 if unit == "%" else max_val * 0.90)
        status_color = "#EF4444" if value >= c_v else "#F59E0B" if value >= w_v else "#22C55E"
        display_text = f"{value:.1f}{unit}" if unit == "%" else f"{value:.2f} {unit}".strip() if source_key in ("net_rx_bps", "net_tx_bps") else f"{value:.1f} {unit}".strip()
        subtitle = f"{target['machine_name']} · {metric_label}"
        status_badge = "CRIT" if value >= c_v else "WARN" if value >= w_v else "OK"
        if style == "line" and source_key in SYSTEM_METRIC_CATALOG:
            series_labels = [_format_local_time_label(r["collected_at"], win_hours) for r in rows]
            series_vals = [round(float(r["v"] or 0) * scale, 2) for r in rows]
        bar_items = [{"label": subtitle, "value": value, "display": display_text, "color": status_color}]

    elif source_kind == "disk":
        if not target or not target.get("latest"):
            return {"kind": "lights", "empty_text": "Sem dados de disco para a máquina selecionada.", "items": []}
        payload = json.loads(target["latest"].get("payload_json") or "{}")
        disks = payload.get("disks") or []
        chosen = next((d for d in disks if str(d.get("mountpoint") or d.get("device")) == source_key), disks[0] if disks else None)
        if not chosen:
            return {"kind": "lights", "empty_text": f"Disco '{source_key}' não encontrado.", "items": []}
        value = round(float(chosen.get("percent") or 0), 1)
        unit = unit or "%"
        w_v = float(warn_th) if warn_th is not None else 80.0
        c_v = float(crit_th) if crit_th is not None else 90.0
        status_color = "#EF4444" if value >= c_v else "#F59E0B" if value >= w_v else "#22C55E"
        display_text = f"{value:.1f}%"
        subtitle = f"{target['machine_name']} · {chosen.get('mountpoint') or chosen.get('device')} ({_format_bytes(chosen.get('used_bytes', 0))}/{_format_bytes(chosen.get('total_bytes', 0))})"
        status_badge = "CRIT" if value >= c_v else "WARN" if value >= w_v else "OK"
        bar_items = [{"label": str(chosen.get("mountpoint") or chosen.get("device")), "value": value, "display": display_text, "color": status_color}]

    elif source_kind == "service":
        if not target or not target.get("latest"):
            return {"kind": "lights", "empty_text": "Sem dados de serviços para a máquina selecionada.", "items": []}
        payload = json.loads(target["latest"].get("payload_json") or "{}")
        svcs = payload.get("services") or []
        found = next((s for s in svcs if str(s.get("name", "")).casefold() == source_key.casefold()), None)
        st_txt = str(found.get("status", "unknown")).lower() if found else "ausente"
        is_ok = st_txt in ("running", "active", "ok")
        value = 100.0 if is_ok else 0.0
        unit = ""
        status_color = "#22C55E" if is_ok else "#EF4444"
        display_text = "ATIVO" if is_ok else st_txt.upper()
        status_badge = "OK" if is_ok else "CRIT"
        cat = f" · {found.get('category')}" if (found and found.get("category")) else ""
        subtitle = f"{target['machine_name']} · Serviço {source_key}{cat}"
        bar_items = [{"label": source_key, "value": value, "display": display_text, "color": status_color}]

    elif source_kind == "process":
        if not target or not target.get("latest"):
            return {"kind": "lights", "empty_text": "Sem dados de processos para a máquina selecionada.", "items": []}
        payload = json.loads(target["latest"].get("payload_json") or "{}")
        procs_obj = payload.get("processes") if isinstance(payload.get("processes"), dict) else {}
        pname, _, pmetric = source_key.partition("|")
        pmetric = (pmetric or "cpu").lower()
        all_procs = list(procs_obj.get("top_cpu") or []) + list(procs_obj.get("top_memory") or [])
        matches = [p for p in all_procs if isinstance(p, dict) and str(p.get("name", "")).casefold() == pname.casefold()]
        if matches:
            if pmetric == "mem":
                value = round(max(float(p.get("mem_percent") or p.get("memory_percent") or 0) for p in matches), 2)
                lbl_m = "RAM"
            else:
                value = round(max(float(p.get("cpu_percent") or 0) for p in matches), 2)
                lbl_m = "CPU"
            unit = unit or "%"
            max_val = 100.0
            w_v = float(warn_th) if warn_th is not None else 70.0
            c_v = float(crit_th) if crit_th is not None else 90.0
            status_color = "#EF4444" if value >= c_v else "#F59E0B" if value >= w_v else "#22C55E"
            display_text = f"{value:.1f}%"
            status_badge = "CRIT" if value >= c_v else "WARN" if value >= w_v else "OK"
            subtitle = f"{target['machine_name']} · Processo {pname} ({lbl_m})"
            bar_items = [{"label": f"{pname} ({lbl_m})", "value": value, "display": display_text, "color": status_color}]
        else:
            running_names = [str(n).casefold() for n in (procs_obj.get("running_names") or [])]
            is_up = pname.casefold() in running_names
            value = 0.0
            unit = "%" if pmetric in ("cpu", "mem") else ""
            status_color = "#22C55E" if is_up else "#EF4444"
            display_text = "ATIVO (0.0%)" if is_up else "PARADO"
            status_badge = "OK" if is_up else "CRIT"
            subtitle = f"{target['machine_name']} · Processo {pname}"
            bar_items = [{"label": pname, "value": 100.0 if is_up else 0.0, "display": display_text, "color": status_color}]

    elif source_kind == "net_interface":
        if not target or not target.get("latest"):
            return {"kind": "lights", "empty_text": "Sem dados de rede para a máquina selecionada.", "items": []}
        payload = json.loads(target["latest"].get("payload_json") or "{}")
        nifs = ((payload.get("network") or {}).get("interfaces")) or []
        ifname, _, nfield = source_key.partition("|")
        nfield = (nfield or "bytes_recv").lower()
        found = next((i for i in nifs if isinstance(i, dict) and str(i.get("name", "")).casefold() == ifname.casefold()), None)
        if not found:
            return {"kind": "lights", "empty_text": f"Interface '{ifname}' não encontrada na coleta.", "items": []}
        if nfield == "errors":
            value = float(int(found.get("errin") or 0) + int(found.get("errout") or 0))
            unit = unit or "erros"
            display_text = f"{int(value)} erros"
            status_color = "#EF4444" if value > 0 else "#22C55E"
            status_badge = "WARN" if value > 0 else "OK"
        else:
            raw_b = float(found.get(nfield) or 0)
            value = round(raw_b / (1024.0 * 1024.0), 2)
            unit = unit or "MB"
            display_text = f"{value:.1f} MB"
            status_color = "#38BDF8"
            status_badge = "OK"
        max_val = max(value * 1.3, float(crit_th or 0), 10.0)
        subtitle = f"{target['machine_name']} · Interface {ifname} ({nfield})"
        bar_items = [{"label": f"{ifname} ({nfield})", "value": value, "display": display_text, "color": status_color}]

    elif source_kind == "local_plugin":
        if not target or not target.get("latest"):
            return {"kind": "lights", "empty_text": "Sem dados de plugins para a máquina selecionada.", "items": []}
        payload = json.loads(target["latest"].get("payload_json") or "{}")
        plugins = payload.get("local_plugins") or []
        found = next((p for p in plugins if isinstance(p, dict) and str(p.get("name", "")).casefold() == source_key.casefold()), None)
        if not found:
            return {"kind": "lights", "empty_text": f"Plugin '{source_key}' não reportado.", "items": []}
        st_code = str(found.get("status") or "OK").upper()
        status_color = STATUS_META.get(st_code, ("", "#38BDF8", ""))[1]
        value = 100.0 if st_code == "OK" else (50.0 if st_code == "WARN" else 0.0)
        display_text = f"{st_code} · {str(found.get('summary') or '')[:40]}".strip(" ·")
        status_badge = st_code
        subtitle = f"{target['machine_name']} · Plugin {source_key}"
        bar_items = [{"label": source_key, "value": value, "display": display_text, "color": status_color}]

    elif source_kind == "local_plugin_metric":
        if not target or not target.get("latest"):
            return {"kind": "lights", "empty_text": "Sem dados de métricas de plugins para a máquina selecionada.", "items": []}
        payload = json.loads(target["latest"].get("payload_json") or "{}")
        plugins = payload.get("local_plugins") or []
        pl_name, _, m_name = source_key.partition("::")
        found_pl = next((p for p in plugins if isinstance(p, dict) and str(p.get("name", "")).casefold() == pl_name.casefold()), None)
        if not found_pl:
            return {"kind": "lights", "empty_text": f"Plugin '{pl_name}' não reportado.", "items": []}
        found_m = next(
            (m for m in (found_pl.get("metrics") or []) if isinstance(m, dict) and str(m.get("name", "")).casefold() == m_name.casefold()),
            None,
        )
        if not found_m:
            return {"kind": "lights", "empty_text": f"Métrica '{m_name}' não reportada pelo plugin '{pl_name}'.", "items": []}
        value = round(float(found_m.get("value") or 0.0), 2)
        unit = unit or str(found_m.get("unit") or "")
        w_v = float(warn_th) if warn_th is not None else (float(found_m["warn"]) if found_m.get("warn") is not None else None)
        c_v = float(crit_th) if crit_th is not None else (float(found_m["crit"]) if found_m.get("crit") is not None else None)
        max_val = 100.0 if unit == "%" else max(value * 1.35, float(c_v or 0), float(w_v or 0), 10.0)
        if c_v is not None and value >= c_v:
            status_color, status_badge = "#EF4444", "CRIT"
        elif w_v is not None and value >= w_v:
            status_color, status_badge = "#F59E0B", "WARN"
        else:
            pl_st = str(found_pl.get("status") or "OK").upper()
            status_color = STATUS_META.get(pl_st, ("", "#22C55E", ""))[1]
            status_badge = pl_st
        display_text = f"{value:.1f}%" if unit == "%" else (f"{int(value)} {unit}".strip() if float(value).is_integer() else f"{value:.2f} {unit}".strip())
        subtitle = f"{target['machine_name']} · {pl_name} → {m_name}"
        bar_items = [{"label": m_name, "value": value, "display": display_text, "color": status_color}]

    elif source_kind in ("snmp_metric", "snmp_interface", "snmp_oid"):
        snmp_obj = next((s for s in client_snmp if s["target_name"].casefold() == snmp_tname.casefold()), client_snmp[0] if client_snmp else None)
        if not snmp_obj:
            return {"kind": "lights", "empty_text": f"Dispositivo SNMP '{snmp_tname}' sem coleta.", "items": []}
        if source_kind == "snmp_metric":
            if source_key == "status":
                st_code = snmp_obj.get("status", "OFFLINE")
                status_color = STATUS_META.get(st_code, ("", "#94A3B8", ""))[1]
                value = 100.0 if st_code == "OK" else 50.0 if st_code == "WARN" else 0.0
                display_text = st_code
                status_badge = st_code
                subtitle = f"SNMP {snmp_obj['target_name']} ({snmp_obj['target_host']})"
            elif source_key in ("cpu_percent", "ram_percent", "interfaces_up", "interfaces_down", "sys_uptime_seconds"):
                raw = snmp_obj.get(source_key)
                scale = (1.0 / 3600.0) if source_key == "sys_uptime_seconds" else 1.0
                value = round(float(raw or 0) * scale, 2)
                if not unit:
                    unit = "%" if source_key.endswith("_percent") else ("h" if source_key == "sys_uptime_seconds" else "")
                max_val = 100.0 if unit == "%" else max(value * 1.3, float(crit_th or 0), 10.0)
                w_v = float(warn_th) if warn_th is not None else (80.0 if unit == "%" else max_val * 0.75)
                c_v = float(crit_th) if crit_th is not None else (95.0 if unit == "%" else max_val * 0.90)
                status_color = "#EF4444" if value >= c_v else "#F59E0B" if value >= w_v else "#22C55E"
                display_text = f"{value:.1f}{unit}" if unit == "%" else f"{value:.1f} {unit}".strip()
                status_badge = "CRIT" if value >= c_v else "WARN" if value >= w_v else "OK"
                subtitle = f"SNMP {snmp_obj['target_name']} · {source_key}"
                if style == "line":
                    with open_telemetry_db(db_path) as tconn:
                        rows = tconn.execute(
                            f"SELECT collected_at, {source_key} AS v FROM snmp_samples WHERE collector_machine_id=? AND target_name=? AND collected_at>=? ORDER BY collected_at ASC LIMIT 240",
                            (int(snmp_obj["collector_machine_id"]), snmp_obj["target_name"], since_iso),
                        ).fetchall()
                    series_labels = [_format_local_time_label(r["collected_at"], win_hours) for r in rows]
                    series_vals = [round(float(r["v"] or 0) * scale, 2) for r in rows]
            bar_items = [{"label": subtitle, "value": value or 0.0, "display": display_text, "color": status_color}]
        elif source_kind == "snmp_interface":
            ifaces = json.loads(snmp_obj.get("interfaces_json") or "[]")
            if_name, _, if_field = source_key.partition("|")
            if_field = (if_field or "status").lower()
            found_if = next(
                (i for i in ifaces if isinstance(i, dict) and str(i.get("name", "")).casefold() == if_name.casefold()),
                None,
            )
            if not found_if:
                return {"kind": "lights", "empty_text": f"Interface SNMP '{if_name}' não encontrada em {snmp_obj['target_name']}.", "items": []}
            oper = str(found_if.get("oper_status") or "unknown").lower()
            speed = int(found_if.get("speed_mbps") or 0)
            if if_field == "status":
                is_up = oper == "up"
                value = 100.0 if is_up else 0.0
                unit = ""
                status_color = "#22C55E" if is_up else "#EF4444"
                display_text = f"{oper.upper()}" + (f" ({speed} Mbps)" if speed else "")
                status_badge = "OK" if is_up else "CRIT"
            elif if_field == "speed_mbps":
                value = float(speed)
                unit = unit or "Mbps"
                status_color = "#22C55E" if oper == "up" else "#EF4444"
                display_text = f"{speed} Mbps ({oper.upper()})"
                status_badge = "OK" if oper == "up" else "CRIT"
                max_val = max(value * 1.2, 100.0)
            else:
                raw_oct = float(found_if.get("in_octets" if if_field == "in_mb" else "out_octets") or 0)
                value = round(raw_oct / (1024.0 * 1024.0), 2)
                unit = unit or "MB"
                status_color = "#22C55E" if oper == "up" else "#F59E0B"
                display_text = f"{value:.1f} MB ({oper.upper()})"
                status_badge = "OK" if oper == "up" else "WARN"
                max_val = max(value * 1.3, float(crit_th or 0), 10.0)
            subtitle = f"SNMP {snmp_obj['target_name']} · Interface {if_name} ({if_field})"
            bar_items = [{"label": f"{if_name} ({if_field})", "value": value, "display": display_text, "color": status_color}]
        else:
            extra_vals = json.loads(snmp_obj.get("extra_oids_json") or "{}")
            base_key, sep_walk, walk_suffix = source_key.partition("::")
            oid_entry = extra_vals.get(base_key if sep_walk else source_key) if isinstance(extra_vals, dict) else None
            if oid_entry is None:
                return {"kind": "lights", "empty_text": f"OID/MIB '{source_key}' ainda não coletado em {snmp_obj['target_name']}.", "items": []}
            if sep_walk and isinstance(oid_entry, dict) and isinstance(oid_entry.get("values"), dict):
                if walk_suffix not in oid_entry["values"]:
                    return {"kind": "lights", "empty_text": f"Índice '{walk_suffix}' de '{base_key}' não encontrado em {snmp_obj['target_name']}.", "items": []}
                raw_v = oid_entry["values"][walk_suffix]
                unit = unit or str(oid_entry.get("unit") or "")
                num = _extract_numeric(raw_v)
                value = num if num is not None else 0.0
                max_val = 100.0 if unit == "%" else max(value * 1.3, float(crit_th or 0), 10.0)
                if warn_th is not None or crit_th is not None:
                    w_v = float(warn_th if warn_th is not None else max_val * 0.75)
                    c_v = float(crit_th if crit_th is not None else max_val * 0.90)
                    status_color = "#EF4444" if value >= c_v else "#F59E0B" if value >= w_v else "#22C55E"
                    status_badge = "CRIT" if value >= c_v else "WARN" if value >= w_v else "OK"
                else:
                    status_badge = snmp_obj.get("status", "OK")
                    status_color = STATUS_META.get(status_badge, ("", "#22C55E", ""))[1]
                display_text = f"{raw_v} {unit}".strip()
                subtitle = f"SNMP {snmp_obj['target_name']} · {base_key} [{walk_suffix}]"
                bar_items = [{"label": f"{base_key}[{walk_suffix}]", "value": value, "display": display_text, "color": status_color}]
                oid_entry = None
            if isinstance(oid_entry, dict) and "values" in oid_entry and isinstance(oid_entry["values"], dict):
                # WALK table -> great for bar/lights
                u_walk = unit or str(oid_entry.get("unit") or "")
                for wk, wv in list(oid_entry["values"].items())[:12]:
                    num = _extract_numeric(wv)
                    bar_items.append({
                        "label": f"{source_key}.{wk}",
                        "value": num if num is not None else 1.0,
                        "display": f"{wv} {u_walk}".strip(),
                        "color": "#38BDF8",
                    })
                value = float(len(oid_entry["values"]))
                display_text = f"{len(oid_entry['values'])} itens"
                subtitle = f"SNMP {snmp_obj['target_name']} · {source_key} (WALK)"
                status_badge = snmp_obj.get("status", "OK")
                status_color = STATUS_META.get(status_badge, ("", "#38BDF8", ""))[1]
                max_val = max((b["value"] for b in bar_items), default=10.0) or 10.0
            elif oid_entry is not None:
                raw_v = oid_entry.get("value") if isinstance(oid_entry, dict) else oid_entry
                u_get = unit or (str(oid_entry.get("unit") or "") if isinstance(oid_entry, dict) else "")
                unit = u_get
                num = _extract_numeric(raw_v)
                value = num if num is not None else 0.0
                max_val = 100.0 if unit == "%" else max(value * 1.3, float(crit_th or 0), 10.0)
                if warn_th is not None or crit_th is not None:
                    w_v = float(warn_th if warn_th is not None else max_val * 0.75)
                    c_v = float(crit_th if crit_th is not None else max_val * 0.90)
                    status_color = "#EF4444" if value >= c_v else "#F59E0B" if value >= w_v else "#22C55E"
                    status_badge = "CRIT" if value >= c_v else "WARN" if value >= w_v else "OK"
                else:
                    status_badge = snmp_obj.get("status", "OK")
                    status_color = STATUS_META.get(status_badge, ("", "#22C55E", ""))[1]
                display_text = f"{raw_v} {unit}".strip()
                subtitle = f"SNMP {snmp_obj['target_name']} · {source_key}"
                bar_items = [{"label": source_key, "value": value, "display": display_text, "color": status_color}]

    # Render in whichever chart_style the user picked!
    if style == "kpi":
        return {"kind": "kpi", "value": value, "display": display_text, "badge": status_badge, "color": status_color, "subtitle": subtitle}
    if style == "traffic_light":
        return {
            "kind": "lights",
            "items": [{"label": f"{widget.get('title') or source_key}: {display_text}", "color": status_color, "tooltip": subtitle}],
        }
    if style == "bar":
        return {"kind": "bars", "max_val": max((b["value"] for b in bar_items), default=max_val) or max_val, "items": bar_items}
    if style == "line":
        if not series_labels and value is not None:
            series_labels = [datetime.now().astimezone().strftime("%H:%M")]
            series_vals = [value]
        line_series_name = widget.get("title") or source_key
        if source_kind == "system_metric" and source_key in ("net_rx_bps", "net_tx_bps") and unit and unit not in line_series_name:
            line_series_name = f"{line_series_name} ({unit})"
        return {
            "kind": "line",
            "labels": series_labels,
            "x_title": "Hora do sistema",
            "y_max": 100 if unit == "%" else 0,
            "series": [{"name": line_series_name, "color": status_color, "values": series_vals}],
        }
    # default: gauge
    return {
        "kind": "gauge",
        "value": value or 0.0,
        "display": display_text,
        "unit": unit,
        "max_val": max_val,
        "warn": float(warn_th) if warn_th is not None else (80.0 if unit == "%" else max_val * 0.75),
        "crit": float(crit_th) if crit_th is not None else (95.0 if unit == "%" else max_val * 0.90),
        "color": status_color,
        "subtitle": subtitle,
    }


def _build_widget_render_data(
    widget: dict[str, Any],
    client_machines: list[dict[str, Any]],
    client_snmp: list[dict[str, Any]],
    db_path,
) -> dict[str, Any]:
    wtype = widget["type"]
    by_mid = {int(m["machine_id"]): m for m in client_machines}
    target = by_mid.get(widget.get("machine_id")) if widget.get("machine_id") else (client_machines[0] if client_machines else None)

    if wtype == "custom_metric":
        return _build_custom_metric_render_data(widget, target, client_snmp, db_path)

    if wtype == "traffic_light_client":
        tl_items = []
        for m in client_machines:
            tl_res = _resolve_machine_traffic_light(m, client_snmp, db_path)
            crit_d = resolve_critical_disk(m.get("latest"), m.get("monitoring_rules_json"))
            lbl_extra = f" · {tl_res['item_label']}: {tl_res['detail_value']}" if tl_res["is_custom"] and tl_res["detail_value"] else ""
            tl_items.append({
                "label": f"{m['machine_name']} ({tl_res['status']}{lbl_extra})",
                "color": STATUS_META.get(tl_res["status"], ("", "#94A3B8", ""))[1],
                "tooltip": (
                    f"{tl_res['item_label']} · CPU {m['latest']['cpu_percent']:.1f}% · RAM {m['latest']['ram_percent']:.1f}% · "
                    f"Disco ({crit_d['mountpoint']}) {crit_d['percent']:.1f}%"
                    if m["latest"]
                    else m["effective_status"]
                ),
            })
        return {
            "kind": "lights",
            "empty_text": "Nenhuma máquina monitorada neste cliente.",
            "items": tl_items,
        }

    if wtype == "traffic_light_snmp":
        return {
            "kind": "lights",
            "empty_text": "Nenhum dispositivo SNMP reportado para este cliente.",
            "items": [
                {
                    "label": f"{s['target_name']} ({s['status']})",
                    "color": STATUS_META.get(s["status"], ("", "#94A3B8", ""))[1],
                    "tooltip": f"{s['target_host']} · IF UP {s['interfaces_up']} / DOWN {s['interfaces_down']}",
                }
                for s in client_snmp
            ],
        }

    if not target:
        return {"kind": "lights", "empty_text": "Selecione uma máquina com agente ativo.", "items": []}

    latest = target.get("latest")
    thresholds = normalize_thresholds(target.get("thresholds_json"))
    mid = int(target["machine_id"])

    if wtype == "traffic_light_machine":
        tl_res = _resolve_machine_traffic_light(target, client_snmp, db_path)
        st_code = tl_res["status"]
        return {
            "kind": "lights",
            "items": [
                {
                    "label": f"{target['machine_name']} ({tl_res['item_label']}): {tl_res['badge_text']}",
                    "color": STATUS_META.get(st_code, ("", "#94A3B8", ""))[1],
                    "tooltip": f"Uptime: {_format_uptime(latest['uptime_seconds'])}" if latest else "Sem coleta",
                }
            ],
        }

    if wtype == "hardware_card":
        hw = target.get("hardware") or {}
        if not hw:
            return {"kind": "kv", "rows": [("Status", "Aguardando inventário do agente")]}
        return {
            "kind": "kv",
            "rows": [
                ("Modelo", f"{hw.get('manufacturer', '')} {hw.get('model', '')}".strip() or "-"),
                ("CPU", f"{hw.get('cpu_model', '-')[:48]} ({hw.get('cpu_cores', 0)}c/{hw.get('cpu_threads', 0)}t)"),
                ("RAM", _format_bytes(hw.get("ram_total_bytes", 0))),
                ("SO", f"{hw.get('os_name', '')} {hw.get('os_version', '')}".strip() or "-"),
                ("Serial", hw.get("serial_number") or "-"),
            ],
        }

    if not latest:
        return {"kind": "lights", "empty_text": f"Sem telemetria de {target['machine_name']}.", "items": []}

    if wtype == "gauge_cpu":
        return {"kind": "gauge", "value": latest["cpu_percent"], "warn": thresholds["cpu_warn"], "crit": thresholds["cpu_crit"], "subtitle": f"{target['machine_name']} · Load {latest['cpu_load_1m']:.2f}"}
    if wtype == "gauge_ram":
        return {"kind": "gauge", "value": latest["ram_percent"], "warn": thresholds["ram_warn"], "crit": thresholds["ram_crit"], "subtitle": f"{_format_bytes(latest['ram_used_bytes'])} / {_format_bytes(latest['ram_total_bytes'])}"}
    if wtype == "gauge_disk":
        crit_d = resolve_critical_disk(latest, target.get("monitoring_rules_json"))
        return {
            "kind": "gauge",
            "value": crit_d["percent"],
            "warn": thresholds["disk_warn"],
            "crit": thresholds["disk_crit"],
            "subtitle": f"{target['machine_name']} · Disco {crit_d['label']}",
        }

    payload = json.loads(latest.get("payload_json") or "{}")
    if wtype == "bar_disks":
        disks = payload.get("disks") or []
        return {
            "kind": "bars",
            "max_val": 100,
            "items": [
                {
                    "label": str(d.get("mountpoint") or d.get("device") or "?"),
                    "value": round(float(d.get("percent") or 0), 1),
                    "display": f"{float(d.get('percent') or 0):.1f}%",
                    "color": "#EF4444" if float(d.get("percent") or 0) >= thresholds["disk_crit"] else "#F59E0B" if float(d.get("percent") or 0) >= thresholds["disk_warn"] else "#22C55E",
                }
                for d in disks
            ],
        }

    if wtype == "bar_top_processes":
        top_mem = (payload.get("processes") or {}).get("top_memory") or []
        return {
            "kind": "bars",
            "max_val": max((_proc_mem_pct(p) for p in top_mem), default=10.0) or 10.0,
            "items": [
                {
                    "label": f"{p.get('name', '?')} ({p.get('pid', '')})",
                    "value": _proc_mem_pct(p),
                    "display": f"{_proc_mem_pct(p):.1f}% ({_format_bytes(p.get('rss_bytes', 0))})" if p.get("rss_bytes") else f"{_proc_mem_pct(p):.1f}%",
                    "color": "#A78BFA",
                }
                for p in top_mem[:8]
            ],
        }

    if wtype == "traffic_light_services":
        monitored = json.loads(target.get("monitored_services_json") or "[]")
        svcs = payload.get("services") or []
        svc_map = {str(s.get("name", "")).casefold(): s for s in svcs if isinstance(s, dict)}
        chosen = monitored or [str(s.get("name", "")) for s in svcs[:12] if s.get("name")]
        return {
            "kind": "lights",
            "empty_text": "Nenhum serviço reportado.",
            "items": [
                {
                    "label": f"{name}: {(svc_map.get(name.casefold()) or {}).get('status', 'ausente')}",
                    "color": "#22C55E" if str((svc_map.get(name.casefold()) or {}).get("status", "")).lower() in ("running", "active", "ok") else "#EF4444",
                    "tooltip": target["machine_name"],
                }
                for name in chosen
            ],
        }

    # Séries temporais
    hours = int(widget.get("window_hours") or 24)
    since_iso = (datetime.now(timezone.utc) - timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ")
    with open_telemetry_db(db_path) as tconn:
        samples = [
            dict(r)
            for r in tconn.execute(
                "SELECT * FROM telemetry_samples WHERE machine_id=? AND collected_at>=? ORDER BY collected_at ASC LIMIT 240",
                (mid, since_iso),
            ).fetchall()
        ]
    labels = [_format_local_time_label(s["collected_at"], hours) for s in samples]
    if wtype == "line_resources":
        crit_d = resolve_critical_disk(latest, target.get("monitoring_rules_json"))
        return {
            "kind": "line",
            "labels": labels,
            "x_title": "Hora do sistema",
            "y_max": 100,
            "series": [
                {"name": "CPU %", "color": "#38BDF8", "values": [s["cpu_percent"] for s in samples]},
                {"name": "RAM %", "color": "#A78BFA", "values": [s["ram_percent"] for s in samples]},
                {"name": f"Disco ({crit_d['mountpoint']}) %", "color": "#F59E0B", "values": [s["disk_max_percent"] for s in samples]},
            ],
        }
    if wtype == "line_tcp":
        return {
            "kind": "line",
            "labels": labels,
            "x_title": "Hora do sistema",
            "series": [
                {"name": "ESTABLISHED", "color": "#22C55E", "values": [s["tcp_established"] for s in samples]},
                {"name": "LISTEN", "color": "#38BDF8", "values": [s["tcp_listen"] for s in samples]},
                {"name": "TIME_WAIT", "color": "#F59E0B", "values": [s["tcp_time_wait"] for s in samples]},
                {"name": "CLOSE_WAIT", "color": "#EF4444", "values": [s["tcp_close_wait"] for s in samples]},
            ],
        }
    if wtype == "line_network":
        net_unit, net_div = _select_network_rate_unit(
            [s["net_rx_bps"] for s in samples] + [s["net_tx_bps"] for s in samples]
        )
        return {
            "kind": "line",
            "labels": labels,
            "x_title": "Hora do sistema",
            "series": [
                {"name": f"RX ({net_unit})", "color": "#22C55E", "values": [round(float(s["net_rx_bps"] or 0) / net_div, 2) for s in samples]},
                {"name": f"TX ({net_unit})", "color": "#38BDF8", "values": [round(float(s["net_tx_bps"] or 0) / net_div, 2) for s in samples]},
            ],
        }
    return {"kind": "lights", "items": []}


def _resolve_nagvis_markers_render(
    markers: list[dict[str, Any]],
    client_machines: list[dict[str, Any]],
    client_snmp: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    by_mid = {int(m["machine_id"]): m for m in client_machines}
    by_snmp = {str(s["target_name"]).casefold(): s for s in client_snmp}
    resolved = []
    for m in markers:
        status = "OFFLINE"
        metric_short = ""
        tooltip = m["label"]
        if m["kind"] == "machine":
            target = by_mid.get(m.get("machine_id"))
            if target:
                status = target["effective_status"]
                if target["latest"]:
                    lt = target["latest"]
                    metric_short = f"CPU {lt['cpu_percent']:.0f}% · RAM {lt['ram_percent']:.0f}%"
                    tooltip = f"{target['machine_name']} ({status}) · CPU {lt['cpu_percent']:.1f}% · RAM {lt['ram_percent']:.1f}% · Disco {lt['disk_max_percent']:.1f}% · Uptime {_format_uptime(lt['uptime_seconds'])}"
                else:
                    tooltip = f"{target['machine_name']} ({status})"
        elif m["kind"] == "service":
            target = by_mid.get(m.get("machine_id"))
            svc_req = str(m.get("service_name") or "").strip()
            if target and target["latest"]:
                payload = json.loads(target["latest"].get("payload_json") or "{}")
                svcs = payload.get("services") or []
                found = next((s for s in svcs if str(s.get("name", "")).casefold() == svc_req.casefold()), None)
                if found and str(found.get("status", "")).lower() in ("running", "active", "ok"):
                    status = "OK"
                    metric_short = "ativo"
                else:
                    status = "CRIT"
                    metric_short = (found.get("status") if found else "ausente")
                tooltip = f"{target['machine_name']} · Serviço {svc_req}: {metric_short}"
            else:
                status = "OFFLINE"
                tooltip = f"Serviço {svc_req}: sem telemetria"
        elif m["kind"] == "snmp":
            snmp = by_snmp.get(str(m.get("snmp_target_name") or "").casefold())
            if snmp:
                status = snmp["status"]
                metric_short = f"UP {snmp['interfaces_up']} / DN {snmp['interfaces_down']}"
                tooltip = f"{snmp['target_name']} ({snmp['target_host']}) · {status} · Uptime {_format_uptime(snmp['sys_uptime_seconds'])}"
        color = STATUS_META.get(status, ("", "#94A3B8", ""))[1]
        resolved.append({**m, "status": status, "color": color, "metric_short": metric_short, "tooltip": tooltip})
    return resolved


def _render_custom_dashboards_tab(
    st,
    db_ctx,
    db_path,
    user: dict[str, Any],
    clients: list,
    company_label,
    get_fernet,
    audit_event,
    palette: dict[str, str],
    can_edit_monitoring: bool,
    is_admin_user: bool,
    enriched: list[dict[str, Any]],
    snmp_rows: list[dict[str, Any]],
    allowed_client_ids: set[int] | None = None,
    fullscreen_mode: bool = False,
) -> None:
    if not clients:
        st.info("Nenhum cliente acessível para configurar dashboards.")
        return

    client_choices = {f"{company_label(c)} (#{c['id']})": int(c["id"]) for c in clients}
    client_label_by_id = {cid: lbl for lbl, cid in client_choices.items()}

    if fullscreen_mode:
        fs_cid = st.session_state.get("dash_fullscreen_client_id")
        if fs_cid in client_label_by_id:
            client_id = int(fs_cid)
            selected_client_label = client_label_by_id[client_id]
        else:
            selected_client_label = next(iter(client_choices))
            client_id = client_choices[selected_client_label]
        rotation_active = bool(st.session_state.get("dash_fullscreen_rotation", False))
        rotation_interval = int(st.session_state.get("dash_fullscreen_rot_sec", 30))
        dash_refresh_label = str(st.session_state.get("dash_fullscreen_refresh_label", DEFAULT_PANEL_REFRESH_LABEL))
        _fs_sec = PANEL_REFRESH_OPTIONS.get(dash_refresh_label, 60)
        dash_refresh_delta = timedelta(seconds=int(_fs_sec)) if _fs_sec else None
    else:
        top1, top2, top3, top4, top5 = st.columns([2.0, 1.2, 1.1, 1.3, 1.0])
        selected_client_label = top1.selectbox("Cliente do Dashboard", list(client_choices), key="dash_selected_client")
        client_id = client_choices[selected_client_label]

    client_machines = [m for m in enriched if int(m["client_id"]) == client_id]
    client_snmp = [s for s in snmp_rows if int(s["client_id"]) == client_id]

    with db_ctx() as conn:
        pages = list_client_dashboards(conn, client_id)

    can_edit = bool(can_edit_monitoring or is_admin_user)
    if not fullscreen_mode:
        rotation_active = top2.toggle("Visualização rotativa", value=False, key=f"dash_rot_active_{client_id}")
        default_rot = int(pages[0]["rotation_seconds"]) if pages else 30
        rot_idx = ROTATION_OPTIONS.index(default_rot) if default_rot in ROTATION_OPTIONS else 2
        rotation_interval = top3.selectbox(
            "Tempo de rotação (segundos)",
            list(ROTATION_OPTIONS),
            index=rot_idx,
            key=f"dash_rot_sec_{client_id}",
        )
        dash_refresh_label, dash_refresh_delta = _select_panel_refresh_delta(top4, key=f"dash_refresh_interval_{client_id}")
        top5.markdown("<div style='height:27px'></div>", unsafe_allow_html=True)
        if top5.button(
            "Tela cheia",
            key=f"dash_enter_fs_top_{client_id}",
            type="secondary",
            width="stretch",
            disabled=not pages,
            help="Abrir este painel ou a visualização rotativa em tela cheia",
        ):
            st.session_state["dash_fullscreen_active"] = True
            st.session_state["dash_fullscreen_client_id"] = client_id
            st.session_state["dash_fullscreen_rotation"] = bool(rotation_active)
            st.session_state["dash_fullscreen_rot_sec"] = int(rotation_interval)
            st.session_state["dash_fullscreen_refresh_label"] = dash_refresh_label
            st.session_state["dash_fullscreen_trigger_js"] = "enter"
            st.rerun()

    if fullscreen_mode:
        fs_bar1, fs_bar2, fs_bar3 = st.columns([3.4, 1.3, 1.3])
        mode_badge = (
            f"Visualização rotativa ({rotation_interval}s)"
            if rotation_active
            else f"Painel único · Atualização: {dash_refresh_label}"
        )
        fs_bar1.markdown(
            f"<div style='display:flex;align-items:center;gap:10px;padding:4px 0;'>"
            f"<span style='font-size:15px;font-weight:700;color:{palette['text']};'>{html.escape(selected_client_label)}</span>"
            f"<span style='font-size:12px;padding:3px 9px;border-radius:999px;background:{palette['surface']};"
            f"border:1px solid {palette['border']};color:{palette['muted']};'>{html.escape(mode_badge)}</span>"
            f"</div>",
            unsafe_allow_html=True,
        )
        if len(pages) > 1:
            toggle_rot_label = "Pausar rotação" if rotation_active else "Iniciar rotação"
            if fs_bar2.button(toggle_rot_label, key=f"dash_fs_toggle_rot_{client_id}", width="stretch"):
                st.session_state["dash_fullscreen_rotation"] = not rotation_active
                st.rerun()
        if fs_bar3.button("Sair da tela cheia", key=f"dash_exit_fs_{client_id}", type="primary", width="stretch"):
            st.session_state["dash_fullscreen_active"] = False
            st.session_state["dash_fullscreen_trigger_js"] = "exit"
            st.rerun()

    if can_edit and not fullscreen_mode:
        with st.expander("Criar nova página de dashboard para este cliente", expanded=not pages):
            with st.form(f"create_dash_form_{client_id}"):
                c1, c2, c3, c4 = st.columns([2.2, 1.4, 1.2, 1.2])
                new_dash_name = c1.text_input("Nome da página", placeholder="Ex.: NOC Geral ou Planta Datacenter")
                new_dash_type_label = c2.selectbox("Tipo de página", ["Grade", "Mapa"])
                new_dash_rot_en = c3.checkbox("Incluir na rotação", value=True)
                new_dash_rot_sec = c4.selectbox("Tempo padrão (s)", list(ROTATION_OPTIONS), index=2)
                if st.form_submit_button("Criar página de dashboard", type="primary"):
                    if not new_dash_name.strip():
                        st.error("Informe um nome para a página.")
                    else:
                        dtype = "nagvis" if new_dash_type_label == "Mapa" else "grid"
                        first_mid = int(client_machines[0]["machine_id"]) if client_machines else None
                        init_layout = build_default_grid_layout(first_mid) if dtype == "grid" else []
                        with db_ctx() as conn:
                            new_id = create_client_dashboard(
                                conn,
                                client_id,
                                new_dash_name.strip(),
                                dashboard_type=dtype,
                                rotation_enabled=bool(new_dash_rot_en),
                                rotation_seconds=int(new_dash_rot_sec),
                                layout=init_layout,
                                created_by=user["username"],
                            )
                        audit_event("CREATE_DASHBOARD", "dashboard", new_id, {"client_id": client_id, "type": dtype})
                        st.session_state[f"dash_active_page_{client_id}"] = new_id
                        st.success("Página de dashboard criada.")
                        st.rerun()

    if not pages:
        st.info("Este cliente ainda não possui páginas de dashboard. Crie uma acima (Grade ou Mapa).")
        return

    # Visualização rotativa automática via st.fragment
    if rotation_active:
        rot_pages = [p for p in pages if p["rotation_enabled"]] or pages
        rot_key = f"dash_rot_idx_{client_id}"
        if rot_key not in st.session_state:
            st.session_state[rot_key] = 0

        @st.fragment(run_every=timedelta(seconds=int(rotation_interval)))
        def _rotating_viewer():
            live_enriched, live_snmp = _load_enriched_monitoring_data(db_ctx, db_path, allowed_client_ids)
            live_cm = [m for m in live_enriched if int(m["client_id"]) == client_id]
            live_cs = [s for s in live_snmp if int(s["client_id"]) == client_id]
            idx = int(st.session_state.get(rot_key, 0)) % len(rot_pages)
            active_page = rot_pages[idx]
            st.session_state[rot_key] = (idx + 1) % len(rot_pages)
            st.info(
                f"Modo rotativo ativo ({rotation_interval}s) · Página {idx + 1} de {len(rot_pages)}: "
                f"**{active_page['name']}** · Atualizado às {datetime.now().astimezone().strftime('%H:%M:%S')}"
            )
            if active_page["dashboard_type"] == "grid":
                layout_items = normalize_dashboard_layout(active_page["layout_json"])
                widgets_payload = [
                    {**w, "data": _build_widget_render_data(w, live_cm, live_cs, db_path)}
                    for w in layout_items
                ]
                get_grafana_grid_component()(
                    data={"editable": False, "palette": palette, "widgets": widgets_payload},
                    key=f"rot_grid_{active_page['id']}_{idx}_{'fs' if fullscreen_mode else 'norm'}",
                )
            else:
                bg_url = (
                    f"data:{active_page['background_image_mime']};base64,{active_page['background_image_b64']}"
                    if active_page.get("background_image_b64") and active_page.get("background_image_mime")
                    else ""
                )
                markers_res = _resolve_nagvis_markers_render(
                    normalize_nagvis_markers(active_page["markers_json"]),
                    live_cm,
                    live_cs,
                )
                get_nagvis_map_component()(
                    data={"editable": False, "palette": palette, "bg_data_url": bg_url, "markers": markers_res},
                    key=f"rot_nv_{active_page['id']}_{idx}_{'fs' if fullscreen_mode else 'norm'}",
                )

        _rotating_viewer()
        return

    # Seletor de página normal + modo edição
    page_map = {
        f"{p['page_order'] + 1}. {p['name']} ({'Mapa' if p['dashboard_type'] == 'nagvis' else 'Grade'})": p
        for p in pages
    }
    p_labels = list(page_map.keys())
    saved_pid = st.session_state.get(f"dash_active_page_{client_id}")
    default_p_idx = next((i for i, p in enumerate(pages) if p["id"] == saved_pid), 0)
    if fullscreen_mode:
        active_page = pages[default_p_idx]
        did = int(active_page["id"])
        edit_mode = False
        st.markdown(f"**{active_page['name']}**")
    else:
        sel_col, edit_col, fs_col = st.columns([3.0, 1.3, 1.0])
        selected_page_label = sel_col.selectbox("Página do dashboard", p_labels, index=default_p_idx, key=f"dash_page_sel_{client_id}")
        active_page = page_map[selected_page_label]
        did = int(active_page["id"])
        st.session_state[f"dash_active_page_{client_id}"] = did
        edit_mode = edit_col.toggle("Editar layout / itens", value=False, key=f"dash_edit_mode_{did}") if can_edit else False
        fs_col.markdown("<div style='height:27px'></div>", unsafe_allow_html=True)
        if fs_col.button("Painel em tela cheia", key=f"dash_enter_fs_single_{did}", width="stretch"):
            st.session_state["dash_fullscreen_active"] = True
            st.session_state["dash_fullscreen_client_id"] = client_id
            st.session_state["dash_fullscreen_rotation"] = False
            st.session_state["dash_fullscreen_rot_sec"] = int(rotation_interval)
            st.session_state["dash_fullscreen_refresh_label"] = dash_refresh_label
            st.session_state["dash_fullscreen_trigger_js"] = "enter"
            st.rerun()

    if edit_mode:
        with st.expander("Configurações da página (nome, ordem, rotação, exclusão)", expanded=False):
            with st.form(f"dash_meta_form_{did}"):
                mc1, mc2, mc3, mc4 = st.columns([2.2, 1, 1.2, 1.2])
                ed_name = mc1.text_input("Nome da página", value=active_page["name"])
                ed_order = mc2.number_input("Ordem", min_value=0, max_value=999, value=int(active_page["page_order"]), step=1)
                ed_rot_en = mc3.checkbox("Participa da rotação", value=bool(active_page["rotation_enabled"]))
                curr_rs = int(active_page["rotation_seconds"] or 30)
                ed_rot_sec = mc4.selectbox("Tempo sugerido (s)", list(ROTATION_OPTIONS), index=ROTATION_OPTIONS.index(curr_rs) if curr_rs in ROTATION_OPTIONS else 2)
                if st.form_submit_button("Salvar configurações da página", type="primary"):
                    with db_ctx() as conn:
                        update_client_dashboard(
                            conn,
                            did,
                            name=ed_name,
                            page_order=int(ed_order),
                            rotation_enabled=bool(ed_rot_en),
                            rotation_seconds=int(ed_rot_sec),
                        )
                    audit_event("UPDATE_DASHBOARD_META", "dashboard", did, {"client_id": client_id})
                    st.success("Configurações da página atualizadas.")
                    st.rerun()
            if st.button("Excluir esta página de dashboard", key=f"del_dash_{did}"):
                with db_ctx() as conn:
                    delete_client_dashboard(conn, did)
                audit_event("DELETE_DASHBOARD", "dashboard", did, {"client_id": client_id})
                st.warning("Página excluída.")
                st.rerun()

    # Renderização por tipo: Grade Grafana OU Mapa NagVis
    if active_page["dashboard_type"] == "grid":
        layout_items = normalize_dashboard_layout(active_page["layout_json"])
        if edit_mode:
            with st.expander("Adicionar qualquer item monitorado como gráfico no dashboard", expanded=False):
                st.caption(
                    "Lista alimentada automaticamente com o que os agentes coletaram nas máquinas (sistema, discos, serviços Linux/Windows, processos, interfaces de rede) e nas varreduras SNMP padrão (sistema e interfaces IF-MIB) e personalizada (OIDs/MIBs GET e WALK)."
                )
                with db_ctx() as conn:
                    discovered_items = discover_client_monitoring_items(
                        client_machines,
                        client_snmp,
                        main_conn=conn,
                        fernet=get_fernet(),
                    )
                n_mach_items = sum(1 for it in discovered_items if it["category"] in ("system_metric", "disk", "service", "process", "net_interface", "local_plugin"))
                n_snmp_std = sum(1 for it in discovered_items if it["category"] in ("snmp_metric", "snmp_interface"))
                n_snmp_cust = sum(1 for it in discovered_items if it["category"] == "snmp_oid")
                st.info(
                    f"Itens descobertos pelos agentes neste cliente: **{len(discovered_items)}** no total "
                    f"(**{n_mach_items}** em máquinas · **{n_snmp_std}** em SNMP padrão/interfaces · **{n_snmp_cust}** em SNMP personalizado/MIBs)."
                )

                manual_mode = st.checkbox(
                    "Informar item manualmente (avançado / antes da primeira coleta)",
                    value=not discovered_items,
                    key=f"cm_manual_{did}",
                )
                cm_mid = None
                cm_snmp_target = ""
                cm_source = "system_metric"
                cm_key = ""
                cm_unit = ""
                suggested_title = "Métrica"
                suggested_style = "gauge"
                selected_uid = "manual"

                if not manual_mode and discovered_items:
                    all_targets = sorted({it["target_label"] for it in discovered_items})
                    cat_order = [
                        ("all", "Todas as categorias descobertas"),
                        ("system_metric", "Máquina · Métricas de Sistema"),
                        ("disk", "Máquina · Discos / Partições"),
                        ("service", "Máquina · Serviços Linux/Windows"),
                        ("process", "Máquina · Processos descobertos"),
                        ("net_interface", "Máquina · Interfaces de Rede"),
                        ("local_plugin", "Máquina · Plugins Locais"),
                        ("snmp_metric", "SNMP Padrão · Sistema / Contadores"),
                        ("snmp_interface", "SNMP Padrão · Interfaces descobertas"),
                        ("snmp_oid", "SNMP Personalizado · OIDs / Perfis MIB"),
                    ]
                    present_cats = {it["category"] for it in discovered_items}
                    avail_cats = [c for c in cat_order if c[0] == "all" or c[0] in present_cats]

                    fc1, fc2, fc3 = st.columns([2, 1.8, 1.6])
                    sel_target_flt = fc1.selectbox(
                        "Filtrar por máquina ou equipamento SNMP",
                        ["Todos os alvos", *all_targets],
                        key=f"cm_flt_target_{did}",
                    )
                    sel_cat_flt = fc2.selectbox(
                        "Filtrar por origem/categoria",
                        [c[0] for c in avail_cats],
                        format_func=lambda k: dict(avail_cats)[k],
                        key=f"cm_flt_cat_{did}",
                    )
                    search_txt = fc3.text_input(
                        "Buscar item (serviço, disco, interface, OID...)",
                        value="",
                        placeholder="Ex.: postgres, C:, ether1, toner...",
                        key=f"cm_flt_q_{did}",
                    ).strip().casefold()

                    filtered_items = [
                        it for it in discovered_items
                        if (sel_target_flt == "Todos os alvos" or it["target_label"] == sel_target_flt)
                        and (sel_cat_flt == "all" or it["category"] == sel_cat_flt)
                        and (
                            not search_txt
                            or search_txt in it["item_name"].casefold()
                            or search_txt in it["target_label"].casefold()
                            or search_txt in it["source_key"].casefold()
                            or search_txt in it["detail"].casefold()
                        )
                    ]

                    if not filtered_items:
                        st.warning("Nenhum item descoberto corresponde aos filtros atuais. Ajuste a busca ou limpe os filtros.")
                    else:
                        item_by_uid = {it["uid"]: it for it in filtered_items}
                        sel_col_it, sel_col_st = st.columns([3.2, 1.6])
                        selected_uid = sel_col_it.selectbox(
                            f"Item monitorado encontrado pelos agentes ({len(filtered_items)} disponíveis)",
                            list(item_by_uid.keys()),
                            format_func=lambda u: (
                                f"[{item_by_uid[u]['target_label']}] {item_by_uid[u]['category_label']} · "
                                f"{item_by_uid[u]['item_name']} — Atual: {item_by_uid[u]['current_display']}"
                            ),
                            key=f"cm_disc_item_{did}",
                        )
                        chosen_it = item_by_uid[selected_uid]
                        cm_mid = chosen_it["machine_id"]
                        cm_snmp_target = chosen_it["snmp_target_name"]
                        cm_source = chosen_it["source_kind"]
                        cm_key = chosen_it["source_key"]
                        cm_unit = chosen_it["unit"]
                        suggested_title = chosen_it["suggested_title"]
                        suggested_style = chosen_it["suggested_style"]
                        style_keys = list(CUSTOM_CHART_STYLES.keys())
                        def_st_idx = style_keys.index(suggested_style) if suggested_style in style_keys else 0
                        cm_style = sel_col_st.selectbox(
                            "Tipo de gráfico no dashboard",
                            style_keys,
                            index=def_st_idx,
                            format_func=lambda k: CUSTOM_CHART_STYLES[k],
                            key=f"cm_style_{did}_{abs(hash(selected_uid)) % 100000}",
                        )
                        st.caption(
                            f"Valor atual trazido pelo agente: **{chosen_it['current_display']}**"
                            + (f" · {chosen_it['detail']}" if chosen_it.get("detail") else "")
                        )
                else:
                    cm_machines = {f"ID{int(m['client_machine_number']):04d} · {m['machine_name']}": m for m in client_machines}
                    cm_c1, cm_c2, cm_c3 = st.columns([2, 2, 1.5])
                    cm_source = cm_c1.selectbox(
                        "Origem do item monitorado",
                        ["system_metric", "disk", "service", "process", "net_interface", "snmp_metric", "snmp_interface", "snmp_oid"],
                        format_func=lambda k: {
                            "system_metric": "Métrica de Sistema (CPU/RAM/Rede/TCP/Processos)",
                            "disk": "Disco / Partição específica",
                            "service": "Serviço Linux/Windows específico",
                            "process": "Processo (nome|cpu ou nome|mem)",
                            "net_interface": "Interface de Rede da Máquina",
                            "snmp_metric": "Métrica SNMP Padrão",
                            "snmp_interface": "Interface SNMP (nome|status, in_mb, out_mb)",
                            "snmp_oid": "OID / MIB Personalizado SNMP",
                        }[k],
                        key=f"cm_src_{did}",
                    )
                    cm_style = cm_c2.selectbox(
                        "Tipo de gráfico no dashboard",
                        list(CUSTOM_CHART_STYLES.keys()),
                        format_func=lambda k: CUSTOM_CHART_STYLES[k],
                        key=f"cm_style_man_{did}",
                    )
                    if cm_source in ("system_metric", "disk", "service", "process", "net_interface"):
                        if cm_machines:
                            sel_mlbl = cm_c3.selectbox("Máquina", list(cm_machines.keys()), key=f"cm_mach_{did}")
                            cm_mid = int(cm_machines[sel_mlbl]["machine_id"])
                        else:
                            cm_c3.info("Sem agente neste cliente.")
                        if cm_source == "system_metric":
                            cm_key = st.selectbox("Métrica", list(SYSTEM_METRIC_CATALOG.keys()), format_func=lambda k: SYSTEM_METRIC_CATALOG[k]["label"], key=f"cm_key_sys_{did}")
                            cm_unit = str(SYSTEM_METRIC_CATALOG[cm_key].get("unit", ""))
                        else:
                            cm_key = st.text_input("Chave do item (ex.: /, postgresql, postgres|cpu, eth0|bytes_recv)", key=f"cm_key_man_{did}")
                            cm_unit = "%" if cm_source in ("disk", "process") else ""
                    else:
                        snmp_names = [s["target_name"] for s in client_snmp]
                        cm_snmp_target = cm_c3.selectbox("Dispositivo SNMP", snmp_names, key=f"cm_snmp_t_{did}") if snmp_names else cm_c3.text_input("Nome do dispositivo SNMP", key=f"cm_snmp_t_txt_{did}")
                        cm_key = st.text_input("Métrica / Interface / Rótulo do OID ou MIB", key=f"cm_key_snmp_man_{did}")
                    suggested_title = f"{cm_key or 'Métrica'} ({CUSTOM_CHART_STYLES[cm_style].split()[0]})"

                cm_f1, cm_f2, cm_f3, cm_f4, cm_f5 = st.columns([2.2, 1, 1, 1, 1.3])
                cm_title = cm_f1.text_input(
                    "Título do gráfico",
                    value=suggested_title,
                    key=f"cm_title_{did}_{abs(hash(selected_uid)) % 100000}",
                )
                cm_cols = cm_f2.number_input("Largura (2-12)", 2, 12, 4, key=f"cm_w_{did}")
                cm_rows = cm_f3.number_input("Altura (1-6)", 1, 6, 2, key=f"cm_h_{did}")
                cm_warn = cm_f4.text_input("Warn (opc.)", value="", key=f"cm_warn_{did}")
                cm_crit = cm_f5.text_input("Crit (opc.)", value="", key=f"cm_crit_{did}")
                if st.button("Adicionar item monitorado ao dashboard", type="primary", key=f"cm_add_btn_{did}"):
                    if not cm_key.strip():
                        st.error("Selecione ou informe o item monitorado.")
                    else:
                        max_y = max((item["y"] + item["h"] for item in layout_items), default=0)
                        try:
                            w_num = float(cm_warn.replace(",", ".")) if cm_warn.strip() else None
                            c_num = float(cm_crit.replace(",", ".")) if cm_crit.strip() else None
                        except ValueError:
                            w_num, c_num = None, None
                        layout_items.append(
                            {
                                "id": f"w_{uuid.uuid4().hex[:8]}",
                                "type": "custom_metric",
                                "title": cm_title.strip() or cm_key.strip(),
                                "machine_id": cm_mid,
                                "window_hours": 24,
                                "x": 0,
                                "y": max_y,
                                "w": int(cm_cols),
                                "h": int(cm_rows),
                                "chart_style": cm_style,
                                "source_kind": cm_source,
                                "source_key": cm_key.strip(),
                                "snmp_target_name": cm_snmp_target.strip(),
                                "unit": cm_unit,
                                "warn_threshold": w_num,
                                "crit_threshold": c_num,
                            }
                        )
                        with db_ctx() as conn:
                            update_client_dashboard(conn, did, layout=layout_items)
                        audit_event("ADD_DASHBOARD_WIDGET", "dashboard", did, {"widget_type": "custom_metric", "source_kind": cm_source, "source_key": cm_key.strip(), "chart_style": cm_style})
                        st.success("Gráfico personalizado adicionado ao dashboard.")
                        st.rerun()

            with st.expander("Adicionar painel pronto (modelos rápidos)", expanded=False):
                m_choices = {"(Cliente inteiro / 1ª máquina)": None}
                for m in client_machines:
                    m_choices[f"ID{int(m['client_machine_number']):04d} · {m['machine_name']}"] = int(m["machine_id"])
                with st.form(f"add_widget_form_{did}"):
                    wc1, wc2, wc3 = st.columns([2, 2, 1.5])
                    preset_types = [k for k in WIDGET_TYPES.keys() if k != "custom_metric"]
                    w_type = wc1.selectbox("Tipo de visualização", preset_types, format_func=lambda k: WIDGET_TYPES[k])
                    w_machine_lbl = wc2.selectbox("Máquina alvo", list(m_choices.keys()))
                    w_title = wc3.text_input("Título personalizado (opcional)")
                    wd1, wd2, wd3 = st.columns(3)
                    w_cols = wd1.slider("Largura inicial (colunas de 12)", 2, 12, 4)
                    w_rows = wd2.slider("Altura inicial (linhas)", 1, 6, 2)
                    w_win = wd3.selectbox("Janela histórica (para lineares)", list(WINDOW_OPTIONS.keys()), index=2)
                    if st.form_submit_button("Adicionar painel", type="primary"):
                        max_y = max((item["y"] + item["h"] for item in layout_items), default=0)
                        layout_items.append(
                            {
                                "id": f"w_{uuid.uuid4().hex[:8]}",
                                "type": w_type,
                                "title": w_title.strip() or WIDGET_TYPES[w_type],
                                "machine_id": m_choices[w_machine_lbl],
                                "window_hours": WINDOW_OPTIONS[w_win],
                                "x": 0,
                                "y": max_y,
                                "w": int(w_cols),
                                "h": int(w_rows),
                            }
                        )
                        with db_ctx() as conn:
                            update_client_dashboard(conn, did, layout=layout_items)
                        audit_event("ADD_DASHBOARD_WIDGET", "dashboard", did, {"widget_type": w_type})
                        st.success("Painel adicionado ao dashboard.")
                        st.rerun()

        if edit_mode:
            st.caption("Atualização automática pausada durante o modo de edição.")
            widgets_payload = [
                {**w, "data": _build_widget_render_data(w, client_machines, client_snmp, db_path)}
                for w in layout_items
            ]
            grid_result = get_grafana_grid_component()(
                data={"editable": True, "palette": palette, "widgets": widgets_payload},
                key=f"grafana_grid_{did}_edit",
                on_layout_saved_change=lambda: None,
            )
            if getattr(grid_result, "layout_saved", None) is not None:
                new_layout = normalize_dashboard_layout(grid_result.layout_saved)
                with db_ctx() as conn:
                    update_client_dashboard(conn, did, layout=new_layout)
                audit_event("SAVE_DASHBOARD_LAYOUT", "dashboard", did, {"widgets_count": len(new_layout)})
                st.success("Layout arrastado/redimensionado salvo no banco de dados.")
                st.rerun()
        else:
            @st.fragment(run_every=dash_refresh_delta)
            def _live_grid_view():
                live_enriched, live_snmp = _load_enriched_monitoring_data(db_ctx, db_path, allowed_client_ids)
                live_cm = [m for m in live_enriched if int(m["client_id"]) == client_id]
                live_cs = [s for s in live_snmp if int(s["client_id"]) == client_id]
                st.caption(
                    f"Última atualização: {datetime.now().astimezone().strftime('%H:%M:%S')} · "
                    f"Intervalo: {dash_refresh_label}"
                )
                widgets_payload = [
                    {**w, "data": _build_widget_render_data(w, live_cm, live_cs, db_path)}
                    for w in layout_items
                ]
                get_grafana_grid_component()(
                    data={"editable": False, "palette": palette, "widgets": widgets_payload},
                    key=f"grafana_grid_{did}_view",
                )
            _live_grid_view()
    else:
        markers = normalize_nagvis_markers(active_page["markers_json"])
        if edit_mode:
            bg_col, mk_col = st.columns([1.2, 2])
            with bg_col:
                with st.expander("Imagem de fundo (planta / topologia)", expanded=not active_page.get("background_image_b64")):
                    up = st.file_uploader("Enviar imagem PNG, JPEG ou WebP (até 4 MB)", type=["png", "jpg", "jpeg", "webp"], key=f"nv_bg_up_{did}")
                    if up is not None and st.button("Salvar imagem de fundo", key=f"nv_bg_save_{did}", type="primary"):
                        try:
                            mime, b64 = validate_background_image(up.getvalue())
                            with db_ctx() as conn:
                                update_client_dashboard(conn, did, background_image_mime=mime, background_image_b64=b64)
                            audit_event("UPLOAD_NAGVIS_BACKGROUND", "dashboard", did, {"mime": mime})
                            st.success("Imagem de fundo salva.")
                            st.rerun()
                        except ValueError as exc:
                            st.error(str(exc))
            with mk_col:
                with st.expander("Adicionar ou remover marcadores de status", expanded=False):
                    m_choices = {f"ID{int(m['client_machine_number']):04d} · {m['machine_name']}": int(m["machine_id"]) for m in client_machines}
                    snmp_names = [s["target_name"] for s in client_snmp]
                    with st.form(f"add_nv_marker_{did}"):
                        kc1, kc2 = st.columns(2)
                        m_kind = kc1.selectbox("Tipo do marcador", ["machine", "service", "snmp"], format_func=lambda k: {"machine": "Máquina", "service": "Serviço de máquina", "snmp": "Dispositivo SNMP"}[k])
                        m_label = kc2.text_input("Rótulo no mapa", placeholder="Ex.: Firewall Principal ou DB-01")
                        sel_mid = None
                        sel_svc = ""
                        sel_snmp = ""
                        if m_kind in ("machine", "service"):
                            if m_choices:
                                sel_mid = m_choices[st.selectbox("Máquina vinculada", list(m_choices.keys()))]
                            if m_kind == "service":
                                sel_svc = st.text_input("Nome exato do serviço", placeholder="ex.: postgresql")
                        else:
                            sel_snmp = st.selectbox("Dispositivo SNMP", snmp_names) if snmp_names else st.text_input("Nome do alvo SNMP")
                        if st.form_submit_button("Adicionar marcador ao mapa", type="primary"):
                            markers.append(
                                {
                                    "id": f"mk_{uuid.uuid4().hex[:8]}",
                                    "kind": m_kind,
                                    "label": m_label.strip() or sel_svc or sel_snmp or "Item",
                                    "machine_id": sel_mid,
                                    "service_name": sel_svc.strip(),
                                    "snmp_target_name": sel_snmp.strip(),
                                    "x_pct": 50.0,
                                    "y_pct": 50.0,
                                }
                            )
                            with db_ctx() as conn:
                                update_client_dashboard(conn, did, markers=markers)
                            audit_event("ADD_NAGVIS_MARKER", "dashboard", did, {"kind": m_kind})
                            st.success("Marcador adicionado! Arraste-o sobre a imagem e clique em Salvar posições.")
                            st.rerun()
                    if markers:
                        del_map = {f"{mk['label']} ({mk['kind']} · {mk['x_pct']}%, {mk['y_pct']}%)": mk["id"] for mk in markers}
                        del_sel = st.selectbox("Remover marcador existente", list(del_map.keys()), key=f"nv_del_sel_{did}")
                        if st.button("Remover marcador selecionado", key=f"nv_del_btn_{did}"):
                            rem_id = del_map[del_sel]
                            markers = [mk for mk in markers if mk["id"] != rem_id]
                            with db_ctx() as conn:
                                update_client_dashboard(conn, did, markers=markers)
                            st.warning("Marcador removido.")
                            st.rerun()

        bg_url = (
            f"data:{active_page['background_image_mime']};base64,{active_page['background_image_b64']}"
            if active_page.get("background_image_b64") and active_page.get("background_image_mime")
            else ""
        )
        if edit_mode:
            st.caption("Atualização automática pausada durante o modo de edição.")
            markers_resolved = _resolve_nagvis_markers_render(markers, client_machines, client_snmp)
            nv_result = get_nagvis_map_component()(
                data={"editable": True, "palette": palette, "bg_data_url": bg_url, "markers": markers_resolved},
                key=f"nagvis_map_{did}_edit",
                on_markers_saved_change=lambda: None,
            )
            if getattr(nv_result, "markers_saved", None) is not None:
                saved_markers = normalize_nagvis_markers(nv_result.markers_saved)
                with db_ctx() as conn:
                    update_client_dashboard(conn, did, markers=saved_markers)
                audit_event("SAVE_NAGVIS_MARKERS", "dashboard", did, {"markers_count": len(saved_markers)})
                st.success("Posições dos marcadores salvas no banco de dados.")
                st.rerun()
        else:
            @st.fragment(run_every=dash_refresh_delta)
            def _live_map_view():
                live_enriched, live_snmp = _load_enriched_monitoring_data(db_ctx, db_path, allowed_client_ids)
                live_cm = [m for m in live_enriched if int(m["client_id"]) == client_id]
                live_cs = [s for s in live_snmp if int(s["client_id"]) == client_id]
                st.caption(
                    f"Última atualização: {datetime.now().astimezone().strftime('%H:%M:%S')} · "
                    f"Intervalo: {dash_refresh_label}"
                )
                markers_resolved = _resolve_nagvis_markers_render(markers, live_cm, live_cs)
                get_nagvis_map_component()(
                    data={"editable": False, "palette": palette, "bg_data_url": bg_url, "markers": markers_resolved},
                    key=f"nagvis_map_{did}_view",
                )
            _live_map_view()


def render_monitoring_page(
    st,
    db_ctx,
    db_path,
    user: dict[str, Any],
    clients: list,
    company_label,
    get_fernet,
    audit_event,
    now_fn,
    palette: dict[str, str],
    can_edit_monitoring: bool,
    can_edit_machines: bool,
    is_admin_user: bool,
    allowed_client_ids: set[int] | None,
    public_app_url: str = "",
    can_access_reports: bool = False,
    build_report_pdf_fn=None,
    report_company_name: str = "",
    report_logo_bytes: bytes | None = None,
    custom_report_title: str = "",
) -> None:
    fs_trigger = st.session_state.pop("dash_fullscreen_trigger_js", None)
    if fs_trigger in ("enter", "exit"):
        try:
            _js_html = (
                "<script>try{const el=window.parent.document.documentElement;if(el&&el.requestFullscreen&&!window.parent.document.fullscreenElement){el.requestFullscreen().catch(()=>{});}}catch(e){}</script>"
                if fs_trigger == "enter"
                else "<script>try{if(window.parent.document.fullscreenElement&&window.parent.document.exitFullscreen){window.parent.document.exitFullscreen().catch(()=>{});}}catch(e){}</script>"
            )
            if hasattr(st, "iframe"):
                st.iframe(_js_html, height=0)
            else:
                import streamlit.components.v1 as _st_components
                _st_components.html(_js_html, height=0)
        except Exception:
            pass

    enriched, snmp_rows = _load_enriched_monitoring_data(db_ctx, db_path, allowed_client_ids)

    if st.session_state.get("dash_fullscreen_active"):
        st.markdown(
            """
            <style>
            [data-testid="stSidebar"], [data-testid="collapsedControl"],
            [data-testid="stHeader"], [data-testid="stToolbar"],
            [data-testid="stDecoration"], #MainMenu, footer {
                display: none !important;
            }
            .main .block-container, [data-testid="stMainBlockContainer"] {
                max-width: 100% !important;
                padding: 0.65rem 1.1rem 1rem 1.1rem !important;
            }
            </style>
            """,
            unsafe_allow_html=True,
        )
        _render_custom_dashboards_tab(
            st, db_ctx, db_path, user, clients, company_label, get_fernet, audit_event,
            palette, can_edit_monitoring, is_admin_user, enriched, snmp_rows,
            allowed_client_ids=allowed_client_ids,
            fullscreen_mode=True,
        )
        return

    st.subheader("Monitoramento, Dashboards, Telemetria e Inventário")
    st.caption(
        "Dashboards configuráveis (Grade/Mapa) com páginas rotativas por cliente, agentes Go multiplataforma com criptografia assimétrica individual, coleta SNMP v1/v2c/v3 e inventário de hardware."
    )

    tab_names = [
        "Dashboards Personalizados",
        "Painel Geral (Semáforos)",
        "Detalhes da Máquina",
        "Dispositivos SNMP",
    ]
    if can_edit_monitoring or is_admin_user:
        tab_names.append("Agentes, Chaves e SNMP")
    show_reports_tab = bool(can_access_reports and build_report_pdf_fn is not None)
    if show_reports_tab:
        tab_names.append("Relatórios de Monitoração")
    tabs = st.tabs(tab_names)

    # TAB 0: DASHBOARDS CONFIGURÁVEIS (GRADE / MAPA / ROTAÇÃO)
    with tabs[0]:
        _render_custom_dashboards_tab(
            st, db_ctx, db_path, user, clients, company_label, get_fernet, audit_event,
            palette, can_edit_monitoring, is_admin_user, enriched, snmp_rows,
            allowed_client_ids=allowed_client_ids,
        )

    # TAB 1: PAINEL GERAL / NOC / SEMÁFOROS
    with tabs[1]:
        refresh_col, auto_ref_col, filter_client_col, filter_status_col = st.columns([1.1, 1.5, 1.8, 1.4])
        if refresh_col.button("Atualizar painel", key="mon_refresh_now", width="stretch"):
            st.rerun()
        ov_refresh_label, ov_refresh_delta = _select_panel_refresh_delta(auto_ref_col, key="mon_refresh_interval_overview")
        client_names = sorted({item["client_label"] for item in enriched})
        selected_client_filter = filter_client_col.selectbox(
            "Filtrar por cliente", ["Todos os clientes", *client_names], key="mon_filter_client"
        )
        selected_status_filter = filter_status_col.selectbox(
            "Filtrar por estado",
            ["Todos", "OK", "WARN", "CRIT", "OFFLINE", "PENDING", "REVOKED"],
            key="mon_filter_status",
        )

        visible_static = [
            item
            for item in enriched
            if (selected_client_filter == "Todos os clientes" or item["client_label"] == selected_client_filter)
            and (selected_status_filter == "Todos" or item["effective_status"] == selected_status_filter)
        ]
        if (can_edit_monitoring or is_admin_user) and visible_static:
            with st.expander("Escolher qual item monitorado fica no semáforo de cada máquina", expanded=False):
                st.caption(
                    "Por padrão, cada semáforo exibe o status geral da máquina. Você pode vincular o semáforo de "
                    "qualquer máquina a um item específico (CPU, RAM, disco específico, serviço, processo, atualizações, logs de segurança ou SNMP)."
                )
                tl_mach_map = {
                    f"{it['client_label']} · ID{int(it['client_machine_number']):04d} · {it['machine_name']}": it
                    for it in visible_static
                }
                tl_sel_label = st.selectbox("Máquina", list(tl_mach_map.keys()), key="mon_tl_cfg_machine")
                tl_target = tl_mach_map[tl_sel_label]
                tl_mid = int(tl_target["machine_id"])
                tl_cid = int(tl_target["client_id"])
                tl_client_snmp = [s for s in snmp_rows if int(s["client_id"]) == tl_cid]
                tl_options = _build_traffic_light_options(tl_target, tl_client_snmp)
                cur_tl = normalize_monitoring_rules(tl_target.get("monitoring_rules_json")).get("traffic_light_item") or {}
                cur_idx = 0
                for i_opt, opt in enumerate(tl_options):
                    if (
                        opt["source_kind"] == cur_tl.get("source_kind", "overall")
                        and opt["source_key"] == cur_tl.get("source_key", "")
                        and opt["snmp_target_name"] == cur_tl.get("snmp_target_name", "")
                    ):
                        cur_idx = i_opt
                        break
                chosen_opt_idx = st.selectbox(
                    "Item exibido no semáforo desta máquina",
                    list(range(len(tl_options))),
                    index=cur_idx,
                    format_func=lambda i: tl_options[i]["display"],
                    key=f"mon_tl_cfg_item_{tl_mid}",
                )
                if st.button("Salvar item do semáforo", type="primary", key=f"mon_tl_cfg_save_{tl_mid}"):
                    chosen_opt = tl_options[chosen_opt_idx]
                    new_tl = {
                        "source_kind": chosen_opt["source_kind"],
                        "source_key": chosen_opt["source_key"],
                        "snmp_target_name": chosen_opt["snmp_target_name"],
                        "label": chosen_opt["label"],
                    }
                    with db_ctx() as conn:
                        update_machine_monitoring_preferences(conn, tl_mid, traffic_light_item=new_tl)
                    audit_event("UPDATE_TRAFFIC_LIGHT_ITEM", "agent_registration", tl_mid, new_tl)
                    st.success(f"Semáforo de {tl_target['machine_name']} atualizado para: {chosen_opt['display']}.")
                    st.rerun()

        @st.fragment(run_every=ov_refresh_delta)
        def _live_overview_panel():
            live_enriched, live_snmp = _load_enriched_monitoring_data(db_ctx, db_path, allowed_client_ids)
            visible = [
                item
                for item in live_enriched
                if (selected_client_filter == "Todos os clientes" or item["client_label"] == selected_client_filter)
                and (selected_status_filter == "Todos" or item["effective_status"] == selected_status_filter)
            ]
            st.caption(
                f"Última atualização do painel: {datetime.now().astimezone().strftime('%H:%M:%S')} · "
                f"Intervalo: {ov_refresh_label}"
            )
            counts = {code: sum(1 for item in visible if item["effective_status"] == code) for code in STATUS_META}
            k1, k2, k3, k4, k5, k6 = st.columns(6)
            k1.metric("Monitoradas", len(visible))
            k2.metric("Saudáveis (OK)", counts["OK"])
            k3.metric("Atenção", counts["WARN"])
            k4.metric("Críticas", counts["CRIT"])
            k5.metric("Offline", counts["OFFLINE"])
            k6.metric("Alvos SNMP", len(live_snmp))

            if not visible:
                st.info("Nenhuma máquina monitorada encontrada para o filtro atual.")
                return

            c_left, c_right = st.columns(2)
            with c_left:
                by_client: dict[str, dict[str, int]] = {}
                for item in visible:
                    bucket = by_client.setdefault(item["client_label"], {k: 0 for k in STATUS_META})
                    bucket[item["effective_status"]] += 1
                fig_clients = go.Figure()
                c_labels = list(by_client.keys())
                for code in ("OK", "WARN", "CRIT", "OFFLINE", "PENDING", "REVOKED"):
                    vals = [by_client[c][code] for c in c_labels]
                    if any(vals):
                        label, color, _ = STATUS_META[code]
                        fig_clients.add_trace(go.Bar(name=label, x=c_labels, y=vals, marker_color=color))
                fig_clients.update_layout(**_theme_layout(palette, height=290, title="Status das máquinas por cliente"), barmode="stack")
                st.plotly_chart(fig_clients, width="stretch")

            with c_right:
                ranked = sorted(
                    [i for i in visible if i["latest"]],
                    key=lambda x: max(
                        float(x["latest"].get("cpu_percent") or 0),
                        float(x["latest"].get("ram_percent") or 0),
                        float(x["latest"].get("disk_max_percent") or 0),
                    ),
                    reverse=True,
                )[:10]
                if ranked:
                    names = [f"{r['machine_name']} ({r['client_label'][:14]})" for r in ranked]
                    fig_top = go.Figure()
                    fig_top.add_trace(go.Bar(name="CPU %", x=names, y=[r["latest"]["cpu_percent"] for r in ranked], marker_color="#38BDF8"))
                    fig_top.add_trace(go.Bar(name="RAM %", x=names, y=[r["latest"]["ram_percent"] for r in ranked], marker_color="#A78BFA"))
                    fig_top.add_trace(
                        go.Bar(
                            name="Disco crítico %",
                            x=names,
                            y=[resolve_critical_disk(r["latest"], r.get("monitoring_rules_json"))["percent"] for r in ranked],
                            marker_color="#F59E0B",
                        )
                    )
                    fig_top.update_layout(**_theme_layout(palette, height=290, title="Top máquinas por uso de recursos (%)"), barmode="group")
                    fig_top.update_yaxes(range=[0, 100])
                    st.plotly_chart(fig_top, width="stretch")
                else:
                    st.info("Aguardando primeiras coletas dos agentes.")

            st.markdown("#### Semáforo de máquinas monitoradas")
            cols_per_row = 3
            for idx in range(0, len(visible), cols_per_row):
                row_cols = st.columns(cols_per_row)
                for col, item in zip(row_cols, visible[idx : idx + cols_per_row]):
                    with col:
                        with st.container(border=True):
                            item_client_snmp = [s for s in live_snmp if int(s["client_id"]) == int(item["client_id"])]
                            tl_info = _resolve_machine_traffic_light(item, item_client_snmp, db_path)
                            st.markdown(
                                f"**{html.escape(item['machine_name'])}** · `{html.escape(item['client_label'])}`<br/>"
                                f"{_status_badge_html(tl_info['status'], tl_info['badge_text'])}",
                                unsafe_allow_html=True,
                            )
                            if tl_info["is_custom"]:
                                st.caption(f"Semáforo vinculado a: {tl_info['item_label']}")
                            latest = item["latest"]
                            if latest:
                                crit_d = resolve_critical_disk(latest, item.get("monitoring_rules_json"))
                                st.markdown(
                                    _adaptive_kpi_cards_html(
                                        [
                                            ("CPU", f"{latest['cpu_percent']:.1f}%"),
                                            ("RAM", f"{latest['ram_percent']:.1f}%"),
                                            (f"Disco ({crit_d['mountpoint']})", f"{crit_d['percent']:.1f}%"),
                                        ],
                                        palette,
                                        compact=True,
                                    ),
                                    unsafe_allow_html=True,
                                )
                                st.caption(
                                    f"TCP: {latest['tcp_established']} est. / {latest['tcp_listen']} listen · "
                                    f"Proc: {latest['process_count']} · Coleta: {_format_local_datetime(latest.get('collected_at'))}"
                                )
                            else:
                                st.caption(f"Sem telemetria · Geração #{item['key_generation']} · {item['status']}")

        _live_overview_panel()

    # TAB 2: DETALHES DA MÁQUINA
    with tabs[2]:
        if not enriched:
            st.info("Habilite ao menos uma máquina para monitoramento na aba 'Agentes, Chaves e SNMP'.")
        else:
            machine_options = {
                f"{item['client_label']} · ID{int(item['client_machine_number']):04d} · {item['machine_name']} [{item['effective_status']}]": item
                for item in enriched
            }
            sel_col, win_col, det_ref_col = st.columns([2.6, 1.4, 1.4])
            selected_label = sel_col.selectbox("Selecione a máquina", list(machine_options), key="mon_detail_machine")
            selected_window_label = win_col.selectbox("Janela histórica", list(WINDOW_OPTIONS), index=2, key="mon_detail_window")
            det_refresh_label, det_refresh_delta = _select_panel_refresh_delta(det_ref_col, key="mon_refresh_interval_detail")
            selected_item_static = machine_options[selected_label]
            mid = int(selected_item_static["machine_id"])

            static_disks = (json.loads((selected_item_static.get("latest") or {}).get("payload_json") or "{}")).get("disks") or []
            if (can_edit_monitoring or is_admin_user) and static_disks:
                saved_notice = st.session_state.pop(f"mon_crit_disk_saved_msg_{mid}", None)
                if saved_notice:
                    st.success(saved_notice)
                cur_pref = normalize_monitoring_rules(selected_item_static.get("monitoring_rules_json")).get("critical_disk_mount", "")
                with st.expander("Escolher qual disco é o disco crítico desta máquina", expanded=False):
                    st.caption(
                        f"Configuração salva para esta máquina: **`{cur_pref}`**"
                        if cur_pref
                        else "Configuração salva para esta máquina: **Automático (partição com maior uso %)**"
                    )
                    disk_choices = {"": "Automático (partição com maior uso %)"}
                    for d in static_disks:
                        mp = str(d.get("mountpoint") or d.get("device") or "").strip()
                        if not mp:
                            continue
                        disk_choices[mp] = (
                            f"{mp} ({d.get('device') or '—'} · {float(d.get('percent') or 0):.1f}% · "
                            f"{_format_bytes(d.get('used_bytes', 0))} / {_format_bytes(d.get('total_bytes', 0))})"
                        )
                    if cur_pref and cur_pref not in disk_choices:
                        disk_choices[cur_pref] = f"{cur_pref} (configurado anteriormente)"
                    dc_keys = list(disk_choices.keys())
                    sel_key = f"mon_crit_disk_sel_{mid}"
                    if sel_key in st.session_state and st.session_state[sel_key] not in dc_keys:
                        st.session_state[sel_key] = cur_pref if cur_pref in dc_keys else ""
                    dc_col1, dc_col2 = st.columns([3, 1.2])
                    sel_crit_mp = dc_col1.selectbox(
                        "Partição / disco crítico",
                        dc_keys,
                        index=dc_keys.index(cur_pref) if cur_pref in dc_keys else 0,
                        format_func=lambda k: disk_choices[k],
                        key=sel_key,
                    )
                    if dc_col2.button("Salvar disco crítico", type="primary", width="stretch", key=f"mon_crit_disk_save_{mid}"):
                        with db_ctx() as conn:
                            updated_rules_pref = update_machine_monitoring_preferences(conn, mid, critical_disk_mount=sel_crit_mp)
                        # Update telemetry_latest.disk_max_percent immediately to reflect the chosen critical disk
                        if selected_item_static.get("latest"):
                            new_cd = resolve_critical_disk(selected_item_static["latest"], updated_rules_pref)
                            with open_telemetry_db(db_path) as tconn:
                                tconn.execute(
                                    "UPDATE telemetry_latest SET disk_max_percent=? WHERE machine_id=?",
                                    (float(new_cd["percent"]), mid),
                                )
                        audit_event("UPDATE_CRITICAL_DISK", "agent_registration", mid, {"critical_disk_mount": sel_crit_mp or "auto"})
                        st.session_state[f"mon_crit_disk_saved_msg_{mid}"] = (
                            f"Disco crítico salvo e mantido para esta máquina: {sel_crit_mp or 'Automático (maior uso)'}."
                        )
                        st.rerun()

            @st.fragment(run_every=det_refresh_delta)
            def _live_machine_detail_panel():
                live_enriched, _ = _load_enriched_monitoring_data(db_ctx, db_path, allowed_client_ids)
                item = next((x for x in live_enriched if int(x["machine_id"]) == mid), selected_item_static)
                latest = item["latest"]
                thresholds = normalize_thresholds(item.get("thresholds_json"))

                st.markdown(
                    f"### {html.escape(item['machine_name'])} — {html.escape(item['client_label'])} "
                    f"{_status_badge_html(item['effective_status'])}",
                    unsafe_allow_html=True,
                )
                st.caption(
                    f"Agent UUID: `{item['agent_uuid']}` · Geração: `#{item['key_generation']}` · "
                    f"Fingerprint: `{item['key_fingerprint'] or 'ainda não pareado'}` · "
                    f"Coleta agente: `{AGENT_INTERVAL_LABELS.get(int(item['interval_seconds']), str(item['interval_seconds']) + 's')}` · "
                    f"Painel atualizado às `{datetime.now().astimezone().strftime('%H:%M:%S')}` ({det_refresh_label})"
                )

                if not latest:
                    st.info("Nenhuma telemetria foi recebida ainda para esta máquina.")
                    return

                for alert in json.loads(latest.get("alerts_json") or "[]"):
                    (st.error if alert.get("level") == "CRIT" else st.warning)(alert.get("message", ""))

                payload = json.loads(latest.get("payload_json") or "{}")
                disks = payload.get("disks") or []
                processes = payload.get("processes") or {}
                services = payload.get("services") or []
                tcp_info = payload.get("tcp_connections") or {}
                local_plugins = payload.get("local_plugins") or []
                crit_disk = resolve_critical_disk(latest, item.get("monitoring_rules_json"))

                g1, g2, g3 = st.columns(3)
                g1.markdown(
                    _make_gauge_html(
                        "CPU",
                        latest["cpu_percent"],
                        thresholds["cpu_warn"],
                        thresholds["cpu_crit"],
                        palette,
                        subtitle=f"Load 1m: {latest['cpu_load_1m']:.2f} · Atenção {thresholds['cpu_warn']:.0f}% · Crítico {thresholds['cpu_crit']:.0f}%",
                    ),
                    unsafe_allow_html=True,
                )
                g2.markdown(
                    _make_gauge_html(
                        "Memória RAM",
                        latest["ram_percent"],
                        thresholds["ram_warn"],
                        thresholds["ram_crit"],
                        palette,
                        subtitle=f"{_format_bytes(latest['ram_used_bytes'])} / {_format_bytes(latest['ram_total_bytes'])} · Crítico {thresholds['ram_crit']:.0f}%",
                    ),
                    unsafe_allow_html=True,
                )
                mode_txt = "selecionado" if crit_disk["is_configured"] else "automático · maior uso"
                g3.markdown(
                    _make_gauge_html(
                        f"Disco crítico · {crit_disk['mountpoint']}",
                        crit_disk["percent"],
                        thresholds["disk_warn"],
                        thresholds["disk_crit"],
                        palette,
                        subtitle=f"{crit_disk['label']} ({mode_txt})",
                    ),
                    unsafe_allow_html=True,
                )

                st.markdown(
                    _adaptive_kpi_cards_html(
                        [
                            ("Uptime", _format_uptime(latest["uptime_seconds"])),
                            ("Load 1m", f"{latest['cpu_load_1m']:.2f}"),
                            ("RAM usada", f"{_format_bytes(latest['ram_used_bytes'])} / {_format_bytes(latest['ram_total_bytes'])}"),
                            ("Rede RX / TX", f"{_format_bps(latest['net_rx_bps'])} / {_format_bps(latest['net_tx_bps'])}"),
                            ("Conexões TCP", f"{latest['tcp_total']} ({latest['tcp_established']} est.)"),
                        ],
                        palette,
                        compact=False,
                    ),
                    unsafe_allow_html=True,
                )

                hours = WINDOW_OPTIONS[selected_window_label]
                since_iso = (datetime.now(timezone.utc) - timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ")
                with open_telemetry_db(db_path) as tconn:
                    samples = [dict(r) for r in tconn.execute("SELECT * FROM telemetry_samples WHERE machine_id=? AND collected_at>=? ORDER BY collected_at ASC", (mid, since_iso)).fetchall()]
                    events = [dict(r) for r in tconn.execute("SELECT * FROM telemetry_events WHERE machine_id=? ORDER BY created_at DESC LIMIT 20", (mid,)).fetchall()]

                if samples:
                    times = [_utc_iso_to_local_dt(s["collected_at"]) or s["collected_at"] for s in samples]
                    line1, line2 = st.columns(2)
                    with line1:
                        fig_res = go.Figure()
                        fig_res.add_trace(go.Scatter(x=times, y=[s["cpu_percent"] for s in samples], name="CPU %", mode="lines", line={"color": "#38BDF8", "width": 2}))
                        fig_res.add_trace(go.Scatter(x=times, y=[s["ram_percent"] for s in samples], name="RAM %", mode="lines", line={"color": "#A78BFA", "width": 2}))
                        fig_res.add_trace(go.Scatter(x=times, y=[s["disk_max_percent"] for s in samples], name=f"Disco ({crit_disk['mountpoint']}) %", mode="lines", line={"color": "#F59E0B", "width": 2}))
                        fig_res.update_layout(**_theme_layout(palette, height=280, title="Histórico de CPU, RAM e Disco (%) — Hora do sistema"))
                        fig_res.update_xaxes(title_text="Hora do sistema")
                        fig_res.update_yaxes(range=[0, 100])
                        st.plotly_chart(fig_res, width="stretch")
                    with line2:
                        fig_tcp = go.Figure()
                        fig_tcp.add_trace(go.Scatter(x=times, y=[s["tcp_established"] for s in samples], name="ESTABLISHED", mode="lines", line={"color": "#22C55E", "width": 2}))
                        fig_tcp.add_trace(go.Scatter(x=times, y=[s["tcp_listen"] for s in samples], name="LISTEN", mode="lines", line={"color": "#38BDF8", "width": 2}))
                        fig_tcp.add_trace(go.Scatter(x=times, y=[s["tcp_time_wait"] for s in samples], name="TIME_WAIT", mode="lines", line={"color": "#F59E0B", "width": 2}))
                        fig_tcp.add_trace(go.Scatter(x=times, y=[s["tcp_close_wait"] for s in samples], name="CLOSE_WAIT", mode="lines", line={"color": "#EF4444", "width": 2}))
                        fig_tcp.update_layout(**_theme_layout(palette, height=280, title="Histórico de Conexões TCP — Hora do sistema"))
                        fig_tcp.update_xaxes(title_text="Hora do sistema")
                        st.plotly_chart(fig_tcp, width="stretch")

                    net_unit, net_div = _select_network_rate_unit(
                        [s["net_rx_bps"] for s in samples] + [s["net_tx_bps"] for s in samples]
                    )
                    fig_net = go.Figure()
                    fig_net.add_trace(go.Scatter(x=times, y=[round(float(s["net_rx_bps"] or 0) / net_div, 2) for s in samples], name=f"RX ({net_unit})", mode="lines", fill="tozeroy", line={"color": "#22C55E"}))
                    fig_net.add_trace(go.Scatter(x=times, y=[round(float(s["net_tx_bps"] or 0) / net_div, 2) for s in samples], name=f"TX ({net_unit})", mode="lines", fill="tozeroy", line={"color": "#38BDF8"}))
                    fig_net.update_layout(**_theme_layout(palette, height=240, title=f"Tráfego de Rede ({net_unit}) — Hora do sistema"))
                    fig_net.update_xaxes(title_text="Hora do sistema")
                    fig_net.update_yaxes(title_text=net_unit)
                    st.plotly_chart(fig_net, width="stretch")

                b1, b2 = st.columns(2)
                with b1:
                    if disks:
                        fig_disks = go.Figure(
                            go.Bar(
                                x=[d.get("mountpoint") or d.get("device") or "?" for d in disks],
                                y=[float(d.get("percent") or 0) for d in disks],
                                marker_color=["#EF4444" if float(d.get("percent") or 0) >= thresholds["disk_crit"] else "#F59E0B" if float(d.get("percent") or 0) >= thresholds["disk_warn"] else "#22C55E" for d in disks],
                                text=[f"{float(d.get('percent') or 0):.1f}%" for d in disks],
                                textposition="auto",
                            )
                        )
                        fig_disks.update_layout(**_theme_layout(palette, height=250, title="Uso por partição de disco (%)"))
                        fig_disks.update_yaxes(range=[0, 100])
                        st.plotly_chart(fig_disks, width="stretch")
                with b2:
                    top_mem = processes.get("top_memory") or []
                    if top_mem:
                        rev_top = list(reversed(top_mem[:10]))
                        fig_proc = go.Figure(
                            go.Bar(
                                y=[f"{p.get('name', '?')} ({p.get('pid', '')})" for p in rev_top],
                                x=[_proc_mem_pct(p) for p in rev_top],
                                text=[
                                    f"{_proc_mem_pct(p):.1f}% ({_format_bytes(p.get('rss_bytes', 0))})"
                                    if p.get("rss_bytes")
                                    else f"{_proc_mem_pct(p):.1f}%"
                                    for p in rev_top
                                ],
                                textposition="auto",
                                orientation="h",
                                marker_color="#A78BFA",
                            )
                        )
                        fig_proc.update_layout(**_theme_layout(palette, height=250, title="Top processos por memória (%)"))
                        st.plotly_chart(fig_proc, width="stretch")

                svc_tab, proc_tab, sec_tab, tcp_tab, hw_tab, ev_tab = st.tabs([
                    "Serviços",
                    "Processos",
                    "Atualizações, Segurança e Plugins",
                    "Conexões e Portas TCP",
                    "Inventário de Hardware",
                    "Histórico de Eventos",
                ])
                with svc_tab:
                    monitored_svcs = json.loads(item.get("monitored_services_json") or "[]")
                    if monitored_svcs:
                        svc_map = {str(s.get("name", "")).casefold(): s for s in services if isinstance(s, dict)}
                        badges = []
                        for req in monitored_svcs:
                            found = svc_map.get(str(req).casefold())
                            st_code = "OK" if found and str(found.get("status", "")).lower() in ("running", "active", "ok") else "CRIT"
                            badges.append(_status_badge_html(st_code, f"{req}: {found.get('status') if found else 'ausente'}"))
                        st.markdown(" ".join(badges), unsafe_allow_html=True)
                    if services:
                        st.dataframe([{"Serviço": s.get("name", ""), "Estado": s.get("status", ""), "Subestado": s.get("sub_status", ""), "Descrição": s.get("description", "")} for s in services[:200]], width="stretch", hide_index=True)
                    else:
                        st.info("Nenhum serviço reportado na última coleta.")
                with proc_tab:
                    pc1, pc2 = st.columns(2)
                    pc1.markdown("**Top processos por CPU**")
                    pc1.dataframe(
                        [
                            {
                                "PID": p.get("pid"),
                                "Processo": p.get("name"),
                                "CPU %": round(float(p.get("cpu_percent") or 0), 2),
                                "RAM %": _proc_mem_pct(p),
                                "RAM (RSS)": _format_bytes(p.get("rss_bytes", 0)),
                            }
                            for p in (processes.get("top_cpu") or [])[:15]
                        ],
                        width="stretch",
                        hide_index=True,
                    )
                    pc2.markdown("**Top processos por Memória**")
                    pc2.dataframe(
                        [
                            {
                                "PID": p.get("pid"),
                                "Processo": p.get("name"),
                                "RAM %": _proc_mem_pct(p),
                                "RAM (RSS)": _format_bytes(p.get("rss_bytes", 0)),
                                "CPU %": round(float(p.get("cpu_percent") or 0), 2),
                            }
                            for p in (processes.get("top_memory") or [])[:15]
                        ],
                        width="stretch",
                        hide_index=True,
                    )
                with sec_tab:
                    upd_pl = next((p for p in local_plugins if isinstance(p, dict) and str(p.get("name", "")).casefold() == "synapse: os updates & reboot"), None)
                    sec_pl = next((p for p in local_plugins if isinstance(p, dict) and str(p.get("name", "")).casefold() == "synapse: security logs"), None)
                    sc_a, sc_b = st.columns(2)
                    with sc_a:
                        with st.container(border=True):
                            st.markdown("**Atualizações Pendentes e Reboot**")
                            if upd_pl:
                                st.markdown(_status_badge_html(str(upd_pl.get("status") or "OK").upper()), unsafe_allow_html=True)
                                st.write(upd_pl.get("summary") or "Sem detalhes.")
                            else:
                                st.caption("Aguardando coleta do agente atualizado (`Synapse: OS Updates & Reboot`).")
                    with sc_b:
                        with st.container(border=True):
                            st.markdown("**Logs de Segurança do Sistema**")
                            if sec_pl:
                                st.markdown(_status_badge_html(str(sec_pl.get("status") or "OK").upper()), unsafe_allow_html=True)
                                st.write(sec_pl.get("summary") or "Sem detalhes.")
                            else:
                                st.caption("Aguardando coleta do agente atualizado (`Synapse: Security Logs`).")
                    if local_plugins:
                        st.markdown("**Todas as checagens nativas Synapse e plugins reportados**")
                        st.dataframe(
                            [
                                {
                                    "Checagem / Plugin": p.get("name", ""),
                                    "Estado": str(p.get("status") or "OK").upper(),
                                    "Origem": p.get("source") or "local",
                                    "Resumo": p.get("summary") or "",
                                }
                                for p in local_plugins
                                if isinstance(p, dict)
                            ],
                            width="stretch",
                            hide_index=True,
                        )
                    else:
                        st.info("Nenhuma checagem ou plugin reportado na última coleta.")
                with tcp_tab:
                    t_bar = go.Figure(go.Bar(x=["ESTABLISHED", "LISTEN", "TIME_WAIT", "CLOSE_WAIT"], y=[latest["tcp_established"], latest["tcp_listen"], latest["tcp_time_wait"], latest["tcp_close_wait"]], marker_color=["#22C55E", "#38BDF8", "#F59E0B", "#EF4444"]))
                    t_bar.update_layout(**_theme_layout(palette, height=220, title="Distribuição atual de conexões TCP"))
                    st.plotly_chart(t_bar, width="stretch")
                    listen_ports = tcp_info.get("listening_ports") or []
                    if listen_ports:
                        st.dataframe(listen_ports[:100], width="stretch", hide_index=True)
                with hw_tab:
                    hw = item.get("hardware")
                    if not hw:
                        st.info("Inventário básico de hardware ainda não recebido deste agente.")
                    else:
                        hw_rows = [
                            ("Hostname", hw.get("hostname")), ("Fabricante", hw.get("manufacturer")),
                            ("Modelo", hw.get("model")), ("Número de série", hw.get("serial_number")),
                            ("BIOS / Firmware", hw.get("bios_version")), ("Processador (CPU)", hw.get("cpu_model")),
                            ("Núcleos físicos / Threads", f"{hw.get('cpu_cores', 0)} / {hw.get('cpu_threads', 0)}"),
                            ("Arquitetura", hw.get("architecture")), ("Memória RAM total", _format_bytes(hw.get("ram_total_bytes", 0))),
                            ("Sistema operacional", f"{hw.get('os_name', '')} {hw.get('os_version', '')}".strip()),
                            ("Kernel", hw.get("kernel_version")),
                            ("Virtualização", f"{hw.get('virtualization_system', '')} ({hw.get('virtualization_role', '')})".strip(" ()")),
                            ("Atualizado em (hora do sistema)", _format_local_datetime(hw.get("updated_at"))),
                        ]
                        st.dataframe([{"Campo": k, "Valor": v or "Não informado"} for k, v in hw_rows], width="stretch", hide_index=True)
                        hw_disks = format_hardware_disks_display(json.loads(hw.get("disks_json") or "[]"))
                        if hw_disks:
                            st.markdown("**Discos físicos / partições (inventário)**")
                            st.dataframe(hw_disks, width="stretch", hide_index=True)
                        hw_nics = json.loads(hw.get("nics_json") or "[]")
                        if hw_nics:
                            st.dataframe(hw_nics, width="stretch", hide_index=True)
                        if can_edit_machines:
                            os_detected = f"{hw.get('os_name', '')} {hw.get('os_version', '')}".strip()
                            if os_detected and st.button("Aplicar SO detectado ao cadastro da máquina", key=f"apply_hw_os_{mid}"):
                                with db_ctx() as conn:
                                    conn.execute("UPDATE machines SET operating_system=? WHERE id=?", (os_detected[:120], mid))
                                audit_event("APPLY_HARDWARE_INVENTORY", "machine", mid, {"operating_system": os_detected[:120]})
                                st.success("Sistema operacional atualizado no cadastro da máquina.")
                                st.rerun()
                with ev_tab:
                    if events:
                        st.dataframe([{"Data/Hora (Sistema)": _format_local_datetime(e["created_at"]), "Anterior": e["previous_status"] or "Inicial", "Novo estado": e["new_status"], "Resumo": e["summary"]} for e in events], width="stretch", hide_index=True)
                    else:
                        st.info("Ainda não há transições de estado registradas.")

            _live_machine_detail_panel()

    # TAB 3: DISPOSITIVOS SNMP
    with tabs[3]:
        snmp_bar1, snmp_bar2, _ = st.columns([1.2, 1.8, 3.0])
        if snmp_bar1.button("Atualizar SNMP", key="mon_snmp_refresh_now", width="stretch"):
            st.rerun()
        snmp_refresh_label, snmp_refresh_delta = _select_panel_refresh_delta(snmp_bar2, key="mon_refresh_interval_snmp")

        @st.fragment(run_every=snmp_refresh_delta)
        def _live_snmp_panel():
            live_enriched, live_snmp = _load_enriched_monitoring_data(db_ctx, db_path, allowed_client_ids)
            st.caption(
                f"Última atualização do painel SNMP: {datetime.now().astimezone().strftime('%H:%M:%S')} · "
                f"Intervalo: {snmp_refresh_label}"
            )
            if not live_snmp:
                st.info("Nenhum dispositivo SNMP reportado ainda. Configure os alvos SNMP (v1, v2c ou v3) na aba 'Agentes, Chaves e SNMP' ou diretamente no agente instalado.")
                return
            reg_by_mid = {int(r["machine_id"]): r for r in live_enriched}
            sc1, sc2, sc3, sc4 = st.columns(4)
            sc1.metric("Dispositivos SNMP", len(live_snmp))
            sc2.metric("OK", sum(1 for s in live_snmp if s["status"] == "OK"))
            sc3.metric("Atenção", sum(1 for s in live_snmp if s["status"] == "WARN"))
            sc4.metric("Críticos", sum(1 for s in live_snmp if s["status"] == "CRIT"))

            fig_snmp = go.Figure()
            fig_snmp.add_trace(go.Bar(name="Interfaces UP", x=[s["target_name"] for s in live_snmp], y=[s["interfaces_up"] for s in live_snmp], marker_color="#22C55E"))
            fig_snmp.add_trace(go.Bar(name="Interfaces DOWN", x=[s["target_name"] for s in live_snmp], y=[s["interfaces_down"] for s in live_snmp], marker_color="#EF4444"))
            fig_snmp.update_layout(**_theme_layout(palette, height=260, title="Interfaces UP/DOWN por dispositivo SNMP"), barmode="stack")
            st.plotly_chart(fig_snmp, width="stretch")

            for snmp in live_snmp:
                collector = reg_by_mid.get(int(snmp["collector_machine_id"]), {})
                with st.expander(f"{snmp['target_name']} ({snmp['target_host']}) · {snmp['status']} · Coletor: {collector.get('machine_name', '-')}"):
                    st.markdown(_status_badge_html(snmp["status"]), unsafe_allow_html=True)
                    if snmp["error_message"]:
                        st.error(snmp["error_message"])
                    st.caption(f"sysName: `{snmp['sys_name'] or '-'}` · Uptime: `{_format_uptime(snmp['sys_uptime_seconds'])}` · Coleta: `{_format_local_datetime(snmp.get('collected_at'))}`")
                    if snmp["sys_descr"]:
                        st.text(snmp["sys_descr"])
                    ifaces = json.loads(snmp.get("interfaces_json") or "[]")
                    if ifaces:
                        st.dataframe(ifaces[:100], width="stretch", hide_index=True)
                    extra_vals = json.loads(snmp.get("extra_oids_json") or "{}")
                    if isinstance(extra_vals, dict) and extra_vals:
                        st.markdown("**Dados específicos de MIBs / OIDs coletados**")
                        mib_rows = []
                        for k, v in extra_vals.items():
                            if isinstance(v, dict) and ("value" in v or "values" in v):
                                raw_val = v.get("value") if "value" in v else json.dumps(v.get("values"), ensure_ascii=False)
                                mib_rows.append(
                                    {
                                        "Perfil MIB": v.get("profile") or "-",
                                        "Métrica / Objeto": k,
                                        "OID": v.get("oid") or "-",
                                        "Modo": str(v.get("mode") or "get").upper(),
                                        "Valor": f"{raw_val} {v.get('unit') or ''}".strip(),
                                    }
                                )
                            else:
                                mib_rows.append({"Perfil MIB": "Extra", "Métrica / Objeto": k, "OID": "-", "Modo": "GET", "Valor": str(v)})
                        st.dataframe(mib_rows, width="stretch", hide_index=True)

        _live_snmp_panel()

    # TAB 4: GESTÃO DE AGENTES, CHAVES ASSIMÉTRICAS E CONFIGURAÇÃO ESTRUTURADA DE SNMP
    has_agents_tab = bool(can_edit_monitoring or is_admin_user)
    if has_agents_tab:
        with tabs[4]:
            api_base_hint = (public_app_url.rstrip("/") if public_app_url else "https://SEU_SERVIDOR_SYNAPSE:8766")

            fresh_token = st.session_state.pop("mon_fresh_enrollment_token", None)
            if fresh_token:
                int_hint = int(fresh_token.get("interval_seconds") or DEFAULT_INTERVAL_SECONDS)
                st.success(
                    f"Token único de pareamento gerado para **{fresh_token['machine_label']}** (geração #{fresh_token['key_generation']}). "
                    f"Válido até `{fresh_token['enrollment_expires_at']}`. Copie agora — ele não será exibido novamente."
                )
                st.code(fresh_token["enrollment_token"], language="text")
                st.markdown("**Comandos de primeira conexão (intervalo escolhe entre 30, 60, 120, 180 ou 300 segundos):**")
                st.code(
                    f"# Linux / macOS\n"
                    f"sudo synapse-agent enroll --server {api_base_hint} --token {fresh_token['enrollment_token']} --interval {int_hint}\n"
                    f"sudo synapse-agent install-service\n\n"
                    f"# Windows (PowerShell como Administrador)\n"
                    f"synapse-agent.exe enroll --server {api_base_hint} --token {fresh_token['enrollment_token']} --interval {int_hint}\n"
                    f"synapse-agent.exe install-service",
                    language="bash",
                )

            with db_ctx() as conn:
                ensure_monitoring_schema(conn)
                q_unreg = """
                    SELECT m.id, m.name, m.client_machine_number, m.client_id,
                           COALESCE(NULLIF(c.company,''), c.name) AS client_label
                    FROM machines m
                    JOIN clients c ON c.id = m.client_id
                    LEFT JOIN agent_registrations ar ON ar.machine_id = m.id
                    WHERE ar.id IS NULL
                """
                if allowed_client_ids is not None:
                    if not allowed_client_ids:
                        unreg_machines = []
                    else:
                        ordered = sorted(allowed_client_ids)
                        ph = ",".join("?" for _ in ordered)
                        unreg_machines = conn.execute(q_unreg + f" AND m.client_id IN ({ph}) ORDER BY client_label COLLATE NOCASE, m.name COLLATE NOCASE", ordered).fetchall()
                else:
                    unreg_machines = conn.execute(q_unreg + " ORDER BY client_label COLLATE NOCASE, m.name COLLATE NOCASE").fetchall()

            with st.expander("Habilitar monitoramento em uma máquina cadastrada", expanded=not enriched):
                if not unreg_machines:
                    st.info("Todas as máquinas acessíveis já possuem agente configurado ou não há máquinas cadastradas.")
                else:
                    unreg_map = {f"{r['client_label']} · ID{int(r['client_machine_number']):04d} · {r['name']}": int(r["id"]) for r in unreg_machines}
                    with st.form("provision_agent_form"):
                        target_label = st.selectbox("Máquina a monitorar", list(unreg_map))
                        pc1, pc2, pc3 = st.columns(3)
                        interval_new = pc1.selectbox(
                            "Intervalo de atualização do agente",
                            list(AGENT_INTERVAL_OPTIONS),
                            index=list(AGENT_INTERVAL_OPTIONS).index(DEFAULT_INTERVAL_SECONDS),
                            format_func=lambda s: AGENT_INTERVAL_LABELS[s],
                        )
                        offline_new = pc2.number_input("Marcar offline após (segundos)", min_value=60, max_value=86400, value=DEFAULT_OFFLINE_AFTER_SECONDS, step=30)
                        ttl_new = pc3.number_input("Validade do token inicial (horas)", min_value=1, max_value=168, value=24, step=1)
                        services_new = st.text_input("Serviços críticos monitorados (vírgula)", placeholder="ex.: postgresql, nginx, ssh")
                        processes_new = st.text_input("Processos obrigatórios (vírgula)", placeholder="ex.: postgres, dockerd")
                        snmp_new = st.checkbox("Habilitar esta máquina como coletor SNMP da rede local", value=False)
                        if st.form_submit_button("Ativar monitoramento e gerar token inicial", type="primary"):
                            mid_new = unreg_map[target_label]
                            with db_ctx() as conn:
                                created = provision_agent_registration(
                                    conn, mid_new,
                                    interval_seconds=int(interval_new),
                                    offline_after_seconds=int(offline_new),
                                    monitored_services=[s.strip() for s in services_new.split(",") if s.strip()],
                                    monitored_processes=[p.strip() for p in processes_new.split(",") if p.strip()],
                                    snmp_enabled=bool(snmp_new),
                                    fernet=get_fernet(),
                                    token_ttl_hours=int(ttl_new),
                                )
                            audit_event("PROVISION_AGENT", "machine", mid_new, {"agent_uuid": created["agent_uuid"], "key_generation": created["key_generation"], "interval_seconds": int(interval_new)})
                            st.session_state["mon_fresh_enrollment_token"] = {**created, "machine_label": target_label, "interval_seconds": int(interval_new)}
                            st.rerun()

            # Biblioteca de MIBs específicas por equipamento (enviadas cifradas aos agentes)
            with db_ctx() as conn:
                mib_profiles = list_mib_profiles(conn)
            mib_profile_map = {f"{p['name']} ({p['vendor'] or 'Genérico'} · {len(p['oids'])} OIDs)": int(p["id"]) for p in mib_profiles}
            mib_name_by_id = {int(p["id"]): p["name"] for p in mib_profiles}

            with st.expander("Biblioteca de MIBs específicas por equipamento (enviadas aos agentes)", expanded=False):
                st.caption(
                    "Cadastre perfis de MIB ou envie arquivos .mib/.my para que o servidor distribua OIDs específicos de cada fabricante/modelo aos agentes de forma criptografada."
                )
                tpl_col1, tpl_col2 = st.columns([3, 1.4])
                tpl_choice = tpl_col1.selectbox("Importar perfil de MIB pronto", list(BUILTIN_MIB_TEMPLATES.keys()), key="mib_builtin_tpl_sel")
                if tpl_col2.button("Importar modelo pronto", key="mib_builtin_tpl_btn", width="stretch"):
                    tpl = BUILTIN_MIB_TEMPLATES[tpl_choice]
                    with db_ctx() as conn:
                        pid = upsert_mib_profile(
                            conn,
                            name=tpl_choice,
                            vendor=tpl["vendor"],
                            description=tpl["description"],
                            oids=tpl["oids"],
                            actor_username=user["username"],
                        )
                    audit_event("UPSERT_MIB_PROFILE", "mib_profile", pid, {"name": tpl_choice, "source": "builtin"})
                    st.success(f"Perfil de MIB '{tpl_choice}' importado.")
                    st.rerun()

                with st.form("mib_profile_create_form"):
                    mf1, mf2 = st.columns([2, 1.5])
                    mib_name_in = mf1.text_input("Nome do perfil de MIB", placeholder="Ex.: Switch Dell N2048 ou FortiGate Filial")
                    mib_vendor_in = mf2.text_input("Fabricante / Equipamento", placeholder="Ex.: Dell / Cisco / MikroTik / APC")
                    mib_desc_in = st.text_input("Descrição", placeholder="Sensores e métricas específicas coletadas deste equipamento")
                    mib_file_up = st.file_uploader("Upload opcional de arquivo MIB (.mib, .my, .txt)", type=["mib", "my", "txt"])
                    mib_oids_text = st.text_area(
                        "OIDs adicionais ou manuais (um por linha: nome=oid | modo(get/walk) | unidade)",
                        placeholder="cpu_temp=.1.3.6.1.4.1.14988.1.1.3.10.0 | get | 0.1°C\nfan_table=.1.3.6.1.4.1.9.9.13.1.4.1.3 | walk | rpm",
                        height=95,
                    )
                    if st.form_submit_button("Salvar perfil de MIB", type="primary"):
                        parsed_oids: list[dict[str, str]] = []
                        mib_fname = ""
                        mib_raw = ""
                        if mib_file_up is not None:
                            mib_fname = mib_file_up.name
                            mib_raw = mib_file_up.getvalue().decode("utf-8", errors="ignore")
                            parsed_oids.extend(parse_mib_file(mib_raw))
                        for raw_line in mib_oids_text.splitlines():
                            line = raw_line.strip()
                            if not line or "=" not in line:
                                continue
                            parts = [p.strip() for p in line.split("|")]
                            kv = parts[0].split("=", 1)
                            if len(kv) == 2 and kv[0].strip() and kv[1].strip():
                                parsed_oids.append(
                                    {
                                        "label": kv[0].strip(),
                                        "oid": kv[1].strip(),
                                        "mode": parts[1].lower() if len(parts) > 1 and parts[1] else "get",
                                        "unit": parts[2] if len(parts) > 2 else "",
                                    }
                                )
                        try:
                            with db_ctx() as conn:
                                pid = upsert_mib_profile(
                                    conn,
                                    name=mib_name_in,
                                    vendor=mib_vendor_in,
                                    description=mib_desc_in,
                                    oids=parsed_oids,
                                    mib_filename=mib_fname,
                                    mib_content=mib_raw,
                                    actor_username=user["username"],
                                )
                            audit_event("UPSERT_MIB_PROFILE", "mib_profile", pid, {"name": mib_name_in.strip(), "oids_count": len(parsed_oids)})
                            st.success(f"Perfil de MIB '{mib_name_in.strip()}' salvo com {len(parsed_oids)} OID(s).")
                            st.rerun()
                        except ValueError as exc:
                            st.error(str(exc))

                if mib_profiles:
                    st.dataframe(
                        [
                            {
                                "ID": p["id"],
                                "Perfil": p["name"],
                                "Fabricante": p["vendor"] or "-",
                                "Arquivo": p["mib_filename"] or "-",
                                "OIDs": len(p["oids"]),
                                "Descrição": p["description"],
                            }
                            for p in mib_profiles
                        ],
                        width="stretch",
                        hide_index=True,
                    )
                    d_col1, d_col2 = st.columns([3, 1.3])
                    del_mib_lbl = d_col1.selectbox("Excluir perfil de MIB", list(mib_profile_map.keys()), key="mib_del_sel")
                    if d_col2.button("Excluir perfil", key="mib_del_btn", width="stretch"):
                        del_pid = mib_profile_map[del_mib_lbl]
                        with db_ctx() as conn:
                            delete_mib_profile(conn, del_pid)
                        audit_event("DELETE_MIB_PROFILE", "mib_profile", del_pid, {"label": del_mib_lbl})
                        st.warning("Perfil de MIB excluído.")
                        st.rerun()

            # Gestão de Plugins Synapse e pacotes externos .mkp (exchange.checkmk.com)
            with db_ctx() as conn:
                agent_plugins_list = list_agent_plugins(conn)
            machine_choice_map = {
                f"{it['client_label']} · ID{int(it['client_machine_number']):04d} · {it['machine_name']} ({it.get('agent_os') or 'SO?'})": int(it["machine_id"])
                for it in enriched
            }
            with st.expander(f"Plugins de Monitoração (Synapse e .mkp do exchange.checkmk.com) — {len(agent_plugins_list)} cadastrado(s)", expanded=False):
                st.caption(
                    "Amplie a monitoração dos agentes com pacotes .mkp baixados de https://exchange.checkmk.com, "
                    "modelos prontos do Synapse ou scripts personalizados (.sh, .py, .ps1). "
                    "Os scripts são entregues exclusivamente dentro da resposta criptografada (AES-256-GCM) e assinada (Ed25519), "
                    "validados por SHA-256 no agente. Por segurança, a execução remota exige habilitação explícita no agente:"
                )
                st.code("sudo synapse-agent plugins mode --allow-remote=true   # Linux/macOS\nsynapse-agent.exe plugins mode --allow-remote=true   # Windows", language="bash")

                p_tab_mkp, p_tab_tpl, p_tab_custom, p_tab_assign = st.tabs([
                    "Importar pacote .mkp (Checkmk Exchange)",
                    "Modelos prontos Synapse",
                    "Criar / editar script",
                    "Atribuir aos agentes e gerenciar",
                ])

                with p_tab_mkp:
                    st.warning(
                        "Aviso — Função experimental: a importação de pacotes .mkp do exchange.checkmk.com é experimental "
                        "e pode não funcionar com todos os plugins de terceiros (alguns pacotes exigem módulos Python externos, "
                        "binários específicos ou APIs próprias de versões diferentes). Valide sempre em ambiente de testes antes "
                        "de atribuir a máquinas em produção."
                    )
                    st.caption(
                        "Baixe qualquer pacote .mkp em https://exchange.checkmk.com/packages e faça upload abaixo. "
                        "O sistema extrai automaticamente scripts de agente (agents.tar) e definições SNMP (SNMPTree → Perfil de MIB SNMP)."
                    )
                    mkp_file = st.file_uploader("Enviar pacote Checkmk (.mkp)", type=["mkp", "gz", "tgz"], key="cmk_mkp_uploader")
                    if mkp_file is not None:
                        try:
                            parsed_mkp = parse_checkmk_mkp_package(mkp_file.getvalue(), mkp_file.name)
                            st.success(
                                f"Pacote **{parsed_mkp['title']}** (v{parsed_mkp['version']}) analisado: "
                                f"**{len(parsed_mkp['agent_scripts'])}** script(s) de agente · "
                                f"**{len(parsed_mkp['snmp_oids'])}** OID(s) SNMP extraído(s)."
                            )
                            if parsed_mkp["description"]:
                                st.caption(parsed_mkp["description"])
                            if parsed_mkp["agent_scripts"]:
                                st.markdown("**Scripts de agente encontrados no .mkp**")
                                for s_i, sc in enumerate(parsed_mkp["agent_scripts"]):
                                    with st.container(border=True):
                                        st.markdown(f"`{sc['path']}` → arquivo `{sc['filename']}` · SO `{sc['target_os']}` · SHA-256 `{sc['sha256'][:16]}...`")
                                        st.code(sc["script_content"][:1500], language="bash")
                                        imp_c1, imp_c2, imp_c3 = st.columns([2.4, 1.1, 1.3])
                                        imp_name = imp_c1.text_input("Nome do plugin no Synapse", value=f"{parsed_mkp['title']} — {sc['filename']}"[:96], key=f"mkp_imp_name_{s_i}")
                                        imp_int = imp_c2.number_input("Cache (s)", 0, 86400, 120, step=30, key=f"mkp_imp_int_{s_i}")
                                        preflight_key = f"mkp_preflight_{sc['sha256']}"
                                        if imp_c3.button("Testar sem executar", key=f"mkp_test_btn_{s_i}", width="stretch"):
                                            st.session_state[preflight_key] = validate_agent_plugin_script(sc["filename"], sc["target_os"], sc["interpreter"], sc["script_content"])
                                        preflight = st.session_state.get(preflight_key)
                                        if preflight:
                                            if preflight["ok"]:
                                                st.success("Pré-teste estático aprovado." + (" Sintaxe verificada." if preflight["syntax_checked"] else " Sintaxe não verificada neste servidor."))
                                            else:
                                                st.error("Pré-teste encontrou problemas: " + " ".join(preflight["issues"]))
                                            for warning in preflight["warnings"]:
                                                st.warning(warning)
                                        if imp_c3.button("Importar como inativo", key=f"mkp_imp_btn_{s_i}", type="primary", width="stretch", disabled=not bool(preflight and preflight["ok"])):
                                            with db_ctx() as conn:
                                                pid_new = upsert_agent_plugin(
                                                    conn,
                                                    name=imp_name,
                                                    filename=sc["filename"],
                                                    script_content=sc["script_content"],
                                                    description=parsed_mkp["description"] or f"Importado de {mkp_file.name} ({sc['path']})",
                                                    source_type="mkp_import",
                                                    mkp_package_name=parsed_mkp["name"],
                                                    mkp_version=parsed_mkp["version"],
                                                    target_os=sc["target_os"],
                                                    interpreter=sc["interpreter"],
                                                    interval_seconds=int(imp_int),
                                                    timeout_seconds=12,
                                                    enabled=False,
                                                    actor_username=user["username"],
                                                )
                                            audit_event("IMPORT_CHECKMK_MKP_PLUGIN", "agent_plugin", pid_new, {"mkp": mkp_file.name, "script": sc["filename"]})
                                            st.success(f"Plugin '{imp_name}' importado inativo. Revise e habilite-o na aba de gerenciamento antes de atribuí-lo.")
                                            st.rerun()
                            if parsed_mkp["snmp_oids"]:
                                st.markdown("**OIDs SNMP (`SNMPTree`) extraídos do .mkp — importar como Perfil de MIB SNMP**")
                                st.dataframe(parsed_mkp["snmp_oids"][:40], width="stretch", hide_index=True)
                                mib_imp_name = st.text_input("Nome do Perfil de MIB SNMP", value=f"Checkmk Exchange: {parsed_mkp['title']}"[:96], key="mkp_mib_imp_name")
                                if st.button("Importar OIDs como Perfil de MIB SNMP", key="mkp_mib_imp_btn", type="primary"):
                                    with db_ctx() as conn:
                                        mib_pid = upsert_mib_profile(
                                            conn,
                                            name=mib_imp_name,
                                            vendor=parsed_mkp["author"] or "Checkmk Exchange",
                                            description=parsed_mkp["description"] or f"Extraído de {mkp_file.name}",
                                            oids=parsed_mkp["snmp_oids"],
                                            mib_filename=mkp_file.name,
                                            actor_username=user["username"],
                                        )
                                    audit_event("IMPORT_CHECKMK_MKP_MIB", "mib_profile", mib_pid, {"mkp": mkp_file.name, "oids": len(parsed_mkp["snmp_oids"])})
                                    st.success(f"Perfil de MIB '{mib_imp_name}' salvo com {len(parsed_mkp['snmp_oids'])} OID(s)!")
                                    st.rerun()
                            if not parsed_mkp["agent_scripts"] and not parsed_mkp["snmp_oids"]:
                                st.warning(
                                    "Nenhum script de agente (agents.tar) ou definição SNMPTree foi encontrado neste .mkp. "
                                    f"Arquivos internos detectados: {', '.join(parsed_mkp['other_files'][:10]) or 'nenhum'}."
                                )
                        except ValueError as exc:
                            st.error(str(exc))

                with p_tab_tpl:
                    tpl_pl_choice = st.selectbox("Escolher modelo pronto do Synapse", list(BUILTIN_SYNAPSE_PLUGIN_TEMPLATES.keys()), key="synapse_tpl_sel")
                    tpl_pl = BUILTIN_SYNAPSE_PLUGIN_TEMPLATES[tpl_pl_choice]
                    st.caption(f"{tpl_pl['description']} · SO: `{tpl_pl['target_os']}` · Arquivo: `{tpl_pl['filename']}` · Cache: `{tpl_pl['interval_seconds']}s`")
                    st.code(tpl_pl["script_content"], language="bash" if tpl_pl["target_os"] != "windows" else "powershell")
                    if st.button("Adicionar este modelo ao catálogo de plugins", key="synapse_tpl_add_btn", type="primary"):
                        with db_ctx() as conn:
                            pid_tpl = upsert_agent_plugin(
                                conn,
                                name=tpl_pl_choice,
                                filename=tpl_pl["filename"],
                                script_content=tpl_pl["script_content"],
                                description=tpl_pl["description"],
                                source_type="builtin_synapse",
                                target_os=tpl_pl["target_os"],
                                interpreter=tpl_pl["interpreter"],
                                interval_seconds=tpl_pl["interval_seconds"],
                                timeout_seconds=tpl_pl["timeout_seconds"],
                                enabled=True,
                                actor_username=user["username"],
                            )
                        audit_event("UPSERT_AGENT_PLUGIN", "agent_plugin", pid_tpl, {"name": tpl_pl_choice, "source": "builtin_synapse"})
                        st.success(f"Modelo '{tpl_pl_choice}' adicionado! Vincule-o às máquinas na aba ao lado.")
                        st.rerun()

                with p_tab_custom:
                    st.caption(
                        'Formato suportado (Local Check com perfdata): `0|1|2|3|P "Nome do Serviço" metrica=valor[unid];warn;crit|m2=v2 Resumo`. '
                        'Todas as métricas `perfdata` emitidas ficam automaticamente disponíveis para gráficos no dashboard!'
                    )
                    with st.form("synapse_custom_plugin_form"):
                        cp1, cp2, cp3 = st.columns([2.2, 1.4, 1.0])
                        cp_name = cp1.text_input("Nome do plugin *", placeholder="ex.: Synapse: Fila de Backup")
                        cp_file = cp2.text_input("Nome do arquivo *", placeholder="ex.: synapse_backup.sh ou check_app.ps1")
                        cp_os = cp3.selectbox("SO alvo", list(VALID_PLUGIN_OS), index=1)
                        cp4, cp5, cp6, cp7 = st.columns([1.2, 1.1, 1.1, 1.0])
                        cp_interp = cp4.selectbox("Interpretador", list(VALID_PLUGIN_INTERPRETERS), index=0)
                        cp_int = cp5.number_input("Cache / intervalo (s)", 0, 86400, 60, step=30)
                        cp_to = cp6.number_input("Timeout (s)", 2, 30, 10, step=1)
                        cp7.caption("Novo script será salvo inativo")
                        cp_desc = st.text_input("Descrição", placeholder="O que este plugin monitora")
                        cp_code = st.text_area(
                            "Código do script *",
                            height=180,
                            placeholder='#!/bin/sh\necho \'P "Meu Servico" latencia_ms=14.2ms;100;500 Resposta saudavel\'\n',
                        )
                        if st.form_submit_button("Testar sintaxe e salvar como inativo", type="primary"):
                            try:
                                preflight = validate_agent_plugin_script(cp_file, cp_os, cp_interp, cp_code)
                                if not preflight["ok"]:
                                    raise ValueError("Pré-teste reprovado: " + " ".join(preflight["issues"]))
                                with db_ctx() as conn:
                                    pid_c = upsert_agent_plugin(
                                        conn,
                                        name=cp_name,
                                        filename=cp_file,
                                        script_content=cp_code,
                                        description=cp_desc,
                                        source_type="custom_script",
                                        target_os=cp_os,
                                        interpreter=cp_interp,
                                        interval_seconds=int(cp_int),
                                        timeout_seconds=int(cp_to),
                                        enabled=False,
                                        actor_username=user["username"],
                                    )
                                audit_event("UPSERT_AGENT_PLUGIN", "agent_plugin", pid_c, {"name": cp_name, "filename": cp_file, "target_os": cp_os})
                                st.success(f"Pré-teste concluído; plugin '{cp_name}' salvo inativo com SHA-256. Revise e habilite na aba de gerenciamento.")
                                for warning in preflight["warnings"]:
                                    st.warning(warning)
                                st.rerun()
                            except ValueError as exc:
                                st.error(str(exc))

                with p_tab_assign:
                    if not agent_plugins_list:
                        st.info("Nenhum plugin cadastrado ainda. Importe um .mkp, adicione um modelo pronto ou crie um script nas abas anteriores.")
                    else:
                        st.dataframe(
                            [
                                {
                                    "ID": p["id"],
                                    "Plugin": p["name"],
                                    "Origem": p["source_type"],
                                    "SO": p["target_os"],
                                    "Arquivo": p["filename"],
                                    "Cache": f"{p['interval_seconds']}s",
                                    "Máquinas": p["assigned_count"],
                                    "Ativo": "Sim" if p["enabled"] else "Não",
                                    "SHA-256": f"{p['sha256'][:14]}...",
                                }
                                for p in agent_plugins_list
                            ],
                            width="stretch",
                            hide_index=True,
                        )
                        pl_sel_map = {f"{p['name']} ({p['target_os']} · {p['filename']})": int(p["id"]) for p in agent_plugins_list}
                        sel_pl_lbl = st.selectbox("Selecionar plugin para atribuir às máquinas ou excluir", list(pl_sel_map.keys()), key="synapse_assign_pl_sel")
                        sel_pid = pl_sel_map[sel_pl_lbl]
                        selected_plugin = next(p for p in agent_plugins_list if int(p["id"]) == sel_pid)
                        st.code(selected_plugin["script_content"][:6000], language=selected_plugin["interpreter"])
                        st.caption(f"SHA-256 completo: `{selected_plugin['sha256']}` · estado: {'ATIVO' if selected_plugin['enabled'] else 'INATIVO'} · atribuição só entrega o script a agentes que também tenham execução remota autorizada localmente.")
                        if selected_plugin["enabled"]:
                            if st.button("Desativar plugin", key=f"synapse_plugin_disable_{sel_pid}"):
                                with db_ctx() as conn:
                                    conn.execute("UPDATE agent_plugins SET enabled=0,updated_at=? WHERE id=?", (datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), sel_pid))
                                audit_event("DISABLE_AGENT_PLUGIN", "agent_plugin", sel_pid, {"name": selected_plugin["name"], "sha256": selected_plugin["sha256"]})
                                st.rerun()
                        else:
                            confirm_plugin_review = st.checkbox("Revisei o código e aceito o risco de execução no host selecionado", key=f"synapse_plugin_review_{sel_pid}")
                            if st.button("Testar sintaxe e habilitar", key=f"synapse_plugin_enable_{sel_pid}", disabled=not confirm_plugin_review):
                                preflight = validate_agent_plugin_script(selected_plugin["filename"], selected_plugin["target_os"], selected_plugin["interpreter"], selected_plugin["script_content"])
                                if preflight["ok"]:
                                    with db_ctx() as conn:
                                        conn.execute("UPDATE agent_plugins SET enabled=1,updated_at=? WHERE id=?", (datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), sel_pid))
                                    audit_event("ENABLE_AGENT_PLUGIN", "agent_plugin", sel_pid, {"name": selected_plugin["name"], "sha256": selected_plugin["sha256"], "syntax_checked": preflight["syntax_checked"]})
                                    for warning in preflight["warnings"]:
                                        st.warning(warning)
                                    st.success("Pré-teste concluído; plugin habilitado. Isso não executa o código nem substitui homologação em agente de testes.")
                                    st.rerun()
                                else:
                                    st.error("Pré-teste reprovado: " + " ".join(preflight["issues"]))
                        with db_ctx() as conn:
                            cur_assigned_mids = set(get_plugin_machine_ids(conn, sel_pid))
                        default_m_lbls = [lbl for lbl, mid_v in machine_choice_map.items() if mid_v in cur_assigned_mids]
                        chosen_m_lbls = st.multiselect(
                            "Máquinas com agente que receberão este plugin (enviado cifrado e assinado no próximo ciclo)",
                            list(machine_choice_map.keys()),
                            default=default_m_lbls,
                            key=f"synapse_assign_machines_{sel_pid}",
                        )
                        as_c1, as_c2 = st.columns([2.2, 1.1])
                        if as_c1.button("Salvar atribuição de máquinas", key=f"synapse_assign_save_{sel_pid}", type="primary", width="stretch"):
                            chosen_mids = [machine_choice_map[l] for l in chosen_m_lbls]
                            with db_ctx() as conn:
                                set_plugin_machines(conn, sel_pid, chosen_mids, actor_username=user["username"])
                            audit_event("ASSIGN_AGENT_PLUGIN", "agent_plugin", sel_pid, {"machines": chosen_mids})
                            st.success(f"Plugin atribuído a {len(chosen_mids)} máquina(s). Será sincronizado automaticamente na próxima coleta.")
                            st.rerun()
                        if as_c2.button("Excluir plugin", key=f"synapse_assign_del_{sel_pid}", width="stretch"):
                            with db_ctx() as conn:
                                delete_agent_plugin(conn, sel_pid)
                            audit_event("DELETE_AGENT_PLUGIN", "agent_plugin", sel_pid, {"label": sel_pl_lbl})
                            st.warning("Plugin excluído (o agente removerá o arquivo de managed_plugins/ no próximo ciclo).")
                            st.rerun()

            with st.expander("Alertas de monitoramento por Telegram e E-mail (se configurados)", expanded=False):
                fernet_al = get_fernet()
                with db_ctx() as conn:
                    al_cfg = load_monitoring_alert_config(conn, fernet_al)
                    tg_all = list_available_telegram_configs(conn, fernet_al)
                    smtp_info = load_smtp_config(conn, fernet_al)
                tg_enabled = [t for t in tg_all if t.get("enabled")]
                smtp_ready = bool(smtp_info.get("enabled"))
                st.caption(
                    f"Status dos canais no sistema: Telegram ativo(s) = **{len(tg_enabled)}** · "
                    f"E-mail SMTP = **{'Configurado e ativo' if smtp_ready else 'Não configurado/inativo'}**. "
                    "Cadastre os bots Telegram e o servidor SMTP em Configurações."
                )
                with st.form("monitoring_alerts_config_form"):
                    al_en = st.checkbox("Habilitar envio automático de alertas de monitoramento", value=bool(al_cfg["enabled"]))
                    ch1, ch2 = st.columns(2)
                    al_tg = ch1.checkbox("Enviar alertas via Telegram", value=bool(al_cfg["send_telegram"]), disabled=not tg_enabled)
                    tg_map = {f"{t['name']} ({t['id']})": t["id"] for t in tg_enabled}
                    def_tg_lbls = [lbl for lbl, tid in tg_map.items() if tid in (al_cfg.get("telegram_setting_ids") or [])] or list(tg_map.keys())
                    sel_tg_lbls = ch1.multiselect("Bots / Grupos Telegram", list(tg_map.keys()), default=def_tg_lbls if tg_map else [], disabled=not tg_enabled)
                    al_em = ch2.checkbox("Enviar alertas via E-mail (SMTP/OAuth2)", value=bool(al_cfg["send_email"]), disabled=not smtp_ready)
                    al_em_rec = ch2.text_area(
                        "E-mails destinatários (separados por vírgula ou linha)",
                        value="\n".join(al_cfg.get("email_recipients") or []),
                        height=70,
                        placeholder="noc@empresa.com\nadmin@empresa.com",
                        disabled=not smtp_ready,
                    )
                    ev1, ev2, ev3, ev4, ev5 = st.columns([1, 1, 1.2, 1, 1.3])
                    ev_crit = ev1.checkbox("CRÍTICO", value=bool(al_cfg["notify_crit"]))
                    ev_warn = ev2.checkbox("ATENÇÃO", value=bool(al_cfg["notify_warn"]))
                    ev_rec = ev3.checkbox("Recuperação (OK)", value=bool(al_cfg["notify_recovery"]))
                    ev_off = ev4.checkbox("Offline", value=bool(al_cfg["notify_offline"]))
                    ev_cool = ev5.number_input("Cooldown (min)", 0, 1440, int(al_cfg["cooldown_minutes"]), step=5)
                    if st.form_submit_button("Salvar configuração de alertas", type="primary"):
                        try:
                            with db_ctx() as conn:
                                saved_al = save_monitoring_alert_config(
                                    conn,
                                    fernet_al,
                                    {
                                        "enabled": al_en,
                                        "send_telegram": al_tg and bool(tg_enabled),
                                        "telegram_setting_ids": [tg_map[l] for l in sel_tg_lbls],
                                        "send_email": al_em and smtp_ready,
                                        "email_recipients": al_em_rec,
                                        "notify_crit": ev_crit,
                                        "notify_warn": ev_warn,
                                        "notify_recovery": ev_rec,
                                        "notify_offline": ev_off,
                                        "cooldown_minutes": int(ev_cool),
                                    },
                                )
                            audit_event("UPDATE_MONITORING_ALERTS", "integration", "monitoring_alerts", {"enabled": saved_al["enabled"], "telegram": saved_al["send_telegram"], "email": saved_al["send_email"], "recipients": len(saved_al["email_recipients"])})
                            st.success("Configuração de alertas de monitoramento salva cifrada no banco.")
                            st.rerun()
                        except ValueError as exc:
                            st.error(str(exc))
                if al_cfg.get("send_telegram") or al_cfg.get("send_email"):
                    if st.button("Enviar alerta de teste agora (Telegram / E-mail)", key="mon_alert_test_btn"):
                        with db_ctx() as conn:
                            res_t = dispatch_monitoring_alerts(
                                conn, None, fernet_al,
                                machine_id=0, client_id=0,
                                client_label="Synapse Admin", target_name="Teste",
                                previous_status="", new_status="OK", force_test=True,
                            )
                        if res_t["errors"]:
                            st.error("Erros no teste: " + " | ".join(res_t["errors"]))
                        if res_t["sent_telegram"] or res_t["sent_email"]:
                            st.success(f"Teste enviado: Telegram={res_t['sent_telegram']} · E-mail={res_t['sent_email']}.")
                        elif not res_t["errors"]:
                            st.info("Nenhum canal ativo/configurado para envio de teste.")

            st.markdown("#### Agentes configurados, SNMP (v1 / v2c / v3) e chaves assimétricas")
            fernet = get_fernet()
            for item in enriched:
                mid = int(item["machine_id"])
                thresholds = normalize_thresholds(item.get("thresholds_json"))
                svcs_curr = json.loads(item.get("monitored_services_json") or "[]")
                procs_curr = json.loads(item.get("monitored_processes_json") or "[]")
                snmp_curr = decrypt_snmp_targets(fernet, item.get("snmp_targets_encrypted"))
                rules_curr = normalize_monitoring_rules(item.get("monitoring_rules_json"))
                latest_payload = json.loads((item.get("latest") or {}).get("payload_json") or "{}")
                discovered_svcs = latest_payload.get("services") or []
                discovered_disks = latest_payload.get("disks") or []
                with db_ctx() as conn:
                    effective_snmp_all = resolve_effective_collector_snmp_targets(conn, fernet, mid) if item["snmp_enabled"] else []
                assigned_snmp_machines = [t for t in effective_snmp_all if t.get("target_machine_id")]
                curr_int = int(item["interval_seconds"] or DEFAULT_INTERVAL_SECONDS)
                if curr_int not in AGENT_INTERVAL_OPTIONS:
                    curr_int = DEFAULT_INTERVAL_SECONDS

                snmp_badge = f" · Coletor SNMP ({len(effective_snmp_all)} alvo(s))" if item["snmp_enabled"] else ""
                with st.expander(f"{item['client_label']} · {item['machine_name']} · {item['effective_status']} · Gen #{item['key_generation']}{snmp_badge}"):
                    st.markdown(
                        f"{_status_badge_html(item['effective_status'])} &nbsp; "
                        f"UUID: `{item['agent_uuid']}` · Fingerprint: `{item['key_fingerprint'] or 'sem chave ativa'}` · "
                        f"Último contato: `{item['last_seen_at'] or 'nunca'}`",
                        unsafe_allow_html=True,
                    )
                    if item.get("revoked_at"):
                        st.caption(f"Última revogação/rotação em {item['revoked_at']} por {item['revoked_by']}: {item['revoke_reason']}")

                    with st.form(f"agent_policy_form_{mid}"):
                        a1, a2 = st.columns(2)
                        interval_ed = a1.selectbox(
                            "Intervalo de atualização",
                            list(AGENT_INTERVAL_OPTIONS),
                            index=list(AGENT_INTERVAL_OPTIONS).index(curr_int),
                            format_func=lambda s: AGENT_INTERVAL_LABELS[s],
                            key=f"ag_int_{mid}",
                        )
                        offline_ed = a2.number_input("Offline após (s)", min_value=60, max_value=86400, value=int(item["offline_after_seconds"]), step=30, key=f"ag_off_{mid}")
                        st.markdown("**O que monitorar nesta máquina (alertas ativos)**")
                        mc_cols = st.columns(7)
                        m_cpu = mc_cols[0].checkbox("CPU", value=rules_curr["metrics"]["cpu"], key=f"rm_cpu_{mid}")
                        m_ram = mc_cols[1].checkbox("RAM", value=rules_curr["metrics"]["ram"], key=f"rm_ram_{mid}")
                        m_dsk = mc_cols[2].checkbox("Discos", value=rules_curr["metrics"]["disks"], key=f"rm_dsk_{mid}")
                        m_tcp = mc_cols[3].checkbox("TCP", value=rules_curr["metrics"]["tcp"], key=f"rm_tcp_{mid}")
                        m_net = mc_cols[4].checkbox("Rede", value=rules_curr["metrics"]["network"], key=f"rm_net_{mid}")
                        m_svc = mc_cols[5].checkbox("Serviços", value=rules_curr["metrics"]["services"], key=f"rm_svc_{mid}")
                        m_prc = mc_cols[6].checkbox("Processos", value=rules_curr["metrics"]["processes"], key=f"rm_prc_{mid}")
                        t1, t2, t3, t4 = st.columns(4)
                        cpu_w = t1.number_input("CPU Warn %", 1.0, 100.0, float(thresholds["cpu_warn"]), key=f"cw_{mid}")
                        cpu_c = t1.number_input("CPU Crit %", 1.0, 100.0, float(thresholds["cpu_crit"]), key=f"cc_{mid}")
                        ram_w = t2.number_input("RAM Warn %", 1.0, 100.0, float(thresholds["ram_warn"]), key=f"rw_{mid}")
                        ram_c = t2.number_input("RAM Crit %", 1.0, 100.0, float(thresholds["ram_crit"]), key=f"rc_{mid}")
                        dsk_w = t3.number_input("Disco Warn %", 1.0, 100.0, float(thresholds["disk_warn"]), key=f"dw_{mid}")
                        dsk_c = t3.number_input("Disco Crit %", 1.0, 100.0, float(thresholds["disk_crit"]), key=f"dc_{mid}")
                        tcp_w = t4.number_input("TCP Warn", 1, 1000000, int(thresholds["tcp_warn"]), key=f"tw_{mid}")
                        tcp_c = t4.number_input("TCP Crit", 1, 1000000, int(thresholds["tcp_crit"]), key=f"tc_{mid}")
                        svcs_ed = st.text_input("Serviços críticos adicionais (vírgula)", value=", ".join(svcs_curr), key=f"sv_{mid}")
                        procs_ed = st.text_input("Processos obrigatórios (vírgula)", value=", ".join(procs_curr), key=f"pr_{mid}")
                        snmp_en_ed = st.checkbox("Ativar este agente como coletor SNMP (pode coletar várias máquinas)", value=bool(item["snmp_enabled"]), key=f"sn_en_{mid}")

                        new_svc_rules = list(rules_curr["service_rules"])
                        if discovered_svcs:
                            st.markdown("**Serviços Linux/Windows detectados automaticamente — escolha o que monitorar e como**")
                            existing_smap = {r["name"].casefold(): r for r in rules_curr["service_rules"]}
                            known_first = sorted(discovered_svcs, key=lambda s: (not bool(s.get("known")), str(s.get("category") or "ZZZ"), str(s.get("name") or "")))
                            chosen_svc_rules: list[dict[str, Any]] = []
                            for s_idx, dsvc in enumerate(known_first[:25]):
                                sname = str(dsvc.get("name") or "").strip()
                                if not sname:
                                    continue
                                cur_r = existing_smap.get(sname.casefold())
                                is_mon = bool(cur_r["enabled"]) if cur_r else (sname.casefold() in {x.casefold() for x in svcs_curr})
                                cur_sev = cur_r["severity"] if cur_r else "CRIT"
                                sc1, sc2, sc3 = st.columns([3.0, 1.1, 1.3])
                                cat_tag = f"[{dsvc.get('category')}] " if dsvc.get("category") else ""
                                chk = sc1.checkbox(f"{cat_tag}{sname} ({dsvc.get('status', '?')})", value=is_mon, key=f"dsvc_chk_{mid}_{s_idx}_{sname}")
                                sc2.caption(str(dsvc.get("display_name") or "")[:36])
                                sev = sc3.selectbox("Como", list(RULE_SEVERITIES), index=RULE_SEVERITIES.index(cur_sev) if cur_sev in RULE_SEVERITIES else 0, key=f"dsvc_sev_{mid}_{s_idx}_{sname}", label_visibility="collapsed")
                                if chk:
                                    chosen_svc_rules.append({"name": sname, "severity": sev, "enabled": True})
                            # Preserve rules for services not in the current top 25 preview
                            shown_names = {str(s.get("name") or "").strip().casefold() for s in known_first[:25]}
                            for old_r in rules_curr["service_rules"]:
                                if old_r["name"].casefold() not in shown_names:
                                    chosen_svc_rules.append(old_r)
                            new_svc_rules = chosen_svc_rules

                        new_disk_rules = list(rules_curr["disk_rules"])
                        if discovered_disks:
                            st.markdown("**Regras por partição de disco detectada (limiares e severidade individuais)**")
                            existing_dmap = {r["mountpoint"]: r for r in rules_curr["disk_rules"]}
                            chosen_disk_rules: list[dict[str, Any]] = []
                            for d_idx, dd in enumerate(discovered_disks[:10]):
                                mp = str(dd.get("mountpoint") or dd.get("device") or "").strip()
                                if not mp:
                                    continue
                                dr = existing_dmap.get(mp)
                                dc1, dc2, dc3, dc4 = st.columns([2.2, 1, 1, 1.1])
                                d_en = dc1.checkbox(f"{mp} ({float(dd.get('percent') or 0):.1f}%)", value=bool(dr["enabled"]) if dr else True, key=f"dd_en_{mid}_{d_idx}")
                                d_w = dc2.number_input("W%", 1.0, 100.0, float(dr["warn"]) if dr else float(thresholds["disk_warn"]), key=f"dd_w_{mid}_{d_idx}", label_visibility="collapsed")
                                d_c = dc3.number_input("C%", 1.0, 100.0, float(dr["crit"]) if dr else float(thresholds["disk_crit"]), key=f"dd_c_{mid}_{d_idx}", label_visibility="collapsed")
                                d_sev = dc4.selectbox("Modo", list(RULE_SEVERITIES), index=RULE_SEVERITIES.index(dr["severity"]) if dr and dr["severity"] in RULE_SEVERITIES else 0, key=f"dd_sev_{mid}_{d_idx}", label_visibility="collapsed")
                                chosen_disk_rules.append({"mountpoint": mp, "warn": d_w, "crit": max(d_w, d_c), "severity": d_sev, "enabled": d_en})
                            new_disk_rules = chosen_disk_rules

                        if st.form_submit_button("Salvar política e regras de monitoramento", type="primary"):
                            updated_rules = {
                                "metrics": {"cpu": m_cpu, "ram": m_ram, "disks": m_dsk, "tcp": m_tcp, "network": m_net, "services": m_svc, "processes": m_prc},
                                "service_rules": new_svc_rules,
                                "disk_rules": new_disk_rules,
                                "process_rules": rules_curr["process_rules"],
                                "critical_disk_mount": rules_curr.get("critical_disk_mount", ""),
                                "traffic_light_item": rules_curr.get("traffic_light_item"),
                            }
                            with db_ctx() as conn:
                                update_agent_policy(
                                    conn, mid,
                                    interval_seconds=int(interval_ed),
                                    offline_after_seconds=int(offline_ed),
                                    thresholds={"cpu_warn": cpu_w, "cpu_crit": cpu_c, "ram_warn": ram_w, "ram_crit": ram_c, "disk_warn": dsk_w, "disk_crit": dsk_c, "tcp_warn": tcp_w, "tcp_crit": tcp_c},
                                    monitored_services=[s.strip() for s in svcs_ed.split(",") if s.strip()],
                                    monitored_processes=[p.strip() for p in procs_ed.split(",") if p.strip()],
                                    snmp_enabled=bool(snmp_en_ed),
                                    snmp_targets=snmp_curr,
                                    fernet=fernet,
                                    monitoring_rules=updated_rules,
                                )
                            audit_event("UPDATE_AGENT_POLICY", "machine", mid, {"interval_seconds": int(interval_ed), "snmp_enabled": bool(snmp_en_ed), "service_rules": len(new_svc_rules)})
                            st.success("Política e regras atualizadas (enviadas cifradas ao agente no próximo ciclo).")
                            st.rerun()

                    if assigned_snmp_machines:
                        st.markdown(f"**Máquinas cadastradas monitoradas via SNMP por este agente coletor ({len(assigned_snmp_machines)})**")
                        st.caption("Estas máquinas estão configuradas no cadastro de máquinas para enviar dados SNMP através deste agente. A lista é distribuída cifrada (AES-256-GCM + assinatura Ed25519) automaticamente.")
                        st.dataframe(
                            [
                                {
                                    "ID Máquina": t.get("target_machine_id"),
                                    "Nome": t.get("name"),
                                    "IP / Host": f"{t.get('host')}:{t.get('port', 161)}",
                                    "Versão": t.get("version"),
                                    "OIDs MIB": len(t.get("mib_oids") or []),
                                }
                                for t in assigned_snmp_machines
                            ],
                            width="stretch",
                            hide_index=True,
                        )

                    # Área estruturada para configurar alvos SNMP (v1, v2c, v3)
                    st.markdown("**Alvos SNMP avulsos adicionais neste agente (v1, v2c e v3 — gerenciados centralmente pela web)**")
                    if snmp_curr:
                        st.dataframe(
                            [
                                {
                                    "Nome": s.get("name"),
                                    "IP / Host": f"{s.get('host')}:{s.get('port', 161)}",
                                    "Versão": s.get("version"),
                                    "Credencial": "Community configurada" if s.get("version") in ("v1", "v2c") else f"v3 ({s.get('v3_username')}, {s.get('v3_security_level', 'authPriv')})",
                                    "MIBs vinculadas": ", ".join(mib_name_by_id.get(int(pid), f"#{pid}") for pid in (s.get("mib_profile_ids") or [])) or "Padrão RFC",
                                }
                                for s in snmp_curr
                            ],
                            width="stretch",
                            hide_index=True,
                        )
                        rm_names = [s.get("name") for s in snmp_curr]
                        rm_col1, rm_col2 = st.columns([3, 1.2])
                        rm_choice = rm_col1.selectbox("Remover alvo SNMP", rm_names, key=f"snmp_rm_sel_{mid}")
                        if rm_col2.button("Remover alvo", key=f"snmp_rm_btn_{mid}", width="stretch"):
                            updated_targets = [s for s in snmp_curr if s.get("name") != rm_choice]
                            with db_ctx() as conn:
                                update_agent_policy(
                                    conn, mid,
                                    interval_seconds=curr_int,
                                    offline_after_seconds=int(item["offline_after_seconds"]),
                                    thresholds=thresholds,
                                    monitored_services=svcs_curr,
                                    monitored_processes=procs_curr,
                                    snmp_enabled=bool(item["snmp_enabled"]),
                                    snmp_targets=updated_targets,
                                    fernet=fernet,
                                )
                            audit_event("REMOVE_SNMP_TARGET", "machine", mid, {"target_name": rm_choice})
                            st.warning(f"Alvo SNMP '{rm_choice}' removido.")
                            st.rerun()

                    snmp_ver_pick = st.selectbox("Versão SNMP do novo alvo", list(SNMP_VERSIONS), index=1, key=f"snmp_ver_pick_{mid}")
                    with st.form(f"add_snmp_target_form_{mid}"):
                        sc_a, sc_b, sc_c = st.columns([2, 2, 1])
                        sn_name = sc_a.text_input("Nome do equipamento", placeholder="Ex.: Switch-Core-01")
                        sn_host = sc_b.text_input("IP ou Hostname", placeholder="192.168.10.2")
                        sn_port = sc_c.number_input("Porta", min_value=1, max_value=65535, value=161)
                        sn_comm = ""
                        sn_v3_user = sn_v3_sec = sn_v3_ap = sn_v3_apw = sn_v3_pp = sn_v3_ppw = ""
                        if snmp_ver_pick in ("v1", "v2c"):
                            sn_comm = st.text_input("Community SNMP", type="password", placeholder="public")
                        else:
                            v1c, v2c = st.columns(2)
                            sn_v3_user = v1c.text_input("Usuário SNMP v3")
                            sn_v3_sec = v2c.selectbox("Nível de segurança", list(SNMP_V3_SECURITY_LEVELS), index=2)
                            v3c, v4c = st.columns(2)
                            sn_v3_ap = v3c.selectbox("Protocolo de autenticação", list(SNMP_V3_AUTH_PROTOCOLS), index=2)
                            sn_v3_apw = v4c.text_input("Senha de autenticação", type="password")
                            v5c, v6c = st.columns(2)
                            sn_v3_pp = v5c.selectbox("Protocolo de privacidade", list(SNMP_V3_PRIV_PROTOCOLS), index=1)
                            sn_v3_ppw = v6c.text_input("Senha de privacidade", type="password")
                        sn_oids_raw = st.text_input("OIDs extras opcionais (formato nome=oid separados por vírgula)", placeholder="ex.: temp=.1.3.6.1.4.1.9.9.13.1.3.1.3.1")
                        sn_mib_labels = st.multiselect(
                            "Perfis de MIB específicos para enviar ao agente",
                            list(mib_profile_map.keys()),
                            key=f"sn_mibs_{mid}",
                        )
                        if st.form_submit_button("Adicionar / atualizar alvo SNMP", type="primary"):
                            if not sn_name.strip() or not sn_host.strip():
                                st.error("Informe o nome e o IP/hostname do equipamento SNMP.")
                            elif snmp_ver_pick in ("v1", "v2c") and not sn_comm.strip():
                                st.error("Informe a community para SNMP v1/v2c.")
                            elif snmp_ver_pick == "v3" and not sn_v3_user.strip():
                                st.error("Informe o usuário para SNMP v3.")
                            else:
                                extra_oids = {}
                                for part in sn_oids_raw.split(","):
                                    if "=" in part:
                                        k, v = part.split("=", 1)
                                        if k.strip() and v.strip():
                                            extra_oids[k.strip()[:50]] = v.strip()[:120]
                                new_entry = {
                                    "name": sn_name.strip(),
                                    "host": sn_host.strip(),
                                    "port": int(sn_port),
                                    "version": snmp_ver_pick,
                                    "community": sn_comm.strip(),
                                    "v3_username": sn_v3_user.strip(),
                                    "v3_security_level": sn_v3_sec,
                                    "v3_auth_protocol": sn_v3_ap,
                                    "v3_auth_password": sn_v3_apw.strip(),
                                    "v3_priv_protocol": sn_v3_pp,
                                    "v3_priv_password": sn_v3_ppw.strip(),
                                    "extra_oids": extra_oids,
                                    "mib_profile_ids": [mib_profile_map[lbl] for lbl in sn_mib_labels if lbl in mib_profile_map],
                                }
                                merged = [s for s in snmp_curr if s.get("name") != new_entry["name"]] + [new_entry]
                                with db_ctx() as conn:
                                    update_agent_policy(
                                        conn, mid,
                                        interval_seconds=curr_int,
                                        offline_after_seconds=int(item["offline_after_seconds"]),
                                        thresholds=thresholds,
                                        monitored_services=svcs_curr,
                                        monitored_processes=procs_curr,
                                        snmp_enabled=True,
                                        snmp_targets=merged,
                                        fernet=fernet,
                                    )
                                audit_event("UPSERT_SNMP_TARGET", "machine", mid, {"target_name": new_entry["name"], "version": snmp_ver_pick})
                                st.success(f"Alvo SNMP '{new_entry['name']}' salvo com credenciais criptografadas.")
                                st.rerun()

                    if is_admin_user:
                        st.markdown("**Controle administrativo de chaves assimétricas**")
                        k_reason = st.text_input("Motivo da revogação / reinstalação", value="Reinstalação da máquina", key=f"k_reason_{mid}")
                        kc1, kc2 = st.columns(2)
                        if kc1.button("Revogar chave agora", key=f"btn_revoke_{mid}", width="stretch"):
                            with db_ctx() as conn:
                                res = revoke_agent_keys(conn, mid, actor_username=user["username"], reason=k_reason)
                            audit_event("REVOKE_AGENT_KEYS", "machine", mid, {**res, "reason": k_reason[:200]})
                            st.warning("Chaves revogadas imediatamente.")
                            st.rerun()
                        if kc2.button("Revogar e refazer negociação (reinstalação)", key=f"btn_reissue_{mid}", type="primary", width="stretch"):
                            with db_ctx() as conn:
                                reissued = reissue_agent_enrollment(conn, mid, actor_username=user["username"], reason=k_reason)
                            audit_event("REISSUE_AGENT_ENROLLMENT", "machine", mid, {"agent_uuid": reissued["agent_uuid"], "key_generation": reissued["key_generation"], "reason": k_reason[:200]})
                            st.session_state["mon_fresh_enrollment_token"] = {**reissued, "machine_label": f"{item['client_label']} · {item['machine_name']}", "interval_seconds": curr_int}
                            st.rerun()

    if show_reports_tab:
        with tabs[-1]:
            render_monitoring_reports_ui(
                st,
                enriched=enriched,
                snmp_rows=snmp_rows,
                clients=clients,
                company_label=company_label,
                db_path=db_path,
                build_report_pdf_fn=build_report_pdf_fn,
                audit_event=audit_event,
                report_company_name=report_company_name,
                report_logo_bytes=report_logo_bytes,
                custom_report_title=custom_report_title,
                key_prefix="mon_tab_rep",
            )
