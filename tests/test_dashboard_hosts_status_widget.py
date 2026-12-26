# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.
"""Regressão: painel pronto "Status de todos os hosts do cliente" (agentes e
SNMP, com escolha de hosts) e KPIs da Visão Geral ocultos em tela cheia.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import monitoring_ui
from telemetry import WIDGET_TYPES, _normalize_widget_host_filter, normalize_dashboard_layout


def _read(name: str) -> str:
    return (ROOT / name).read_text(encoding="utf-8")


def test_new_widget_types_registered_and_layout_keeps_selection():
    assert "hosts_status_lights" in WIDGET_TYPES
    assert "hosts_status_table" in WIDGET_TYPES
    layout = normalize_dashboard_layout([
        {"id": "a", "type": "hosts_status_table", "host_filter": ["machine:3", "SNMP:HP-2774", "machine:3", "lixo"]},
        {"id": "b", "type": "hosts_status_lights"},
    ])
    assert layout[0]["type"] == "hosts_status_table"
    assert layout[0]["host_filter"] == ["machine:3", "snmp:hp-2774"]
    assert layout[1]["host_filter"] == []


def test_host_filter_normalization_rejects_invalid_entries():
    assert _normalize_widget_host_filter("[\"snmp:lb-tp-link\"]") == ["snmp:lb-tp-link"]
    assert _normalize_widget_host_filter(["machine:x", "http://x", 12]) == []
    assert _normalize_widget_host_filter(None) == []


def _sample_hosts():
    machines = [
        {"machine_id": 3, "machine_name": "Desk01", "effective_status": "WARN", "latest": {"cpu_percent": 10.0, "ram_percent": 20.0, "collected_at": "2026-12-26T10:00:00Z"}, "monitoring_rules_json": None},
        {"machine_id": 4, "machine_name": "Srv02", "effective_status": "OK", "latest": None, "monitoring_rules_json": None},
    ]
    snmp = [
        {"target_name": "LB-TP-Link", "target_host": "10.0.0.5", "status": "OK", "interfaces_up": 3, "interfaces_down": 0, "collected_at": "2026-12-26T10:00:00Z"},
        {"target_name": "HP-2774", "target_host": "10.0.0.9", "status": "CRIT", "interfaces_up": 0, "interfaces_down": 2, "collected_at": "2026-12-26T10:00:00Z"},
    ]
    return machines, snmp


def test_table_shows_all_hosts_by_default_and_respects_selection():
    machines, snmp = _sample_hosts()
    all_data = monitoring_ui._build_widget_render_data({"type": "hosts_status_table", "host_filter": []}, machines, snmp, None)
    assert all_data["kind"] == "table"
    assert [r["cells"][0] for r in all_data["rows"]] == ["HP-2774", "Desk01", "LB-TP-Link", "Srv02"]  # crítico primeiro

    picked = monitoring_ui._build_widget_render_data(
        {"type": "hosts_status_table", "host_filter": ["snmp:hp-2774", "machine:4"]}, machines, snmp, None
    )
    assert [(r["cells"][0], r["cells"][1]) for r in picked["rows"]] == [("HP-2774", "SNMP"), ("Srv02", "Agente")]


def test_lights_render_uses_status_colors_and_empty_state():
    machines, snmp = _sample_hosts()
    lights = monitoring_ui._build_widget_render_data({"type": "hosts_status_lights", "host_filter": ["machine:4"]}, machines, snmp, None)
    assert lights["kind"] == "lights"
    assert len(lights["items"]) == 1
    assert lights["items"][0]["label"] == "Srv02 · OK"
    assert lights["items"][0]["color"] == "#22C55E"
    empty = monitoring_ui._build_widget_render_data({"type": "hosts_status_lights", "host_filter": ["machine:999"]}, machines, snmp, None)
    assert empty["items"] == []


def test_grid_snapshot_keeps_host_filter():
    js = _read("dashboard_components.py")
    assert "host_filter: Array.isArray(w.host_filter)" in js


def test_overview_kpis_not_rendered_in_fullscreen():
    src = _read("client_dashboard_ui.py")
    kpi_block = src.split("# Indicadores de estado", 1)[1].split("kpi_cols[4].metric", 1)[0]
    assert "if not fullscreen_mode:" in kpi_block


def test_lights_widget_uses_adaptive_grid():
    machines, snmp = _sample_hosts()
    lights = monitoring_ui._build_widget_render_data({"type": "hosts_status_lights", "host_filter": []}, machines, snmp, None)
    assert lights.get("grid") is True
    assert 120 <= lights.get("column_min_px", 0) <= 480
    js = _read("dashboard_components.py")
    assert "repeat(auto-fit,minmax(min(100%,${colMin}px),1fr))" in js


def test_sla_pdf_table_fits_landscape_margins():
    import io as _io
    import monitoring_ops_ui as ops
    from reportlab.lib.pagesizes import A4, landscape
    rows = [{"client": "Cliente com nome bem comprido LTDA", "host": "SRV-ARQ-01",
             "host_availability": {"availability": 85.0, "maintenance_seconds": 0},
             "items": [{"service_name": "SCA: SSH: autenticação por senha desativada " * 3, "availability": 70.0}]}]
    pdf = ops.build_sla_pdf(rows, title="Relatório de SLA · Monitoração", period="01/12/2026 – 26/12/2026", target=99.5, company="Empresa")
    try:
        from pypdf import PdfReader
    except ImportError:  # pragma: no cover
        assert pdf.startswith(b"%PDF")
        return
    page = PdfReader(_io.BytesIO(pdf)).pages[0]
    assert abs(float(page.mediabox.width) - landscape(A4)[0]) < 1
    # tabela em coluna única: nada além da margem direita (12 mm)
    xs = []
    def visit(obj, *_):
        if hasattr(obj, "get(") and obj.__class__.__name__ in ("LTTextLineHorizontal", "LTChar", "LTTextLineVertical"):
            xs.append(obj.get("x", 0) + (obj.get("width", 0) if obj.__class__.__name__ != "LTChar" else 0))
    page.extract_text(visitor_text=lambda t, cm, tm, fd, fs: xs.append(tm[4] + len(t) * fs * 0.6))
    assert max(xs) <= landscape(A4)[0] - 12 + 1


def test_sla_pdf_columns_derived_from_usable_width():
    src = _read("monitoring_ops_ui.py")
    block = src.split("def build_sla_pdf(", 1)[1].split("def render_sla_report(", 1)[0]
    assert "usable = page[0] - 2 * margin" in block
    assert "widths = [usable * w / sum(weights) for w in weights]" in block
    assert "wordWrap=\"CJK\"" in block
    assert "colWidths=[140" not in block  # larguras fixas estouravam a margem
