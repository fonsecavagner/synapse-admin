# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Pacote A: motivo do estado no topo do detalhe, modo Editar layout e rótulos Atenção/Crítico."""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import monitoring_ui  # noqa: E402

DASHBOARD_SOURCE = (ROOT / "client_dashboard_ui.py").read_text(encoding="utf-8")
UI_SOURCE = (ROOT / "monitoring_ui.py").read_text(encoding="utf-8")


def _latest(alerts, collected_at="2026-12-24T12:00:00Z"):
    return {"collected_at": collected_at, "alerts_json": json.dumps(alerts)}


def test_machine_state_reasons_lists_specific_critical_item_first():
    reasons = monitoring_ui.machine_state_reasons("CRIT", _latest([
        {"level": "WARN", "code": "cpu", "category": "CPU", "item": "CPU total", "message": "CPU 80%", "suggestion": "Ver processos"},
        {"level": "CRIT", "code": "disk_high:/var", "category": "Disco", "item": "/var (96%)", "detail": "Uso acima do limite crítico", "suggestion": "Liberar espaço em /var"},
        {"level": "OK", "code": "ram", "message": "RAM normal"},
    ]))
    assert reasons["status"] == "CRIT" and reasons["label"] == "Crítico"
    assert reasons["items"][0]["Estado"] == "Crítico"
    assert reasons["items"][0]["Item específico"] == "/var (96%)"
    assert reasons["items"][0]["Ação sugerida"] == "Liberar espaço em /var"
    assert reasons["items"][1]["Estado"] == "Atenção"
    assert len(reasons["items"]) == 2  # itens OK não entram no motivo
    assert "1 item(ns) crítico(s)" in reasons["headline"] and "1 item(ns) em atenção" in reasons["headline"]


def test_machine_state_reasons_counts_sca_separately_and_handles_other_states():
    reasons = monitoring_ui.machine_state_reasons("WARN", _latest([
        {"level": "WARN", "code": "sca_warn:1.2.3", "item": "SSH MaxAuthTries", "message": "x"},
        {"level": "WARN", "code": "ntp", "item": "NTP", "message": "Relógio sem sincronismo"},
    ]))
    assert reasons["sca_count"] == 1 and len(reasons["items"]) == 1
    assert "menu de SCA" in reasons["headline"]
    offline = monitoring_ui.machine_state_reasons("OFFLINE", _latest([]))
    assert offline["headline"].startswith("Máquina offline")
    no_data = monitoring_ui.machine_state_reasons("CRIT", None)
    assert "Sem telemetria" in no_data["headline"] and no_data["items"] == []
    healthy = monitoring_ui.machine_state_reasons("ok", _latest([]))
    assert healthy["label"] == "OK" and healthy["headline"].startswith("Sem alertas ativos")


def test_machine_state_reasons_is_rendered_at_top_of_machine_details():
    tab = UI_SOURCE.index("    # SUBABA \"Detalhes da Máquina\"")
    header = UI_SOURCE.index("Painel atualizado às", tab)
    reasons = UI_SOURCE.index("state_reasons = machine_state_reasons(item[\"effective_status\"], latest)", header)
    dashboard = UI_SOURCE.index("Painel personalizável da máquina", reasons)
    assert header < reasons < dashboard


def test_client_dashboard_edit_layout_mode_keeps_draft_until_saved():
    assert '"Editar layout"' in DASHBOARD_SOURCE and '"Libera arrastar e redimensionar' in DASHBOARD_SOURCE
    assert '"Salvar layout"' in DASHBOARD_SOURCE and '"Descartar alterações"' in DASHBOARD_SOURCE
    assert 'draft_key = f"clientdash_layout_draft_{client_id}"' in DASHBOARD_SOURCE
    assert 'st.session_state[draft_key] = normalize_client_dashboard_layout(saved)' in DASHBOARD_SOURCE
    assert 'data={"editable": bool(editing), "allow_delete": False,' in DASHBOARD_SOURCE
    # O banco só é gravado pelo helper, chamado nos botões de salvar.
    body = DASHBOARD_SOURCE[DASHBOARD_SOURCE.index("def render_client_dashboard("):]
    assert body.count("INSERT INTO monitoring_client_dashboard_preferences") == 0
    assert "INSERT INTO monitoring_client_dashboard_preferences" in DASHBOARD_SOURCE
    assert "Salvar personalização dos painéis" in DASHBOARD_SOURCE
    assert "Salvar controles" not in DASHBOARD_SOURCE


def test_client_dashboard_labels_and_internal_numbering():
    for internal in ("11 · Filtros de hosts", '"2 · Janela temporal"', "4 e 6 contam", "1 · Indicadores"):
        assert internal not in DASHBOARD_SOURCE
    assert 'kpi_cols[1].metric("Atenção"' in DASHBOARD_SOURCE
    assert 'kpi_cols[2].metric("Crítico / offline"' in DASHBOARD_SOURCE
    assert 'kpi_cols[3].metric("Itens monitorados críticos"' in DASHBOARD_SOURCE
    assert 'metric("WARN"' not in DASHBOARD_SOURCE and 'metric("CRIT' not in DASHBOARD_SOURCE


def test_painel_geral_status_filter_uses_attention_and_critical_labels():
    body = UI_SOURCE[UI_SOURCE.index("def render_monitoring_page("):]
    assert '"Filtrar por estado", STATUS_FILTER_OPTIONS' in body
    assert 'k3.metric("Atenção", counts["WARN"])' in body
    assert 'k4.metric("Críticos", counts["CRIT"])' in body
