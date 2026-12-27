# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

from datetime import datetime, timezone, UTC
from pathlib import Path

from server_time import parse_timestamp
from ticket_dashboard import (
    DEFAULT_TICKET_QUEUE_CATEGORY,
    ADMIN_ONLY_TICKET_QUEUE_CATEGORIES,
    TICKET_QUEUE_CATEGORIES,
    aggregate_ticket_activity_by_month,
    clear_ticket_selection,
    ticket_chart_style,
    ticket_month_labels,
    ticket_queue_predicate,
    visible_ticket_queue_categories,
)

APP = Path(__file__).resolve().parents[1] / "app.py"


def test_ticket_chart_style_uses_active_palette_and_transparent_background():
    light = ticket_chart_style({"text": "#332B20", "muted": "#6B5E4E", "surface": "#FFFEFA", "border": "#DED4C2"}, False)
    dark = ticket_chart_style({"text": "#E6EDF3", "muted": "#A7B3C2", "surface": "#161B22", "border": "#303B49"}, True)
    assert light["template"] == "plotly_white"
    assert dark["template"] == "plotly_dark"
    assert light["font"]["color"] == "#332B20"
    assert dark["font"]["color"] == "#E6EDF3"
    assert light["paper_bgcolor"] == light["plot_bgcolor"] == "rgba(0,0,0,0)"
    assert light["hoverlabel"]["font"]["color"] == "#332B20"
    assert dark["legend"]["font"]["color"] == "#E6EDF3"


def test_ticket_queue_categories_match_supported_ticket_states():
    assert "Todos" in TICKET_QUEUE_CATEGORIES
    assert "Em aberto" in TICKET_QUEUE_CATEGORIES
    assert "Meus chamados" in TICKET_QUEUE_CATEGORIES
    assert "Na fila" in TICKET_QUEUE_CATEGORIES
    assert "Aguardando atendimento" in TICKET_QUEUE_CATEGORIES
    assert "Aguardando cliente" not in TICKET_QUEUE_CATEGORIES
    assert "Excluídos" in TICKET_QUEUE_CATEGORIES
    predicate, params = ticket_queue_predicate("Meus chamados", 17)
    assert predicate == "t.is_archived=0 AND t.assigned_to=%s"
    assert params == [17]
    predicate, params = ticket_queue_predicate("Na fila")
    assert "t.assigned_to IS NULL" in predicate
    assert params == []
    assert ticket_queue_predicate("Aguardando cliente") == ticket_queue_predicate("Em aberto")
    predicate, params = ticket_queue_predicate("Aguardando atendimento")
    assert "t.status IN ('Novo','Em triagem')" in predicate
    assert params == []
    assert "t.is_archived=1" == ticket_queue_predicate("Excluídos")[0]


def test_ticket_queue_unknown_category_falls_back_to_open_tickets():
    assert DEFAULT_TICKET_QUEUE_CATEGORY == "Em aberto"
    assert ticket_queue_predicate("categoria inválida") == ticket_queue_predicate("Em aberto")
    assert ticket_queue_predicate("") == ticket_queue_predicate("Em aberto")
    assert "Resolvido" in ticket_queue_predicate("Em aberto")[0]


def test_ticket_queue_categories_by_role():
    admin = visible_ticket_queue_categories(True)
    operator = visible_ticket_queue_categories(False)
    assert admin == TICKET_QUEUE_CATEGORIES
    assert ADMIN_ONLY_TICKET_QUEUE_CATEGORIES == ("Fechados", "Excluídos", "Cancelados")
    for category in ADMIN_ONLY_TICKET_QUEUE_CATEGORIES:
        assert category in admin and category not in operator
    assert operator == ("Todos", "Em aberto", "Meus chamados", "Na fila", "Aguardando atendimento", "Em andamento", "Resolvidos")
    assert "Aguardando cliente" not in operator


def test_ticket_queue_defaults_to_open_category():
    app = APP.read_text(encoding="utf-8")
    assert 'queue_categories.index(DEFAULT_TICKET_QUEUE_CATEGORY), horizontal=True, key="ticket_queue_category"' in app
    assert 'queue_categories = visible_ticket_queue_categories(bool(is_admin()))' in app
    assert any(line.startswith("from ticket_dashboard import") and "DEFAULT_TICKET_QUEUE_CATEGORY" in line for line in app.split("\n")[:120])


def test_month_labels_roll_over_year_and_include_current_month():
    assert ticket_month_labels(datetime(2027, 1, 12, tzinfo=UTC), 3) == [
        (2026, 11),
        (2026, 12),
        (2027, 1),
    ]


def test_monthly_activity_counts_created_and_finalized_using_server_month():
    months = [(2026, 11), (2026, 12), (2027, 1)]
    rows = [
        {"created_at": "2026-12-31T23:30:00-03:00", "resolved_at": "2027-01-01T02:10:00-03:00", "status": "Resolvido"},
        {"created_at": "2026-12-03T08:00:00-03:00", "resolved_at": "", "status": "Em andamento"},
        {"created_at": "2026-10-20T12:00:00-03:00", "resolved_at": "2026-12-09T10:00:00-03:00", "status": "Fechado"},
        {"created_at": "2026-12-05T08:00:00-03:00", "resolved_at": "2027-01-02T09:00:00-03:00", "status": "Em andamento"},
    ]
    result = aggregate_ticket_activity_by_month(rows, months, parse_timestamp)
    assert result == [
        {"Mês": "11/26", "Criados": 0, "Finalizados": 0},
        {"Mês": "12/26", "Criados": 3, "Finalizados": 1},
        {"Mês": "01/27", "Criados": 0, "Finalizados": 1},
    ]


def test_ticket_selection_reset_clears_open_record_and_dataframe_selection():
    state = {"ticket_open_id": 42, "ticket_list_table": {"selection": {"rows": [0]}}, "other": "keep"}
    clear_ticket_selection(state)
    assert state == {"other": "keep"}


def test_app_exposes_dashboard_and_click_to_open_ticket_table():
    source = APP.read_text(encoding="utf-8")
    # Valores do seletor são códigos de ui_labels (rótulos "Dashboard"/"Lista de chamados")
    assert 'st.radio("Visão de chamados", list(TICKET_VIEW_OPTIONS)' in source
    assert 'if ticket_main_view == TICKET_VIEW_DASHBOARD:' in source
    assert 'st.radio("Situação", queue_categories' in source
    assert 'on_select="rerun"' in source
    assert 'selection_mode="single-row"' in source
    assert 'st.session_state["ticket_open_id"] = opened_ticket_id' in source
    assert 'st.button("← Voltar à lista"' in source
    assert 'Administradores veem todos os usuários' in source
