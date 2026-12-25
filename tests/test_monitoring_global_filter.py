# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Filtro global de cliente e contagem unificada da Monitoração (Pacotes A e B)."""
import re
import sqlite3
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import monitoring_filter as mf  # noqa: E402


ENRICHED = [
    {"machine_id": 10, "client_id": 1, "client_label": "ACME", "machine_name": "SRV-ACME", "effective_status": "OK"},
    {"machine_id": 11, "client_id": 1, "client_label": "ACME", "machine_name": "PC-ACME", "effective_status": "CRIT"},
    {"machine_id": 20, "client_id": 2, "client_label": "Beta", "machine_name": "PC-BETA", "effective_status": "OFFLINE"},
]
SNMP = [
    {"collector_machine_id": 10, "client_id": 1, "client_label": "ACME", "target_name": "SW-1", "target_host": "10.0.0.2", "status": "OK"},
    {"collector_machine_id": 10, "client_id": 1, "client_label": "ACME", "target_name": "SW-2", "target_host": "10.0.0.3", "status": "warn"},
]


class _TelemetryPrefsDb:
    """Conexão mínima com a tabela criada por ensure_telemetry_schema."""

    def __init__(self):
        self.conn = sqlite3.connect(":memory:")
        self.conn.row_factory = sqlite3.Row


def _sqlite_execute(cur, sql, params=()):
    cur.execute(sql.replace("%s", "?"), tuple(params or ()))
    return cur


class _SqliteConn:
    def __init__(self):
        self.raw = sqlite3.connect(":memory:")
        self.raw.row_factory = sqlite3.Row
        self.raw.execute(
            "CREATE TABLE monitoring_user_preferences (username TEXT PRIMARY KEY, "
            "client_filter TEXT NOT NULL, updated_at TEXT NOT NULL)"
        )

    def execute(self, sql, params=()):
        return _sqlite_execute(self.raw.cursor(), sql, params)


def test_labels_and_options_only_offer_all_when_user_has_several_clients():
    labels = mf.monitored_client_labels(ENRICHED, SNMP)
    assert labels == ["ACME", "Beta"]
    assert mf.client_filter_options(labels) == [mf.ALL_CLIENTS_LABEL, "ACME", "Beta"]
    assert mf.client_filter_options(["ACME"]) == ["ACME"]
    # Alvos SNMP sozinhos também contam como cliente monitorado.
    assert mf.monitored_client_labels([], SNMP) == ["ACME"]


def test_resolve_client_filter_defaults_to_a_client_and_keeps_explicit_all():
    options = [mf.ALL_CLIENTS_LABEL, "ACME", "Beta"]
    assert mf.resolve_client_filter(None, options) == "ACME"  # primeiro acesso abre em um cliente
    assert mf.resolve_client_filter("", options) == "ACME"
    assert mf.resolve_client_filter("Beta", options) == "Beta"
    assert mf.resolve_client_filter(mf.ALL_CLIENTS_LABEL, options) is None  # só quando o usuário escolheu
    assert mf.resolve_client_filter(mf.ALL_CLIENTS_LABEL, ["ACME"]) == "ACME"  # "Todos" com um cliente só
    assert mf.resolve_client_filter("Removido", options) == "ACME"
    assert mf.resolve_client_filter(None, []) is None


def test_status_labels_are_attention_and_critical():
    assert mf.status_label("WARN") == "Atenção"
    assert mf.status_label("CRIT") == "Crítico"
    assert mf.status_label("ok") == "OK"
    assert mf.status_label("qualquer") == "Sem dado"
    assert mf.status_code("Atenção") == "WARN"
    assert mf.status_code("Crítico") == "CRIT"
    assert mf.status_code(mf.STATUS_ALL) is None
    assert mf.normalize_host_status(" warn ") == "WARN"
    assert mf.normalize_host_status(None) == "UNKNOWN"


def test_unified_inventory_counts_agents_plus_snmp_and_filters():
    hosts = mf.unified_monitoring_hosts(ENRICHED, SNMP)
    assert [h["kind"] for h in hosts] == ["agent", "agent", "snmp", "snmp", "agent"]
    counts = mf.monitoring_status_counts(hosts)
    assert counts["OK"] == 2 and counts["CRIT"] == 1 and counts["OFFLINE"] == 1 and counts["WARN"] == 1
    by_client = mf.monitoring_counts_by_client(hosts)
    assert by_client["ACME"]["OK"] == 2 and by_client["ACME"]["CRIT"] == 1 and by_client["ACME"]["WARN"] == 1
    assert by_client["Beta"]["OFFLINE"] == 1
    only_acme = mf.unified_monitoring_hosts(ENRICHED, SNMP, client_label="ACME", status_label_filter="Atenção")
    assert [h["name"] for h in only_acme] == ["SW-2"] and only_acme[0]["kind"] == "snmp"
    scoped_enriched, scoped_snmp = mf.filter_monitoring_snapshot(ENRICHED, SNMP, "Beta")
    assert [m["machine_id"] for m in scoped_enriched] == [20] and scoped_snmp == []
    all_enriched, all_snmp = mf.filter_monitoring_snapshot(ENRICHED, SNMP, None)
    assert len(all_enriched) == 3 and len(all_snmp) == 2
    assert mf.client_ids_for_label("ACME", ENRICHED, SNMP) == {1}
    assert mf.client_ids_for_label(None, ENRICHED, SNMP) is None


def test_user_client_filter_round_trip_in_telemetry_table():
    conn = _SqliteConn()
    assert mf.load_user_client_filter(conn, "vagner") is None
    mf.save_user_client_filter(conn, "vagner", "Beta", "2026-12-24T10:00:00Z")
    assert mf.load_user_client_filter(conn, "vagner") == "Beta"
    mf.save_user_client_filter(conn, "vagner", None, "2026-12-24T11:00:00Z")
    assert mf.load_user_client_filter(conn, "vagner") == mf.ALL_CLIENTS_LABEL
    # Cada usuário tem a própria escolha.
    assert mf.load_user_client_filter(conn, "operador") is None
    row = conn.raw.execute("SELECT updated_at FROM monitoring_user_preferences WHERE username='vagner'").fetchone()
    assert row["updated_at"] == "2026-12-24T11:00:00Z"


def test_telemetry_schema_declares_preferences_table():
    source = (ROOT / "telemetry.py").read_text(encoding="utf-8")
    assert re.search(r"CREATE TABLE IF NOT EXISTS monitoring_user_preferences \(\s*username TEXT PRIMARY KEY", source)


def test_monitoring_page_uses_one_global_client_filter_for_every_tab():
    source = (ROOT / "monitoring_ui.py").read_text(encoding="utf-8")
    body = source[source.index("def render_monitoring_page("):]
    assert body.index("key=GLOBAL_FILTER_KEY") < body.index("tabs = st.tabs(tab_names")
    assert "on_change=_on_global_client_change" in body and 'persist_state="page"' in body[body.index("key=GLOBAL_FILTER_KEY"):body.index("key=GLOBAL_FILTER_KEY") + 200]
    assert "save_user_client_filter(" in body and "load_user_client_filter(" in body
    # Seletores locais de cliente deixaram de existir nas abas.
    assert 'key="mon_filter_client"' not in source
    assert 'key="mon_detail_client"' not in source
    assert 'key="monitoring_agent_editor_client"' not in source
    # Relatórios recebem os dados já filtrados.
    assert "enriched=scoped_enriched,\n                snmp_rows=scoped_snmp,\n                clients=scoped_clients," in body
    # Painel Geral usa a contagem unificada e os rótulos Atenção/Crítico.
    assert "unified_monitoring_hosts(live_agents, live_snmp, status_label_filter=selected_status_filter)" in body
    assert 'k3.metric("Atenção"' in body and 'k4.metric("Críticos"' in body
    assert "monitoring_counts_by_client(unified)" in body
    # A troca do filtro limpa seleções dependentes, antes dos widgets serem criados.
    for key in ("dash_selected_client", "mon_detail_machine", "monitoring_agent_editor_machine_v2"):
        assert f'"{key}"' in source[source.index("_GLOBAL_FILTER_DEPENDENT_KEYS"):source.index("def render_monitoring_page(")]
