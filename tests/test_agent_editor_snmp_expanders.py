# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Agentes configurados › Dispositivos SNMP: cada alvo SNMP abre no próprio drop/down (expander)."""

from __future__ import annotations

import re

from source_guard import squash_source
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
AppTest = pytest.importorskip("streamlit.testing.v1").AppTest

from monitoring_ui import _build_agent_editor_machine_entries  # noqa: E402

AGENTS = [
    {"machine_id": 11, "client_label": "VAF Consultoria", "machine_name": "Desk01", "effective_status": "OK"},
]
SNMP_ROWS = [
    {"id": "lb", "collector_machine_id": 11, "client_id": 1, "target_name": "LB-TP-Link", "target_host": "192.168.0.1", "status": "OK"},
    {"id": "core", "collector_machine_id": 11, "client_id": 1, "target_name": "Switch-Core", "target_host": "192.168.0.2", "status": "WARN"},
    {"id": "prn", "collector_machine_id": 11, "client_id": 1, "target_name": "Impressora", "target_host": "192.168.0.30"},
]


def _entries():
    return _entries_of(AGENTS, SNMP_ROWS)


def _entries_of(agents, snmp_rows):
    _, entries = _build_agent_editor_machine_entries(agents, snmp_rows, "VAF Consultoria")
    return {key: entry for key, entry in entries.items() if entry["kind"] == "snmp"}


def test_snmp_entries_show_client_target_collector_and_status():
    entries = _entries()
    assert len(entries) == 3
    label = entries["snmp:11:lb"]["label"]
    assert "VAF Consultoria" in label and "LB-TP-Link (192.168.0.1)" in label
    assert "SNMP via Desk01" in label and label.endswith("· OK")
    assert entries["snmp:11:core"]["label"].endswith("· WARN")
    # Sem status reportado o rótulo não fica vazio.
    assert entries["snmp:11:prn"]["label"].endswith("· UNKNOWN")


APP_SOURCE = """
import streamlit as st

import monitoring_ui as ui
from test_agent_editor_snmp_expanders import AGENTS, SNMP_ROWS, _entries_of

entries = _entries_of(AGENTS, SNMP_ROWS)
ui._render_snmp_target_expanders(st, entries, lambda entry: st.write("corpo:" + entry["snmp"]["target_name"]))
"""


def _app():
    return AppTest.from_string(APP_SOURCE)


def test_each_snmp_target_gets_its_own_expander():
    at = _app().run(timeout=30)
    assert not at.exception
    assert len(at.expander) == 3
    labels = [exp.label for exp in at.expander]
    assert labels[0].startswith("VAF Consultoria · LB-TP-Link (192.168.0.1)")
    assert all("SNMP via Desk01" in label for label in labels)
    # Todos os corpos são avaliados (Streamlit executa o conteúdo do expander fechado também).
    bodies = [m.value for m in at.markdown if str(m.value).startswith("corpo:")]
    assert bodies == ["corpo:LB-TP-Link", "corpo:Switch-Core", "corpo:Impressora"]


def test_open_entry_request_expands_that_target():
    at = _app()
    at.session_state["snmp_editor_open_entry"] = "snmp:11:core"
    at.run(timeout=30)
    assert not at.exception
    # O pedido é consumido no render (não reabre a cada interação).
    assert "snmp_editor_open_entry" not in at.session_state
    expanded = {exp.label: getattr(exp.proto, "expanded", None) for exp in at.expander}
    assert expanded["VAF Consultoria · Switch-Core (192.168.0.2) · SNMP via Desk01 · WARN"] is True
    assert expanded["VAF Consultoria · LB-TP-Link (192.168.0.1) · SNMP via Desk01 · OK"] is False


def test_snmp_mode_has_no_device_selectbox():
    src = squash_source((ROOT / "monitoring_ui.py").read_text(encoding="utf-8"))
    start = src.index('st.markdown("#### Agentes configurados, SNMP e chaves assimétricas")')
    section = src[start:start + 60000]
    # O selectbox de dispositivo SNMP foi substituído pela lista de drop/downs.
    assert 'else "Dispositivo SNMP monitorado",' in section  # ramo do tipo agente (nunca usado)
    sel = section[section.index("with editor_sel_col:"):section.index("new_target_allowed =")]
    assert 'if editor_kind == "snmp" and kind_entries:' in sel
    assert "Dispositivos SNMP monitorados" in sel
    assert "_render_snmp_target_expanders(st, kind_entries, _render_snmp_target_editor)" in section
    assert re.search(r"def _render_snmp_target_editor\(selected_editor_machine", section)

def test_snmp_item_widget_keys_are_unique_per_target():
    """Vários alvos do mesmo coletor podem ter itens homônimos: as chaves dos widgets
    precisam da identidade do alvo e os itens duplicados são deduplicados."""
    src = squash_source((ROOT / "monitoring_ui.py").read_text(encoding="utf-8"))
    assert 'target_key_tag = hashlib.sha256(f"{target_name}|{target_host}".encode("utf-8")).hexdigest()[:10]' in src
    assert "item_tag = f\"{target_collector_id}_{target_key_tag}_{item_index}\"" in src
    assert "shown_policy_items: set[str] = set()" in src
    # Salvar sem abrir o menu (ou itens fora da última coleta) mantém a política salva.
    assert "new_item_rules: dict[str, dict[str, Any]] = {k: dict(v) for k, v in item_rules.items()}" in src
    _nm = "new_item_rules: dict[str, dict[str, Any]] = {k: dict(v) for k, v in item_rules.items()}"
    block = src[src.index(_nm):src.index(squash_source('st.markdown("""\n                        <style>'), src.index(_nm))]
    assert "snmp_item_" in block
    assert "{target_collector_id}_{digest}" not in block
    assert block.count("{item_tag}") == 4
