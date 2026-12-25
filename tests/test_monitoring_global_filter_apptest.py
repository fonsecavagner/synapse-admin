# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Execução real (Streamlit AppTest) do padrão do filtro global de cliente.

Reproduz o mesmo fluxo de render_monitoring_page: valor carregado por usuário,
resolução antes do widget (nunca grava session_state depois de instanciado),
on_change que persiste e limpa seleções dependentes, e persist_state="page".
"""
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

AppTest = pytest.importorskip("streamlit.testing.v1").AppTest

import monitoring_filter as mf  # noqa: E402

APP = f"""
import sys
sys.path.insert(0, {str(ROOT)!r})
import streamlit as st
import monitoring_filter as mf

LABELS = ["ACME", "Beta"]

def save():
    # Lê o valor dentro do callback (já com a nova escolha do usuário).
    st.session_state.setdefault("saved", []).append(st.session_state.get(mf.GLOBAL_FILTER_KEY))
    for key in ("dash_selected_client", "mon_detail_machine"):
        st.session_state.pop(key, None)

if not st.session_state.get("_loaded"):
    st.session_state[mf.GLOBAL_FILTER_KEY] = st.session_state.get("stored")
    st.session_state["dash_selected_client"] = "Beta"
    st.session_state["_loaded"] = True
options = mf.client_filter_options(LABELS)
resolved = mf.resolve_client_filter(st.session_state.get(mf.GLOBAL_FILTER_KEY), options)
st.session_state[mf.GLOBAL_FILTER_KEY] = resolved if resolved is not None else mf.ALL_CLIENTS_LABEL
st.session_state["dash_selected_client"] = "BETA_DASH"
st.session_state["mon_detail_machine"] = "BETA_MACHINE"
st.selectbox("Cliente (todas as abas e relatórios)", options, key=mf.GLOBAL_FILTER_KEY,
             on_change=save, persist_state="page")
global_label = None if st.session_state[mf.GLOBAL_FILTER_KEY] == mf.ALL_CLIENTS_LABEL else st.session_state[mf.GLOBAL_FILTER_KEY]
dash_options = list(LABELS) if global_label is None else [global_label]
if st.session_state.get("dash_selected_client") not in dash_options:
    st.session_state.pop("dash_selected_client", None)
st.selectbox("Cliente do Dashboard", dash_options, key="dash_selected_client", persist_state="page")
st.selectbox("Máquina", ["A1", "B1"], key="machine_selector", persist_state="page")
st.write("cliente=" + st.session_state[mf.GLOBAL_FILTER_KEY])
"""


def _run(**state):
    at = AppTest.from_string(APP, default_timeout=20)
    for key, value in state.items():
        at.session_state[key] = value
    return at.run()


def test_first_access_opens_in_a_client_and_explicit_all_is_kept():
    at = _run()
    assert not at.exception
    assert at.session_state[mf.GLOBAL_FILTER_KEY] == "ACME"
    at = _run(stored=mf.ALL_CLIENTS_LABEL)
    assert not at.exception
    assert at.session_state[mf.GLOBAL_FILTER_KEY] == mf.ALL_CLIENTS_LABEL
    at = _run(stored="Beta")
    assert at.session_state[mf.GLOBAL_FILTER_KEY] == "Beta"


def test_change_persists_choice_and_clears_dependent_widgets():
    at = _run(stored="ACME")
    at.selectbox(key=mf.GLOBAL_FILTER_KEY).set_value("Todos os clientes").run()
    assert not at.exception
    assert at.session_state["saved"] == ["Todos os clientes"]
    # Seleção de outra aba foi limpa no callback e o widget reabre no padrão.
    assert at.selectbox(key="dash_selected_client").value == "ACME"
    assert at.selectbox(key="machine_selector").value == "A1"


def test_typed_value_survives_switch_to_unrelated_tab_pattern():
    at = _run(stored="ACME")
    at.selectbox(key="machine_selector").set_value("B1").run()
    at.session_state["other_tab_open"] = True
    at.run()
    assert at.selectbox(key="machine_selector").value == "B1"
    assert at.session_state[mf.GLOBAL_FILTER_KEY] == "ACME"
