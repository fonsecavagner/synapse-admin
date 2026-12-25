# Copyright (C) 2026 Synapse Admin Project. AGPL-3.0.
"""Pacote C: reorganização das abas da Monitoração e preservação do estado."""
from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import monitoring_ui as mui

ROOT = Path(__file__).resolve().parents[1]
MAIN = [mui.MON_MAIN_TAB_OVERVIEW, mui.MON_MAIN_TAB_DASHBOARDS, mui.MON_MAIN_TAB_DEVICES,
        mui.MON_MAIN_TAB_ADMIN, mui.MON_MAIN_TAB_REPORTS]
ADMIN = [mui.MON_ADMIN_TAB_AGENTS, mui.MON_ADMIN_TAB_DOWNLOADS]


def _fake_st(state: dict):
    return SimpleNamespace(session_state=state)


def test_migrates_legacy_main_tab_labels():
    cases = {
        "Visão Geral de Clientes": ("Visão Geral", None),
        "Dashboards Personalizados": ("Dashboards", None),
        "Painel Geral": ("Dispositivos", "Painel Geral"),
        "Detalhes da Máquina": ("Dispositivos", "Detalhes da Máquina"),
        "Dispositivos SNMP": ("Dispositivos", "Dispositivos SNMP"),
        "Agentes, Chaves e SNMP": ("Administração", "Agentes, chaves e SNMP"),
        "Agentes": ("Administração", "Downloads do agente"),
        "Relatórios de Monitoração": ("Relatórios", None),
    }
    for legacy, (main_label, sub_label) in cases.items():
        state = {mui.MON_MAIN_TABS_KEY: legacy}
        mui._migrate_monitoring_tab_state(_fake_st(state), MAIN, ADMIN)
        assert state[mui.MON_MAIN_TABS_KEY] == main_label, legacy
        if sub_label is None:
            assert mui.MON_DEVICES_TABS_KEY not in state and mui.MON_ADMIN_TABS_KEY not in state
        elif sub_label in mui.MON_DEVICES_TAB_NAMES:
            assert state[mui.MON_DEVICES_TABS_KEY] == sub_label
        else:
            assert state[mui.MON_ADMIN_TABS_KEY] == sub_label


def test_migration_respects_permissions_and_new_labels():
    state = {mui.MON_MAIN_TABS_KEY: "Agentes"}
    mui._migrate_monitoring_tab_state(_fake_st(state), MAIN[:3], [])  # sem admin/downloads
    assert mui.MON_MAIN_TABS_KEY not in state
    state = {mui.MON_MAIN_TABS_KEY: "Dispositivos"}
    mui._migrate_monitoring_tab_state(_fake_st(state), MAIN[:3], [])
    assert state[mui.MON_MAIN_TABS_KEY] == "Dispositivos"
    state = {mui.MON_MAIN_TABS_KEY: "Detalhes da Máquina"}
    mui._migrate_monitoring_tab_state(_fake_st(state), MAIN[:2], [])  # visualizador
    assert mui.MON_MAIN_TABS_KEY not in state


def test_open_detail_helper_sets_main_and_nested_tab():
    state = {}
    mui._open_monitoring_detail_tab(_fake_st(state), "Cliente · Desk01")
    assert state[mui.MON_MAIN_TABS_KEY] == "Dispositivos"
    assert state[mui.MON_DEVICES_TABS_KEY] == "Detalhes da Máquina"
    assert state["mon_detail_machine"] == "Cliente · Desk01"


def test_nested_keyed_tabs_render_only_selected_tab(tmp_path):
    from streamlit.testing.v1 import AppTest

    script = tmp_path / "app.py"
    script.write_text(
        "import streamlit as st\n"
        "names = ['Painel Geral', 'Detalhes da Máquina', 'Dispositivos SNMP']\n"
        "default = st.session_state.get('seed_default')\n"
        "tabs = st.tabs(names, key='mon_devices_tabs', on_change='rerun', default=default)\n"
        "for name, tab in zip(names, tabs):\n"
        "    if getattr(tab, 'open', None) is not False:\n"
        "        st.write('RUN:' + name)\n"
        "st.selectbox('opcao', ['a', 'b'], key='opt', persist_state='page')\n",
        encoding="utf-8",
    )
    at = AppTest.from_file(str(script), default_timeout=30).run()
    assert not at.exception
    assert [m.value for m in at.markdown] == ["RUN:Painel Geral"]
    assert at.session_state["mon_devices_tabs"] == "Painel Geral"
    at.selectbox(key="opt").select("b").run()
    assert at.session_state["opt"] == "b"
    # Troca programática (callback/atalho) para a subaba de detalhes.
    at.session_state["mon_devices_tabs"] = "Detalhes da Máquina"
    at.run()
    assert not at.exception
    assert [m.value for m in at.markdown] == ["RUN:Detalhes da Máquina"]
    assert at.session_state["opt"] == "b"

    seeded = AppTest.from_file(str(script), default_timeout=30)
    seeded.session_state["seed_default"] = "Dispositivos SNMP"
    seeded.run()
    assert not seeded.exception
    assert [m.value for m in seeded.markdown] == ["RUN:Dispositivos SNMP"]


def test_reissue_token_instructions_show_next_to_button():
    src = (ROOT / "monitoring_ui.py").read_text(encoding="utf-8")
    btn = src.index('key=f"btn_reissue_{mid}"')
    store = src.index("st.session_state[MON_REISSUE_RESULT_KEY] = {", btn)
    render = src.index("_render_enrollment_token_block(st, reissue_result, api_base_hint)", store)
    hide = src.index('key=f"btn_hide_reissue_token_{mid}"', render)
    assert btn < store < render < hide
    # O token de reinstalação não passa mais pelo bloco do topo (que some da tela após o rerun).
    assert 'st.session_state["mon_fresh_enrollment_token"] = {**reissued' not in src
    helper = src[src.index("def _render_enrollment_token_block("):src.index("def _migrate_monitoring_tab_state(")]
    for expected in ("install_instructions", "install-service", "--ca-cert", "Windows (PowerShell como Administrador)"):
        assert expected in helper
    # Renegociação de máquina já pareada: parar o serviço antes do enroll e iniciar depois.
    win = helper[helper.index("Windows (PowerShell como Administrador)"):]
    assert win.index("stop-service") < win.index("enroll --server") < win.index("start-service") < win.index("status")
    assert 'win_cfg' in win and 'ProgramData' in helper
    assert "install_windows.ps1" in helper


def test_enrollment_token_block_runtime(tmp_path):
    from streamlit.testing.v1 import AppTest

    script = tmp_path / "tok.py"
    script.write_text(
        "import sys\n"
        f"sys.path.insert(0, {str(ROOT)!r})\n"
        "import streamlit as st\n"
        "import monitoring_ui as mui\n"
        "tok = {'machine_label': 'ACME · Desk01', 'key_generation': 4, 'enrollment_expires_at': '2026-12-25T00:00:00Z',\n"
        "       'enrollment_token': 'TOKEN-ABC', 'interval_seconds': 120}\n"
        "mui._render_enrollment_token_block(st, tok, 'https://srv:8766')\n",
        encoding="utf-8",
    )
    at = AppTest.from_file(str(script), default_timeout=60).run()
    assert not at.exception, [e.value for e in at.exception]
    assert [c.value for c in at.code][0] == "TOKEN-ABC"
    assert "--token TOKEN-ABC --interval 120" in at.code[1].value
    assert "synapse-agent.exe\" enroll --server https://srv:8766" in at.code[1].value
    assert at.code[1].value.count("stop-service") == 2
    assert "sudo synapse-agent start-service" in at.code[1].value
    assert at.success[0].value.startswith("Token único de pareamento gerado para **ACME · Desk01**")
