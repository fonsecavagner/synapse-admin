# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Integração real (PostgreSQL + Streamlit AppTest) do filtro por usuário e do modo Editar layout."""
from __future__ import annotations

import os
import re
import secrets

import psycopg
import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

AppTest = pytest.importorskip("streamlit.testing.v1").AppTest


@pytest.fixture()
def pg_env():
    admin_dsn = os.environ.get("DATABASE_URL", "host=/var/run/postgresql dbname=postgres")
    name = f"synapse_gf_{secrets.token_hex(4)}"
    try:
        admin = psycopg.connect(admin_dsn, autocommit=True)
    except Exception as exc:  # pragma: no cover - environment dependent
        pytest.skip(f"PostgreSQL indisponível: {exc}")
    if "dbname=" in admin_dsn:
        dsn = re.sub(r"dbname=[^ ]+", f"dbname={name}", admin_dsn)
    else:
        dsn = admin_dsn + f" dbname={name}"
    admin.execute(f'CREATE DATABASE "{name}"')
    try:
        yield dsn
    finally:
        admin.execute(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')
        admin.close()


def test_user_client_filter_round_trip_on_postgres(pg_env):
    import monitoring_filter as mf
    from telemetry import ensure_telemetry_schema, open_telemetry_db

    with open_telemetry_db(pg_env) as conn:
        ensure_telemetry_schema(conn)
        assert mf.load_user_client_filter(conn, "vagner") is None
        mf.save_user_client_filter(conn, "vagner", "ACME", "2026-12-24T10:00:00Z")
        mf.save_user_client_filter(conn, "vagner", None, "2026-12-24T11:00:00Z")
        mf.save_user_client_filter(conn, "operador", "Beta", "2026-12-24T11:00:00Z")
    with open_telemetry_db(pg_env) as conn:
        assert mf.load_user_client_filter(conn, "vagner") == mf.ALL_CLIENTS_LABEL
        assert mf.load_user_client_filter(conn, "operador") == "Beta"


APP = f"""
import sys
sys.path.insert(0, {ROOT!r})
import streamlit as st
from client_dashboard_ui import render_client_dashboard

PALETTE = {{"background": "#0E1117", "surface": "#161B22", "text": "#E6EDF3", "muted": "#A7B3C2",
           "accent": "#55C2E8", "border": "#303B49"}}
machines = [{{"machine_id": 1, "client_id": 1, "client_label": "ACME", "machine_name": "SRV-ACME",
             "effective_status": "CRIT", "key_generation": 1,
             "latest": {{"collected_at": "2026-12-24T12:00:00Z", "cpu_percent": 10.0, "ram_percent": 20.0,
                       "alerts_json": "[]"}}}}]
snmp = [{{"collector_machine_id": 1, "client_id": 1, "client_label": "ACME", "target_name": "SW-1",
          "target_host": "10.0.0.2", "target_machine_id": 9, "status": "WARN",
          "collected_at": "2026-12-24T12:00:00Z"}}]
render_client_dashboard(st, st.session_state["db"], 1, "ACME", machines, snmp, PALETTE, True,
                        {{"username": "vagner"}}, fullscreen_mode=False)
"""


def test_client_dashboard_edit_layout_runtime(pg_env):
    at = AppTest.from_string(APP, default_timeout=60)
    at.session_state["db"] = pg_env
    at.run()
    assert not at.exception, [e.value for e in at.exception]
    labels = [m.label for m in at.metric]
    assert "Atenção" in labels and "Crítico / offline" in labels and "Itens monitorados críticos" in labels
    assert not any("11 ·" in str(getattr(c, "value", "")) for c in at.caption)
    assert not any("WARN" in str(getattr(c, "value", "")) for c in at.caption)
    buttons = {b.label for b in at.button}
    assert "Editar layout" in buttons and "Tela cheia" in buttons
    assert "Salvar layout" not in buttons and "Descartar alterações" not in buttons

    at.button(key="clientdash_edit_start_1").click().run()
    assert not at.exception, [e.value for e in at.exception]
    buttons = {b.label for b in at.button}
    assert "Salvar layout" in buttons and "Descartar alterações" in buttons

    at.button(key="clientdash_edit_discard_1").click().run()
    assert not at.exception, [e.value for e in at.exception]
    assert "Editar layout" in {b.label for b in at.button}
    assert "clientdash_layout_draft_1" not in at.session_state
