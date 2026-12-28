# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.
"""Formulário de Regras de limiar pela tela (Streamlit AppTest).

Garante que a lista mostra só itens numéricos (incluindo métricas de plugins e
scripts) e que o item escolhido é gravado na regra."""
from __future__ import annotations

import json
import os
import re
import secrets
from pathlib import Path

import psycopg
import pytest

ROOT = Path(__file__).resolve().parents[1]
AppTest = pytest.importorskip("streamlit.testing.v1").AppTest

APP = f"""
import sys
sys.path.insert(0, {str(ROOT)!r})
import streamlit as st
import monitoring_ops_ui

monitoring_ops_ui.render_threshold_rules_expander(
    st, db_path=st.session_state["_dsn"], scoped_clients=[{{"id": 3, "name": "Cliente A", "company": "Cliente A"}}],
    user={{"username": "ana"}}, can_edit=True,
)
"""


@pytest.fixture()
def app_db():
    admin = None
    error = None
    for admin_dsn in dict.fromkeys([os.environ.get("DATABASE_URL", ""), "host=/var/run/postgresql dbname=postgres"]):
        if not admin_dsn:
            continue
        try:
            admin = psycopg.connect(admin_dsn, autocommit=True)
            break
        except Exception as exc:  # pragma: no cover
            error = exc
    if admin is None:  # pragma: no cover
        pytest.skip(f"PostgreSQL indisponível: {error}")
    name = f"synapse_thrui_{secrets.token_hex(4)}"
    admin.execute(f'CREATE DATABASE "{name}"')
    dsn = re.sub(r"dbname=[^ ]+", f"dbname={name}", admin_dsn) if "dbname=" in admin_dsn else f"{admin_dsn} dbname={name}"
    from telemetry import ensure_telemetry_schema, open_telemetry_db

    with open_telemetry_db(dsn) as conn:
        ensure_telemetry_schema(conn)
        import monitoring_operations as ops

        ops.ensure_operations_schema(conn)
        plugins = [{"name": "Ping Local", "status": "OK", "metrics": [
            {"name": "ping_loss_percent", "value": 2, "unit": "%", "warn": 20, "crit": 50, "dir": "max"},
        ]}, {"name": "Só estado", "status": "OK", "summary": "ok"}]
        conn.execute(
            "INSERT INTO telemetry_latest(machine_id,client_id,collected_at,received_at,payload_json) VALUES (1,3,'x','x',%s)",
            (json.dumps({"local_plugins": plugins}),),
        )
        conn.commit()
    try:
        yield dsn
    finally:
        try:
            admin.execute(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')
        finally:
            admin.close()


def test_selector_lists_only_numeric_items_and_saves(app_db):
    at = AppTest.from_string(APP, default_timeout=30)
    at.session_state["_dsn"] = app_db
    at.run()
    assert not at.exception, at.exception
    options = at.multiselect[0].options  # AppTest mostra os rótulos do format_func
    assert "CPU (%)" in options and "Todos os discos (qualquer ponto de montagem)" in options
    assert "Plugin Ping Local · ping_loss_percent" in options
    assert not any("Só estado" in opt for opt in options)  # sem métrica numérica: não entra
    assert at.multiselect[0].label.startswith("Itens numéricos monitorados")

    at.text_input[0].set_value("Perda ping")  # Nome da regra
    at.multiselect[0].set_value(["plugin|Ping Local::ping_loss_percent"])
    at.number_input[1].set_value(10.0)  # WARN
    at.number_input[2].set_value(30.0)  # CRIT
    at.button[0].click()
    at.run()
    assert not at.exception, at.exception

    import monitoring_operations as ops
    from telemetry import open_telemetry_db

    with open_telemetry_db(app_db) as conn:
        rules = ops.list_threshold_rules(conn)
    saved = next(r for r in rules if r["name"] == "Perda ping")
    assert saved["item_keys"] == "plugin|Ping Local::ping_loss_percent"
    assert (saved["warn"], saved["crit"]) == (10.0, 30.0)
