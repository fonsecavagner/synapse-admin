# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Formulário de "Falhas sem aviso" pela tela (Streamlit AppTest).

Tipo, host e item ficam fora do ``st.form``: escolher o host precisa atualizar
a lista de itens na hora, "outro…" precisa mostrar o campo para escrever, e o
registro precisa chegar ao banco com host, cliente e item certos.
"""
from __future__ import annotations

import contextlib
import os
import re
import secrets
from datetime import UTC, datetime
from pathlib import Path

import psycopg
import pytest

ROOT = Path(__file__).resolve().parents[1]
AppTest = pytest.importorskip("streamlit.testing.v1").AppTest

APP = f"""
import sys
sys.path.insert(0, {str(ROOT)!r})
import streamlit as st
import predictive_ui

_predictive_ui = predictive_ui


def _ctx():
    import psycopg
    from psycopg.rows import dict_row
    return contextlib.nullcontext(psycopg.connect(st.session_state["_dsn"], row_factory=dict_row))


import contextlib
_predictive_ui._miss_form(st, db_path=st.session_state["_dsn"], db_ctx=_ctx, user="op",
                          clients=[{{"id": 3, "label": "Cliente A"}}])
"""


@pytest.fixture()
def app_db():
    admin_dsn = os.environ.get("DATABASE_URL", "host=/var/run/postgresql dbname=postgres")
    name = f"synapse_missui_{secrets.token_hex(4)}"
    try:
        admin = psycopg.connect(admin_dsn, autocommit=True)
    except Exception as exc:  # pragma: no cover
        pytest.skip(f"PostgreSQL indisponível: {exc}")
    admin.execute(f'CREATE DATABASE "{name}"')
    dsn = re.sub(r"dbname=[^ ]+", f"dbname={name}", admin_dsn) if "dbname=" in admin_dsn else f"{admin_dsn} dbname={name}"
    from telemetry import open_telemetry_db

    # Banco principal (schema público) com clientes e máquinas; telemetria no schema "telemetry".
    app = psycopg.connect(dsn, autocommit=True)
    app.execute("CREATE TABLE IF NOT EXISTS clients(id INTEGER PRIMARY KEY, name TEXT, company TEXT)")
    app.execute("CREATE TABLE IF NOT EXISTS machines(id INTEGER PRIMARY KEY, name TEXT, hostname TEXT, "
                "client_id INTEGER, category TEXT, operating_system TEXT)")
    app.execute("INSERT INTO clients VALUES(3,'Cliente A','Cliente A'),(4,'Outro','Outro')")
    app.execute("INSERT INTO machines VALUES(1,'Srv Web','srvweb',3,'Servidor','Ubuntu 24.04'),"
                "(2,'Outro Host','outro',4,'Servidor','Debian')")
    app.close()
    with open_telemetry_db(dsn) as conn:
        import predictive as pred

        pred.upsert_predictions(conn, [pred.make_prediction(
            host_kind="agent", host_key="1", host_label="Srv Web", client_id=3, client_label="Cliente A",
            signal="capacity:disk", category="capacity", severity="WARN", title="Disco", detail="", item_key="disk")],
            now=datetime.now(UTC))
        conn.commit()
    try:
        yield dsn
    finally:
        try:
            admin.execute(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')
        finally:
            admin.close()


def _misses(dsn):
    from telemetry import open_telemetry_db

    with open_telemetry_db(dsn) as conn:
        return [dict(r) for r in conn.execute("SELECT * FROM prediction_misses ORDER BY id").fetchall()]


def _run(dsn):
    at = AppTest.from_string(APP, default_timeout=30)
    at.session_state["_dsn"] = dsn
    return at.run()


def test_host_choice_updates_items_other_field_and_registration(app_db):
    at = _run(app_db)
    assert not at.exception, at.exception
    host = at.selectbox(key="pred_miss_host")
    assert len(host.options) == 1  # só o host do cliente no escopo
    assert "disk" not in at.selectbox(key="pred_miss_item").options  # nada antes de escolher o host

    at.selectbox(key="pred_miss_family").set_value("capacity")
    at.selectbox(key="pred_miss_host").set_value(host.options[0])
    at = at.run()
    assert not at.exception, at.exception
    assert "disk" in at.selectbox(key="pred_miss_item").options  # lista atualizada na hora

    import ui_labels

    # O AppTest mostra os rótulos; o valor guardado é o código (nunca o texto da tela).
    at.selectbox(key="pred_miss_item").select("outro…")
    at = at.run()
    assert at.selectbox(key="pred_miss_item").value == ui_labels.MISS_ITEM_OTHER
    assert not at.exception, at.exception
    assert at.text_input(key="pred_miss_item_other").value == ""  # campo para escrever aparece

    # "outro…" vazio não grava nada e avisa
    at.button(key="pred_miss_submit").click()
    at = at.run()
    assert not at.exception, at.exception
    assert _misses(app_db) == [] and at.warning

    at.text_input(key="pred_miss_item_other").set_value("disco /var/log")
    at.number_input(key="pred_miss_ticket").set_value(12)
    at.text_area(key="pred_miss_desc").set_value("disco cheio sem aviso")
    at.button(key="pred_miss_submit").click()
    at = at.run()
    assert not at.exception, at.exception
    rows = _misses(app_db)
    assert len(rows) == 1
    row = rows[0]
    assert row["item_key"] == "disco /var/log" and row["host_key"] == "1" and row["host_kind"] == "agent"
    assert row["client_id"] == 3 and row["host_label"] == "Srv Web" and row["ticket_id"] == 12
    assert row["reported_by"] == "op" and row["occurred_at"].endswith("Z")
    # Depois de registrar, as escolhas de fora do formulário voltam vazias
    assert at.selectbox(key="pred_miss_host").value is None


def test_item_from_list_is_saved_exactly(app_db):
    at = _run(app_db)
    at.selectbox(key="pred_miss_host").set_value(at.selectbox(key="pred_miss_host").options[0])
    at = at.run()
    at.selectbox(key="pred_miss_item").select("disk")
    at.button(key="pred_miss_submit").click()
    at = at.run()
    assert not at.exception, at.exception
    rows = _misses(app_db)
    assert len(rows) == 1 and rows[0]["item_key"] == "disk" and rows[0]["related_event_id"] is not None


def test_any_item_sentinel_is_stored_empty(app_db):
    """"— qualquer item —" é um código (""), não o texto; grava item_key vazio."""
    import ui_labels

    at = _run(app_db)
    at.selectbox(key="pred_miss_host").set_value(at.selectbox(key="pred_miss_host").options[0])
    at = at.run()
    at.selectbox(key="pred_miss_item").select("— qualquer item —")
    at = at.run()
    assert at.selectbox(key="pred_miss_item").value == ui_labels.MISS_ITEM_ANY
    at.button(key="pred_miss_submit").click()
    at = at.run()
    assert not at.exception, at.exception
    rows = _misses(app_db)
    assert len(rows) == 1 and rows[0]["item_key"] == ""
