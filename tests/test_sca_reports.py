# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Relatórios SCA (Avaliação de Segurança CIS) no gerador de relatórios de monitoração."""

from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone

import pytest

psycopg = pytest.importorskip("psycopg")
from test_sca_catalog_store import pg  # noqa: F401 - fixture PostgreSQL temporário

import security_sca as sca  # noqa: E402
import monitoring_reports as reports  # noqa: E402

AppTest = pytest.importorskip("streamlit.testing.v1").AppTest


def _dsn(pg) -> str:
    info = pg.info
    return f"host=/tmp/pgload port=55432 dbname={info.dbname} user={info.user}"


def _seed(pg):
    """Dados SCA no banco de teste: o agente grava via conexão de telemetria (search_path telemetry)."""
    from telemetry import open_telemetry_db

    dsn = _dsn(pg)
    pg.execute("CREATE SCHEMA IF NOT EXISTS telemetry")
    pg.execute("CREATE TABLE IF NOT EXISTS public.machines(id INTEGER PRIMARY KEY)")
    pg.execute("INSERT INTO public.machines(id) VALUES (1),(2),(3) ON CONFLICT DO NOTHING")
    now = datetime.now(timezone.utc)
    t1 = (now - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    t0 = (now - timedelta(hours=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
    old = (now - timedelta(hours=40)).strftime("%Y-%m-%dT%H:%M:%SZ")
    with open_telemetry_db(dsn) as tconn:
        sca.ensure_sca_schema(tconn)
        for mid, when, score, pc, fc, uc, overall in (
            (1, old, 40, 4, 6, 0, "CRIT"),
            (1, t0, 60, 6, 4, 0, "WARN"),
            (1, t1, 70, 7, 3, 0, "WARN"),
            (2, t1, 100, 3, 0, 0, "OK"),
        ):
            tconn.execute(
                "INSERT INTO sca_runs(machine_id, client_id, profile, evaluated_at, received_at, duration_ms, "
                "pass_count, fail_count, unknown_count, score, overall) VALUES(%s, 1, 'linux-cis-l1', %s, %s, 1500, %s, %s, %s, %s, %s)",
                (mid, when, when, pc, fc, uc, score, overall),
            )
        for mid, rid, name, status, sev, summary in (
            (1, "X-2", "SCA: NTP", "WARN", "medium", "ntp off"),
            (1, "X-1", "SCA: SSH root", "CRIT", "high", "PermitRootLogin=yes"),
            (1, "X-3", "SCA: Firewall", "OK", "high", "ok"),
            (2, "X-1", "SCA: SSH root", "OK", "high", "ok"),
        ):
            tconn.execute(
                "INSERT INTO sca_rule_results(machine_id, rule_id, item_name, status, raw_status, severity, summary, updated_at) "
                "VALUES(%s, %s, %s, %s, %s, %s, %s, %s)", (mid, rid, name, status, status, sev, summary, t1)
            )
        tconn.execute(
            "INSERT INTO app.sca_exceptions(machine_id, rule_id, value_key, label, source, status, created_at, last_seen_at) "
            "VALUES(1, 'X-4', 'k', 'l', 'learned', 'active', %s, %s)", (t1, t1)
        )
    return dsn


MACHINES = [
    {"machine_id": 1, "client_id": 1, "client_machine_number": 1, "machine_name": "Srv-DB", "client_label": "VAF Consultoria",
     "effective_status": "WARN", "operating_system": "Linux", "machine_type": "Servidor"},
    {"machine_id": 2, "client_id": 1, "client_machine_number": 2, "machine_name": "Desk01", "client_label": "VAF Consultoria",
     "effective_status": "OK", "operating_system": "Linux", "machine_type": "Desktop"},
    {"machine_id": 3, "client_id": 1, "client_machine_number": 3, "machine_name": "Notebook", "client_label": "VAF Consultoria",
     "effective_status": "OK", "operating_system": "Windows", "machine_type": "Desktop"},
]


def test_report_bundle_reads_latest_results_exceptions_and_history(pg):
    dsn = _seed(pg)
    from telemetry import open_telemetry_db

    since = (datetime.now(timezone.utc) - timedelta(hours=24)).strftime("%Y-%m-%dT%H:%M:%SZ")
    with open_telemetry_db(dsn) as tconn:
        bundle = sca.sca_report_bundle(tconn, [1, 2, 3], since_iso=since)
    assert bundle["latest"][1]["score"] == 70
    assert {r["rule_id"] for r in bundle["results"][1]} == {"X-1", "X-2", "X-3"}
    assert bundle["exceptions"] == {1: 1}
    # Fora da janela de 24h a execução antiga (40h) não entra; ordem: mais recente primeiro.
    # Mais recentes primeiro (execuções da mesma hora podem variar em ordem).
    assert sorted(h["machine_id"] for h in bundle["history"]) == [1, 1, 2]
    assert 3 not in bundle["latest"]
    with open_telemetry_db(dsn) as tconn:
        allb = sca.sca_report_bundle(tconn, [1])
    assert len(allb["history"]) == 3


def test_sca_client_report_sections(pg):
    dsn = _seed(pg)
    title, summary, sections = reports.build_monitoring_report_data(
        mode="sca_client", enriched=MACHINES, snmp_rows=[], db_path=dsn, window_hours=24, client_id=1,
    )
    assert "SCA" in title and "VAF Consultoria" in title
    assert any("Conformidade média" in line for line in summary)
    titles = [s["title"] for s in sections]
    assert titles[0].startswith("Resumo SCA por máquina")
    assert any(t.startswith("Verificações com pendência (2)") for t in titles)
    assert any(t.startswith("Histórico de avaliações SCA no período (3)") for t in titles)

    summary_rows = sections[0]["rows"]
    by_name = {row[1].split(" · ")[-1]: row for row in summary_rows}
    assert by_name["Notebook"][3] == "Sem avaliação SCA"
    assert by_name["Desk01"][5] == "100%" and by_name["Desk01"][10] == "OK" and by_name["Desk01"][11] == "0"
    db_row = by_name["Srv-DB"]
    assert db_row[0] == "VAF Consultoria" and "Srv-DB" in db_row[1]
    assert db_row[5] == "70%" and db_row[7] == "1" and db_row[8] == "1"
    assert db_row[10] == "WARN" and db_row[11] == "1" and db_row[12] == "Sim"

    pending = sections[1]["rows"]
    # CRIT primeiro; verificações OK não entram.
    assert [r[3] for r in pending] == ["X-1", "X-2"]
    assert pending[0][6] == "PermitRootLogin=yes"


def test_sca_report_recommendation_for_known_rule():
    guide = sca.builtin_rule_guidance()
    known = next(iter(guide)) if guide else None
    if known is None:
        pytest.skip("sem perfis embutidos")
    rows = reports.sca_pending_rows(
        [{"machine_id": 9, "client_label": "C", "machine_name": "M", "client_machine_number": 1}],
        {"results": {9: [{"rule_id": known, "item_name": "X", "status": "CRIT", "raw_status": "CRIT", "severity": "high", "summary": "s"}]}},
        guide,
    )
    assert rows[0]["recommendation"] == sca.rule_recommendation(guide, known)
    assert rows[0]["recommendation"]


def test_sca_controls_mode_and_aggregation():
    rows = [
        {"machine_id": 1, "control": "4.2", "control_name": "Configuração segura", "ok": 3, "warn": 1, "crit": 0, "unknown": 0, "total": 4, "score": 75},
        {"machine_id": 2, "control": "4.2", "control_name": "Configuração segura", "ok": 2, "warn": 0, "crit": 0, "unknown": 0, "total": 2, "score": 100},
        {"machine_id": 1, "control": "5.4", "control_name": "Gestão de contas", "ok": 1, "warn": 0, "crit": 1, "unknown": 0, "total": 2, "score": 50},
    ]
    table = reports.aggregate_sca_controls(rows)
    assert [r["Controle"] for r in table] == ["4.2", "5.4"]
    assert table[0]["Máquinas"] == 2 and table[0]["OK"] == 5 and table[0]["Conformidade"] == "83%"
    assert table[1]["Crítico"] == 1


APP_SOURCE = r'''
import os
import streamlit as st
import monitoring_reports as reports

MACHINES = [
    {"machine_id": 1, "client_id": 1, "client_machine_number": 1, "machine_name": "Srv-DB", "client_label": "VAF Consultoria", "effective_status": "WARN"},
]
reports.render_monitoring_reports_ui(
    st,
    enriched=MACHINES,
    snmp_rows=[],
    clients=[{"id": 1, "name": "VAF", "company": "VAF Consultoria"}],
    company_label="Synapse",
    db_path=os.environ["SCA_REP_DSN"],
    build_report_pdf_fn=lambda title, summary, sections, *a, **k: ("PDF|" + title + "|" + "|".join(s["title"] for s in sections)).encode(),
    audit_event=lambda *a, **k: None,
    key_prefix="t",
)
'''


def test_sca_report_ui_generates_pdf(pg, monkeypatch):
    dsn = _seed(pg)
    monkeypatch.setenv("SCA_REP_DSN", dsn)
    at = AppTest.from_string(APP_SOURCE, default_timeout=60).run()
    assert not at.exception
    mode_box = at.selectbox(key="t_mode")
    assert any(str(o).startswith("SCA — Avaliação de Segurança por Cliente") for o in mode_box.options)
    assert len(list(mode_box.options)) == len(reports.MONITORING_REPORT_MODES) == 8
    mode_box.set_value("SCA — Avaliação de Segurança de todas as máquinas").run()
    assert not at.exception
    buttons = [b for b in at.button if "SCA" in b.label]
    assert buttons and buttons[0].label == "Gerar relatório SCA de segurança (PDF)"
    buttons[0].click().run()
    assert not at.exception
    pdf = at.session_state["t_pdf_bytes"]
    assert pdf.startswith(b"PDF|Relat") and b"Resumo SCA por m" in pdf
    assert at.session_state["t_pdf_name"].startswith("relat_rio_sca")


def test_unique_index_removes_legacy_duplicates(pg):
    """Instalações antigas: várias linhas iguais (mesma avaliação) ficam só uma."""
    dsn = _dsn(pg)
    pg.execute("CREATE SCHEMA IF NOT EXISTS telemetry")
    pg.execute(
        "CREATE TABLE IF NOT EXISTS telemetry.sca_runs (id BIGSERIAL PRIMARY KEY, machine_id INTEGER NOT NULL, "
        "client_id INTEGER NOT NULL, profile TEXT NOT NULL DEFAULT '', policy_hash TEXT NOT NULL DEFAULT '', "
        "evaluated_at TEXT NOT NULL, received_at TEXT NOT NULL, duration_ms BIGINT NOT NULL DEFAULT 0, "
        "pass_count INTEGER NOT NULL DEFAULT 0, fail_count INTEGER NOT NULL DEFAULT 0, unknown_count INTEGER NOT NULL DEFAULT 0, "
        "score INTEGER NOT NULL DEFAULT 0, overall TEXT NOT NULL DEFAULT 'UNKNOWN', error TEXT NOT NULL DEFAULT '')"
    )
    for _ in range(30):
        pg.execute(
            "INSERT INTO telemetry.sca_runs(machine_id, client_id, profile, evaluated_at, received_at, score, overall) "
            "VALUES(1, 1, 'linux-cis-l1', '2026-12-24T01:33:53Z', '2026-12-24T01:33:54Z', 83, 'WARN')"
        )
    pg.execute(
        "INSERT INTO telemetry.sca_runs(machine_id, client_id, profile, evaluated_at, received_at, score, overall) "
        "VALUES(1, 1, 'linux-cis-l1', '2026-12-25T01:33:53Z', '2026-12-25T01:33:54Z', 90, 'OK')"
    )
    from telemetry import open_telemetry_db

    with open_telemetry_db(dsn) as tconn:
        assert tconn.execute("SELECT COUNT(*) FROM sca_runs WHERE machine_id=1").fetchone()["count"] == 31
        sca._ensure_unique_sca_runs(tconn)
        rows = tconn.execute("SELECT evaluated_at, score FROM sca_runs ORDER BY evaluated_at").fetchall()
        assert [dict(r) for r in rows] == [
            {"evaluated_at": "2026-12-24T01:33:53Z", "score": 83},
            {"evaluated_at": "2026-12-25T01:33:53Z", "score": 90},
        ]
        # A partir daí, um reenvio da mesma avaliação não cria linha nova.
        cur = tconn.execute(
            "INSERT INTO sca_runs(machine_id, client_id, profile, evaluated_at, received_at) "
            "VALUES(1, 1, 'linux-cis-l1', '2026-12-24T01:33:53Z', 'x') ON CONFLICT DO NOTHING"
        )
        assert cur.rowcount == 0
        assert tconn.execute("SELECT COUNT(*) FROM sca_runs").fetchone()["count"] == 2


def test_history_shows_each_evaluation_once():
    same = {"machine_id": 1, "profile": "linux-cis-l1", "evaluated_at": "2026-12-24T01:33:53Z", "score": 83,
            "pass_count": 34, "fail_count": 7, "unknown_count": 11, "overall": "WARN", "duration_ms": 1300}
    # 30 reenvios da mesma avaliação + repetição em horários diferentes com o mesmo conteúdo.
    history = [dict(same) for _ in range(30)]
    history += [dict(same, evaluated_at=f"2026-12-25T01:33:5{i}Z") for i in range(5)]
    history += [dict(same, evaluated_at="2026-12-26T01:33:53Z", score=90, pass_count=40, fail_count=1, overall="OK")]
    deduped = reports._dedupe_sca_history(history)
    assert len(deduped) == 2
    assert deduped[-1]["score"] == 90


def test_report_history_title_counts_unique_evaluations():
    same = {"machine_id": 1, "profile": "linux-cis-l1", "evaluated_at": "2026-12-24T01:33:53Z", "score": 83,
            "pass_count": 34, "fail_count": 7, "unknown_count": 11, "overall": "WARN", "duration_ms": 1300}
    bundle = {"latest": {}, "results": {}, "exceptions": {}, "history": [dict(same) for _ in range(30)]}
    orig_bundle = sca.sca_report_bundle
    reports_open = reports.open_telemetry_db

    class _Ctx:
        def __enter__(self):
            return None

        def __exit__(self, *exc):
            return False

    sca.sca_report_bundle = lambda tconn, ids, **kw: bundle
    reports.open_telemetry_db = lambda path: _Ctx()
    try:
        title, summary, sections = reports._build_sca_report(
            mode="sca_machines", scoped_machines=MACHINES, db_path="/tmp/x", window_hours=720,
            window_label="Últimos 30 dias", db_ctx=None,
        )
    finally:
        sca.sca_report_bundle = orig_bundle
        reports.open_telemetry_db = reports_open
    history_section = next(s for s in sections if s["title"].startswith("Histórico"))
    assert history_section["title"] == "Histórico de avaliações SCA no período (1)"
    assert len(history_section["rows"]) == 1
