# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Regressão: SCA/inventário de CVE não podem inundar as notificações.

O agente reenvia o último resultado SCA/VULN em toda telemetria. O servidor precisa
reprocessar isso sem criar eventos, transições ou notificações repetidas, e os itens
de segurança devem seguir as mesmas regras de notificação e agrupamento dos demais
itens monitorados.
"""

import pytest

import security_sca as sca
import sca_catalog_store as store
import sca_vuln
import telemetry
from agent_api import _external_alert_plan
from test_sca_catalog_store import pg  # noqa: F401 - fixture PostgreSQL temporário
from test_sca_vuln import _fake_detail, _fake_osv  # noqa: F401 - consultas OSV simuladas


def _profile(title="SSH: login direto de root restrito"):
    return {"profile": "teste-flood-cis", "os": "linux", "categories": ["Servidor"], "family": "cis",
            "benchmark": "Teste", "description": "Perfil de teste", "upstream_version": "v1.0.0",
            "source": {"url": "https://github.com/ComplianceAsCode/content", "commit": "abc"},
            "rules": [{"id": "FLD-1", "cis": "1.1", "title": title, "kind": "sshd_value", "severity": "high",
                       "on_fail": "CRIT", "args": {"key": "PermitRootLogin", "want": "no"}, "controls": ["4.2"]}]}


def _ensure_app_tables(conn):
    conn.execute("""CREATE TABLE IF NOT EXISTS app.sca_overrides(
        scope_type TEXT, scope_id INTEGER, rule_id TEXT, disabled INTEGER DEFAULT 0, on_fail TEXT DEFAULT '')""")
    conn.execute("""CREATE TABLE IF NOT EXISTS app.sca_exceptions(
        machine_id INTEGER, rule_id TEXT, value_key TEXT, status TEXT, expires_at TEXT DEFAULT '')""")


def _run(status, summary, evaluated_at):
    return {"profile": "teste-flood-cis", "profiles": ["teste-flood-cis"], "policy_hash": "h1",
            "evaluated_at": evaluated_at, "duration_ms": 10,
            "results": [{"id": "FLD-1", "status": status, "summary": summary, "observations": []}]}


def test_sca_resend_does_not_create_events_or_runs_again(pg):
    store.clear_profile_cache()
    _ensure_app_tables(pg)
    store.register_profile(pg, _profile(), origin="builtin", actor="admin")
    settings = {"enabled": True, "notify": True, "learning_enabled": False}
    first = sca.process_sca_run(pg, 11, 1, _run("CRIT", "PermitRootLogin=yes", "2026-12-24T01:00:00Z"),
                                "2026-12-24T01:00:05Z", settings=settings)
    assert len(first["security_events"]) == 1
    item_name = first["security_events"][0]["item_name"]
    assert item_name.startswith("SCA") and item_name in first["states"]
    assert first["messages"][item_name]
    runs_after_first = pg.execute("SELECT COUNT(*) AS n FROM sca_runs WHERE machine_id=11").fetchone()["n"]

    # Mesmo resultado reenviado em ciclos seguintes de telemetria (a cada 60 s).
    for minute in range(6):
        again = sca.process_sca_run(pg, 11, 1, _run("CRIT", "PermitRootLogin=yes", "2026-12-24T01:00:00Z"),
                                    f"2026-12-24T01:0{minute + 1}:05Z", settings=settings)
        assert again["security_events"] == []
        assert again["states"][item_name] == "CRIT"
        assert again["overall"] == "CRIT"
    assert pg.execute("SELECT COUNT(*) AS n FROM sca_runs WHERE machine_id=11").fetchone()["n"] == runs_after_first
    assert pg.execute("SELECT COUNT(*) AS n FROM security_alert_events WHERE machine_id=11").fetchone()["n"] == 1


def test_sca_event_only_on_state_change_not_summary(pg):
    store.clear_profile_cache()
    _ensure_app_tables(pg)
    store.register_profile(pg, _profile(), origin="builtin", actor="admin")
    settings = {"enabled": True, "notify": True, "learning_enabled": False}
    sca.process_sca_run(pg, 12, 1, _run("CRIT", "1 arquivo suspeito", "2026-12-24T01:00:00Z"),
                        "2026-12-24T01:00:05Z", settings=settings)
    changed_summary = sca.process_sca_run(pg, 12, 1, _run("CRIT", "2 arquivos suspeitos", "2026-12-25T01:00:00Z"),
                                          "2026-12-25T01:00:05Z", settings=settings)
    assert changed_summary["security_events"] == []  # mesmo estado: só atualiza o resumo
    assert pg.execute("SELECT summary FROM sca_rule_results WHERE machine_id=12").fetchone()["summary"] == "2 arquivos suspeitos"
    downgraded = sca.process_sca_run(pg, 12, 1, _run("WARN", "2 arquivos suspeitos", "2026-12-26T01:00:00Z"),
                                     "2026-12-26T01:00:05Z", settings=settings)
    assert len(downgraded["security_events"]) == 1  # CRIT → WARN é mudança de estado
    assert pg.execute("SELECT COUNT(*) AS n FROM security_alert_events WHERE machine_id=12").fetchone()["n"] == 2


def test_vuln_resend_skips_osv_and_events(pg):
    calls = []

    def querier(packages):
        calls.append(1)
        return _fake_osv(packages)

    raw = {"distro": "ubuntu", "release": "24.04", "collected_at": "2026-12-24T01:00:00Z",
           "packages": [{"n": "openssl", "v": "3.0.2", "src": "openssl", "sv": "3.0.2-0ubuntu1"}]}
    settings = {"vuln_enabled": True, "vuln_max_items": 40, "notify": True}
    first = sca_vuln.process_vuln_inventory(pg, pg, 13, 1, raw, "2026-12-24T01:00:01Z", settings=settings,
                                            querier=querier, getter=_fake_detail)
    assert len(first["security_events"]) == 1
    item_name = first["security_events"][0]["item_name"]
    assert item_name.startswith("VULN") and first["messages"][item_name]
    again = sca_vuln.process_vuln_inventory(pg, pg, 13, 1, raw, "2026-12-24T01:01:01Z", settings=settings,
                                            querier=querier, getter=_fake_detail)
    assert again["security_events"] == [] and again["states"][item_name] == "CRIT"
    assert again["overall"] == "CRIT"
    assert len(calls) == 1  # o mesmo inventário não consulta o OSV de novo
    latest = {r["service_name"]: r["status"] for r in pg.execute(
        "SELECT service_name,status FROM monitoring_service_latest WHERE machine_id=13").fetchall()}
    assert latest[item_name] == "CRIT"
    assert pg.execute("SELECT COUNT(*) AS n FROM security_alert_events WHERE machine_id=13").fetchone()["n"] == 1


def test_prune_keeps_security_scan_items(pg):
    for name, status in (("sshd", "OK"), ("SCA: SSH root", "CRIT"), ("VULN [CVE-1] openssl", "CRIT")):
        pg.execute("INSERT INTO monitoring_service_latest(machine_id,service_name,status,updated_at) VALUES(14,%s,%s,'x')",
                   (name, status))
    telemetry._prune_monitoring_service_statuses(pg, 14, {"sshd": "OK", "apache2": "OK"}, current_is_newer=True)
    names = {r["service_name"] for r in pg.execute(
        "SELECT service_name FROM monitoring_service_latest WHERE machine_id=14").fetchall()}
    assert names == {"sshd", "SCA: SSH root", "VULN [CVE-1] openssl"}
    telemetry._prune_monitoring_service_statuses(pg, 14, {}, current_is_newer=True)
    names = {r["service_name"] for r in pg.execute(
        "SELECT service_name FROM monitoring_service_latest WHERE machine_id=14").fetchall()}
    assert names == {"SCA: SSH root", "VULN [CVE-1] openssl"}


def test_security_scan_item_transitions_carry_item_message():
    source = open(telemetry.__file__, encoding="utf-8").read()
    assert "_SECURITY_SCAN_SERVICE_FILTER" in source
    assert 'item_messages.get(service_name, "")' in source
    assert "_is_security_scan_service" in source


def test_plan_routes_sca_events_through_item_transition():
    result = {
        "machine_id": 1, "client_id": 1, "previous_status": "OK", "overall_status": "OK",
        "service_transitions": [
            {"service_name": "SCA: SSH root", "previous_status": "", "new_status": "CRIT", "message": "root"},
        ],
        "security_events": [
            {"id": 5, "status": "CRIT", "item_name": "SCA: SSH root", "summary": "SCA 1.1 — SSH"},
            {"id": 6, "status": "WARN", "item_name": "VULN [CVE-1] openssl", "summary": "VULN"},
            {"id": 7, "status": "WARN", "summary": "Login falhou 50x"},
            {"id": 8, "status": "OK", "item_name": "VULN [CVE-2] curl", "summary": "ok"},
        ],
    }
    plan = _external_alert_plan(result)
    kinds = [entry["kind"] for entry in plan]
    # SCA: SSH root já foi entregue pela transição do item → não repete.
    assert kinds == ["service", "service", "security"]
    assert plan[1]["target_name"] == "VULN [CVE-1] openssl" and plan[1]["target_kind"] == "service"
    assert plan[2]["target_kind"] == "security" and plan[2]["target_name"].endswith("Evento #7")


def test_sca_recovery_plan_uses_service_transition():
    plan = _external_alert_plan({
        "machine_id": 1, "client_id": 1, "previous_status": "OK", "overall_status": "OK",
        "service_transitions": [
            {"service_name": "SCA: SSH root", "previous_status": "CRIT", "new_status": "OK", "message": ""},
        ],
        "security_events": [],
    })
    assert len(plan) == 1 and plan[0]["new_status"] == "OK" and plan[0]["alerts"] == []
