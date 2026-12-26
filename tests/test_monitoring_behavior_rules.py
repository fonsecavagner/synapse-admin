# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Regras de comportamento da monitoração: condições, exceções, modos, alertas, envio e SLA."""

from __future__ import annotations

import json

import pytest

import monitoring_behavior_rules as bh
import monitoring_ops_ui
from monitoring_notifications import _apply_behavior_to_notification
from test_sca_catalog_store import pg  # noqa: F401 - fixture PostgreSQL temporário


def _rule(name, conditions=None, actions=None, priority=100, mode="first", enabled=True, rule_id=None):
    """Linha no formato do banco (conditions_json/actions_json), como ``load_behavior_rules``."""
    return {"id": rule_id, "name": name, "priority": priority, "mode": mode, "enabled": int(bool(enabled)),
            "conditions_json": json.dumps(bh.normalize_conditions(conditions or {})),
            "actions_json": json.dumps(bh.normalize_actions(actions or {}))}


HOST = {"machine_id": 7, "client_id": 3, "host_name": "PDV-01", "hostname": "pdv01.local",
        "category": "Desktop", "operating_system": "Windows 11", "tags": ["pdv", "loja-a"],
        "target_kind": "machine"}


class _FakeConn:
    """Conexão mínima para ``load_behavior_rules`` (schema já existente)."""

    def __init__(self, rules):
        self.rules = rules

    def execute(self, sql, params=None):
        if sql.lstrip().startswith("SELECT id,name,priority"):
            rows = list(self.rules)
            if "enabled=1" in sql:
                rows = [r for r in rows if r["enabled"]]
            return _Cur(rows)
        return _Cur([])

    def commit(self):
        pass


class _Cur:
    def __init__(self, rows):
        self.rows = rows

    def fetchall(self):
        return self.rows

    def fetchone(self):
        return self.rows[0] if self.rows else None


# --- normalização ------------------------------------------------------------------------

def test_normalize_conditions_keeps_valid_fields_and_limits():
    cond = bh.normalize_conditions({
        "client_ids": [3, "3", -1, "x", 9], "machine_ids": [7], "host_tags": ["pdv", "PDV", " "],
        "categories": ["Desktop"], "os_pattern": "windows|linux", "item_pattern": "papel",
        "item_kinds": ["disk", "inexistente"], "states": ["crit", "XX"],
        "except_client_ids": [5], "except_host_tags": ["servidor"],
    })
    assert cond["client_ids"] == [3, 9] and cond["machine_ids"] == [7]
    assert cond["host_tags"] == ["pdv"] and cond["categories"] == ["Desktop"]
    assert cond["item_kinds"] == ["disk"] and cond["states"] == ["CRIT"]
    assert cond["except_client_ids"] == [5] and cond["except_host_tags"] == ["servidor"]


def test_invalid_regex_is_rejected():
    with pytest.raises(ValueError):
        bh.normalize_conditions({"item_pattern": "([a-z"})


def test_normalize_rule_requires_name_and_action():
    with pytest.raises(ValueError):
        bh.normalize_rule({"name": "", "actions": {"notify": False}})
    with pytest.raises(ValueError):
        bh.normalize_rule({"name": "sem ação", "conditions": {"client_ids": [1]}})
    item = bh.normalize_rule({"name": " x ", "priority": 20000, "mode": "zzz", "actions": {"severity": "ok"}})
    assert item["name"] == "x" and item["priority"] == 9999 and item["mode"] == "first"
    assert item["actions"] == {"severity": "OK"}


def test_item_kind_detection():
    assert bh.item_kind("svc_down:papel") == "service"
    assert bh.item_kind("disk_usage:C") == "disk"
    assert bh.item_kind("cpu_high") == "cpu"
    assert bh.item_kind("", "SCA: SSH: MaxAuthTries") == "sca"
    assert bh.item_kind("", "Smart [sda]") == "smart"
    assert bh.item_kind("", "if-in-1", "snmp") == "snmp"
    assert bh.item_kind("check_policy_pending", "", "machine") == "host"


# --- casamento de condições ----------------------------------------------------------------

def test_conditions_and_exceptions():
    rule = _rule("sem papel", {"client_ids": [3], "host_tags": ["pdv"], "item_pattern": "papel",
                               "except_host_pattern": "^PDV-09"}, {"notify": False})
    ctx = {**HOST, "item_name": "svc_down:Status impressora papel", "item_kind": "service", "state": "WARN"}
    assert bh.rule_matches(rule, ctx)
    assert not bh.rule_matches(rule, {**ctx, "host_name": "PDV-09"})
    assert not bh.rule_matches(rule, {**ctx, "client_id": 4})
    assert not bh.rule_matches(rule, {**ctx, "item_name": "svc_down:spooler"})
    assert not bh.rule_matches({**rule, "enabled": False}, ctx)


def test_states_condition_and_empty_rule_matches_all():
    rule = _rule("tudo", {}, {"severity": "WARN"})
    assert bh.rule_matches(rule, {"machine_id": 1})
    crit_only = _rule("crit", {"states": ["CRIT"]}, {"notify": True})
    assert bh.rule_matches(crit_only, {"state": "crit"})
    assert not bh.rule_matches(crit_only, {"state": "WARN"})


# --- modos --------------------------------------------------------------------------------

def test_modes_first_last_worst():
    a = _rule("a", {"item_kinds": ["disk"]}, {"severity": "WARN", "notify": False}, priority=10, rule_id=1)
    b = _rule("b", {"item_kinds": ["disk"]}, {"severity": "CRIT", "notify": True}, priority=20, rule_id=2)
    ctx = {"item_kind": "disk", "item_name": "disk_usage:C", "state": "CRIT"}
    first = bh.resolve_behavior([b, a], ctx)
    assert first["severity"] == "WARN" and first["notify"] is False
    assert first["matched_rules"] == ["a", "b"]
    last = bh.resolve_behavior([{**b, "mode": "last"}, a], ctx)
    assert last["severity"] == "CRIT" and last["notify"] is True
    worst = bh.resolve_behavior([{**a, "mode": "worst"}, b], ctx)
    assert worst["severity"] == "CRIT"
    none = bh.resolve_behavior([b], {"item_kind": "cpu"})
    assert none["matched_rules"] == [] and "severity" not in none


def test_first_rule_wins_per_action():
    a = _rule("a", {}, {"notify": False}, priority=5, rule_id=1)
    b = _rule("b", {}, {"severity": "OK"}, priority=10, rule_id=2)
    res = bh.resolve_behavior([a, b], {})
    assert res["notify"] is False and res["severity"] == "OK"


# --- aplicação aos alertas ---------------------------------------------------------------

def _alerts():
    return [
        {"code": "svc_down:papel", "item": "svc_down:papel", "level": "CRIT", "message": "papel"},
        {"code": "cpu_high", "item": "cpu_high", "level": "CRIT", "message": "cpu"},
    ]


def test_apply_to_alerts_downgrade_removes_and_excludes_from_health():
    rules = [_rule("papel ok", {"item_pattern": "papel"}, {"severity": "OK"}, rule_id=1),
             _rule("cpu fora da saúde", {"item_pattern": "cpu"}, {"count_in_host_status": False}, rule_id=2)]
    out, summary = bh.apply_to_alerts(_alerts(), rules, HOST)
    assert [a["code"] for a in out] == ["cpu_high"]
    assert out[0]["behavior_exclude_host"] is True
    assert summary["applied"] and summary["overall"] == "OK"


def test_apply_to_alerts_without_rules_is_passthrough():
    alerts = _alerts()
    out, summary = bh.apply_to_alerts(alerts, [], HOST)
    assert out is alerts and summary == {"applied": False}


def test_apply_to_alerts_marks_notify_and_ticket_flags():
    rules = [_rule("sem aviso", {"item_pattern": "cpu"}, {"notify": False, "open_tickets": False}, rule_id=1)]
    out, _ = bh.apply_to_alerts(_alerts(), rules, HOST)
    cpu = [a for a in out if a["code"] == "cpu_high"][0]
    assert cpu["behavior_notify"] is False and cpu["behavior_ticket"] is False
    assert cpu["level"] == "CRIT"


# --- envio de notificações / chamados ------------------------------------------------------------

def _send(rules, *, item="cpu_high", status="CRIT", alerts=None, result=None, force_test=False):
    res = result if result is not None else {"auto_ticket": True}
    skipped = _apply_behavior_to_notification(
        res, telemetry_conn=_FakeConn(rules), main_conn=None, host_id=0, client_id=0,
        target_kind="item", target_name=item, service_name=item, new_status=status,
        alerts=alerts or [], force_test=force_test)
    return skipped, res


def test_notification_suppressed_and_ticket_blocked_by_rule():
    rules = [_rule("cpu silenciosa", {"item_pattern": "cpu"}, {"notify": False, "open_tickets": False}, rule_id=1)]
    skipped, res = _send(rules)
    assert skipped and res["skipped"] is True and res["auto_ticket"] is False
    assert res["behavior_ticket_allowed"] is False


def test_ticket_blocked_but_notification_allowed():
    rules = [_rule("cpu sem chamado", {"item_pattern": "cpu"}, {"open_tickets": False}, rule_id=1)]
    skipped, res = _send(rules)
    assert not skipped and res["auto_ticket"] is False and res["behavior_ticket_allowed"] is False
    assert "skipped" not in res


def test_alert_flags_suppress_and_test_mode_ignores_rules():
    rules = [_rule("cpu silenciosa", {"item_pattern": "cpu"}, {"notify": False}, rule_id=1)]
    skipped, _ = _send(rules, alerts=[{"code": "cpu_high", "behavior_notify": False}])
    assert skipped
    skipped, res = _send(rules, force_test=True)
    assert not skipped and "skipped" not in res


def test_failing_rules_never_block_notification():
    class Broken:
        def execute(self, *a, **k):
            raise RuntimeError("db")

    res = {"auto_ticket": True}
    assert not _apply_behavior_to_notification(res, telemetry_conn=Broken(), main_conn=None, host_id=1,
                                               client_id=1, target_kind="host", target_name="h",
                                               service_name="", new_status="CRIT", alerts=[], force_test=False)
    assert res["auto_ticket"] is True


# --- SLA -----------------------------------------------------------------------------------

def test_sla_items_out_of_scope_are_removed():
    rules = [{"id": 1, "name": "backup fora do SLA", "priority": 10, "mode": "first", "enabled": 1,
              "conditions_json": json.dumps(bh.normalize_conditions({"item_pattern": "backup"})),
              "actions_json": json.dumps({"include_in_sla": False})}]
    items = [{"service_name": "Synapse: Backup", "availability": 99.0},
             {"service_name": "CPU", "availability": 100.0}]
    kept = monitoring_ops_ui._sla_items_allowed(items, monitoring_ops_ui._sla_behavior_rules(_FakeConn(rules)),
                                                {"machine_id": 7, "client_id": 3, "machine_name": "PDV-01"}, [])
    assert [i["service_name"] for i in kept] == ["CPU"]


# --- persistência ----------------------------------------------------------------------------

def test_rules_persist_ordered_and_toggle(pg):
    conn = pg
    low = bh.save_rule(conn, {"name": "baixa", "priority": 50, "actions": {"severity": "WARN"},
                              "conditions": {"item_pattern": "disco"}}, created_by="admin", now="2026-01-01T00:00:00Z")
    high = bh.save_rule(conn, {"name": "alta", "priority": 10, "actions": {"notify": False}},
                        created_by="admin", now="2026-01-01T00:00:00Z")
    rules = bh.list_rules(conn)
    assert [r["name"] for r in rules][:2] == ["alta", "baixa"]
    assert json.loads(rules[0]["actions_json"]) == {"notify": False}
    bh.set_enabled(conn, high, False)
    assert [r["name"] for r in bh.list_rules(conn, include_disabled=False) if r["id"] == high] == []
    bh.save_rule(conn, {"name": "alta 2", "actions": {"notify": True}}, created_by="admin", rule_id=high,
                 now="2026-01-02T00:00:00Z")
    updated = [r for r in bh.list_rules(conn) if r["id"] == high][0]
    assert updated["name"] == "alta 2" and updated["updated_at"] == "2026-01-02T00:00:00Z"
    assert updated["created_at"] == "2026-01-01T00:00:00Z"
    bh.delete_rule(conn, low)
    assert low not in [r["id"] for r in bh.list_rules(conn)]
    # normalização completa sobrevive à ida e volta
    full = bh.save_rule(conn, {"name": "completa", "mode": "last", "conditions": {"client_ids": [3], "except_host_tags": ["x"]},
                               "actions": {"severity": "OK", "open_tickets": False, "include_in_sla": False,
                                           "count_in_host_status": False}}, created_by="admin", now="2026-01-01T00:00:00Z")
    saved = [r for r in bh.list_rules(conn) if r["id"] == full][0]
    assert saved["mode"] == "last" and saved["enabled"] == 1
    assert json.loads(saved["conditions_json"])["except_host_tags"] == ["x"]
    assert json.loads(saved["actions_json"])["open_tickets"] is False


def test_summaries():
    cond = bh.normalize_conditions({"client_ids": [3], "item_pattern": "papel", "except_host_tags": ["x"]})
    text = bh.summarize_conditions(cond, lambda ids: "Cliente A")
    assert "Cliente A" in text and "papel" in text
    assert "Não abrir chamado" in bh.summarize_actions({"open_tickets": False})


# --- alvos SNMP ---------------------------------------------------------------------------

HOSTS = [
    {"key": "m:7", "kind": "agente", "machine_id": 7, "client_id": 3, "client_label": "Cliente A", "snmp": "", "label": "Cliente A · PDV-01 · agente"},
    {"key": "m:8", "kind": "agente", "machine_id": 8, "client_id": 4, "client_label": "Cliente B", "snmp": "", "label": "Cliente B · SRV-02 · agente"},
    {"key": "s:7|SW-LOJA", "kind": "SNMP", "machine_id": 7, "client_id": 3, "client_label": "Cliente A",
     "snmp": "7|SW-LOJA", "label": "Cliente A · SW-LOJA (10.0.0.9) · SNMP"},
    {"key": "s:8|FW-B", "kind": "SNMP", "machine_id": 8, "client_id": 4, "client_label": "Cliente B",
     "snmp": "8|FW-B", "label": "Cliente B · FW-B · SNMP"},
]
CLIENTS = [{"id": 3, "name": "Cliente A", "company": "Cliente A"}, {"id": 4, "name": "Cliente B", "company": "Cliente B"}]


def test_snmp_target_key():
    assert bh.snmp_target_key(7, "SW-LOJA") == "7|SW-LOJA"
    assert bh.snmp_target_key(0, "x") == ""
    assert bh.snmp_target_key(7, "a|b") == ""


def test_conditions_accept_snmp_targets():
    cond = bh.normalize_conditions({"snmp_targets": ["7|SW-LOJA", "x", " 9|FW "],
                                    "except_snmp_targets": ["8|FW-B", "sem-chave"]})
    assert cond["snmp_targets"] == ["7|SW-LOJA", "9|FW"]
    assert cond["except_snmp_targets"] == ["8|FW-B"]


def test_rule_matches_snmp_targets_and_exceptions():
    rule = {"name": "r", "enabled": True, "conditions": {"snmp_targets": ["7|SW-LOJA"]}, "actions": {"severity": "OK"}}
    assert bh.rule_matches(rule, {"client_id": 3, "machine_id": 7, "snmp_target": "7|SW-LOJA"})
    assert not bh.rule_matches(rule, {"client_id": 3, "machine_id": 7, "snmp_target": "7|OUTRO"})
    assert not bh.rule_matches(rule, {"client_id": 3, "machine_id": 7})
    rule2 = {"name": "r2", "enabled": True, "conditions": {"except_snmp_targets": ["7|SW-LOJA"]}, "actions": {"severity": "OK"}}
    assert not bh.rule_matches(rule2, {"client_id": 3, "machine_id": 7, "snmp_target": "7|SW-LOJA"})
    assert bh.rule_matches(rule2, {"client_id": 3, "machine_id": 7, "snmp_target": "7|SW-2"})


def test_alert_context_derives_snmp_target_from_collector():
    host = {"machine_id": 7, "client_id": 3, "target_kind": "snmp", "host_name": "SW-LOJA"}
    ctx = bh.alert_context({"code": "snmp_load", "item": "SNMP · SW-LOJA", "level": "WARN", "snmp_target_name": "SW-LOJA"}, host)
    assert ctx["snmp_target"] == "7|SW-LOJA"
    assert ctx["item_kind"] == "snmp"
    alerts, summary = bh.apply_to_alerts(
        [{"code": "snmp_load", "item": "SNMP · SW-LOJA", "level": "CRIT", "snmp_target_name": "SW-LOJA"}],
        [_rule("ok snmp", {"snmp_targets": ["7|SW-LOJA"]}, {"severity": "OK"})], host)
    assert alerts == [] and summary["overall"] == "OK"


def test_build_host_options_includes_snmp_and_labels():
    import monitoring_behavior_ui as ui
    opts = ui.build_host_options(
        [{"machine_id": 7, "client_id": 3, "client_label": "Cliente A", "machine_name": "PDV-01"},
         {"machine_id": 8, "client_id": 4, "client_label": "Cliente B", "machine_name": "SRV-02"}],
        [{"collector_machine_id": 7, "client_id": 3, "client_label": "Cliente A", "target_name": "SW-LOJA", "target_host": "10.0.0.9"},
         {"collector_machine_id": 7, "client_id": 3, "client_label": "Cliente A", "target_name": "SW-LOJA", "target_host": "10.0.0.9"},
         {"collector_machine_id": 0, "client_id": 3, "client_label": "Cliente A", "target_name": "órfão"}],
    )
    keys = [o["key"] for o in opts]
    assert keys == ["m:7", "s:7|SW-LOJA", "m:8"]
    snmp = opts[1]
    assert snmp["kind"] == "SNMP" and snmp["client_id"] == 3 and snmp["machine_id"] == 7
    assert "SNMP" in snmp["label"] and "10.0.0.9" in snmp["label"]


def test_hosts_for_clients_filters_by_selected_clients():
    import monitoring_behavior_ui as ui
    assert ui._hosts_for_clients(HOSTS, []) == HOSTS
    only_a = ui._hosts_for_clients(HOSTS, [3])
    assert {h["key"] for h in only_a} == {"m:7", "s:7|SW-LOJA"}
    both = ui._hosts_for_clients(HOSTS, [3, 4])
    assert len(both) == 4


# --- formulário (AppTest) --------------------------------------------------------------------

def _form_app(st=None, seed_clients=None):
    import streamlit as st  # noqa: F811 - o AppTest injeta o módulo no script
    import monitoring_behavior_ui as ui
    if seed_clients is not None:
        st.session_state["t_form_clients_t"] = list(seed_clients)
        st.session_state["t_form_seed_t"] = True
    clients = [{"id": 3, "name": "Cliente A", "company": "Cliente A"}, {"id": 4, "name": "Cliente B", "company": "Cliente B"}]
    hosts = [
        {"key": "m:7", "kind": "agente", "machine_id": 7, "client_id": 3, "client_label": "Cliente A", "snmp": "", "label": "Cliente A · PDV-01 · agente"},
        {"key": "m:8", "kind": "agente", "machine_id": 8, "client_id": 4, "client_label": "Cliente B", "snmp": "", "label": "Cliente B · SRV-02 · agente"},
        {"key": "s:7|SW-LOJA", "kind": "SNMP", "machine_id": 7, "client_id": 3, "client_label": "Cliente A", "snmp": "7|SW-LOJA", "label": "Cliente A · SW-LOJA · SNMP"},
        {"key": "s:8|FW-B", "kind": "SNMP", "machine_id": 8, "client_id": 4, "client_label": "Cliente B", "snmp": "8|FW-B", "label": "Cliente B · FW-B · SNMP"},
    ]
    result = ui._rule_form(
        st, form_key="t_form", rule=None, scoped_clients=clients,
        hosts=hosts, all_tags=["pdv"], all_categories=["Desktop"],
        submit_label="Salvar regra", suffix="t", show_cancel=True,
    )
    st.session_state["_result"] = result


def test_rule_form_collects_conditions_and_actions():
    AppTest = pytest.importorskip("streamlit.testing.v1").AppTest
    at = AppTest.from_function(_form_app, default_timeout=30)
    at.run()
    assert not at.exception
    at.text_input(key="t_form_name_t").set_value("Papel sem alerta")
    at.multiselect(key="t_form_clients_t").set_value([3])
    at.multiselect(key="t_form_hosts_t").set_value(["m:7", "s:7|SW-LOJA"])
    at.text_input(key="t_form_itempat_t").set_value("papel")
    at.selectbox(key="t_form_notify_t").set_value("nao")
    at.selectbox(key="t_form_tickets_t").set_value("nao")
    at.checkbox(key="t_form_health_t").check()
    at.run()
    hosts_widget = next(w for w in at.multiselect if w.key == "t_form_hosts_t")
    # somente o cliente escolhido (AppTest expõe os rótulos formatados)
    assert set(hosts_widget.options) == {"Cliente A · PDV-01 · agente", "Cliente A · SW-LOJA · SNMP"}
    at.button(key="t_form_save_t").click().run()
    assert not at.exception
    data, submit = at.session_state["_result"]
    assert submit is True
    assert data["name"] == "Papel sem alerta" and data["conditions"]["client_ids"] == [3]
    assert data["conditions"]["machine_ids"] == [7]
    assert data["conditions"]["snmp_targets"] == ["7|SW-LOJA"]
    assert data["conditions"]["item_pattern"] == "papel"
    assert data["actions"] == {"notify": False, "open_tickets": False, "count_in_host_status": False}
    normalized = bh.normalize_rule(data)
    assert normalized["actions"]["notify"] is False


def test_rule_form_cancel_button_returns_false():
    AppTest = pytest.importorskip("streamlit.testing.v1").AppTest
    at = AppTest.from_function(_form_app, default_timeout=30)
    at.run()
    at.button(key="t_form_cancel_t").click().run()
    assert not at.exception
    _, submit = at.session_state["_result"]
    assert submit is False


def test_except_clients_disabled_with_single_client():
    AppTest = pytest.importorskip("streamlit.testing.v1").AppTest
    at = AppTest.from_function(_form_app, default_timeout=30)
    at.run()
    at.multiselect(key="t_form_clients_t").set_value([3])
    at.run()
    exc = next(w for w in at.multiselect if w.key == "t_form_excclients_t")
    assert exc.disabled and list(exc.options) == []


def test_except_clients_lists_only_selected_when_many():
    AppTest = pytest.importorskip("streamlit.testing.v1").AppTest
    at = AppTest.from_function(_form_app, default_timeout=30)
    at.run()
    at.multiselect(key="t_form_clients_t").set_value([3, 4])
    at.run()
    exc = next(w for w in at.multiselect if w.key == "t_form_excclients_t")
    assert not exc.disabled and not list(exc.value) and set(exc.options) == {"Cliente A", "Cliente B"}


def test_except_clients_all_when_select_all():
    AppTest = pytest.importorskip("streamlit.testing.v1").AppTest
    at = AppTest.from_function(_form_app, default_timeout=30)
    at.run()
    exc = next(w for w in at.multiselect if w.key == "t_form_excclients_t")
    assert not exc.disabled and set(exc.options) == {"Cliente A", "Cliente B"}
    hosts = next(w for w in at.multiselect if w.key == "t_form_hosts_t")
    assert len(hosts.options) == 4
