# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

import unittest
from pathlib import Path

from source_guard import squash_source
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from monitoring_ticket_bridge import apply_monitoring_transition


class Result:
    def __init__(self, row=None):
        self.row = row

    def fetchone(self):
        return self.row


class FakeConnection:
    def __init__(self):
        self.owner = {"client_id": 7, "name": "host-a", "client_label": "Cliente A"}
        self.active = {}
        self.tickets = {}
        self.events = set()
        self.history = []
        self.next_ticket = 1
        self.next_link = 1

    def execute(self, sql, params=()):
        sql = " ".join(sql.split())
        if sql.startswith("SELECT m.client_id, m.name"):
            return Result(self.owner)
        if sql.startswith("SELECT id,ticket_id,last_status,notification_rule_id FROM monitoring_ticket_links"):
            key = tuple(params)
            return Result(self.active.get(key))
        if sql.startswith("INSERT INTO tickets"):
            ticket_id = self.next_ticket
            self.next_ticket += 1
            self.tickets[ticket_id] = {"status": "Novo", "params": params}
            return Result({"id": ticket_id})
        if sql.startswith("INSERT INTO monitoring_ticket_links"):
            key = (params[0], params[1], params[2], params[3])
            if key in self.active:
                return Result({"id": self.active[key]["id"], "ticket_id": self.active[key]["ticket_id"]})
            link = {"id": self.next_link, "ticket_id": params[5], "last_status": params[6], "notification_rule_id": params[7], "closed_at": ""}
            self.next_link += 1
            self.active[key] = link
            return Result({"id": link["id"], "ticket_id": link["ticket_id"]})
        if sql.startswith("INSERT INTO monitoring_ticket_events"):
            event_key = params[1]
            if event_key in self.events:
                return Result(None)
            self.events.add(event_key)
            return Result({"id": len(self.events)})
        if sql.startswith("UPDATE monitoring_ticket_links SET last_status='OK'"):
            for link in self.active.values():
                if link["id"] == params[3]:
                    link["closed_at"] = params[2]
                    link["last_status"] = "OK"
            return Result()
        if sql.startswith("UPDATE monitoring_ticket_links SET last_status=%s"):
            for link in self.active.values():
                if link["id"] == params[3]:
                    link["last_status"] = params[0]
                    link["notification_rule_id"] = params[1]
            return Result()
        if sql.startswith("UPDATE tickets SET status='Fechado'"):
            if params[2] in self.tickets:
                self.tickets[params[2]]["status"] = "Fechado"
            return Result()
        if sql.startswith("UPDATE tickets SET status=CASE WHEN status IN ('Fechado','Resolvido')"):
            if params[2] in self.tickets:
                self.tickets[params[2]]["priority"] = params[0]
                if self.tickets[params[2]]["status"] in ("Fechado", "Resolvido"):
                    self.tickets[params[2]]["status"] = "Em andamento"
            return Result()
        if sql.startswith("UPDATE tickets SET status='Cancelado'"):
            if params[1] in self.tickets:
                self.tickets[params[1]]["status"] = "Cancelado"
            return Result()
        if sql.startswith("INSERT INTO ticket_history"):
            self.history.append(params)
            return Result()
        raise AssertionError(f"SQL não previsto no fake: {sql}")


class MonitoringTicketBridgeTests(unittest.TestCase):
    def setUp(self):
        self.conn = FakeConnection()
        self.base = dict(machine_id=9, claimed_client_id=7, target_kind="service", target_name="nginx", notification_rule_id="rule-12")

    def transition(self, old, new, transition_id, eligible=True):
        return apply_monitoring_transition(
            self.conn, **self.base, previous_status=old, new_status=new,
            transition_id=transition_id, notification_eligible=eligible,
            occurred_at="2026-12-19T23:00:00-03:00", details="Teste local",
        )

    def test_opens_once_updates_same_ticket_and_closes_on_ok(self):
        ticket = self.transition("OK", "WARN", "agent:2:11")
        self.assertEqual(ticket, 1)
        self.assertEqual(len(self.conn.tickets), 1)
        self.assertEqual(self.transition("WARN", "WARN", "agent:2:11"), ticket)
        self.transition("WARN", "CRIT", "agent:2:12")
        self.assertEqual(len(self.conn.tickets), 1)
        self.assertEqual(self.conn.tickets[ticket]["priority"], "Urgente")
        self.assertEqual(self.transition("CRIT", "OK", "agent:2:13", eligible=False), ticket)
        self.assertEqual(self.conn.tickets[ticket]["status"], "Fechado")
        self.assertEqual(len(self.conn.history), 3)
        self.assertEqual(len(self.conn.events), 3)

    def test_no_ticket_when_initial_transition_was_not_notifiable(self):
        self.assertIsNone(self.transition("OK", "WARN", "agent:2:21", eligible=False))
        self.assertEqual(len(self.conn.tickets), 0)

    def test_policy_restricts_target_kinds_and_open_states(self):
        self.assertIsNone(apply_monitoring_transition(
            self.conn, **self.base, previous_status="OK", new_status="WARN",
            notification_eligible=True, auto_open_target_kinds={"machine"},
            auto_open_states={"WARN", "CRIT"},
        ))
        self.assertIsNone(apply_monitoring_transition(
            self.conn, **{**self.base, "target_kind": "machine"}, previous_status="OK", new_status="CRIT",
            notification_eligible=True, auto_open_target_kinds={"machine"},
            auto_open_states={"WARN"},
        ))
        self.assertEqual(len(self.conn.tickets), 0)

    def test_recovery_closes_existing_link_even_if_opening_is_now_disabled(self):
        ticket = self.transition("OK", "WARN", "agent:2:31")
        self.assertEqual(apply_monitoring_transition(
            self.conn, **self.base, previous_status="WARN", new_status="OK",
            notification_eligible=False, auto_open_target_kinds=set(), auto_open_states=set(),
        ), ticket)
        self.assertEqual(self.conn.tickets[ticket]["status"], "Fechado")

    def test_recovery_closes_existing_ticket_if_current_rule_no_longer_allows_opening(self):
        ticket = self.transition("OK", "WARN", "agent:2:32")
        result = apply_monitoring_transition(
            self.conn, **self.base, previous_status="WARN", new_status="OK",
            notification_eligible=False, manage_tickets=False,
        )
        self.assertEqual(result, ticket)
        self.assertEqual(self.conn.tickets[ticket]["status"], "Fechado")

    def test_server_rejects_machine_from_another_client(self):
        with self.assertRaises(PermissionError):
            apply_monitoring_transition(
                self.conn, machine_id=9, claimed_client_id=8, target_kind="machine", target_name="host-a",
                previous_status="OK", new_status="CRIT", notification_eligible=True,
            )
        self.assertEqual(len(self.conn.tickets), 0)

    def test_reactive_rule_editor_uses_per_rule_widget_keys_not_a_form(self):
        source = (ROOT / "monitoring_ui.py").read_text(encoding="utf-8")
        source = squash_source(source)
        editor = source[source.index('_exp_6 = st.expander("Regra de notificação'):source.index('if is_admin_user and MON_ADMIN_GROUP_SECURITY in mon_adm_groups and _tab_is_open(mon_adm_groups[MON_ADMIN_GROUP_SECURITY]):', source.index('_exp_6 = st.expander("Regra de notificação'))]
        self.assertNotIn("st.form(", editor)
        self.assertIn('key=f"{rule_key}_scope"', editor)
        self.assertIn('key=f"{rule_key}_mode"', editor)
        self.assertIn('key=f"{rule_key}_flap"', editor)
        self.assertIn('st.button("Salvar regra"', editor)

    def test_fresh_install_schema_has_active_link_and_event_dedup_tables(self):
        source = (ROOT / "app.py").read_text(encoding="utf-8")
        self.assertIn("CREATE TABLE IF NOT EXISTS monitoring_ticket_links", source)
        self.assertIn("uq_monitoring_ticket_active_target", source)
        self.assertIn("CREATE TABLE IF NOT EXISTS monitoring_ticket_events", source)
        self.assertIn("transition_key TEXT NOT NULL UNIQUE", source)


if __name__ == "__main__":
    unittest.main()
