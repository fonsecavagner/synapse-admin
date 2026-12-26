# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Regression tests for fail-closed CRM/proposal tenant authorization."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest

import crm
import proposals


class ScopeConn:
    def __init__(self, restrict=True, ids=()):
        self.restrict = restrict
        self.ids = set(ids)

    def execute(self, sql, params=()):
        if "SELECT id, role, active, restrict_clients FROM users" in sql:
            return Result({"id": 9, "role": "staff", "active": 1, "restrict_clients": self.restrict})
        if "SELECT client_id FROM user_client_scopes" in sql:
            return Result([(cid,) for cid in self.ids])
        raise AssertionError(sql)


class Result:
    def __init__(self, row=None):
        self.row = row
    def fetchone(self):
        return self.row
    def fetchall(self):
        return self.row or []


@pytest.mark.parametrize("module", [crm, proposals])
def test_restricted_user_fails_closed_for_null_and_foreign_client(module):
    conn = ScopeConn(ids={11})
    check = module.is_client_id_allowed if module is crm else module.proposal_client_is_allowed
    assert not check(conn, {"id": 9}, None)
    assert not check(conn, {"id": 9}, 12)
    assert check(conn, {"id": 9}, 11)


@pytest.mark.parametrize("module", [crm, proposals])
def test_unrestricted_user_can_access_unlinked_record(module):
    conn = ScopeConn(restrict=False)
    check = module.is_client_id_allowed if module is crm else module.proposal_client_is_allowed
    assert check(conn, {"id": 9}, None)


def test_proposal_create_rechecks_scope_inside_transaction(monkeypatch):
    calls = []
    class Conn:
        def __enter__(self): return self
        def __exit__(self, *args): return False
        def execute(self, sql, params=()):
            calls.append(sql)
            if sql == "BEGIN":
                return Result()
            if "SELECT role,active,module_permissions FROM users" in sql:
                return Result({"role": "staff", "active": 1, "module_permissions": '{"proposals":"edit"}'})
            if "SELECT id FROM clients" in sql:
                return Result({"id": 21})
            if "SELECT id, role, active, restrict_clients FROM users" in sql:
                return Result({"id": 9, "role": "staff", "active": 1, "restrict_clients": 1})
            if "SELECT client_id FROM user_client_scopes" in sql:
                return Result([(11,)])
            raise AssertionError(sql)
    monkeypatch.setattr(proposals, "proposals_user_can_edit", lambda conn, user_id: True)
    with pytest.raises(PermissionError):
        proposals.create_proposal(lambda: Conn(), 21, {"proposal_type": "Pontual"}, None, "u", 9, "now", lambda *a, **k: None, user={"id": 9})
    assert any("BEGIN" in statement for statement in calls)


def test_template_flag_is_saved_only_after_permission_and_scope_checks(monkeypatch):
    statements = []
    class Conn:
        def __enter__(self): return self
        def __exit__(self, *args): return False
        def execute(self, sql, params=()):
            statements.append((sql, params))
            if sql == "BEGIN": return Result()
            if "SELECT id,client_id FROM proposals" in sql: return Result({"id": 4, "client_id": 11})
            if "SELECT id, role, active, restrict_clients FROM users" in sql: return Result({"id": 9, "role": "staff", "active": 1, "restrict_clients": 1})
            if "SELECT client_id FROM user_client_scopes" in sql: return Result([(11,)])
            return Result()
    monkeypatch.setattr(proposals, "proposals_user_can_edit", lambda conn, user_id: True)
    audit = []
    proposals.set_proposal_template(lambda: Conn(), 4, True, "operator", 9, "server-time", lambda *a, **k: audit.append((a, k)), user={"id": 9})
    assert any("INSERT INTO proposal_templates" in sql for sql, _ in statements)
    assert audit and audit[0][0][0] == "SET_PROPOSAL_TEMPLATE"


def test_crm_navigation_uses_one_route_and_initial_schema_has_template_table():
    root = Path(__file__).resolve().parents[1]
    source = (root / "app.py").read_text(encoding="utf-8")
    assert 'allowed_pages.append(NAV_CRM)' in source
    assert 'allowed_pages.append("Propostas")' not in source
    assert 'crm_tabs = st.tabs(available_crm_tabs)' in source
    assert 'CREATE TABLE IF NOT EXISTS proposal_templates' in source
    assert 'elif page == "Propostas"' not in source
