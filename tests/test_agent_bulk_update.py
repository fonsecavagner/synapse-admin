# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Atualização em lote dos agentes (Monitoração → Agentes, Chaves e SNMP)."""

from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import telemetry
from telemetry import bulk_request_agent_updates, plan_agent_update_targets

MONITORING_UI = (ROOT / "monitoring_ui.py").read_text(encoding="utf-8")


def _machine(mid: int, **overrides):
    row = {
        "machine_id": mid,
        "machine_name": f"PC{mid}",
        "client_label": "Cliente A",
        "status": "active",
        "effective_status": "OK",
        "agent_version": "1.2.0",
        "agent_os": "linux",
        "agent_arch": "amd64",
        "update_requested_version": "",
    }
    row.update(overrides)
    return row


def _assets(goos, arch):
    return goos in {"linux", "windows"} and arch in {"amd64", "arm64"}


def test_plan_selects_only_eligible_agents_and_explains_skips():
    plan = plan_agent_update_targets(
        [
            _machine(1),
            _machine(2, effective_status="OFFLINE"),
            _machine(3, status="revoked"),
            _machine(4, agent_version="1.3.0"),
            _machine(5, agent_version="dev"),
            _machine(6, update_requested_version="1.3.0"),
            _machine(7, agent_os="plan9"),
            _machine(8, agent_version="1.3.0-beta1"),
        ],
        "1.3.0",
        _assets,
    )
    assert [row["machine_id"] for row in plan["eligible"]] == [1]
    reasons = {row["machine_id"]: row["reason"] for row in plan["skipped"]}
    assert reasons[2] == "agente offline"
    assert reasons[3] == "agente inativo"
    assert reasons[4] == "já está na versão publicada"
    assert reasons[5] == "versão instalada desconhecida"
    assert reasons[6] == "já existe pedido de atualização pendente"
    assert reasons[7] == "sem binário para plan9/amd64"
    assert reasons[8] == "já está na versão publicada"


def test_plan_rejects_invalid_release_and_ignores_invalid_rows():
    with pytest.raises(ValueError):
        plan_agent_update_targets([], "latest", _assets)
    plan = plan_agent_update_targets([{"machine_id": None}, {"machine_id": "x"}, {"machine_id": -1}], "1.3.0", _assets)
    assert plan == {"eligible": [], "skipped": []}


def test_plan_respects_batch_limit(monkeypatch):
    monkeypatch.setattr(telemetry, "MAX_BULK_AGENT_UPDATES", 2)
    plan = plan_agent_update_targets([_machine(i) for i in range(1, 5)], "1.3.0", _assets)
    assert [row["machine_id"] for row in plan["eligible"]] == [1, 2]
    assert all("limite de 2" in row["reason"] for row in plan["skipped"])


class _Cursor:
    def __init__(self, row, rowcount=1):
        self._row = row
        self.rowcount = rowcount

    def fetchone(self):
        return self._row


class _Conn:
    """Minimal PostgreSQL-like connection: no schema cache (info missing) and canned rows."""

    def __init__(self, rows):
        self.rows = rows
        self.updates = []

    def execute(self, sql, params=None):
        if "SELECT status, agent_version" in sql:
            return _Cursor(self.rows.get(int(params[0])))
        if "UPDATE agent_registrations SET update_requested_version" in sql:
            self.updates.append(params)
            return _Cursor(None, 1)
        return _Cursor(None, 0)


def test_bulk_request_queues_each_agent_and_keeps_failures_isolated():
    now = datetime.now(timezone.utc)
    seen = (now - timedelta(seconds=30)).isoformat()
    conn = _Conn({
        1: {"status": "active", "agent_version": "1.2.0", "last_seen_at": seen, "offline_after_seconds": 300},
        2: {"status": "revoked", "agent_version": "1.2.0", "last_seen_at": seen, "offline_after_seconds": 300},
        3: {"status": "active", "agent_version": "1.3.0", "last_seen_at": seen, "offline_after_seconds": 300},
    })
    result = bulk_request_agent_updates(
        conn,
        [{"machine_id": 1, "machine_name": "PC1"}, {"machine_id": 2, "machine_name": "PC2"},
         {"machine_id": 3, "machine_name": "PC3"}],
        target_version="1.3.0",
        actor_username="admin",
        now_dt=now,
    )
    assert [row["machine_id"] for row in result["requested"]] == [1]
    assert [row["machine_id"] for row in result["failed"]] == [2, 3]
    assert result["failed"][0]["machine_name"] == "PC2"
    assert len(conn.updates) == 1 and conn.updates[0][0] == "1.3.0"


def test_bulk_button_sits_between_client_filter_and_machine_selector_for_admin_only():
    start = MONITORING_UI.index('st.markdown("#### Agentes configurados, SNMP e chaves assimétricas")')
    end = MONITORING_UI.index('editor_columns = st.columns(editor_cols', start)
    section = MONITORING_UI[start:end]
    # O cliente do editor vem do filtro global, renderizado antes das abas.
    assert "selected_editor_client = global_client_label" in section
    assert "key=GLOBAL_FILTER_KEY" in MONITORING_UI
    assert "key=\"monitoring_agent_editor_client\"" not in MONITORING_UI
    filter_pos = section.index("selected_editor_client = global_client_label")
    call_pos = section.index("_render_bulk_agent_update_controls(")
    assert filter_pos < call_pos < section.index("editor_cols = ", call_pos)
    assert "if is_admin_user and management_enriched:" in section

    helper_start = MONITORING_UI.index("def _render_bulk_agent_update_controls(")
    helper = MONITORING_UI[helper_start:MONITORING_UI.index("def _build_notification_rule_item_options(")]
    assert 'vertical_alignment="center"' in helper
    assert '"Atualizar todos os agentes"' in helper
    assert "disabled=not (eligible and confirm)" in helper
    assert 'audit_event("REQUEST_AGENT_UPDATE_BULK"' in helper
