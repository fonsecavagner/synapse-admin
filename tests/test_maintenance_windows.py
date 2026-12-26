# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Janelas de manutenção: recorrência diária/semanal/mensal, virada de meia-noite,
SLA, supressão de notificações e escopo por alvo SNMP (1.6.34)."""
from __future__ import annotations

import os
import re
import secrets
from datetime import UTC, datetime, timedelta
from pathlib import Path

import psycopg
import pytest

import monitoring_operations as ops

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture()
def tconn():
    admin_dsn = os.environ.get("DATABASE_URL", "host=/var/run/postgresql dbname=postgres")
    name = f"synapse_maint_{secrets.token_hex(4)}"
    try:
        admin = psycopg.connect(admin_dsn, autocommit=True)
    except Exception as exc:  # pragma: no cover
        pytest.skip(f"PostgreSQL indisponível: {exc}")
    admin.execute(f'CREATE DATABASE "{name}"')
    dsn = re.sub(r"dbname=[^ ]+", f"dbname={name}", admin_dsn) if "dbname=" in admin_dsn else f"{admin_dsn} dbname={name}"
    from database import connect
    conn = connect(dsn, schema="telemetry")
    try:
        yield conn
    finally:
        conn.close()
        admin.execute(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')
        admin.close()


def _local(*args):
    return datetime(*args, tzinfo=UTC).astimezone()  # horário local do servidor


def _window(**extra):
    return {"kind": "recurring", "status": "active", "day_start": "02:00", "day_end": "03:00", **extra}


def test_daily_window_every_day():
    maint = _window(recurrence="daily", weekdays="")
    assert ops.maintenance_active(maint, _local(2026, 12, 26, 2, 30))  # sábado
    assert ops.maintenance_active(maint, _local(2026, 12, 27, 2, 30))  # domingo
    assert not ops.maintenance_active(maint, _local(2026, 12, 27, 3, 0))
    assert not ops.maintenance_active(maint, _local(2026, 12, 27, 1, 59))


def test_weekly_only_selected_days():
    maint = _window(recurrence="weekly", weekdays="6")  # sábado
    assert ops.maintenance_active(maint, _local(2026, 12, 26, 2, 30))
    assert not ops.maintenance_active(maint, _local(2026, 12, 25, 2, 30))  # sexta


def test_midnight_wrap_uses_previous_day():
    maint = _window(recurrence="weekly", weekdays="6", day_start="22:00", day_end="02:00")
    assert ops.maintenance_active(maint, _local(2026, 12, 26, 23, 0))  # sábado 23:00
    assert ops.maintenance_active(maint, _local(2026, 12, 27, 1, 0))  # domingo 01:00 (continuação)
    assert not ops.maintenance_active(maint, _local(2026, 12, 28, 1, 0))  # segunda 01:00 não
    assert not ops.maintenance_active(maint, _local(2026, 12, 26, 21, 59))


def test_monthly_days_and_last_day():
    maint = _window(recurrence="monthly", month_days="15,last")
    assert ops.maintenance_active(maint, _local(2026, 12, 15, 2, 30))
    assert ops.maintenance_active(maint, _local(2027, 2, 28, 2, 30))  # último dia de fevereiro
    assert not ops.maintenance_active(maint, _local(2026, 12, 16, 2, 30))


def test_normalize_validation_and_roundtrip(tconn):
    with pytest.raises(ValueError):
        ops.normalize_maintenance({"name": "x", "kind": "recurring", "machine_id": 1, "recurrence": "weekly", "weekdays": ""})
    with pytest.raises(ValueError):
        ops.normalize_maintenance({"name": "x", "kind": "recurring", "machine_id": 1, "recurrence": "monthly", "month_days": ""})
    with pytest.raises(ValueError):
        ops.normalize_maintenance({"name": "x", "kind": "recurring", "machine_id": 1, "recurrence": "yearly"})
    item = ops.normalize_maintenance({"name": "Backup", "kind": "recurring", "machine_id": 1, "recurrence": "monthly",
                                      "month_days": "31,1,last", "day_start": "01:00", "day_end": "05:00"})
    assert item["recurrence"] == "monthly" and item["month_days"] == "1,31,last"
    maint_id = ops.save_maintenance(tconn, {"name": "Diária", "kind": "recurring", "machine_id": 1,
                                            "recurrence": "daily", "day_start": "23:00", "day_end": "23:30"}, created_by="ana")
    saved = next(m for m in ops.list_maintenance(tconn) if int(m["id"]) == maint_id)
    assert saved["recurrence"] == "daily" and saved["weekdays"] == "1,2,3,4,5,6,7"
    ops.delete_maintenance(tconn, maint_id)


def test_schema_migration_adds_recurrence_columns(tconn):
    ops.ensure_operations_schema(tconn)
    cols = {r["column_name"] for r in tconn.execute(
        "SELECT column_name FROM information_schema.columns WHERE table_name='monitoring_maintenance'").fetchall()}
    assert {"recurrence", "month_days", "snmp_targets", "scope_kind"} <= cols


def test_occurrences_for_sla():
    start, end = _local(2026, 12, 21), _local(2026, 12, 28)  # segunda a segunda
    weekly = _window(recurrence="weekly", weekdays="6", exclude_sla=1)
    occ = ops.maintenance_occurrences(weekly, start, end)
    assert len(occ) == 1 and (occ[0][1] - occ[0][0]) == timedelta(hours=1)
    daily = _window(recurrence="daily", exclude_sla=1)
    assert len(ops.maintenance_occurrences(daily, start, end)) == 7
    monthly = _window(recurrence="monthly", month_days="22", exclude_sla=1)
    assert len(ops.maintenance_occurrences(monthly, start, end)) == 1
    weekly_no_sla = _window(recurrence="weekly", weekdays="6", exclude_sla=0)
    assert ops.maintenance_occurrences(weekly_no_sla, start, end) == []


def test_suppression_reason_respects_recurring_window(tconn):
    ops.ensure_operations_schema(tconn)
    now = datetime.now().astimezone()
    start = (now - timedelta(minutes=10)).strftime("%H:%M")
    end = (now + timedelta(minutes=50)).strftime("%H:%M")
    maint_id = ops.save_maintenance(tconn, {"name": "Agora", "kind": "recurring", "machine_id": 7, "client_id": 10,
                                            "recurrence": "daily", "day_start": start, "day_end": end,
                                            "suppress_notifications": True}, created_by="ana")
    assert ops.notification_suppression_reason(None, tconn, machine_id=7, client_id=10, target_kind="machine",
                                               target_name="x", new_status="CRIT") == "maintenance"
    assert ops.notification_suppression_reason(None, tconn, machine_id=8, client_id=10, target_kind="machine",
                                               target_name="x", new_status="CRIT") == ""
    ops.end_maintenance(tconn, maint_id)
    assert ops.notification_suppression_reason(None, tconn, machine_id=7, client_id=10, target_kind="machine",
                                               target_name="x", new_status="CRIT") == ""


def test_window_labels():
    import monitoring_ops_ui as ui
    assert ui._maintenance_window_label(_window(recurrence="daily")).startswith("Diária")
    assert "Sáb" in ui._maintenance_window_label(_window(recurrence="weekly", weekdays="6"))
    label = ui._maintenance_window_label(_window(recurrence="monthly", month_days="1,last"))
    assert "dia 1" in label and "último dia" in label


def test_form_is_not_wrapped_in_st_form():
    """Dentro de st.form os campos dependentes (Host, Rótulo, Recorrência) não apareceriam."""
    src = (ROOT / "monitoring_ops_ui.py").read_text(encoding="utf-8")
    block = src[src.index("Nova janela de manutenção\", expanded="):src.index("**Dependências (pai → filhos)**")]
    assert "st.form(" not in block
    for key in ("mon_maint_recurrence", "mon_maint_month_days", "mon_maint_last_day", "mon_maint_tag_choice",
                "mon_maint_agent_host", "mon_maint_save", "mon_maint_cancel", "mon_maint_snmp_scope", "mon_maint_snmp_targets", "mon_maint_target_kind", "mon_maint_snmp_device"):
        assert key in block, key


def test_snmp_targets_parse_and_format():
    assert ops.parse_maintenance_snmp_targets("") == []
    assert ops.parse_maintenance_snmp_targets('["Switch Matriz", "AP Salão"]') == ["Switch Matriz", "AP Salão"]
    assert ops.parse_maintenance_snmp_targets(["b", "A", "b"]) == ["b", "A"]
    assert ops.parse_maintenance_snmp_targets("a,b") == ["a", "b"]
    assert ops.format_maintenance_snmp_targets(["b", "a", "b"]) == '["a", "b"]'
    item = ops.normalize_maintenance({"name": "SW", "kind": "once", "machine_id": 5, "starts_at": "2026-12-27T22:00",
                                      "ends_at": "2026-12-27T23:00", "snmp_targets": ["Switch Matriz"]})
    assert ops.parse_maintenance_snmp_targets(item["snmp_targets"]) == ["Switch Matriz"]
    # Sem host, alvos SNMP são ignorados.
    item = ops.normalize_maintenance({"name": "Cliente", "kind": "once", "client_id": 3, "starts_at": "2026-12-27T22:00",
                                      "ends_at": "2026-12-27T23:00", "snmp_targets": ["x"]})
    assert item["snmp_targets"] == ""


def test_applies_to_specific_and_all_snmp_targets():
    base = {"machine_id": 7, "client_id": 10, "tag": ""}
    specific = {**base, "snmp_targets": ops.format_maintenance_snmp_targets(["Switch Matriz"])}
    assert ops.maintenance_applies_to(specific, client_id=10, machine_id=7, snmp_target_name="switch matriz")
    assert not ops.maintenance_applies_to(specific, client_id=10, machine_id=7, snmp_target_name="AP Salão")
    assert not ops.maintenance_applies_to(specific, client_id=10, machine_id=8, snmp_target_name="Switch Matriz")
    # Itens do próprio agente do coletor continuam cobertos pela janela do host.
    assert ops.maintenance_applies_to(specific, client_id=10, machine_id=7)
    every = {**base, "snmp_targets": ops.format_maintenance_snmp_targets([ops.ALL_SNMP_TARGETS])}
    assert ops.maintenance_applies_to(every, client_id=10, machine_id=7, snmp_target_name="AP Salão")
    legacy = {**base, "snmp_targets": ""}
    assert ops.maintenance_applies_to(legacy, client_id=10, machine_id=7, snmp_target_name="qualquer")


def test_suppression_reason_snmp_target_scoped(tconn):
    ops.ensure_operations_schema(tconn)
    now = datetime.now().astimezone()
    start = (now - timedelta(minutes=10)).strftime("%H:%M")
    end = (now + timedelta(minutes=50)).strftime("%H:%M")
    maint_id = ops.save_maintenance(tconn, {"name": "SW", "kind": "recurring", "machine_id": 7, "client_id": 10,
                                            "recurrence": "daily", "day_start": start, "day_end": end,
                                            "snmp_targets": ["Switch Matriz"], "suppress_notifications": True},
                                    created_by="ana")
    common = {"machine_id": 7, "client_id": 10, "target_kind": "snmp", "new_status": "CRIT"}
    assert ops.notification_suppression_reason(None, tconn, target_name="Switch Matriz", **common) == "maintenance"
    assert ops.notification_suppression_reason(None, tconn, target_name="AP Salão (10.0.0.60)",
                                               snmp_target_name="AP Salão", **common) == ""
    # Nome exibido "Alvo (ip)": o escopo usa o nome puro do alvo.
    assert ops.notification_suppression_reason(None, tconn, target_name="Switch Matriz (10.0.0.50)",
                                               snmp_target_name="Switch Matriz", **common) == "maintenance"
    # Item de serviço do agente do coletor (sem alvo SNMP) continua suprimido.
    assert ops.notification_suppression_reason(None, tconn, target_kind="service", target_name="CPU",
                                               machine_id=7, client_id=10, new_status="CRIT") == "maintenance"
    ops.end_maintenance(tconn, maint_id)


def test_sla_ignores_target_specific_snmp_window():
    import monitoring_ops_ui as ui
    machine = {"machine_id": 7, "client_id": 10}
    start, end = _local(2026, 12, 21), _local(2026, 12, 28)
    specific = _window(recurrence="daily", exclude_sla=1, machine_id=7,
                       snmp_targets=ops.format_maintenance_snmp_targets(["SW1"]))
    assert ui._maintenance_intervals([specific], machine, [], start, end) == []
    every = _window(recurrence="daily", exclude_sla=1, machine_id=7,
                    snmp_targets=ops.format_maintenance_snmp_targets([ops.ALL_SNMP_TARGETS]))
    assert len(ui._maintenance_intervals([every], machine, [], start, end)) == 7


def test_scope_kinds_agent_only_collector_and_device():
    base = {"client_id": 10, "tag": ""}
    fmt = ops.format_maintenance_snmp_targets
    agent_only = {**base, "machine_id": 7, "scope_kind": "agent"}
    assert ops.maintenance_applies_to(agent_only, client_id=10, machine_id=7)
    assert not ops.maintenance_applies_to(agent_only, client_id=10, machine_id=7, snmp_target_name="SW1")
    collector_all = {**base, "machine_id": 7, "scope_kind": "collector", "snmp_targets": fmt([ops.ALL_SNMP_TARGETS])}
    collector_some = {**base, "machine_id": 7, "scope_kind": "collector", "snmp_targets": fmt(["SW1"])}
    assert ops.maintenance_applies_to(collector_all, client_id=10, machine_id=7, snmp_target_name="SW1")
    assert ops.maintenance_applies_to(collector_some, client_id=10, machine_id=7)
    assert ops.maintenance_applies_to(collector_some, client_id=10, machine_id=7, snmp_target_name="SW1")
    assert not ops.maintenance_applies_to(collector_some, client_id=10, machine_id=7, snmp_target_name="AP1")
    # Dispositivo SNMP: machine_id é o host do dispositivo (id da máquina SNMP).
    device = {**base, "machine_id": 42, "scope_kind": "snmp_target", "snmp_targets": fmt(["Switch Matriz"])}
    assert ops.maintenance_applies_to(device, client_id=10, machine_id=7, snmp_target_name="Switch Matriz", snmp_target_machine_id=42)
    assert not ops.maintenance_applies_to(device, client_id=10, machine_id=7, snmp_target_name="AP Salão", snmp_target_machine_id=43)
    assert not ops.maintenance_applies_to(device, client_id=10, machine_id=7)  # itens do agente do coletor não
    # Sem id do dispositivo conhecido, o nome do alvo identifica a janela.
    assert ops.maintenance_applies_to(device, client_id=10, machine_id=7, snmp_target_name="switch matriz")
    assert not ops.maintenance_applies_to(device, client_id=10, machine_id=8, snmp_target_name="Outro")


def test_normalize_scope_kind_validation():
    with pytest.raises(ValueError):
        ops.normalize_maintenance({"name": "x", "kind": "once", "machine_id": 1, "starts_at": "2026-12-27T22:00",
                                   "ends_at": "2026-12-27T23:00", "scope_kind": "todos"})
    with pytest.raises(ValueError):
        ops.normalize_maintenance({"name": "x", "kind": "once", "machine_id": 1, "starts_at": "2026-12-27T22:00",
                                   "ends_at": "2026-12-27T23:00", "scope_kind": "snmp_target"})
    item = ops.normalize_maintenance({"name": "x", "kind": "once", "machine_id": 1, "starts_at": "2026-12-27T22:00",
                                      "ends_at": "2026-12-27T23:00", "scope_kind": "agent"})
    assert item["scope_kind"] == "agent"
    assert ops.normalize_maintenance({"name": "x", "kind": "once", "machine_id": 1, "starts_at": "2026-12-27T22:00",
                                      "ends_at": "2026-12-27T23:00"})["scope_kind"] == "host"


def test_suppression_device_window_saved(tconn):
    ops.ensure_operations_schema(tconn)
    now = datetime.now().astimezone()
    start = (now - timedelta(minutes=10)).strftime("%H:%M")
    end = (now + timedelta(minutes=50)).strftime("%H:%M")
    maint_id = ops.save_maintenance(tconn, {"name": "Switch", "kind": "recurring", "client_id": 10, "machine_id": 42,
                                            "scope_kind": "snmp_target", "snmp_targets": ["Switch Matriz"],
                                            "recurrence": "daily", "day_start": start, "day_end": end},
                                    created_by="ana")
    common = {"client_id": 10, "target_kind": "snmp", "new_status": "CRIT"}
    # Problema chega com o host coletor (7); a janela foi salva no dispositivo (42).
    assert ops.notification_suppression_reason(None, tconn, machine_id=7, target_name="Switch Matriz (10.0.0.50)",
                                               snmp_target_name="Switch Matriz", **common) == "maintenance"
    assert ops.notification_suppression_reason(None, tconn, machine_id=7, target_name="AP (10.0.0.60)",
                                               snmp_target_name="AP", **common) == ""
    assert ops.notification_suppression_reason(None, tconn, machine_id=7, target_kind="service", target_name="CPU",
                                               client_id=10, new_status="CRIT") == ""
    ops.delete_maintenance(tconn, maint_id)
    ui_label = __import__("monitoring_ops_ui")._maintenance_scope_label(
        {"machine_id": 42, "scope_kind": "snmp_target", "snmp_targets": '["Switch Matriz"]'}, {}, {})
    assert ui_label == "Dispositivo SNMP · Switch Matriz"


def test_suppression_uses_provided_now_for_once_window(tconn):
    ops.ensure_operations_schema(tconn)
    maint_id = ops.save_maintenance(tconn, {"name": "Pontual", "kind": "once", "machine_id": 7, "client_id": 10,
                                            "starts_at": "2030-01-01T22:00:00Z", "ends_at": "2030-01-01T23:00:00Z",
                                            "scope_kind": "agent"}, created_by="ana")
    inside = datetime(2030, 1, 1, 22, 30, tzinfo=UTC)
    outside = datetime(2030, 1, 1, 21, 30, tzinfo=UTC)
    assert ops.notification_suppression_reason(None, tconn, machine_id=7, client_id=10, target_kind="service",
                                               target_name="CPU", new_status="CRIT", now=inside) == "maintenance"
    assert ops.notification_suppression_reason(None, tconn, machine_id=7, client_id=10, target_kind="service",
                                               target_name="CPU", new_status="CRIT", now=outside) == ""
    ops.delete_maintenance(tconn, maint_id)
