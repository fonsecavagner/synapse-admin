# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Janelas de manutenção: recorrência diária/semanal/mensal, virada de meia-noite,
SLA e supressão de notificações (1.6.33)."""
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
    assert {"recurrence", "month_days"} <= cols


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
                "mon_maint_host", "mon_maint_save", "mon_maint_cancel"):
        assert key in block, key
