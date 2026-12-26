# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Static checks for the fresh-install PostgreSQL schema bootstrap.

These tests intentionally do not connect to a PostgreSQL server.
"""
from pathlib import Path
import inspect
import re

ROOT = Path(__file__).resolve().parents[1]


def _created_tables(source: str) -> set[str]:
    return {
        name
        for name in re.findall(
            r"CREATE\s+TABLE\s+IF\s+NOT\s+EXISTS\s+(?:app\.|telemetry\.)?([a-zA-Z_][a-zA-Z0-9_]*)",
            source,
            flags=re.IGNORECASE,
        )
    }


def test_fresh_install_bootstrap_declares_current_ticket_structures():
    app_source = (ROOT / "app.py").read_text(encoding="utf-8")
    tables = _created_tables(app_source)
    assert {
        "tickets",
        "ticket_history",
        "ticket_activities",
        "ticket_custom_fields",
        "ticket_custom_field_options",
        "ticket_custom_field_values",
        "ticket_reply_templates",
        "ticket_reply_template_favorites",
        "ticket_reply_suggestion_rules",
        "ticket_attachment_objects",
        "ticket_attachments",
    } <= tables


def test_fresh_install_bootstrap_declares_activity_report_indexes():
    app_source = (ROOT / "app.py").read_text(encoding="utf-8")
    assert "idx_machine_activities_date_machine ON machine_activities(activity_date,machine_id,start_time,id)" in app_source
    assert "idx_ticket_activities_date_ticket ON ticket_activities(activity_date,ticket_id,start_time,id)" in app_source
    assert "idx_tickets_activity_id ON tickets(activity_id)" in app_source


def test_fresh_install_bootstrap_declares_current_telemetry_structures():
    source = (ROOT / "telemetry.py").read_text(encoding="utf-8")
    tables = _created_tables(source)
    assert {
        "agent_registrations",
        "telemetry_samples",
        "telemetry_latest",
        "agent_ingest_receipts",
        "hardware_inventory",
        "snmp_latest",
        "snmp_samples",
        "telemetry_events",
        "security_alert_events",
        "machine_dashboard_preferences",
        "monitoring_user_preferences",
        "monitoring_service_latest",
        "monitoring_service_events",
        "monitoring_client_dashboard_preferences",
        "monitoring_service_count_samples",
    } <= tables


def test_bootstrap_is_not_an_incremental_alter_table_migration():
    """Sem scripts de migração. Única exceção: reconciliação idempotente do
    esquema de telemetria (colunas ausentes e contadores INTEGER→BIGINT), que
    evita HTTP 500 em bancos criados por versões antigas."""
    import telemetry

    app_source = (ROOT / "app.py").read_text(encoding="utf-8")
    assert not re.search(r"\bALTER\s+TABLE\b", app_source, flags=re.IGNORECASE)
    telemetry_source = (ROOT / "telemetry.py").read_text(encoding="utf-8")
    assert "ALTER TABLE" in inspect.getsource(telemetry._ensure_telemetry_columns)
    # Fora das reconciliações (colunas/contadores e tipo de dashboard), nenhum ALTER TABLE.
    allowed = (inspect.getsource(telemetry._ensure_telemetry_columns).upper().count("ALTER TABLE")
               + inspect.getsource(telemetry._ensure_dashboard_type_values).upper().count("ALTER TABLE"))
    assert telemetry_source.upper().count("ALTER TABLE") == allowed
    reconcile = inspect.getsource(telemetry._ensure_telemetry_columns)
    telemetry_source = (ROOT / "telemetry.py").read_text(encoding="utf-8")
    without_reconcile = re.sub(r"f?ALTER\s+TABLE\s+\{table\}.*", "", telemetry_source)
    without_reconcile = re.sub(r'ALTER TABLE monitoring_dashboards.*\n.*\n.*ADD CONSTRAINT', "", without_reconcile)
    assert not re.search(r"\bALTER\s+TABLE\s+[a-z_\"]", without_reconcile, flags=re.IGNORECASE)
