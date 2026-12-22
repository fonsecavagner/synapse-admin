# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

from datetime import date, time
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from ticket_timeline import WORK_RESULTS, activity_kind_for_status, build_timeline, format_duration, format_local_activity_datetime, matching_reply_templates, total_activity_minutes, visible_timeline_events


def test_status_selects_machine_activity_only_for_resolved_or_closed_tickets_with_available_machine_link():
    assert activity_kind_for_status("Resolvido", has_machine=True, machine_activity_exists=False) == "machine"
    assert activity_kind_for_status("Fechado", has_machine=True, machine_activity_exists=False) == "machine"
    assert activity_kind_for_status("Em andamento", has_machine=True, machine_activity_exists=False) == "ticket"
    assert activity_kind_for_status("Resolvido", has_machine=False, machine_activity_exists=False) == "ticket"
    assert activity_kind_for_status("Fechado", has_machine=True, machine_activity_exists=True) == "ticket"


def test_build_timeline_merges_sources_newest_first_and_keeps_ties_stable():
    items = build_timeline(
        [{"created_at": "2026-01-02 10:00", "event_type": "Comentário", "source_id": 4}],
        [{"created_at": "2026-01-02 09:00", "event_type": "Atividade", "source_id": 2}],
        [{"created_at": "2026-01-02 10:00", "event_type": "Anexo", "source_id": 1}],
    )
    assert [row["event_type"] for row in items] == ["Comentário", "Anexo", "Atividade"]
    assert all("_sort_stamp" not in row for row in items)


def test_timeline_normalizes_timestamp_separator_before_comparing_times():
    items = build_timeline(
        [{"created_at": "2026-01-02T09:00:00", "event_type": "Comentário"}],
        [{"created_at": "2026-01-02 12:00", "event_type": "Atividade"}],
    )
    assert [row["event_type"] for row in items] == ["Atividade", "Comentário"]


def test_build_timeline_limit_keeps_newest_events():
    events = [{"created_at": f"2026-01-01 00:{minute:02}:00", "event_type": str(minute)} for minute in range(8)]
    result = build_timeline(events, limit=3)
    assert [item["event_type"] for item in result] == ["7", "6", "5"]


def test_only_admin_sees_all_timeline_categories_and_operator_sees_comments_and_activities():
    events = [
        {"category": "system", "event_type": "Mudança administrativa"},
        {"category": "email", "event_type": "E-mail recebido"},
        {"category": "attachment", "event_type": "Anexo"},
        {"category": "comment", "event_type": "Comentário"},
        {"category": "activity", "event_type": "Atividade do chamado"},
        {"category": "machine_activity", "event_type": "Atividade de máquina"},
    ]
    assert [item["event_type"] for item in visible_timeline_events(events, is_admin=False)] == [
        "Comentário", "Atividade do chamado", "Atividade de máquina"
    ]
    assert visible_timeline_events(events, is_admin=True) == events


def test_duration_aggregates_all_valid_work_ranges_and_ignores_invalid_values():
    activities = [
        {"start_time": "09:00", "end_time": "10:15"},
        {"start_time": "13:00", "end_time": "13:30"},
        {"start_time": "14:00", "end_time": "13:59"},
        {"start_time": "invalid", "end_time": "15:00"},
    ]
    assert total_activity_minutes(activities) == 105
    assert format_duration(105) == "1 h 45 min"
    assert format_duration(60) == "1 h"
    assert format_duration(0) == "0 min"


def test_activity_wall_clock_time_is_formatted_without_utc_offset_conversion():
    assert format_local_activity_datetime(date(2026, 12, 19), time(9, 0)) == "19/12/2026 09:00:00"
    assert format_local_activity_datetime("2026-12-19", "09:00") == "19/12/2026 09:00:00"


def test_activity_results_do_not_duplicate_ticket_status_choices():
    ticket_statuses = {"Novo", "Em triagem", "Em andamento", "Aguardando cliente", "Resolvido", "Fechado", "Cancelado"}
    assert not ticket_statuses.intersection(WORK_RESULTS)


def test_suggestions_match_status_and_optional_service_mode_and_cause():
    templates = [
        {"id": 1, "name": "Universal", "status": "", "service_mode": "", "cause": ""},
        {"id": 2, "name": "Remoto incidente", "status": "Em andamento", "service_mode": "Remoto", "cause": "Incidente"},
        {"id": 3, "name": "Presencial", "status": "Em andamento", "service_mode": "Presencial", "cause": ""},
    ]
    matched = matching_reply_templates(templates, status="Em andamento", service_mode="Remoto", cause="Incidente")
    assert [row["id"] for row in matched] == [1, 2]
    assert [row["id"] for row in matching_reply_templates(templates, status="Novo")] == [1]
