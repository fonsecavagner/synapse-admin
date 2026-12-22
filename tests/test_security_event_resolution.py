# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

from telemetry import _apply_resolved_security_status


def test_resolved_security_item_stays_ok_when_next_collection_has_same_counts():
    previous = {
        "status": "OK",
        "metrics": [{"name": "Falhas de autenticação", "value": 4, "unit": "eventos"}],
    }
    current = {
        "status": "WARN",
        "summary": "Foram detectadas falhas de autenticação.",
        "metrics": [{"name": "Falhas de autenticação", "value": 4, "unit": "eventos"}],
    }

    assert _apply_resolved_security_status(current, previous, has_resolved_event=True)
    assert current["status"] == "OK"
    assert "resolvido" in current["summary"].casefold()


def test_increased_security_count_after_resolution_remains_alertable():
    previous = {"status": "OK", "metrics": [{"name": "Falhas", "value": 4}]}
    current = {"status": "CRIT", "summary": "Nova falha", "metrics": [{"name": "Falhas", "value": 5}]}

    assert not _apply_resolved_security_status(current, previous, has_resolved_event=True)
    assert current["status"] == "CRIT"


def test_resolution_override_requires_a_resolved_event_and_previous_snapshot():
    current = {"status": "WARN", "metrics": [{"name": "Falhas", "value": 1}]}
    previous = {"status": "OK", "metrics": [{"name": "Falhas", "value": 1}]}

    assert not _apply_resolved_security_status(current, previous, has_resolved_event=False)
    assert current["status"] == "WARN"
    assert not _apply_resolved_security_status(current, None, has_resolved_event=True)
    assert current["status"] == "WARN"
