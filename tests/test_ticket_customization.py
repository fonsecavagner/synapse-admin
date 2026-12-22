# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from ticket_customization import (
    interpolate_ticket_reply,
    render_template,
    validate_field_name,
    validate_option,
    validate_selected_options,
    validate_template,
)


def test_validate_template_allows_documented_variables_only():
    name, body = validate_template("Fechamento", "Olá [solicitante], chamado [chamado]: [assunto]")
    assert name == "Fechamento"
    assert "[chamado]" in body
    with pytest.raises(ValueError, match="não permitidas"):
        validate_template("Inválido", "Olá [senha]")


def test_render_template_replaces_allowlisted_values_without_format_string_eval():
    rendered = render_template("# [chamado] — [assunto]", {"chamado": 71, "assunto": "Falha [x]"})
    assert rendered == "# 71 — Falha [x]"


def test_ticket_reply_variables_are_interpolated():
    result = interpolate_ticket_reply(
        "Olá [solicitante], seu chamado #[chamado] está [status].",
        {"id": 12, "requester_name": "Ana", "status": "Resolvido"},
    )
    assert result == "Olá Ana, seu chamado #12 está Resolvido."


def test_validate_selected_options_enforces_parent_option_relationship():
    fields = [
        {"id": 1, "parent_field_id": None, "options": [
            {"id": 10, "field_id": 1, "label": "TI", "value": "ti", "parent_option_id": None, "enabled": True},
        ]},
        {"id": 2, "parent_field_id": 1, "options": [
            {"id": 20, "field_id": 2, "label": "Firewall", "value": "fw", "parent_option_id": 10, "enabled": True},
            {"id": 21, "field_id": 2, "label": "Banco", "value": "db", "parent_option_id": 11, "enabled": True},
        ]},
    ]
    assert validate_selected_options(fields, {1: 10, 2: 20})[2]["label"] == "Firewall"
    with pytest.raises(ValueError, match="não corresponde"):
        validate_selected_options(fields, {1: 10, 2: 21})
    with pytest.raises(ValueError, match="campo superior"):
        validate_selected_options(fields, {2: 20})


def test_field_and_option_lengths_are_bounded():
    assert validate_field_name("  Tipo   ") == "Tipo"
    assert validate_option(" Urgente ") == "Urgente"
    with pytest.raises(ValueError):
        validate_field_name(" ")
