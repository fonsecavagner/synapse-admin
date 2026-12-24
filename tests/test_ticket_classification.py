# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

import pytest

from ticket_classification import (
    classification_fields,
    classification_label,
    classification_levels,
    classification_options,
    descendant_ids,
    selected_path,
    validate_classification,
)
from ticket_customization import ALLOWED_VARIABLES, DEFAULT_REPLY_TEMPLATES, interpolate_ticket_reply, validate_template


def _fields():
    return classification_fields([
        {"id": 1, "name": "Tipo", "parent_field_id": None, "sort_order": 1, "enabled": True},
        {"id": 2, "name": "Categoria", "parent_field_id": 1, "sort_order": 1, "enabled": True},
        {"id": 3, "name": "Produto", "parent_field_id": 2, "sort_order": 1, "enabled": True},
        {"id": 4, "name": "Categoria", "parent_field_id": 1, "sort_order": 2, "enabled": True},
    ])


def _options():
    return classification_options([
        {"id": 10, "field_id": 1, "label": "Incidente", "value": "i", "parent_option_id": None, "sort_order": 1, "enabled": True},
        {"id": 11, "field_id": 1, "label": "Solicitação", "value": "s", "parent_option_id": None, "sort_order": 2, "enabled": True},
        {"id": 20, "field_id": 2, "label": "Rede", "value": "", "parent_option_id": 10, "sort_order": 1, "enabled": True},
        {"id": 21, "field_id": 2, "label": "Hardware", "value": "", "parent_option_id": 10, "sort_order": 2, "enabled": True},
        {"id": 40, "field_id": 4, "label": "Usuário", "value": "", "parent_option_id": 11, "sort_order": 1, "enabled": True},
        {"id": 30, "field_id": 3, "label": "Firewall", "value": "", "parent_option_id": 20, "sort_order": 1, "enabled": True},
        {"id": 31, "field_id": 3, "label": "Switch", "value": "", "parent_option_id": 20, "sort_order": 2, "enabled": True},
    ])


def test_levels_reveal_one_step_at_a_time():
    fields, options = _fields(), _options()
    levels = classification_levels(fields, options, {})
    assert [level["id"] for level in levels[0]] == [1]
    assert len(levels) == 1  # nothing chosen yet
    levels = classification_levels(fields, options, {1: 10})
    assert {entry["id"] for entry in levels[1]} == {2}
    assert [opt["label"] for opt in levels[1][0]["options"]] == ["Rede", "Hardware"]
    levels = classification_levels(fields, options, {1: 10, 2: 20})
    assert levels[2][0]["id"] == 3 and [opt["label"] for opt in levels[2][0]["options"]] == ["Firewall", "Switch"]


def test_second_branch_uses_its_own_child_field():
    levels = classification_levels(_fields(), _options(), {1: 11})
    assert levels[1][0]["id"] == 4
    assert selected_path(_fields(), _options(), {1: 11, 4: 40})[-1]["label"] == "Usuário"


def test_options_do_not_leak_between_parents():
    fields, options = _fields(), _options()
    levels = classification_levels(fields, options, {1: 11, 2: 20})
    # field 2 only belongs to "Incidente": with "Solicitação" chosen there is no level 1 for field 2
    assert all(entry["id"] != 2 for level in levels for entry in level)


def test_path_label_and_descendants():
    path = selected_path(_fields(), _options(), {1: 10, 2: 20, 3: 30})
    assert classification_label(path) == "Incidente › Rede › Firewall"
    assert descendant_ids(_fields(), 1) == {2, 3, 4}
    assert descendant_ids(_fields(), 3) == set()


def test_validate_rejects_foreign_option():
    with pytest.raises(ValueError):
        validate_classification(_fields(), _options(), {1: 11, 2: 20})


def test_reply_variables_categoria_and_default_templates():
    assert "categoria" in ALLOWED_VARIABLES and "email_solicitante" in ALLOWED_VARIABLES
    ticket = {"id": 7, "subject": "Erro SNMP", "requester_email": "a@b.com"}
    text = interpolate_ticket_reply("Assunto: [assunto] e número: #[chamado] ([categoria]) [email_solicitante]", ticket, "Cliente X", "", "Incidente › Rede")
    assert text == "Assunto: Erro SNMP e número: #7 (Incidente › Rede) a@b.com"
    for item in DEFAULT_REPLY_TEMPLATES:
        name, body = validate_template(item["name"], item["body"])
        assert "[chamado]" in body
    assert {item["status"] for item in DEFAULT_REPLY_TEMPLATES} == {"Cancelado", "Resolvido", "Em andamento", "Em triagem"}

def test_pending_child_explains_missing_dependency():
    from pathlib import Path
    from ticket_classification import pending_child_fields
    fields = classification_fields([
        {"id": 1, "name": "Tipo de suporte", "parent_field_id": None, "sort_order": 1, "enabled": True},
        {"id": 2, "name": "Categoria de suporte", "parent_field_id": 1, "sort_order": 1, "enabled": True},
    ])
    options = classification_options([
        {"id": 10, "field_id": 1, "label": "Monitoração Synapse", "parent_option_id": None, "enabled": True},
        {"id": 11, "field_id": 1, "label": "Outro", "parent_option_id": None, "enabled": True},
        {"id": 20, "field_id": 2, "label": "Sem notificação", "parent_option_id": 11, "enabled": True},
    ])
    hints = pending_child_fields(fields, options, {1: 10})
    assert hints == [{"child": "Categoria de suporte", "parent": "Tipo de suporte", "parent_label": "Monitoração Synapse", "depends_on": ["Outro"]}]
    assert pending_child_fields(fields, options, {1: 11}) == []
    assert pending_child_fields(fields, options, {}) == []
    app_source = (Path(__file__).resolve().parent.parent / "app.py").read_text(encoding="utf-8")
    # clearing the cascade must run in a button callback (widget keys cannot change after creation)
    assert "on_click=_classification_clear_widgets" in app_source


def test_independent_roots_advance_on_their_own():
    fields = classification_fields([
        {"id": 1, "name": "Tipo de chamado", "parent_field_id": None, "sort_order": 1, "enabled": True},
        {"id": 2, "name": "Tipo de suporte", "parent_field_id": None, "sort_order": 2, "enabled": True},
        {"id": 3, "name": "Categoria de suporte", "parent_field_id": 2, "sort_order": 1, "enabled": True},
    ])
    options = classification_options([
        {"id": 10, "field_id": 1, "label": "Incidente", "parent_option_id": None, "enabled": True},
        {"id": 20, "field_id": 2, "label": "Monitoração Synapse", "parent_option_id": None, "enabled": True},
        {"id": 30, "field_id": 3, "label": "Agente não instalado", "parent_option_id": 20, "enabled": True},
    ])
    levels = classification_levels(fields, options, {2: 20})
    assert [level["id"] for level in levels[1]] == [3]
    assert classification_label(selected_path(fields, options, {2: 20, 3: 30})) == "Monitoração Synapse › Agente não instalado"
    assert selected_path(fields, options, {2: 20, 3: 30})[1]["field_name"] == "Categoria de suporte"
