# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

from ticket_fields_admin import ticket_field_removal_plan


def test_only_leaf_fields_are_removable():
    fields = [
        {"id": 1, "name": "Tipo", "parent_field_id": None},
        {"id": 2, "name": "Categoria", "parent_field_id": 1},
        {"id": 3, "name": "Detalhe", "parent_field_id": 2},
        {"id": 4, "name": "Impacto", "parent_field_id": None},
    ]
    removable, children = ticket_field_removal_plan(fields)
    assert [row["id"] for row in removable] == [3, 4]
    assert children == {1: ["Categoria"], 2: ["Detalhe"]}


def test_removable_fields_follow_inverse_creation_order_per_depth():
    fields = [
        {"id": 1, "name": "A", "parent_field_id": None},
        {"id": 2, "name": "B", "parent_field_id": 1},
        {"id": 5, "name": "C", "parent_field_id": 1},
        {"id": 3, "name": "D", "parent_field_id": 2},
        {"id": 6, "name": "E", "parent_field_id": None},
        {"id": 7, "name": "F", "parent_field_id": 5},
    ]
    removable, _ = ticket_field_removal_plan(fields)
    assert [row["id"] for row in removable] == [7, 3, 6]


def test_empty_and_parent_only_lists():
    assert ticket_field_removal_plan([]) == ([], {})
    fields = [{"id": 9, "name": "Só", "parent_field_id": None}]
    removable, children = ticket_field_removal_plan(fields)
    assert [row["id"] for row in removable] == [9]
    assert children == {}
