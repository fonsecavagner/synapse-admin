# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.
"""Prontidão para tradução: itens criados na 1.6.42 e no deploy com proxy.

Valor gravado ou comparado é sempre código; o texto fica nos mapas
``*_LABELS`` de ui_labels. Rótulos não podem conter o padrão de português nem
reticências/travessão usados como sentinela.
"""

from __future__ import annotations

import re

import prediction_outcomes as outcomes
import ui_labels
from ticket_timeline import SERVICE_MODES, WORK_CAUSES


def _pt(text: str) -> bool:
    return bool(re.search(r"[ãõçáéíóúâêô…—]", text))


def test_miss_item_sentinels_are_codes():
    assert ui_labels.MISS_ITEM_ANY == ""  # "qualquer item" grava item_key vazio
    assert ui_labels.MISS_ITEM_OTHER == "__other__"
    assert set(ui_labels.MISS_ITEM_LABELS) == {ui_labels.MISS_ITEM_ANY, ui_labels.MISS_ITEM_OTHER}
    assert not _pt(ui_labels.MISS_ITEM_OTHER) and not ui_labels.MISS_ITEM_ANY.isalnum()
    fmt = ui_labels.label_func(ui_labels.MISS_ITEM_LABELS)
    assert fmt(ui_labels.MISS_ITEM_OTHER) == "outro…" and fmt(ui_labels.MISS_ITEM_ANY) == "— qualquer item —"


def test_miss_family_codes_have_labels():
    assert set(ui_labels.MISS_FAMILY_LABELS) == set(outcomes.MISS_FAMILIES)
    for code in outcomes.MISS_FAMILIES:
        assert not _pt(code), code  # o código nunca é o rótulo


def test_prediction_ui_does_not_compare_labels():
    src = open("predictive_ui.py", encoding="utf-8").read()
    # Os rótulos "outro…" e "— qualquer item —" ficam só em ui_labels.
    assert '"outro…"' not in src and '"— qualquer item —"' not in src


def test_suggestion_rule_any_is_empty_code():
    assert ui_labels.SELECT_ANY == ""
    for value in (ui_labels.SELECT_ANY, *SERVICE_MODES, *WORK_CAUSES):
        assert value not in ui_labels.TICKET_VIEW_LABELS


def test_ticket_view_codes_map_legacy_labels():
    assert ui_labels.TICKET_VIEW_LEGACY == {"Dashboard": ui_labels.TICKET_VIEW_DASHBOARD,
                                            "Lista de chamados": ui_labels.TICKET_VIEW_LIST}
    assert set(ui_labels.TICKET_VIEW_LABELS) == set(ui_labels.TICKET_VIEW_OPTIONS)


def test_virtualization_codes_keep_stored_values():
    # O banco continua com os valores de sempre; só o seletor usa códigos.
    assert ui_labels.VIRTUALIZATION_ROLE_STORED == {
        ui_labels.MACHINE_VIRT_NONE: "", ui_labels.MACHINE_VIRT_HYPERVISOR: "Virtualizador", ui_labels.MACHINE_VIRT_VM: "VM"}
    for code in ui_labels.MACHINE_VIRT_OPTIONS:
        assert not _pt(code)


def test_dash_type_and_pair_mode_codes():
    assert ui_labels.DASH_TYPE_GRID == "grid" and ui_labels.DASH_TYPE_MAP == "map"
    assert set(ui_labels.DASH_TYPE_LABELS) == set(ui_labels.DASH_TYPE_OPTIONS)
    assert ui_labels.PAIR_MODE_AGENT == "agent" and ui_labels.PAIR_MODE_SNMP == "snmp"
    assert set(ui_labels.PAIR_MODE_LABELS) == set(ui_labels.PAIR_MODE_OPTIONS)


def test_outcome_codes_stable():
    assert (outcomes.OUTCOME_UNRATED, outcomes.OUTCOME_USEFUL, outcomes.OUTCOME_FALSE,
            outcomes.OUTCOME_MITIGATED, outcomes.OUTCOME_DISMISSED) == (
        "unrated", "useful", "false_positive", "mitigated", "dismissed")
