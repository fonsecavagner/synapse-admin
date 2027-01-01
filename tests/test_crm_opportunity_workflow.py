# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_crm_screen_exposes_follow_up_metrics_and_stage_movement():
    source = (ROOT / "crm.py").read_text(encoding="utf-8")
    assert 'metric("Atividades atrasadas"' in source
    assert 'Oportunidades abertas sem atividade pendente' in source
    assert 'crm_stage_move_' in source
    assert 'form_submit_button("Atualizar etapa"' in source
    assert 'MOVE_CRM_OPPORTUNITY_STAGE' in source
    assert 'crm_activity_create_' in source
    assert 'Selecione uma oportunidade para editar e acompanhar atividades' in source


def test_crm_page_and_internal_docs_do_not_name_removed_vendor():
    paths = [
        ROOT / "crm.py",
        ROOT / "docs/ROADMAP_EXECUCAO_E_VALIDACAO_2026-12-20.md",
        ROOT / "audit_notes/05-crm-finance.md",
    ]
    removed_vendor = "od" + "oo"
    for path in paths:
        assert removed_vendor not in path.read_text(encoding="utf-8").casefold()
