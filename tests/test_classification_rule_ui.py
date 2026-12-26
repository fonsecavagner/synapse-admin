# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.
"""UI administrativa das regras de classificação de chamados por e-mail."""

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP = (ROOT / "app.py").read_text(encoding="utf-8")


def _new_rule_section() -> str:
    start = APP.index('with st.expander("Adicionar regra de classificação"')
    end = APP.index("if classification_rules:", start)
    return APP[start:end]


def test_new_rule_form_offers_and_or_choice():
    section = _new_rule_section()
    assert '"all": "Todos os itens (E)"' in APP
    assert '"any": "Qualquer item (OU)"' in APP
    assert 'if new_condition_count > 1:' in section
    assert '"Combinar os itens de comparação"' in section
    assert '"match_mode": new_match_mode' in section


def test_new_rule_form_is_cleared_after_create_or_cancel():
    section = _new_rule_section()
    assert 'st.session_state["ticket_rule_new_version"] = new_rule_version + 1' in section
    assert "def reset_new_rule_form():" in section
    assert section.count("                    reset_new_rule_form()") == 2  # cancelar e adicionar
    # Todos os campos usam o prefixo versionado (nenhuma chave fixa sobrou).
    assert 'key="ticket_rule_new_' not in section
    assert 'key=f"{new_prefix}' in section


def test_edit_rule_offers_and_or_choice_and_resets_mode_key():
    assert '"Combinar os itens de comparação", list(classification_match_mode_labels)' in APP
    assert 'mode_key = f"ticket_rule_mode_{rule_id}"' in APP
    assert 'key.startswith((f"ticket_rule_name_{rule_id}"' in APP and "f\"ticket_rule_mode_{rule_id}\"" in APP
    assert '"match_mode": edit_match_mode' in APP


def test_audit_records_match_mode():
    assert APP.count('"match_mode": normalized_rule["match_mode"]') == 2
