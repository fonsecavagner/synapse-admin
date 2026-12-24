# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.
"""Recomendação da solução junto aos itens fora dos perfis (SCA)."""
from __future__ import annotations

import security_sca as sca


def test_builtin_guidance_covers_rules_with_remediation():
    guide = sca.builtin_rule_guidance()
    assert guide
    assert all(set(meta) == {"cis", "title", "remediation"} for meta in guide.values())
    assert any(meta["remediation"] for meta in guide.values())


def test_rule_recommendation_text():
    guide = {"X-1.1": {"cis": "1.1", "title": "t", "remediation": "fazer isso"}}
    assert sca.rule_recommendation(guide, "X-1.1") == "fazer isso (CIS 1.1)"
    assert sca.rule_recommendation(guide, "desconhecida") == ""
    assert sca.rule_recommendation(guide, None) == ""
    guide2 = {"Y-2": {"cis": "", "title": "Firewall ativo", "remediation": ""}}
    assert sca.rule_recommendation(guide2, "Y-2").startswith("Corrigir a configuração: Firewall ativo")


def test_sca_rule_guidance_without_conn_uses_builtin():
    guide = sca.sca_rule_guidance(None)
    assert guide and guide is not sca.builtin_rule_guidance()  # cópia (sem mutar o cache)
