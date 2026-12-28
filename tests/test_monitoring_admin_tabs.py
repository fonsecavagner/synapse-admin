# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.
"""Monitoração → Administração → Agentes, chaves e SNMP: "Alertas e regras" e "Segurança (SCA)"
somente para o administrador."""

from pathlib import Path

import monitoring_ui as ui

ROOT = Path(__file__).resolve().parents[1]


def test_admin_sees_all_admin_groups():
    assert ui.admin_group_tabs(True) == ui.MON_ADMIN_GROUPS
    assert "Alertas e regras" in ui.admin_group_tabs(True)
    assert "Segurança (SCA)" in ui.admin_group_tabs(True)


def test_operator_with_edit_does_not_see_alerts_or_sca_groups():
    groups = ui.admin_group_tabs(False)
    assert groups == ("Agentes e SNMP", "Coleta e descoberta")
    assert "Alertas e regras" not in groups
    assert "Segurança (SCA)" not in groups


def test_group_bodies_are_guarded_by_admin():
    source = (ROOT / "monitoring_ui.py").read_text(encoding="utf-8")
    assert "if is_admin_user and MON_ADMIN_GROUP_ALERTS in mon_adm_groups and _tab_is_open(" in source
    assert "if is_admin_user and MON_ADMIN_GROUP_SECURITY in mon_adm_groups and _tab_is_open(" in source
    assert "mon_admin_group_names = admin_group_tabs(bool(is_admin_user))" in source
