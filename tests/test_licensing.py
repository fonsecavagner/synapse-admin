# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

from pathlib import Path

from licensing import SOURCE_REPOSITORY_URL, license_catalog

APP = Path(__file__).resolve().parents[1] / "app.py"
MONITORING = Path(__file__).resolve().parents[1] / "monitoring_ui.py"


def test_source_button_targets_project_github_repository():
    assert SOURCE_REPOSITORY_URL == "https://github.com/fonsecavagner/synapse-admin"


def test_license_catalog_includes_project_license_and_third_party_material():
    entries = license_catalog()
    labels = [label for label, _ in entries]
    paths = [path for _, path in entries]
    assert "Licença principal · GNU AGPL-3.0" in labels
    assert "Avisos e dependências de terceiros" in labels
    assert any("THIRD_PARTY_LICENSES" in path.parts for path in paths)
    assert all(path.is_file() and not path.is_symlink() for path in paths)


def test_license_documents_are_confined_to_project_root():
    root = Path(__file__).resolve().parents[1]
    assert all(path.resolve().is_relative_to(root) for _, path in license_catalog())


def test_notification_popover_and_captions_follow_selected_theme():
    source = APP.read_text(encoding="utf-8")
    assert '[data-testid="stPopover"] button' in source
    assert "background:var(--syn-surface) !important" in source
    assert "color:var(--syn-text) !important" in source
    assert "opacity:1 !important" in source
    assert 'icon=":material/notifications:"' in source


def test_form_controls_and_expanders_follow_selected_theme():
    source = APP.read_text(encoding="utf-8")
    assert '[data-testid="stNumberInput"] button' in source
    assert '[data-testid="stMultiSelect"] [data-baseweb="tag"]' in source
    assert "background:var(--syn-bg) !important" in source
    assert '[data-testid="stExpander"] summary' in source
    assert 'background-image:none !important' in source
    assert 'active_theme_colors = INTERFACE_PALETTES[mode][palette]' in source
    assert 'themed_ticket_frame = table_frame.style.set_properties' in source
    assert '[data-testid="stSelectbox"] [data-baseweb="select"] *' in source
    assert '[data-testid="stAlert"] > div' in source


def test_saved_theme_is_authoritative_for_all_reruns_and_pages():
    source = APP.read_text(encoding="utf-8")
    assert "mode, palette = saved_mode, saved_palette" in source
    assert 'st.session_state["ui_theme_mode_control"] = mode' in source
    assert 'st.session_state["ui_palette_control"] = palette' in source


def test_snmp_dashboard_receives_active_palette():
    source = MONITORING.read_text(encoding="utf-8")
    assert "def _render_snmp_device_dashboard(st, snmp: dict[str, Any], db_path, key_prefix: str, can_edit: bool, palette: dict[str, str])" in source
    assert "fig.update_layout(**_theme_layout(" in source
    assert "palette, height=260, title=f\"Tráfego da interface" in source
