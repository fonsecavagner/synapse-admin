# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

from pathlib import Path

from telemetry import normalize_monitoring_rules

ROOT = Path(__file__).resolve().parents[1]


def test_disabled_plugin_names_are_trimmed_deduplicated_and_bounded():
    rules = normalize_monitoring_rules({
        "disabled_plugin_names": [
            "  Synapse: Docker Containers  ",
            "synapse: docker containers",
            "Synapse: SSHD Config",
            "",
            None,
        ]
    })
    assert rules["disabled_plugin_names"] == [
        "Synapse: Docker Containers",
        "Synapse: SSHD Config",
    ]


def test_agent_item_editor_lists_observed_and_assigned_plugins_and_saves_disabled_names():
    ui = (ROOT / "monitoring_ui.py").read_text(encoding="utf-8")
    assert 'latest_payload.get("local_plugins", [])' in ui
    assert "JOIN machine_agent_plugins mp ON mp.plugin_id=p.id" in ui
    assert 'rules_curr.get("disabled_plugin_names", [])' in ui
    assert '"disabled_plugin_names": new_disabled_plugin_names' in ui
    telemetry_source = (ROOT / "telemetry.py").read_text(encoding="utf-8")
    assert "folded in disabled_names or item_rules.get(f\"plugin:{name}\", {}).get(\"enabled\") is False" in telemetry_source
    # ingest filtra o payload (plugins desabilitados e regras por item) antes de armazenar
    assert "payload = apply_agent_item_rules(payload, monitoring_rules)" in telemetry_source


def test_check_policy_guide_covers_all_agent_platforms_and_verification_steps():
    guide = (ROOT / "docs" / "CHECK_POLICY_PENDING.md").read_text(encoding="utf-8")
    for platform in ("Linux", "Windows", "FreeBSD", "OpenBSD", "macOS"):
        assert platform in guide
    assert "check_policy_applied: true" in guide
    assert "±5 minutos" in guide
    assert "8766" in guide
