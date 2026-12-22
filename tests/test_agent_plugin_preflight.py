# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

from telemetry import (
    BUILTIN_SYNAPSE_PLUGIN_TEMPLATES,
    VALID_PLUGIN_INTERPRETERS,
    VALID_PLUGIN_OS,
    apply_builtin_plugin_thresholds,
    validate_agent_plugin_script,
)


def test_python_preflight_parses_without_execution():
    valid = validate_agent_plugin_script("check.py", "any", "python3", "print('ok')\n")
    assert valid["ok"] is True
    assert valid["syntax_checked"] is True

    invalid = validate_agent_plugin_script("check.py", "any", "python3", "if True print('broken')\n")
    assert invalid["ok"] is False
    assert "Sintaxe Python inválida" in invalid["issues"][0]


def test_shell_preflight_checks_syntax_and_never_runs_script():
    result = validate_agent_plugin_script("check.sh", "linux", "sh", "echo 'P \\\"health\\\" value=1 OK'\n")
    assert result["ok"] is True
    assert result["syntax_checked"] is True
    assert any("não executa" in warning for warning in result["warnings"])

    invalid = validate_agent_plugin_script("check.sh", "linux", "sh", "if then\n")
    assert invalid["ok"] is False
    assert "Sintaxe sh inválida" in invalid["issues"][0]


def test_preflight_rejects_unsafe_filename_and_oversized_script():
    assert not validate_agent_plugin_script("../oops.sh", "linux", "sh", "echo ok")["ok"]
    assert not validate_agent_plugin_script("ok.py", "linux", "sh", "x" * (256 * 1024 + 1))["ok"]


def test_builtin_synapse_templates_have_valid_metadata_and_pass_static_preflight():
    assert len(BUILTIN_SYNAPSE_PLUGIN_TEMPLATES) >= 20
    required = {"description", "target_os", "filename", "interpreter", "interval_seconds", "timeout_seconds", "script_content"}
    for name, template in BUILTIN_SYNAPSE_PLUGIN_TEMPLATES.items():
        assert name.startswith("Synapse:")
        assert required <= template.keys()
        assert template["target_os"] in VALID_PLUGIN_OS
        assert template["interpreter"] in VALID_PLUGIN_INTERPRETERS
        assert 5 <= template["interval_seconds"] <= 86400
        assert 1 <= template["timeout_seconds"] <= 300
        assert template["script_content"].strip()

        result = validate_agent_plugin_script(
            template["filename"],
            template["target_os"],
            template["interpreter"],
            template["script_content"],
        )
        assert result["ok"], (name, result["issues"])
        assert any("não executa" in warning for warning in result["warnings"])
        for field in template.get("threshold_fields", []):
            assert field["source"] in template["script_content"], (name, field)
            assert "{value}" in field["replacement"], (name, field)

    names = list(BUILTIN_SYNAPSE_PLUGIN_TEMPLATES)
    assert any("Swap" in name for name in names)
    assert any("Sistemas de Arquivos" in name for name in names)
    assert any("TCP Local" in name for name in names)
    assert any("SQL Server" in name for name in names)
    assert any("Kubernetes" in name for name in names)
    assert any("MQTT" in name for name in names)
    filenames = [template["filename"].casefold() for template in BUILTIN_SYNAPSE_PLUGIN_TEMPLATES.values()]
    assert len(filenames) == len(set(filenames))


def test_plugin_threshold_values_are_embedded_and_revalidated():
    template = BUILTIN_SYNAPSE_PLUGIN_TEMPLATES["Synapse: PostgreSQL Capacidade de Conexões"]
    script = apply_builtin_plugin_thresholds(template, template["script_content"], [75, 92])
    assert "SYNAPSE_PG_WARN','75'" in script
    assert "SYNAPSE_PG_CRIT','92'" in script
    result = validate_agent_plugin_script(template["filename"], template["target_os"], template["interpreter"], script)
    assert result["ok"]

    import pytest
    with pytest.raises(ValueError):
        apply_builtin_plugin_thresholds(template, template["script_content"], [75, 92, 99])
    with pytest.raises(ValueError):
        apply_builtin_plugin_thresholds(template, template["script_content"], [-1, 92])
