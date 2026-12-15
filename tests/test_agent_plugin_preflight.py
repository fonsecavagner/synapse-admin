from telemetry import validate_agent_plugin_script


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
    assert not validate_agent_plugin_script("ok.py", "any", "python3", "x" * (256 * 1024 + 1))["ok"]
