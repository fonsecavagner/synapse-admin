# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""SYNAPSE_ALLOWED_HOSTS deve sempre incluir o host da origem do gateway.

Regressão: um .env com lista parcial (ex.: controle.vagner.local) fazia o
Streamlit rejeitar o próprio acesso com "Rejecting WebSocket connection with
disallowed Origin or Host header" e o sistema não abria.
"""

import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = (ROOT / "run_https.sh").read_text(encoding="utf-8")


def _function_source() -> str:
    match = re.search(r"^resolve_allowed_hosts\(\) \{.*?^\}\n", SCRIPT, re.MULTILINE | re.DOTALL)
    assert match, "resolve_allowed_hosts não encontrada em run_https.sh"
    return match.group(0)


def _resolve(env_value: str, origin: str, public: str = "") -> list[str]:
    env = {k: v for k, v in os.environ.items() if k != "SYNAPSE_ALLOWED_HOSTS"}
    env.update(SYNAPSE_ALLOWED_HOSTS=env_value, SESSION_COOKIE_GATEWAY_ALLOWED_ORIGIN=origin,
               PUBLIC_APP_URL=public)
    code = f"set -euo pipefail\nPYTHON={sys.executable!r}\n{_function_source()}resolve_allowed_hosts\necho \"$SYNAPSE_ALLOWED_HOSTS\"\n"
    out = subprocess.run(["bash", "-c", code], env=env, check=True, capture_output=True, text=True).stdout
    return [h for h in out.strip().split(",") if h]


def test_origin_host_is_added_to_partial_list():
    hosts = _resolve("controle.vagner.local,localhost,127.0.0.1", "https://synapse.vagner.local:8501")
    assert "synapse.vagner.local" in hosts
    assert "controle.vagner.local" in hosts
    assert "localhost" in hosts


def test_empty_list_derives_origin_and_public_host():
    hosts = _resolve("", "https://app.example.local:8501", "https://app.example.local")
    assert hosts[:1] == ["app.example.local"]
    assert hosts.count("app.example.local") == 1
    assert "127.0.0.1" in hosts


def test_installer_does_not_write_fixed_host_list():
    installer = (ROOT / "scripts" / "install_protection.sh").read_text(encoding="utf-8")
    assert "set_env SYNAPSE_ALLOWED_HOSTS" not in installer
