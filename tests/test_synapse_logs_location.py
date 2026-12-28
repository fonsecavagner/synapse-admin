# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.
"""Logs do Synapse em /var/log/synapse-admin (padrão), com leitores ajustados.

fail2ban (security.log), launcher (API, gateway e sessões), logrotate,
unidades systemd e instalador precisam apontar para o mesmo diretório.
"""

from __future__ import annotations

import configparser
from pathlib import Path

import pytest

import log_paths
import security_events

ROOT = Path(__file__).resolve().parents[1]
LOG_DIR = "/var/log/synapse-admin"


@pytest.fixture(autouse=True)
def _fresh_cache(monkeypatch):
    monkeypatch.delenv("SYNAPSE_LOG_DIR", raising=False)
    monkeypatch.delenv("SYNAPSE_SECURITY_LOG", raising=False)
    monkeypatch.setattr(log_paths, "_dir_cache", None)
    monkeypatch.setattr(security_events, "_log_path_cache", None)
    yield
    log_paths._dir_cache = None


def test_default_dir_is_var_log_synapse_admin():
    assert log_paths.DEFAULT_LOG_DIR == Path(LOG_DIR)


def test_security_log_default_path(monkeypatch):
    monkeypatch.setenv("SYNAPSE_LOG_DIR", LOG_DIR)
    monkeypatch.setattr(log_paths, "_writable", lambda directory, mode: True)
    assert security_events.security_log_path() == Path(LOG_DIR) / "security.log"


def test_security_log_env_override(monkeypatch, tmp_path):
    target = tmp_path / "sec.log"
    monkeypatch.setenv("SYNAPSE_SECURITY_LOG", str(target))
    assert security_events.security_log_path() == target


def test_unwritable_dir_falls_back_to_project(tmp_path, monkeypatch):
    blocked = tmp_path / "ro"
    blocked.mkdir()
    blocked.chmod(0o500)
    monkeypatch.setenv("SYNAPSE_LOG_DIR", str(blocked))
    log_paths._dir_cache = None
    if log_paths._writable(blocked, 0o750):
        pytest.skip("usuário root ignora permissões")
    fallback = tmp_path / "project-logs"
    monkeypatch.setattr(log_paths, "_FALLBACK_DIR", fallback)
    assert log_paths.log_dir() == fallback


def test_launcher_uses_log_dir():
    script = (ROOT / "run_https.sh").read_text(encoding="utf-8")
    assert 'LOG_DIR="${SYNAPSE_LOG_DIR:-/var/log/synapse-admin}"' in script
    assert 'export SYNAPSE_SECURITY_LOG="${SYNAPSE_SECURITY_LOG:-${LOG_DIR}/security.log}"' in script
    for name in ("agent_api.log", "session_control.log", "session_cookie_gateway.log"):
        assert f"${{LOG_DIR}}/{name}" in script
    assert "${PROJECT_DIR}/session_cookie_gateway.log\"" not in script


def test_logrotate_config():
    text = (ROOT / "deploy" / "logrotate" / "synapse-admin").read_text(encoding="utf-8")
    body = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
    for name in ("agent_api.log", "agent_ingest_errors.log", "session_cookie_gateway.log"):
        assert f"@LOG_DIR@/{name}" in body
    assert "security.log" not in body  # roda sozinho em 5 MiB e o fail2ban lê
    assert "session_control.log" not in body  # arquivado por mês pelo app
    assert "copytruncate" in body and "su @OWNER@ @GROUP@" in body


def test_systemd_units_create_log_dir():
    for unit in ("synapse-admin.service", "synapse-backup-worker.service"):
        text = (ROOT / "systemd" / unit).read_text(encoding="utf-8")
        assert "LogsDirectory=synapse-admin" in text and "LogsDirectoryMode=0750" in text


def test_installer_installs_logs_and_matches_fail2ban():
    script = (ROOT / "scripts" / "install_protection.sh").read_text(encoding="utf-8")
    assert 'LOG_DIR="${LOG_DIR:-/var/log/synapse-admin}"' in script
    assert 'SECURITY_LOG="${SECURITY_LOG:-${LOG_DIR}/security.log}"' in script
    assert "${DEPLOY}/logrotate/synapse-admin" in script
    assert "migrado: ${old} -> ${new}" in script  # logs antigos de <projeto>/logs
    # O logpath das jails é trocado pelo mesmo caminho que o instalador calcula.
    assert '\\1${SECURITY_LOG}#" /etc/fail2ban/jail.d/synapse.local' in script
    parser = configparser.RawConfigParser()
    text = "\n".join(l for l in (ROOT / "deploy/fail2ban/jail.d/synapse.local").read_text().splitlines()
                     if not l.lstrip().startswith("#"))
    parser.read_string(text)
    for jail in ("synapse-security", "synapse-agent-auth"):
        assert parser[jail]["logpath"] == f"{LOG_DIR}/security.log"


def test_env_example_documents_log_dir():
    text = (ROOT / ".env.example").read_text(encoding="utf-8")
    assert "# SYNAPSE_LOG_DIR=/var/log/synapse-admin" in text
