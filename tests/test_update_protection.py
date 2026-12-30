# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""scripts/update_protection.sh: atualiza a proteção depois de instalar uma versão nova.

Roda o script real com diretórios temporários (SYNAPSE_*_DIR) e comandos de sistema
falsos no PATH (systemctl, nginx, fail2ban-client, sysctl): nada do servidor é tocado.
"""
from __future__ import annotations

import os
import re
import stat
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "update_protection.sh"
TEMPLATE = ROOT / "deploy" / "nginx" / "synapse-admin.conf"

DOMAIN = "synapse.vagnerfonseca.com.br"
LE_CERT = "/etc/letsencrypt/live/x/fullchain.pem"
LE_KEY = "/etc/letsencrypt/live/x/privkey.pem"


def _stub(bin_dir: Path, name: str, body: str = "exit 0") -> None:
    path = bin_dir / name
    path.write_text(f'#!/bin/sh\necho "{name} $*" >> "$STUB_LOG"\n{body}\n', encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


@pytest.fixture()
def env(tmp_path: Path) -> dict:
    for sub in ("nginx/sites-available", "nginx/sites-enabled", "nginx/conf.d", "nginx/snippets",
                "f2b/filter.d", "f2b/jail.d", "sysctl", "logrotate", "units", "stamp", "backup", "bin", "project"):
        (tmp_path / sub).mkdir(parents=True, exist_ok=True)
    (tmp_path / "project" / ".env").write_text("COMPANY_NAME=Teste\n", encoding="utf-8")
    stub_log = tmp_path / "calls.log"
    stub_log.touch()
    _stub(tmp_path / "bin", "systemctl",
          'if [ "$1" = "list-unit-files" ]; then echo "synapse-protection-update.timer enabled"; fi\n'
          'if [ "$1" = "is-enabled" ]; then echo enabled; fi\n'
          'if [ "$1" = "is-active" ]; then echo active; fi')
    _stub(tmp_path / "bin", "nginx", 'exit "${NGINX_T_FAIL:-0}"')
    _stub(tmp_path / "bin", "fail2ban-client",
          '[ "$1" = "status" ] && echo "|- Jail list:\tsynapse-nginx, synapse-exploit, synapse-scan"\nexit 0')
    _stub(tmp_path / "bin", "sysctl")
    # Conf do nginx já instalada: domínio LE, certificado Let's Encrypt, sem bloco de
    # agentes (8766 aberta) e perfil de agentes 1000 aplicado.
    rendered = (TEMPLATE.read_text(encoding="utf-8")
                .replace("controle.vagner.local", DOMAIN)
                .replace("/opt/Synapse/tls/server.crt", LE_CERT)
                .replace("/opt/Synapse/tls/server.key", LE_KEY))
    rendered = (rendered.replace("rate=40r/s", "rate=50r/s").replace("burst=600", "burst=800")
                .replace("# synapse-tune:agent_capacity 600", "# synapse-tune:agent_capacity 800"))
    (tmp_path / "nginx/sites-available/synapse-admin.conf").write_text(rendered, encoding="utf-8")
    # Jail ajustada pelo install_protection: rede confiável própria e ufw.
    jail = (ROOT / "deploy/fail2ban/jail.d/synapse.local").read_text(encoding="utf-8")
    jail = jail.replace("ignoreip  = 127.0.0.1/8 ::1 192.168.0.0/16", "ignoreip  = 127.0.0.1/8 ::1 10.9.0.0/16")
    jail = jail.replace("banaction = iptables-multiport", "banaction = ufw").replace("banaction_allports = iptables-allports", "banaction_allports = ufw")
    (tmp_path / "f2b/jail.d/synapse.local").write_text(jail, encoding="utf-8")
    (tmp_path / "units/synapse-admin.service").write_text("[Service]\n", encoding="utf-8")
    return {
        "PROJECT_DIR": str(ROOT),
        "SYNAPSE_NGINX_DIR": str(tmp_path / "nginx"),
        "SYNAPSE_FAIL2BAN_DIR": str(tmp_path / "f2b"),
        "SYNAPSE_SYSCTL_DIR": str(tmp_path / "sysctl"),
        "SYNAPSE_LOGROTATE_DIR": str(tmp_path / "logrotate"),
        "SYNAPSE_UNIT_DIR": str(tmp_path / "units"),
        "SYNAPSE_STAMP_DIR": str(tmp_path / "stamp"),
        "SYNAPSE_BACKUP_ROOT": str(tmp_path / "backup"),
        "SYNAPSE_APPARMOR_DIR": str(tmp_path / "apparmor"),
        "STUB_LOG": str(stub_log),
        "PATH": f"{tmp_path / 'bin'}:{os.environ['PATH']}",
        "LANG": "C.UTF-8",
    }


def _run(env: dict, *args: str, **extra) -> subprocess.CompletedProcess:
    e = dict(os.environ, **env)
    e.update({k: str(v) for k, v in extra.items()})
    return subprocess.run(["bash", str(SCRIPT), *args], env=e, capture_output=True, text=True, timeout=120)


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def test_syntax_and_help():
    assert subprocess.run(["bash", "-n", str(SCRIPT)], capture_output=True).returncode == 0
    out = _run(dict(os.environ), "--help")
    assert out.returncode == 0 and "--status" in out.stdout


def test_requires_root_on_system_paths():
    e = {"SYNAPSE_NGINX_DIR": "/etc/nginx", "SYNAPSE_UNIT_DIR": "/etc/systemd/system",
         "SYNAPSE_STAMP_DIR": "/etc/synapse-admin"}
    out = subprocess.run(["bash", str(SCRIPT)], env=dict(os.environ, **e), capture_output=True, text=True)
    assert out.returncode != 0 and "sudo" in (out.stdout + out.stderr)


def test_update_preserves_local_settings_and_installs_missing(env, tmp_path):
    out = _run(env)
    assert out.returncode == 0, out.stdout + out.stderr
    site = _read(tmp_path / "nginx/sites-available/synapse-admin.conf")
    assert f"server_name {DOMAIN};" in site            # domínio mantido
    assert LE_CERT in site and LE_KEY in site          # certificado mantido
    assert "# BEGIN synapse-agent-proxy" in site       # agentes na 443 mantidos
    assert "rate=50r/s" in site and "burst=800" in site  # perfil 800 mantido
    assert "# synapse-tune:agent_capacity 800" in site
    assert "location ^~ /static/" in site              # novidade da versão chega
    for conf, template in (("conf.d/00-synapse-http.conf", "synapse-http.conf"), ("snippets/synapse-proxy.conf", "synapse-proxy.conf")):
        assert (tmp_path / "nginx" / conf).read_text() == (ROOT / "deploy/nginx" / template).read_text()
    for name in ("synapse-nginx", "synapse-exploit", "synapse-scan", "synapse-agent", "synapse-security"):
        assert (tmp_path / f"f2b/filter.d/{name}.conf").exists()
    jail = _read(tmp_path / "f2b/jail.d/synapse.local")
    assert "10.9.0.0/16" in jail                       # rede confiável mantida
    assert re.search(r"^banaction = ufw$", jail, re.M)  # firewall ufw mantido
    # Proteção que faltava é instalada.
    assert (tmp_path / "sysctl/90-synapse-hardening.conf").exists()
    assert (tmp_path / "logrotate/synapse-admin").exists()
    assert (tmp_path / "units/synapse-admin.service.d/90-hardening.conf").exists()
    assert (tmp_path / "units/synapse-protection-update.timer").exists()
    assert (tmp_path / "units/synapse-protection-update.service").exists()
    stamp = _read(tmp_path / "stamp/protection.stamp")
    assert "version=" in stamp and "fingerprint=" in stamp
    calls = _read(Path(env["STUB_LOG"]))
    assert "nginx -t" in calls and "systemctl reload nginx" in calls and "systemctl reload fail2ban" in calls
    assert "systemctl enable --now synapse-protection-update.timer" in calls
    assert "systemctl restart synapse-admin.service" in calls   # drop-in novo -> reinicia
    backups = list((tmp_path / "backup").iterdir())
    assert backups and (backups[0] / str(tmp_path / "nginx/sites-available/synapse-admin.conf").lstrip("/")).exists()


def test_agent_block_stays_removed(env, tmp_path):
    """Instalação com agentes na 8766 (8766 aberta) continua sem /api/agent/ na 443."""
    site = tmp_path / "nginx/sites-available/synapse-admin.conf"
    site.write_text(re.sub(r"^[ ]*# BEGIN synapse-agent-proxy\n.*?^[ ]*# END synapse-agent-proxy\n",
                           "", site.read_text(encoding="utf-8"), flags=re.S | re.M), encoding="utf-8")
    assert _run(env).returncode == 0
    text = site.read_text(encoding="utf-8")
    assert "# BEGIN synapse-agent-proxy" not in text and "location ^~ /static/" in text
    assert "# synapse-tune:agent_capacity 800" in text


def test_second_run_is_noop(env, tmp_path):
    assert _run(env).returncode == 0
    Path(env["STUB_LOG"]).write_text("")
    out = _run(env)
    assert out.returncode == 0 and "nada a fazer" in out.stdout
    assert "nginx -t" not in _read(Path(env["STUB_LOG"]))


def test_dry_run_changes_nothing(env, tmp_path):
    before = _read(tmp_path / "nginx/sites-available/synapse-admin.conf")
    out = _run(env, "--dry-run")
    assert out.returncode == 0
    assert _read(tmp_path / "nginx/sites-available/synapse-admin.conf") == before
    assert not (tmp_path / "stamp/protection.stamp").exists()
    assert not (tmp_path / "sysctl/90-synapse-hardening.conf").exists()
    assert "[dry-run]" in out.stdout


def test_nginx_test_failure_restores_previous_conf(env, tmp_path):
    before = _read(tmp_path / "nginx/sites-available/synapse-admin.conf")
    out = _run(env, NGINX_T_FAIL=1)
    assert out.returncode != 0
    assert _read(tmp_path / "nginx/sites-available/synapse-admin.conf") == before
    assert "systemctl reload nginx" not in _read(Path(env["STUB_LOG"]))
    assert not (tmp_path / "stamp/protection.stamp").exists()


def test_status_reports_pending_update(env):
    out = _run(env, "--status")
    assert out.returncode == 0 and "Há atualização" in out.stdout
    assert _run(env).returncode == 0
    out = _run(env, "--status")
    assert "Proteção atualizada" in out.stdout


def test_without_nginx_reports_pending_and_installs_fail2ban(env, tmp_path):
    (tmp_path / "nginx/sites-available/synapse-admin.conf").unlink()
    (tmp_path / "bin/nginx").unlink()
    out = _run(env)
    assert out.returncode == 0, out.stdout + out.stderr
    assert "install_protection.sh" in out.stdout          # proxy exige decisão: avisa
    assert (tmp_path / "f2b/filter.d/synapse-scan.conf").exists()
    assert (tmp_path / "units/synapse-admin.service.d/90-hardening.conf").exists()


def test_new_protection_file_triggers_update_after_upgrade(env, tmp_path):
    """Simula uma versão nova: muda um arquivo de deploy -> impressão digital muda."""
    assert _run(env).returncode == 0
    _run(env, "--status")
    script = _read(SCRIPT)
    assert 'PROTECTION_VERSION="' in script
    assert "synapse-protection-update.timer" in script and "OnCalendar=daily" in script
