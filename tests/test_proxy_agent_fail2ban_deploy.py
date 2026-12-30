# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Implantação atrás de proxy: /api/agent/ no nginx, certificado e fail2ban.

Confere os arquivos de deploy (template nginx, filtros e jails do fail2ban) e o
instalador, incluindo a renderização real do nginx quando ele está instalado.
"""
from __future__ import annotations

import configparser
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
DEPLOY = ROOT / "deploy"
INSTALLER = ROOT / "scripts" / "install_protection.sh"
HOST_RE = r"(?P<host>[0-9a-fA-F:.]+)"


def _filter_regex(name: str, key: str) -> str:
    parser = configparser.RawConfigParser()
    parser.read_string((DEPLOY / "fail2ban" / "filter.d" / name).read_text(encoding="utf-8"))
    return "\n".join(line.replace("<HOST>", HOST_RE) for line in parser["Definition"][key].splitlines())


def _jail() -> configparser.RawConfigParser:
    text = "\n".join(line for line in (DEPLOY / "fail2ban" / "jail.d" / "synapse.local").read_text().splitlines()
                     if not line.lstrip().startswith("#"))
    parser = configparser.RawConfigParser()
    parser.read_string(text)
    return parser


def test_nginx_template_proxies_agent_without_path_rewrite():
    text = (DEPLOY / "nginx" / "synapse-admin.conf").read_text(encoding="utf-8")
    block = text[text.index("# BEGIN synapse-agent-proxy"):text.index("# END synapse-agent-proxy")]
    assert re.search(r"location\s+/api/agent/\s*\{", block)
    # 1.6.43: upstream próprio (keepalive com a API), ainda sem caminho
    assert re.search(r"proxy_pass\s+https://synapse_agent_api;", block)
    assert re.search(r"server\s+127\.0\.0\.1:8766\s+max_conns=", text)
    assert re.search(r"client_max_body_size\s+4m;", block)
    assert "auth_request" not in block and "session" not in block
    assert ".well-known/acme-challenge/" in text  # desafio Let's Encrypt na porta 80


@pytest.mark.parametrize("with_agent", [True, False])
def test_rendered_config_is_valid_nginx(tmp_path, with_agent):
    text = (DEPLOY / "nginx" / "synapse-admin.conf").read_text(encoding="utf-8")
    if with_agent:
        out = text.replace("controle.vagner.local", "monitor.example.com")
    else:
        out = subprocess.run(["sed", r"/^[[:space:]]*# BEGIN synapse-agent-proxy$/,/^[[:space:]]*# END "
                              r"synapse-agent-proxy$/d", str(DEPLOY / "nginx" / "synapse-admin.conf")],
                             capture_output=True, text=True, check=True).stdout
        assert "proxy_pass https://synapse_agent_api" not in out and "synapse_agent_conn 3" not in out and "BEGIN synapse-agent-proxy" not in out
    if not shutil.which("nginx"):
        pytest.skip("nginx não instalado")
    cert = tmp_path / "server.crt"
    key = tmp_path / "server.key"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj",
                    "/CN=monitor.example.com", "-keyout", str(key), "-out", str(cert)], check=True,
                   capture_output=True)
    site = out.replace("/opt/Synapse/tls/server.crt", str(cert)).replace("/opt/Synapse/tls/server.key", str(key))
    site = site.replace("/etc/nginx/snippets/synapse-proxy.conf", str(DEPLOY / "nginx" / "synapse-proxy.conf"))
    site = site.replace("/var/log/nginx/", str(tmp_path / "log_"))
    site = re.sub(r"listen\s+\[::\]:80\b", "listen [::]:18080", site)
    site = re.sub(r"listen\s+80\b", "listen 18080", site)
    site = re.sub(r"listen\s+\[::\]:443\b", "listen [::]:18443 ssl", site)
    site = re.sub(r"listen\s+443\b", "listen 18443 ssl", site)
    site = re.sub(r"^\s*log_format .*$", "", site, flags=re.M)
    (tmp_path / "site.conf").write_text(site)
    full = tmp_path / "nginx.conf"
    full.write_text(f"""
pid {tmp_path}/nginx.pid;
events {{}}
http {{
    error_log {tmp_path}/error.log;
    access_log {tmp_path}/access.log;
    client_body_temp_path {tmp_path}/body; proxy_temp_path {tmp_path}/proxy;
    fastcgi_temp_path {tmp_path}/fastcgi; uwsgi_temp_path {tmp_path}/uwsgi; scgi_temp_path {tmp_path}/scgi;
    include {DEPLOY}/nginx/synapse-http.conf;
    include {tmp_path}/site.conf;
}}
""")
    result = subprocess.run(["nginx", "-t", "-c", str(full), "-p", str(tmp_path)], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr


def test_fail2ban_filters_split_user_and_agent_failures():
    security = re.compile(_filter_regex("synapse-security.conf", "failregex"))
    ignore = re.compile(_filter_regex("synapse-security.conf", "ignoreregex"))
    agent = re.compile(_filter_regex("synapse-agent.conf", "failregex"))
    login = "[2026-12-27T00:00:00-03:00] synapse-security event=auth_failure src=203.0.113.9 account=ab detail=password"
    bad_agent = "[2026-12-27T00:00:00-03:00] synapse-security event=agent_auth_failure src=198.51.100.7 detail=ingest reason=x"
    limited = "[2026-12-27T00:00:00-03:00] synapse-security event=agent_rate_limited src=198.51.100.8 detail=ingest"
    assert security.search(login) and security.search(login)["host"] == "203.0.113.9"
    assert not ignore.search(login)
    assert not security.search(bad_agent) and ignore.search(bad_agent)  # fora da jail de login
    assert ignore.search(limited)
    assert agent.search(bad_agent)["host"] == "198.51.100.7" and agent.search(limited)["host"] == "198.51.100.8"
    assert not agent.search(login)


def test_fail2ban_jails_point_to_security_log_and_nginx_log():
    jail = _jail()
    assert jail["DEFAULT"]["ignoreip"].split()[0] == "127.0.0.1/8"
    assert jail["DEFAULT"]["banaction"] == "iptables-multiport"  # instalador troca por ufw
    agent = jail["synapse-agent-auth"]
    # Logs do Synapse em /var/log/synapse-admin (instalador troca pelo caminho do .env).
    assert agent["logpath"] == "/var/log/synapse-admin/security.log" and agent["filter"] == "synapse-agent"
    assert jail["synapse-security"]["logpath"] == "/var/log/synapse-admin/security.log"
    assert jail["synapse-security"]["filter"] == "synapse-security"
    nginx = re.compile(_filter_regex("synapse-nginx.conf", "failregex"))
    line = ("[27/Dec/2026:00:00:00 -0300] 203.0.113.50 - [27/Dec/2026:00:00:00 -0300] \"GET /wp-admin HTTP/1.1\" "
            "status=444 body_bytes=0 req_time=0.000 \"bot\"")
    assert nginx.search(line) and nginx.search(line)["host"] == "203.0.113.50"


def test_installer_offers_certificate_choice_and_agent_proxy():
    script = INSTALLER.read_text(encoding="utf-8")
    assert subprocess.run(["bash", "-n", str(INSTALLER)], capture_output=True).returncode == 0
    assert "Qual certificado HTTPS o nginx vai usar?" in script
    assert "/etc/letsencrypt/live/${LE_DOMAIN}/fullchain.pem" in script
    assert "renewal-hooks/deploy" in script
    assert "Agentes pela mesma porta 443 do nginx" in script
    assert 'set_env SYNAPSE_AGENT_TRUSTED_PROXIES "127.0.0.1"' in script
    assert "synapse-agent-proxy" in script and "filter.d/synapse-agent.conf" in script
    assert "banaction = ufw" in script
    assert "/etc/logrotate.d/synapse-admin" in script and "logrotate -d" in script
