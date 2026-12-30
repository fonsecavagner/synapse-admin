# Copyright (C) 2026 Synapse Admin Project
# SPDX-License-Identifier: AGPL-3.0-only
"""Launcher sem certificado: não pode morrer com o .env protegido.

Com o `.env` do instalador de proteção (origens https://<domínio>), o gateway
de cookie subia com Secure=false e origem https, recusava iniciar e o
launcher abortava ("gateway de sessão local não ficou pronto; Streamlit não
será iniciado") — a 8501 nunca subia. O modo local agora força as origens
para http://127.0.0.1.
"""
from __future__ import annotations

import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _no_cert_branch() -> str:
    src = (ROOT / "run_https.sh").read_text(encoding="utf-8")
    start = src.index("Nenhum par de certificado/chave foi encontrado")
    return src[start:]


def test_syntax_ok():
    assert subprocess.run(["bash", "-n", str(ROOT / "run_https.sh")], capture_output=True).returncode == 0


def test_no_cert_mode_forces_loopback_origin():
    body = _no_cert_branch()
    assert 'export SESSION_COOKIE_GATEWAY_ALLOWED_ORIGIN="http://127.0.0.1:${PORT}"' in body
    assert 'SESSION_COOKIE_GATEWAY_URL="http://127.0.0.1:${SESSION_COOKIE_GATEWAY_PORT}"' in body
    assert not re.search(r"ALLOWED_ORIGIN=\"\$\{SESSION_COOKIE_GATEWAY_ALLOWED_ORIGIN:-", body)


def test_no_cert_failure_shows_gateway_log():
    body = _no_cert_branch()
    assert 'tail -n 8 "${SESSION_COOKIE_GATEWAY_LOG}"' in body


def test_installer_always_creates_internal_cert():
    src = (ROOT / "scripts" / "install_protection.sh").read_text(encoding="utf-8")
    assert 'if [[ "$MODE" == "direct" || "$NGINX_CERT_KIND" == "own" ]]; then' not in src
    assert "ensure_self_signed_cert || true" in src


def _preflight_src() -> str:
    src = (ROOT / "run_https.sh").read_text(encoding="utf-8")
    body = src.split("<<'PREFLIGHT_PY'\n", 1)[1].split("\nPREFLIGHT_PY", 1)[0]
    return body


def _run_preflight(tmp_path, app, url, public, port=8501) -> str:
    import subprocess, sys
    f = tmp_path / "pf.py"
    f.write_text(_preflight_src())
    r = subprocess.run([sys.executable, str(f), app, url, public, str(port)], capture_output=True, text=True)
    return r.stdout.strip()


def test_preflight_proxy_ok(tmp_path):
    assert _run_preflight(tmp_path, "https://painel.ex.com", "https://painel.ex.com", "https://painel.ex.com/") == "ok"


def test_preflight_reports_proxy_mismatch(tmp_path):
    out = _run_preflight(tmp_path, "https://controle.local", "https://controle.local", "https://outro.local")
    assert out.startswith("proxy_nao_confere") and "controle.local" in out


def test_preflight_direct_needs_port(tmp_path):
    assert _run_preflight(tmp_path, "https://h.local", "https://h.local:8767", "") .startswith("sem_public_app_url")
    assert _run_preflight(tmp_path, "https://h.local:8501", "https://h.local:8767", "") == "ok"


def test_preflight_rejects_http_origin(tmp_path):
    assert _run_preflight(tmp_path, "http://h.local", "https://h.local", "https://h.local").startswith("app_invalida")


def test_installer_fixes_incompatible_origins():
    src = (ROOT / "scripts" / "install_protection.sh").read_text(encoding="utf-8")
    assert "origens do .env incompatíveis com o nginx" in src
