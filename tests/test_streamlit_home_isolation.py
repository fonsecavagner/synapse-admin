# Copyright (C) 2026 Synapse Admin Project
# SPDX-License-Identifier: AGPL-3.0-only
"""O Streamlit não pode depender de ~/.streamlit (ProtectHome=yes no systemd).

Em produção o serviço subia com 8766 e 8767, mas a 8501 morria em loop:

    PermissionError: [Errno 13] Permission denied:
        '/home/synapse/.streamlit/secrets.toml'

O Streamlit 1.68 (secrets.files) lê ``~/.streamlit/secrets.toml`` para o
segredo do cookie. O launcher passa a isolar HOME/XDG dentro do projeto,
que está em ReadWritePaths, e os drop-ins definem Environment=HOME.
"""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_launcher_isolates_home(tmp_path, monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT))
    import run_streamlit_hardened as launcher

    target = tmp_path / "proj"
    target.mkdir()
    monkeypatch.setenv("SYNAPSE_STREAMLIT_HOME", str(target))
    monkeypatch.setenv("HOME", "/nonexistent-home")
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    monkeypatch.delenv("XDG_DATA_HOME", raising=False)

    home = launcher.isolate_streamlit_home()

    assert home == str(target / ".streamlit-home")
    assert os.environ["HOME"] == home
    assert os.environ["XDG_CONFIG_HOME"].startswith(home)
    st_dir = Path(home) / ".streamlit"
    assert st_dir.is_dir()
    if os.name == "posix":
        assert st_dir.stat().st_mode & 0o777 == 0o700
        assert Path(home).stat().st_mode & 0o777 == 0o700


def test_streamlit_imports_with_unreadable_home(tmp_path):
    """Import do Streamlit com HOME sem permissão não deve dar PermissionError."""
    if os.name != "posix" or os.geteuid() == 0:
        return
    target = tmp_path / "proj"
    target.mkdir()
    blocked = tmp_path / "blocked"
    blocked.mkdir(mode=0o000)
    code = (
        "import os,sys; sys.path.insert(0, %r)\n"
        "os.environ['SYNAPSE_STREAMLIT_HOME'] = %r\n"
        "import run_streamlit_hardened as r; r.isolate_streamlit_home()\n"
        "from streamlit import config\n"
        "p = os.path.expanduser('~/.streamlit/secrets.toml')\n"
        "assert not os.path.exists(p)\n"
        "assert os.environ['HOME'].startswith(%r)\n"
        "print('OK')\n"
    ) % (str(ROOT), str(target), str(target))
    env = dict(os.environ, HOME=str(blocked))
    env.pop("XDG_CONFIG_HOME", None)
    res = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, env=env, timeout=120)
    assert res.returncode == 0, res.stderr
    assert "PermissionError" not in res.stderr
    assert "OK" in res.stdout


def test_dropins_set_home_inside_project():
    for name in ("synapse-admin.service", "synapse-backup-worker.service"):
        conf = (ROOT / "deploy/systemd" / f"{name}.d" / "90-hardening.conf").read_text()
        assert "Environment=HOME=/opt/Synapse" in conf
        assert "ProtectHome=yes" in conf


def test_installer_creates_streamlit_home():
    src = (ROOT / "scripts/install_protection.sh").read_text()
    assert 'st_home="${PROJECT_DIR}/.streamlit-home"' in src
    assert 'install -d -m 0700 -o "${SERVICE_OWNER}"' in src


def test_gitignore_excludes_streamlit_home():
    gi = (ROOT / ".gitignore").read_text()
    assert ".streamlit-home/" in gi
