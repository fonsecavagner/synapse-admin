# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.
"""Inicia o Streamlit com os controles de segurança de streamlit_security.py.

Uso (a partir do run_https.sh):
    python run_streamlit_hardened.py <porta> [--tls]
"""

from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import streamlit_security


def isolate_streamlit_home() -> str:
    """Evita que o Streamlit leia/grave em ~/.streamlit.

    O Streamlit procura ``secrets.toml`` (cookie secret, secrets.files) no
    diretório atual e em ``~/.streamlit``. Com ``ProtectHome=yes`` (systemd)
    a leitura de ``/home/synapse/.streamlit`` falha com ``PermissionError`` e
    o servidor não sobe. O HOME passa a ser a pasta do projeto, que já está
    em ``ReadWritePaths``.
    """
    project = os.environ.get("SYNAPSE_STREAMLIT_HOME") or os.path.dirname(os.path.abspath(__file__))
    home = os.path.join(project, ".streamlit-home")
    try:
        os.makedirs(home, mode=0o700, exist_ok=True)
        try:
            os.chmod(home, 0o700)
        except OSError:
            pass
        os.makedirs(os.path.join(home, ".streamlit"), mode=0o700, exist_ok=True)
        os.makedirs(os.path.join(home, ".config"), mode=0o700, exist_ok=True)
    except OSError as exc:  # pasta somente leitura: segue com o HOME atual
        print(f"aviso: não foi possível criar {home}: {exc}", file=sys.stderr)
        return os.environ.get("HOME", "")
    os.environ["HOME"] = home
    os.environ.setdefault("XDG_CONFIG_HOME", os.path.join(home, ".config"))
    os.environ.setdefault("XDG_DATA_HOME", os.path.join(home, ".local", "share"))
    return home


def main(argv: list[str]) -> int:
    if len(argv) < 2 or not argv[1].isdigit():
        print("Uso: run_streamlit_hardened.py <porta> [--tls]", file=sys.stderr)
        return 2
    port = int(argv[1])
    tls = "--tls" in argv[2:]
    isolate_streamlit_home()
    streamlit_security.install()
    options = streamlit_security.streamlit_server_options(port, tls=tls)
    script = os.getenv("SYNAPSE_STREAMLIT_SCRIPT") or os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "app.py"
    )
    sys.argv = ["streamlit", "run", script, *options]
    from streamlit.web import cli as stcli  # importado após o patch

    return int(stcli.main() or 0)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
