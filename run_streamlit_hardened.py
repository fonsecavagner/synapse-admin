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

import streamlit_security  # noqa: E402


def main(argv: list[str]) -> int:
    if len(argv) < 2 or not argv[1].isdigit():
        print("Uso: run_streamlit_hardened.py <porta> [--tls]", file=sys.stderr)
        return 2
    port = int(argv[1])
    tls = "--tls" in argv[2:]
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
