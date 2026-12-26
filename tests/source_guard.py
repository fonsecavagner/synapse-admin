# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Guardas de texto no código-fonte independentes do nível de recuo.

As abas da Administração da monitoração são reindentadas quando reagrupadas em
sub-abas; as asserções abaixo continuam válidas ao remover o recuo de cada linha.
"""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def squash_source(text: str) -> str:
    return "\n".join(line.strip() for line in text.splitlines())


def ui_source(name: str = "monitoring_ui.py") -> str:
    return squash_source((ROOT / name).read_text(encoding="utf-8"))
