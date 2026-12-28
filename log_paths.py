# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.
"""Diretório dos logs do Synapse Admin.

Padrão: ``/var/log/synapse-admin`` (criado pelo instalador de proteção ou pela
unidade systemd ``LogsDirectory=synapse-admin``). O fail2ban lê
``/var/log/synapse-admin/security.log``. A variável ``SYNAPSE_LOG_DIR`` troca o
diretório; se ele não puder ser criado ou escrito (uso local, Windows, testes),
usa-se ``<pasta do projeto>/logs`` para o sistema não parar por causa de log.
"""

from __future__ import annotations

import os
from pathlib import Path

DEFAULT_LOG_DIR = Path("/var/log/synapse-admin")
PROJECT_DIR = Path(__file__).resolve().parent
_FALLBACK_DIR = PROJECT_DIR / "logs"

_dir_cache: tuple[str, Path] | None = None


def _writable(directory: Path, mode: int) -> bool:
    try:
        directory.mkdir(parents=True, exist_ok=True, mode=mode)
        return os.access(directory, os.W_OK | os.X_OK)
    except OSError:
        return False


def log_dir() -> Path:
    """Diretório gravável para os logs (com cache por configuração)."""
    global _dir_cache
    configured = os.getenv("SYNAPSE_LOG_DIR", "").strip()
    preferred = Path(configured).expanduser() if configured else DEFAULT_LOG_DIR
    key = str(preferred)
    if _dir_cache and _dir_cache[0] == key:
        return _dir_cache[1]
    chosen = preferred if _writable(preferred, 0o750) else _FALLBACK_DIR
    if chosen == _FALLBACK_DIR:
        _writable(chosen, 0o750)
    _dir_cache = (key, chosen)
    return chosen


def log_path(name: str, configured: str | Path | None = None) -> Path:
    """Caminho do log ``name``; ``configured`` (variável de ambiente ou caminho) tem prioridade."""
    value = str(configured or "").strip()
    if value:
        return Path(value).expanduser()
    return log_dir() / name
