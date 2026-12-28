# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.
"""Registro de eventos de segurança com IP de origem para bloqueio no firewall.

O log de sessão (session_logging.py) é propositalmente anônimo: não guarda IP,
usuário nem token. Este log é o complemento para defesa ativa: grava o IP de
origem de tentativas de invasão (senha errada, MFA inválido, assinatura de
agente inválida, acesso bloqueado) para que o fail2ban possa bane-lo no
firewall. Formato de uma linha:

    [2026-12-23T15:04:05-03:00] synapse-security event=auth_failure src=203.0.113.9 account=3f2a9c detail=password

- ``account`` é o hash HMAC (chave APP_ENCRYPTION_KEY) do usuário; nunca o nome.
- O arquivo é criado com permissão 0600 e rotacionado por tamanho
  (SYNAPSE_SECURITY_LOG_MAX_BYTES, padrão 5 MiB; mantém 1 arquivo anterior).
- O fail2ban roda como root e lê o arquivo diretamente; o usuário do serviço
  não precisa de nenhum privilégio extra.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import os

import re
import threading
import time
from datetime import datetime
from pathlib import Path
import log_paths

_LOCK = threading.Lock()
_ALLOWED_EVENTS = {
    "auth_failure", "mfa_failure", "login_blocked", "login_success_after_failures",
    "agent_auth_failure", "agent_rate_limited", "gateway_forbidden",
    "streamlit_rate_limited", "security_scan_blocked",
}
_SAFE_VALUE = re.compile(r"^[A-Za-z0-9_.:@/-]{1,64}$")
_log_path_cache: tuple[str, Path] | None = None


def security_log_path() -> Path:
    global _log_path_cache
    # Padrão /var/log/synapse-admin/security.log (lido pelo fail2ban); sem acesso,
    # cai para <pasta do projeto>/logs.
    path = log_paths.log_path("security.log", os.getenv("SYNAPSE_SECURITY_LOG"))
    key = str(path)
    if _log_path_cache and _log_path_cache[0] == key:
        return _log_path_cache[1]
    try:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o750)
    except OSError:
        pass  # sem acesso: log_security_event ignora a falha ao gravar
    _log_path_cache = (key, path)
    return path


def normalize_ip(value: str | None) -> str | None:
    """Retorna o IP canônico ou None; recusa texto livre no log."""
    if not value:
        return None
    candidate = str(value).strip()
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return None


def pseudonymize(value: str | None, *, prefix: str = "") -> str:
    if not value:
        return "-"
    key = os.getenv("APP_ENCRYPTION_KEY", "synapse").encode("utf-8")
    digest = hmac.new(key, prefix.encode("utf-8") + str(value).strip().casefold().encode("utf-8"),
                      hashlib.sha256).hexdigest()[:12]
    return digest


def _rotate_if_needed(path: Path) -> None:
    try:
        limit = int(os.getenv("SYNAPSE_SECURITY_LOG_MAX_BYTES", "5242880"))
    except ValueError:
        limit = 5 * 1024 * 1024
    try:
        if path.exists() and path.stat().st_size > max(65536, limit):
            backup = path.with_name(path.name + ".1")
            if backup.exists():
                backup.unlink()
            path.rename(backup)
            os.chmod(backup, 0o600)
    except OSError:
        pass


def log_security_event(event: str, src_ip: str | None = None, **details) -> bool:
    """Grava uma linha de evento; nunca lança exceção para não afetar o login."""
    if event not in _ALLOWED_EVENTS:
        return False
    ip = normalize_ip(src_ip)
    if not ip:
        return False
    parts = [f"[{datetime.now().astimezone().isoformat(timespec='seconds')}]", "synapse-security",
             f"event={event}", f"src={ip}"]
    for key, value in details.items():
        if not re.fullmatch(r"[a-z_]{1,32}", key):
            continue
        text = str(value) if value is not None else "-"
        text = text.replace(" ", "_").replace("\n", "_").replace("\r", "_")[:64]
        # Valores com @ (contas de e-mail) nunca vão em claro para o log.
        safe = _SAFE_VALUE.fullmatch(text) and "@" not in text
        parts.append(f"{key}={text if safe else pseudonymize(text, prefix=key)}")
    line = " ".join(parts) + "\n"
    try:
        path = security_log_path()
        with _LOCK:
            _rotate_if_needed(path)
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            try:
                os.write(fd, line.encode("utf-8"))
            finally:
                os.close(fd)
        return True
    except OSError:
        return False


def log_json_security_event(event: str, src_ip: str | None, **details) -> None:
    """Variante para workers que já escrevem logs JSON de linha."""
    log_security_event(event, src_ip, **details)


def summary() -> dict:
    path = security_log_path()
    try:
        info = path.stat()
        return {"path": str(path), "size": info.st_size, "mtime": int(info.st_mtime)}
    except OSError:
        return {"path": str(path), "size": 0, "mtime": int(time.time())}


if __name__ == "__main__":
    print(json.dumps(summary()))
