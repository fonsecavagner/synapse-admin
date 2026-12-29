# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.
"""Bloqueios temporários de login: listar e liberar manualmente (administrador).

O bloqueio fica em ``login_rate_limits`` com chaves HMAC (APP_ENCRYPTION_KEY),
nunca com o nome do usuário ou o IP em claro:

- ``account:<hmac do usuário em minúsculas>``: conta bloqueada após N falhas
  (política em Configurações → Usuários → Bloqueio por erros consecutivos).
- ``ip:<hmac do IP>``: origem bloqueada após 10 falhas em 15 minutos, com
  espera que dobra até 15 minutos.

Para exibir o IP de um bloqueio ``ip:``, as origens vistas em
``security.log`` (e no arquivo rotacionado) nos últimos 7 dias são
recifradas com a mesma chave e comparadas com o hash. Nada é gravado.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import re
import time
from pathlib import Path

_SRC = re.compile(r"\bsrc=([0-9a-fA-F:.]+)\b")
_LOG_SCAN_BYTES = 8 * 1024 * 1024


def _secret() -> bytes:
    return os.getenv("APP_ENCRYPTION_KEY", "").encode("utf-8")


def client_key_for_ip(ip: str) -> str:
    return "ip:" + hmac.new(_secret(), str(ip).encode("utf-8"), hashlib.sha256).hexdigest()


def account_key_for_username(username: str) -> str:
    normalized = str(username or "").strip().casefold()
    return "account:" + hmac.new(_secret(), normalized.encode("utf-8"), hashlib.sha256).hexdigest()


def _tail_lines(path: Path, max_bytes: int) -> list[str]:
    try:
        size = path.stat().st_size
        with path.open("rb") as fh:
            if size > max_bytes:
                fh.seek(size - max_bytes)
                fh.readline()  # descarta linha parcial
            return fh.read().decode("utf-8", errors="replace").splitlines()
    except OSError:
        return []


def ips_in_security_log(security_log_path: str | None = None, max_bytes: int = _LOG_SCAN_BYTES) -> list[str]:
    """IPs que aparecem em security.log (arquivo atual e o .1 rotacionado)."""
    if not security_log_path:
        return []
    path = Path(security_log_path)
    lines = _tail_lines(path, max_bytes) + _tail_lines(path.with_name(path.name + ".1"), max_bytes // 4)
    seen: dict[str, None] = {}
    for line in lines:
        match = _SRC.search(line)
        if match:
            seen.setdefault(match.group(1), None)
    return list(seen)


def resolve_ip_keys(keys, security_log_path: str | None = None) -> dict[str, str]:
    """Mapeia chaves ``ip:`` para o IP original, quando ele aparece no log."""
    wanted = {k for k in keys if k.startswith("ip:")}
    if not wanted:
        return {}
    found: dict[str, str] = {}
    for ip in ips_in_security_log(security_log_path):
        key = client_key_for_ip(ip)
        if key in wanted:
            found[key] = ip
    return found


def _as_dict(row, columns) -> dict:
    try:
        return {col: row[col] for col in columns}
    except (TypeError, KeyError, IndexError):
        return dict(zip(columns, row))


def list_login_blocks(conn, security_log_path: str | None = None, now: float | None = None) -> list[dict]:
    """Bloqueios em vigor: [{key, kind, label, ip, remaining_seconds, failures, updated_at}]."""
    now = time.time() if now is None else now
    cols = ("client_key", "failure_count", "blocked_until", "updated_at")
    rows = conn.execute(
        "SELECT client_key, failure_count, blocked_until, updated_at FROM login_rate_limits "
        "WHERE blocked_until > %s ORDER BY blocked_until DESC",
        (now,),
    ).fetchall()
    if not rows:
        return []
    rows = [_as_dict(r, cols) for r in rows]
    usernames: dict[str, str] = {}
    try:
        for user in conn.execute("SELECT username FROM users ORDER BY username").fetchall():
            username = _as_dict(user, ("username",))["username"]
            usernames.setdefault(account_key_for_username(username), username)
    except Exception:
        usernames = {}
    ip_map = resolve_ip_keys([r["client_key"] for r in rows], security_log_path)
    blocks = []
    for row in rows:
        key = row["client_key"]
        if key.startswith("account:"):
            username = usernames.get(key)
            label = f"@{username}" if username else "conta removida ou renomeada"
            blocks.append({"key": key, "kind": "account", "label": label, "ip": None})
        elif key.startswith("ip:"):
            ip = ip_map.get(key)
            blocks.append({"key": key, "kind": "ip", "label": ip or f"IP não identificado ({key[3:11]})", "ip": ip})
        else:
            blocks.append({"key": key, "kind": "other", "label": "identificador interno", "ip": None})
        blocks[-1].update({
            "remaining_seconds": max(0, int(float(row["blocked_until"]) - now + 0.999)),
            "failures": int(row["failure_count"] or 0),
            "updated_at": float(row["updated_at"] or 0),
        })
    return blocks


def unlock_login_blocks(conn, keys) -> int:
    keys = [k for k in keys if k]
    if not keys:
        return 0
    placeholders = ",".join("%s" for _ in keys)
    cur = conn.execute(f"DELETE FROM login_rate_limits WHERE client_key IN ({placeholders})", keys)
    return int(cur.rowcount or 0)


def format_remaining(seconds: int) -> str:
    seconds = max(0, int(seconds))
    hours, rest = divmod(seconds, 3600)
    minutes, secs = divmod(rest, 60)
    if hours:
        return f"{hours}h {minutes:02d}min"
    if minutes:
        return f"{minutes}min {secs:02d}s"
    return f"{secs}s"
