# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""UI-side validation helpers for bounded REST API checks.

Server and agent validation remain authoritative; this module improves the
configuration experience and prevents accidental overwrites.
"""
from __future__ import annotations

import ipaddress
import math
import re
from typing import Any

_HOST_RE = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")


MAX_REST_API_CHECK_GROUPS = 8
MAX_REST_API_ITEMS_PER_GROUP = 16
MAX_REST_API_ITEMS_PER_AGENT = 64
_REST_API_POINTER_RE = re.compile(r"/(?:[^\x00-\x1f])*(?:/(?:[^\x00-\x1f])*)*\Z")


def _valid_rest_json_pointer(pointer: str) -> bool:
    if len(pointer) > 256 or not _REST_API_POINTER_RE.fullmatch(pointer):
        return False
    index = 0
    while index < len(pointer):
        if pointer[index] == "~":
            if index + 1 >= len(pointer) or pointer[index + 1] not in "01":
                return False
            index += 2
        else:
            index += 1
    return True


def _rest_state_values(value: Any) -> list[str]:
    if isinstance(value, str):
        raw_values = value.split(",")
    elif isinstance(value, (list, tuple)):
        raw_values = list(value)
    else:
        raw_values = []
    result: list[str] = []
    seen: set[str] = set()
    for raw in raw_values:
        item = str(raw or "").strip()
        key = item.casefold()
        if item and len(item) <= 128 and not any(ord(ch) < 32 for ch in item) and key not in seen:
            seen.add(key)
            result.append(item)
    return result


def build_rest_api_check(
    *, name: str, host: str, port: int = 443, path: str = "/", timeout_seconds: int = 5,
    allow_private: bool = False, auth_type: str = "none", username: str = "",
    password: str = "", token: str = "", items: list[dict[str, Any]],
) -> dict[str, Any]:
    """Build a fixed HTTPS GET policy; credentials are returned separately for encryption by the caller."""
    clean_name = str(name or "").strip()
    clean_host = str(host or "").strip().lower().rstrip(".")
    clean_path = str(path or "/").strip()
    clean_auth = str(auth_type or "none").strip().lower()
    if not isinstance(allow_private, bool):
        raise ValueError("A permissão para rede privada precisa ser explicitamente booleana.")
    if not clean_name or len(clean_name) > 64 or any(ord(ch) < 32 for ch in clean_name):
        raise ValueError("Informe um nome para a API com até 64 caracteres.")
    if not clean_host or len(clean_host) > 253 or any(ch in clean_host for ch in " /\\:@?#%\t\r\n"):
        raise ValueError("Informe um host DNS/FQDN ou IP, sem esquema, porta, query ou caminho.")
    try:
        ipaddress.ip_address(clean_host)
    except ValueError:
        if not _HOST_RE.fullmatch(clean_host):
            raise ValueError("Host REST inválido; use FQDN ou IP literal.") from None
    try:
        if isinstance(port, bool) or isinstance(timeout_seconds, bool):
            raise ValueError("Porta ou timeout não podem ser booleanos.")
        clean_port, timeout = int(port), int(timeout_seconds)
    except (TypeError, ValueError, OverflowError) as exc:
        raise ValueError("Porta ou timeout da API inválido.") from exc
    if not 1 <= clean_port <= 65535 or not 1 <= timeout <= 10:
        raise ValueError("A porta deve estar entre 1 e 65535 e o timeout entre 1 e 10 segundos.")
    if len(clean_path) > 512 or not clean_path.startswith("/") or clean_path.startswith("//") or any(ch in clean_path for ch in "\\\r\n#?"):
        raise ValueError("Caminho inválido; informe um caminho relativo sem query, URL, fragmento ou quebra de linha. Use Bearer ou Basic para autenticação.")
    if clean_auth not in {"none", "bearer", "basic"}:
        raise ValueError("Autenticação permitida: nenhuma, Bearer ou Basic.")
    credential: dict[str, str] = {}
    if clean_auth == "bearer":
        clean_token = str(token or "")
        if not clean_token or len(clean_token) > 4096 or any(ord(ch) < 32 for ch in clean_token):
            raise ValueError("Informe um token Bearer de até 4096 caracteres, sem controles.")
        credential = {"token": clean_token}
    elif clean_auth == "basic":
        clean_user, clean_password = str(username or ""), str(password or "")
        if not clean_user or len(clean_user) > 256 or not clean_password or len(clean_password) > 4096 or any(ord(ch) < 32 for ch in clean_user + clean_password):
            raise ValueError("Informe usuário e senha Basic válidos (limites 256/4096 caracteres).")
        credential = {"username": clean_user, "password": clean_password}
    clean_items: list[dict[str, Any]] = []
    item_names: set[str] = set()
    if not isinstance(items, list) or not 1 <= len(items) <= MAX_REST_API_ITEMS_PER_GROUP:
        raise ValueError(f"Configure entre 1 e {MAX_REST_API_ITEMS_PER_GROUP} campos JSON por endpoint.")
    for raw in items:
        if not isinstance(raw, dict):
            continue
        item_name = str(raw.get("name") or "").strip()
        pointer = str(raw.get("json_pointer") or "").strip()
        mode = str(raw.get("mode") or "number").strip().lower()
        unit = str(raw.get("unit") or "").strip()
        if not item_name or len(item_name) > 64 or any(ord(ch) < 32 for ch in item_name) or item_name.casefold() in item_names:
            raise ValueError("Cada campo monitorado precisa de título exclusivo (até 64 caracteres).")
        if not _valid_rest_json_pointer(pointer):
            raise ValueError("Use um JSON Pointer RFC 6901 absoluto (ex.: /data/health/score), até 256 caracteres.")
        if len(unit) > 16 or any(ord(ch) < 32 for ch in unit):
            raise ValueError("Unidade da métrica inválida (máximo 16 caracteres).")
        item_names.add(item_name.casefold())
        if mode == "number":
            try:
                if isinstance(raw.get("warn"), bool) or isinstance(raw.get("crit"), bool):
                    raise ValueError("boolean não é limite numérico")
                warn = float(raw.get("warn"))
                crit = float(raw.get("crit"))
            except (TypeError, ValueError, OverflowError) as exc:
                raise ValueError(f"Informe limites numéricos WARN e CRIT para '{item_name}'.") from exc
            if not math.isfinite(warn) or not math.isfinite(crit):
                raise ValueError("Os limites da API devem ser números finitos.")
            direction = str(raw.get("direction") or "higher_is_worse").strip().lower()
            if direction == "higher_is_worse" and warn > crit:
                raise ValueError(f"Em '{item_name}', WARN deve ser menor ou igual a CRIT.")
            if direction == "lower_is_worse" and warn < crit:
                raise ValueError(f"Em '{item_name}', WARN deve ser maior ou igual a CRIT.")
            if direction not in {"higher_is_worse", "lower_is_worse"}:
                raise ValueError(f"Direção de limite inválida em '{item_name}'.")
            clean_items.append({"name": item_name, "json_pointer": pointer, "mode": mode, "direction": direction, "warn": warn, "crit": crit, "unit": unit})
        elif mode == "state":
            ok_values = _rest_state_values(raw.get("ok_values"))
            warn_values = _rest_state_values(raw.get("warn_values"))
            crit_values = _rest_state_values(raw.get("crit_values"))
            all_values = [v.casefold() for group in (ok_values, warn_values, crit_values) for v in group]
            if not ok_values or not warn_values or not crit_values or len(set(all_values)) != len(all_values):
                raise ValueError(f"Em '{item_name}', informe valores distintos para estados OK, WARN e CRIT.")
            clean_items.append({"name": item_name, "json_pointer": pointer, "mode": mode, "ok_values": ok_values, "warn_values": warn_values, "crit_values": crit_values})
        else:
            raise ValueError(f"Tipo de campo desconhecido em '{item_name}'.")
    if not clean_items:
        raise ValueError("Configure ao menos um campo JSON monitorado.")
    return {
        "name": clean_name, "host": clean_host, "port": clean_port, "path": clean_path,
        "protocol": "https", "method": "GET", "timeout_seconds": timeout,
        "allow_private": allow_private, "allowed_hosts": [clean_host],
        "auth_type": clean_auth, "items": clean_items, "credential": credential,
    }


def normalize_rest_api_checks(raw: Any) -> list[dict[str, Any]]:
    """Strictly validate persisted REST policies; ciphertext is kept intact for delivery-time decryption."""
    if not isinstance(raw, list):
        return []
    result: list[dict[str, Any]] = []
    group_names: set[str] = set()
    item_names: set[str] = set()
    total_items = 0
    for source in raw[:MAX_REST_API_CHECK_GROUPS]:
        if not isinstance(source, dict):
            continue
        auth_type = str(source.get("auth_type") or "none").lower()
        encrypted = str(source.get("credential_encrypted") or "").strip()
        allow_private = source.get("allow_private", False)
        if not isinstance(allow_private, bool):
            continue
        credential_kwargs = {"username": "server-secret", "password": "server-secret"} if auth_type == "basic" else ({"token": "server-secret"} if auth_type == "bearer" else {})
        if auth_type != "none" and (not encrypted or len(encrypted) > 65536):
            continue
        try:
            normalized = build_rest_api_check(
                name=source.get("name", ""), host=source.get("host", ""), port=source.get("port", 443),
                path=source.get("path", "/"), timeout_seconds=source.get("timeout_seconds", 5),
                allow_private=allow_private, auth_type=auth_type,
                items=source.get("items") if isinstance(source.get("items"), list) else [], **credential_kwargs,
            )
        except (ValueError, TypeError):
            continue
        group_key = normalized["name"].casefold()
        names = {item["name"].casefold() for item in normalized["items"]}
        if group_key in group_names or names & item_names or total_items + len(names) > MAX_REST_API_ITEMS_PER_AGENT:
            continue
        group_names.add(group_key)
        item_names |= names
        total_items += len(names)
        normalized.pop("credential", None)
        normalized["credential_encrypted"] = encrypted if auth_type != "none" else ""
        normalized["auth_type"] = auth_type
        result.append(normalized)
    return result


def merge_rest_api_check(existing: Any, new_check: dict[str, Any]) -> tuple[list[dict[str, Any]], bool]:
    checks = [dict(check) for check in existing if isinstance(check, dict)] if isinstance(existing, list) else []
    key = str(new_check.get("name") or "").casefold()
    for old in checks:
        if str(old.get("name") or "").casefold() == key:
            if old == new_check:
                return checks, False
            raise ValueError("Já existe uma configuração REST com esse nome neste agente; renomeie ou remova antes de aplicar.")
    normalized = normalize_rest_api_checks(checks + [new_check])
    if len(normalized) != len(checks) + 1:
        raise ValueError("Configuração REST inválida, com campos duplicados ou limite excedido.")
    if sum(len(item.get("items") or []) for item in normalized) > MAX_REST_API_ITEMS_PER_AGENT:
        raise ValueError(f"Cada agente aceita no máximo {MAX_REST_API_ITEMS_PER_AGENT} campos monitorados via REST.")
    return normalized, True
