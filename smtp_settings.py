# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.
"""Seleção das contas SMTP nomeadas usadas pelos envios do sistema.

A tela "Configurações → Email do sistema" mantém várias contas (setting cifrado
``smtp_accounts``) e cada uma pode ser ativada pelo administrador. Este módulo
centraliza a leitura para o app, o worker de chamados e as notificações de
monitoramento, que rodam fora da sessão do usuário.
"""
from __future__ import annotations

from typing import Any


def normalize_accounts_payload(accounts_payload: Any, legacy: Any = None) -> list[dict[str, Any]]:
    """Return named accounts; map the pre-multi-account singleton only when none were saved.

    A saved empty list means the administrator removed every account, so the
    legacy singleton must not be resurrected.
    """
    if isinstance(accounts_payload, dict) and isinstance(accounts_payload.get("accounts"), list):
        return [dict(item) for item in accounts_payload["accounts"] if isinstance(item, dict)]
    if isinstance(legacy, dict) and legacy:
        item = dict(legacy)
        item.setdefault("id", "legacy-smtp")
        item.setdefault("name", item.get("configuration_name") or "Envio principal")
        item.setdefault("assigned_users", [])
        return [item]
    return []


def pick_active_smtp_account(accounts: list[dict[str, Any]] | None, username: str = "") -> dict[str, Any]:
    """First active account assigned to ``username`` (or to "Todos"); empty dict when none."""
    for account in accounts or []:
        if not isinstance(account, dict) or not account.get("enabled"):
            continue
        assigned = {str(value) for value in account.get("assigned_users", []) or []}
        if not assigned or (username and username in assigned):
            return dict(account)
    return {}
