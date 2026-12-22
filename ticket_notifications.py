# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Minimal Telegram Bot API transport for Synapse ticket notifications."""
from __future__ import annotations

import json
import re
import urllib.request

from server_time import format_server_datetime, server_now_iso


MAX_TELEGRAM_TEXT = 4096


def validate_telegram_settings(bot_token: str, chat_id: str) -> tuple[str, str]:
    token = str(bot_token or "").strip()
    destination = str(chat_id or "").strip()
    # The token is used only in the fixed api.telegram.org HTTPS endpoint.
    if not 20 <= len(token) <= 256 or token.count(":") != 1 or not re.fullmatch(r"[A-Za-z0-9:_-]+", token):
        raise ValueError("Informe um token de bot Telegram válido.")
    # This application supports explicit numeric user/group/supergroup chat IDs.
    if not re.fullmatch(r"-?[0-9]{1,32}", destination):
        raise ValueError("Informe o ID numérico do chat Telegram, individual ou grupo.")
    return token, destination


def send_telegram_message(bot_token: str, chat_id: str, text: str, *, timeout: int = 10, opener=None) -> None:
    token, destination = validate_telegram_settings(bot_token, chat_id)
    message = str(text or "").strip()
    if not message or len(message) > MAX_TELEGRAM_TEXT:
        raise ValueError("A mensagem Telegram precisa ter entre 1 e 4.096 caracteres.")
    if not 1 <= int(timeout) <= 30:
        raise ValueError("O tempo limite Telegram está fora do intervalo permitido.")
    request = urllib.request.Request(
        f"https://api.telegram.org/bot{token}/sendMessage",
        data=json.dumps({"chat_id": destination, "text": message, "disable_web_page_preview": True}, ensure_ascii=False).encode("utf-8"),
        headers={"Content-Type": "application/json; charset=utf-8", "Accept": "application/json"},
        method="POST",
    )
    open_request = opener or urllib.request.urlopen
    try:
        with open_request(request, timeout=int(timeout)) as response:
            payload = json.loads(response.read(65536).decode("utf-8"))
        if not isinstance(payload, dict) or payload.get("ok") is not True:
            raise RuntimeError("Telegram não confirmou o envio.")
    except Exception:
        # Network/HTTP exceptions can include the request URL, which contains the bot token.
        raise RuntimeError("Não foi possível enviar a notificação Telegram. Confira bot, chat e conectividade.") from None


def format_ticket_notification(ticket_id: int, subject: str, status: str, event: str, details: str = "") -> str:
    event_labels = {
        "opening": "Abertura", "movement": "Movimentação", "resolved": "Resolução",
        "closure": "Fechamento", "cancelled": "Cancelamento", "assignment": "Atribuição",
        "activity": "Atividade executada", "test": "Teste de configuração",
    }
    label = event_labels.get(event)
    if not label:
        raise ValueError("Tipo de notificação de chamado inválido.")
    clean_subject = re.sub(r"[\x00-\x1f\x7f]+", " ", str(subject or "(sem assunto)")).strip()[:200]
    clean_status = re.sub(r"[\x00-\x1f\x7f]+", " ", str(status or "—")).strip()[:40]
    clean_details = re.sub(r"[\x00-\x1f\x7f]+", " ", str(details or "")).strip()[:500]
    lines = [f"Synapse Admin · {label}"]
    if event != "test":
        lines.extend((f"Chamado: #{int(ticket_id)}", f"Assunto: {clean_subject}", f"Status: {clean_status}"))
    else:
        lines.append("O bot está conectado ao destino configurado.")
    if clean_details:
        lines.append(f"Alteração: {clean_details}")
    lines.append(f"Data e hora do sistema: {format_server_datetime(server_now_iso())}")
    return "\n".join(lines)
