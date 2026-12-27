# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Dispatch de notificações internas de chamados, isolado dos efeitos Streamlit."""
from __future__ import annotations

import re
from collections.abc import Callable

from finance_integrations import send_configured_email
from ticket_email import format_ticket_reply_subject
from ticket_notifications import format_ticket_notification, send_telegram_message

EVENT_FLAGS = {
    "opening": "notify_opening",
    "movement": "notify_movement",
    "resolved": "notify_resolved",
    "closure": "notify_closure",
    "cancelled": "notify_cancelled",
    "assignment": "notify_movement",
}


def dispatch_internal_ticket_event(
    ticket: dict,
    event_type: str,
    details: str = "",
    *,
    telegram_config: dict | None = None,
    telegram_configs: list[dict] | None = None,
    notification_config: dict | None = None,
    smtp_config: dict | None = None,
    assignee_email: str = "",
    assignee_telegram_chat_id: str = "",
    telegram_sender: Callable | None = None,
    email_sender: Callable | None = None,
) -> dict:
    """Send an enabled event to configured internal channels and the assignee.

    An assignee message is direct to the account email and independent of the
    team's channel selection. Failed sends are represented by channel booleans;
    callers can record only those results in their audit trail.
    """
    telegram_sender = telegram_sender or send_telegram_message
    email_sender = email_sender or send_configured_email
    if event_type not in EVENT_FLAGS:
        raise ValueError("Tipo de evento de chamado inválido.")
    telegram_config = telegram_config or {}
    notification_config = notification_config or {}
    smtp_config = smtp_config or {}
    enabled_channels = notification_config.get("channels", [])
    if not isinstance(enabled_channels, list):
        enabled_channels = []
    flag = EVENT_FLAGS[event_type]
    event_enabled = bool(notification_config.get(flag, True))
    message = format_ticket_notification(
        int(ticket.get("id", 0)), ticket.get("subject", ""), ticket.get("status", ""), event_type, details
    )
    result = {"telegram": False, "email_count": 0, "assignee_email": False, "assignee_telegram": False, "telegram_attempted": False, "email_attempted": 0, "assignee_email_attempted": False, "assignee_telegram_attempted": False, "failed": 0}
    configured_telegrams = telegram_configs if isinstance(telegram_configs, list) else []
    if not configured_telegrams and telegram_config:
        configured_telegrams = [telegram_config]
    selected_ids = notification_config.get("telegram_setting_ids", None)
    if not isinstance(selected_ids, list):
        selected_ids = None
    selected_telegrams = [config for config in configured_telegrams
                          if config.get("enabled") and (selected_ids is None or config.get("id") in selected_ids)]
    if event_enabled and "telegram" in enabled_channels:
        for config in selected_telegrams:
            result["telegram_attempted"] = True
            try:
                telegram_sender(config.get("bot_token", ""), config.get("chat_id", ""), message)
                result["telegram"] = True
            except Exception:
                result["failed"] += 1

    recipients = notification_config.get("email_recipients", [])
    if not isinstance(recipients, list):
        recipients = []
    recipients = list(dict.fromkeys(
        str(address).strip() for address in recipients
        if isinstance(address, str) and re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", address.strip())
    ))
    if event_enabled and "email" in enabled_channels and smtp_config.get("enabled"):
        for recipient in recipients:
            result["email_attempted"] += 1
            try:
                email_sender(smtp_config, recipient,
                             format_ticket_reply_subject(int(ticket.get('id', 0)), f"Synapse Admin · {ticket.get('subject') or ''}"), message)
                result["email_count"] += 1
            except Exception:
                result["failed"] += 1

    if event_type == "assignment" and notification_config.get("notify_assignment", True):
        direct_chat = str(assignee_telegram_chat_id or "").strip()
        assignment_config = next((config for config in selected_telegrams if config.get("bot_token")), None)
        if direct_chat and assignment_config:
            result["assignee_telegram_attempted"] = True
            try:
                telegram_sender(assignment_config.get("bot_token", ""), direct_chat, message)
                result["assignee_telegram"] = True
            except Exception:
                result["failed"] += 1

    if event_type == "assignment" and notification_config.get("notify_assignment", True) and smtp_config.get("enabled"):
        direct = str(assignee_email or "").strip()
        if direct and re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", direct):
            result["assignee_email_attempted"] = True
            try:
                email_sender(smtp_config, direct, f"Chamado atribuído · #{int(ticket.get('id', 0))}", message)
                result["assignee_email"] = True
            except Exception:
                result["failed"] += 1
    return result
