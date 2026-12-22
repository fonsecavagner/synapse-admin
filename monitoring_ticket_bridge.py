# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Idempotent bridge between monitoring state transitions and service tickets.

All identifiers and ownership checks are resolved server-side. No caller-supplied
client ID is trusted without verifying the host's current owner.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime
from typing import Any


ACTOR = "Synapse Monitoramento"
OPEN_STATES = {"WARN", "CRIT", "OFFLINE"}
PRIORITY = {"WARN": "Alta", "CRIT": "Urgente", "OFFLINE": "Urgente"}


def _stamp(value: str | None = None) -> str:
    return str(value or datetime.now().astimezone().replace(microsecond=0).isoformat())


def _value(row: Any, key: str, default: Any = None) -> Any:
    try:
        return row[key]
    except (KeyError, TypeError, IndexError):
        return default


def _canonical_target(value: str) -> str:
    return " ".join(str(value or "").strip().casefold().split())[:240]


def apply_monitoring_transition(
    conn: Any,
    *,
    machine_id: int,
    claimed_client_id: int,
    target_kind: str,
    target_name: str,
    previous_status: str,
    new_status: str,
    notification_rule_id: str = "default",
    notification_eligible: bool = False,
    transition_id: str = "",
    details: str = "",
    occurred_at: str | None = None,
    auto_open_target_kinds: set[str] | None = None,
    auto_open_states: set[str] | None = None,
    auto_open_only_from_ok: bool = True,
    manage_tickets: bool = True,
    close_on_ok: bool = True,
) -> int | None:
    """Create/update/close the active ticket correlation for one monitored target.

    WARN/CRIT/OFFLINE may open only when the notification was sent or queued.
    Once a correlation exists, subsequent state changes update that same ticket,
    even when their notification was muted/cooldown-suppressed. OK closes only
    that exact target correlation.
    """
    machine_id = int(machine_id)
    claimed_client_id = int(claimed_client_id)
    kind = str(target_kind or "machine").strip().lower()[:32]
    target = str(target_name or "Host sem nome").strip()[:240]
    target_key = _canonical_target(target)
    old = str(previous_status or "UNKNOWN").strip().upper()[:24]
    new = str(new_status or "UNKNOWN").strip().upper()[:24]
    rule_id = str(notification_rule_id or "default")[:120]
    stamp = _stamp(occurred_at)

    # Tenant authority comes from the machine row, never the incoming payload.
    owner = conn.execute(
        "SELECT m.client_id, m.name, COALESCE(NULLIF(c.company,''),c.name) AS client_label "
        "FROM machines m JOIN clients c ON c.id=m.client_id WHERE m.id=%s",
        (machine_id,),
    ).fetchone()
    if not owner or int(_value(owner, "client_id", -1)) != claimed_client_id:
        raise PermissionError("Máquina inexistente ou cliente não corresponde ao proprietário atual.")
    client_id = int(_value(owner, "client_id"))
    machine_name = str(_value(owner, "name", ""))
    client_label = str(_value(owner, "client_label", ""))

    active = conn.execute(
        "SELECT id,ticket_id,last_status,notification_rule_id FROM monitoring_ticket_links "
        "WHERE client_id=%s AND machine_id=%s AND target_kind=%s AND target_key=%s AND closed_at='' "
        "FOR UPDATE",
        (client_id, machine_id, kind, target_key),
    ).fetchone()

    if old == new:
        return int(_value(active, "ticket_id")) if active else None

    # An active link was created only after its opening rule authorized ticket
    # management. Recovery must still close that incident even if the current
    # notification rule no longer matches or no longer permits new tickets.
    if new != "OK" and not manage_tickets:
        return None

    material = "|".join((str(transition_id), str(machine_id), kind, target_key, old, new, rule_id))
    transition_key = hashlib.sha256(material.encode("utf-8")).hexdigest()

    if new == "OK":
        if not active or not close_on_ok:
            return None
        link_id = int(_value(active, "id"))
        ticket_id = int(_value(active, "ticket_id"))
        # Transition-key uniqueness makes replayed ingest harmless.
        inserted = conn.execute(
            "INSERT INTO monitoring_ticket_events(link_id,transition_key,previous_status,new_status,notification_rule_id,details,created_at) "
            "VALUES(%s,%s,%s,%s,%s,%s,%s) ON CONFLICT(transition_key) DO NOTHING RETURNING id",
            (link_id, transition_key, old, new, rule_id, str(details or "")[:4000], stamp),
        ).fetchone()
        if inserted:
            conn.execute("UPDATE monitoring_ticket_links SET last_status='OK',notification_rule_id=%s,updated_at=%s,closed_at=%s WHERE id=%s AND closed_at=''", (rule_id, stamp, stamp, link_id))
            conn.execute("UPDATE tickets SET status='Fechado',resolved_at=%s,updated_at=%s WHERE id=%s AND status NOT IN ('Fechado','Cancelado')", (stamp, stamp, ticket_id))
            _history(conn, ticket_id, "monitoring_recovery", old, "OK", _event_text(client_label, machine_name, kind, target, rule_id, details), stamp)
        return ticket_id

    if new not in OPEN_STATES:
        # Security events are deliberately not treated as auto-resolving incident
        # targets until the monitored system provides an explicit resolution state.
        return int(_value(active, "ticket_id")) if active else None

    if active:
        link_id = int(_value(active, "id"))
        ticket_id = int(_value(active, "ticket_id"))
        inserted = conn.execute(
            "INSERT INTO monitoring_ticket_events(link_id,transition_key,previous_status,new_status,notification_rule_id,details,created_at) "
            "VALUES(%s,%s,%s,%s,%s,%s,%s) ON CONFLICT(transition_key) DO NOTHING RETURNING id",
            (link_id, transition_key, old, new, rule_id, str(details or "")[:4000], stamp),
        ).fetchone()
        if inserted:
            conn.execute("UPDATE monitoring_ticket_links SET last_status=%s,notification_rule_id=%s,updated_at=%s WHERE id=%s AND closed_at=''", (new, rule_id, stamp, link_id))
            conn.execute("UPDATE tickets SET status=CASE WHEN status IN ('Fechado','Resolvido') THEN 'Em andamento' ELSE status END,priority=%s,updated_at=%s WHERE id=%s AND status<>'Cancelado'", (PRIORITY[new], stamp, ticket_id))
            _history(conn, ticket_id, "monitoring_state_change", old, new, _event_text(client_label, machine_name, kind, target, rule_id, details), stamp)
        return ticket_id

    allowed_kinds = {str(value).strip().lower() for value in auto_open_target_kinds} if auto_open_target_kinds is not None else None
    allowed_states = {str(value).strip().upper() for value in auto_open_states} if auto_open_states is not None else OPEN_STATES
    if not notification_eligible:
        return None
    if allowed_kinds is not None and kind not in allowed_kinds:
        return None
    if new not in allowed_states or (auto_open_only_from_ok and old != "OK"):
        return None
    subject = f"[Monitoramento] {target}: {new}"[:200]
    description = (
        f"Chamado aberto automaticamente pelo monitoramento.\nCliente: {client_label}\n"
        f"Host: {machine_name} (ID {machine_id})\nAlvo: {kind} · {target}\n"
        f"Transição: {old} → {new}\nRegra de notificação: {rule_id}\n"
        f"Data/hora do servidor: {stamp}\n\n{str(details or '')}"
    )[:8000]
    ticket_row = conn.execute(
        "INSERT INTO tickets(client_id,machine_id,requester_name,requester_email,subject,description,status,priority,source,categorization,categorization_note,created_by,created_at,updated_at) "
        "VALUES(%s,%s,%s,'',%s,%s,'Novo',%s,'Manual','Monitoramento automático',%s,%s,%s,%s) RETURNING id",
        (client_id, machine_id, ACTOR, subject, description, PRIORITY[new], f"target={kind}:{target}; rule={rule_id}", ACTOR, stamp, stamp),
    ).fetchone()
    ticket_id = int(_value(ticket_row, "id"))
    link_row = conn.execute(
        "INSERT INTO monitoring_ticket_links(client_id,machine_id,target_kind,target_key,target_name,ticket_id,last_status,notification_rule_id,created_at,updated_at) "
        "VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) ON CONFLICT (client_id,machine_id,target_kind,target_key) WHERE closed_at='' DO UPDATE SET updated_at=EXCLUDED.updated_at RETURNING id,ticket_id",
        (client_id, machine_id, kind, target_key, target, ticket_id, new, rule_id, stamp, stamp),
    ).fetchone()
    # If a racing worker won the unique insert, use its ticket and retire the
    # redundant candidate ticket rather than leaving duplicates.
    actual_ticket_id = int(_value(link_row, "ticket_id"))
    link_id = int(_value(link_row, "id"))
    if actual_ticket_id != ticket_id:
        conn.execute("UPDATE tickets SET status='Cancelado',updated_at=%s WHERE id=%s", (stamp, ticket_id))
        ticket_id = actual_ticket_id
    conn.execute(
        "INSERT INTO monitoring_ticket_events(link_id,transition_key,previous_status,new_status,notification_rule_id,details,created_at) VALUES(%s,%s,%s,%s,%s,%s,%s) ON CONFLICT(transition_key) DO NOTHING",
        (link_id, transition_key, old, new, rule_id, str(details or "")[:4000], stamp),
    )
    _history(conn, ticket_id, "monitoring_opened", old, new, _event_text(client_label, machine_name, kind, target, rule_id, details), stamp)
    return ticket_id


def _event_text(client: str, host: str, kind: str, target: str, rule: str, details: str) -> str:
    data = {"cliente": client, "host": host, "tipo_alvo": kind, "alvo": target, "regra": rule, "detalhes": str(details or "")[:4000]}
    return json.dumps(data, ensure_ascii=False, separators=(",", ":"))


def _history(conn: Any, ticket_id: int, event_type: str, old: str, new: str, note: str, stamp: str) -> None:
    conn.execute(
        "INSERT INTO ticket_history(ticket_id,event_type,old_value,new_value,actor,created_at,entry_kind) VALUES(%s,%s,%s,%s,%s,%s,'system')",
        (ticket_id, event_type, old, new, ACTOR, stamp),
    )
