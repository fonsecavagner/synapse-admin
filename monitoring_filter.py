# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Filtro global de cliente e inventário unificado da Monitoração.

Um único critério de contagem (hosts com agente + alvos SNMP) e um único
filtro de cliente, compartilhado por todas as abas de Monitoração e pelos
relatórios. As funções são puras, exceto as duas de preferência por usuário,
que recebem a conexão aberta pelo chamador.
"""
from __future__ import annotations

from typing import Any
from collections.abc import Iterable

ALL_CLIENTS_LABEL = "Todos os clientes"
GLOBAL_FILTER_KEY = "mon_global_client"
GLOBAL_FILTER_PERSISTENCE_KEY = "monitoring_client_filter"

# Rótulos padronizados de estado (Atenção/Crítico em vez de WARN/CRIT).
STATUS_LABELS: dict[str, str] = {
    "OK": "OK",
    "WARN": "Atenção",
    "CRIT": "Crítico",
    "OFFLINE": "Offline",
    "PENDING": "Aguardando pareamento",
    "REVOKED": "Chave revogada",
    "UNKNOWN": "Sem dado",
}
STATUS_ALL = "Todos"
STATUS_FILTER_OPTIONS = [STATUS_ALL, *STATUS_LABELS.values()]
_LABEL_TO_CODE = {label: code for code, label in STATUS_LABELS.items()}


def status_label(code: Any) -> str:
    """Rótulo legível do estado; valores desconhecidos viram 'Sem dado'."""
    return STATUS_LABELS.get(str(code or "").upper(), STATUS_LABELS["UNKNOWN"])


def status_code(label: Any) -> str | None:
    """Converte o rótulo do filtro em código; 'Todos' retorna None."""
    if not label or label == STATUS_ALL:
        return None
    return _LABEL_TO_CODE.get(str(label), str(label).upper())


def normalize_host_status(value: Any) -> str:
    code = str(value or "").strip().upper()
    return code if code in STATUS_LABELS else "UNKNOWN"


def monitored_client_labels(
    enriched: Iterable[dict[str, Any]], snmp_rows: Iterable[dict[str, Any]]
) -> list[str]:
    """Clientes com pelo menos um host com agente ou alvo SNMP, em ordem alfabética."""
    labels = {str(m.get("client_label") or "").strip() for m in enriched}
    labels |= {str(s.get("client_label") or "").strip() for s in snmp_rows}
    labels.discard("")
    return sorted(labels, key=str.casefold)


def client_filter_options(labels: list[str]) -> list[str]:
    """Inclui 'Todos os clientes' apenas quando há mais de um cliente acessível."""
    return ([ALL_CLIENTS_LABEL] if len(labels) > 1 else []) + list(labels)


def resolve_client_filter(choice: Any, options: list[str]) -> str | None:
    """Valida a escolha; se ela não existir mais, abre no primeiro cliente.

    Retorna None somente quando o usuário escolheu 'Todos os clientes'.
    """
    clients = [opt for opt in options if opt != ALL_CLIENTS_LABEL]
    if choice == ALL_CLIENTS_LABEL and ALL_CLIENTS_LABEL in options:
        return None
    if choice in clients:
        return str(choice)
    return clients[0] if clients else None


def client_ids_for_label(
    label: str | None, enriched: Iterable[dict[str, Any]], snmp_rows: Iterable[dict[str, Any]]
) -> set[int] | None:
    """IDs de cliente correspondentes ao rótulo (None = todos)."""
    if label is None:
        return None
    ids = {int(m.get("client_id") or 0) for m in enriched if str(m.get("client_label") or "") == label}
    ids |= {int(s.get("client_id") or 0) for s in snmp_rows if str(s.get("client_label") or "") == label}
    ids.discard(0)
    return ids


def filter_monitoring_snapshot(
    enriched: list[dict[str, Any]],
    snmp_rows: list[dict[str, Any]],
    client_label: str | None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Aplica o filtro global à lista de hosts com agente e de alvos SNMP."""
    if client_label is None:
        return list(enriched), list(snmp_rows)
    return (
        [m for m in enriched if str(m.get("client_label") or "") == client_label],
        [s for s in snmp_rows if str(s.get("client_label") or "") == client_label],
    )


def unified_monitoring_hosts(
    enriched: Iterable[dict[str, Any]],
    snmp_rows: Iterable[dict[str, Any]],
    *,
    client_label: str | None = None,
    status_label_filter: str = STATUS_ALL,
) -> list[dict[str, Any]]:
    """Hosts monitorados com um único critério: agentes + alvos SNMP.

    Cada host recebe ``kind`` ('agent' ou 'snmp'), ``status`` normalizado e
    ``client_label``, permitindo as mesmas contagens e os mesmos filtros em
    todas as abas.
    """
    wanted = status_code(status_label_filter)
    hosts: list[dict[str, Any]] = []
    for machine in enriched:
        label = str(machine.get("client_label") or "")
        if client_label is not None and label != client_label:
            continue
        status = normalize_host_status(machine.get("effective_status"))
        if wanted and status != wanted:
            continue
        hosts.append({
            "kind": "agent",
            "key": f"agent:{int(machine.get('machine_id') or 0)}",
            "name": str(machine.get("machine_name") or "Máquina"),
            "client_label": label,
            "client_id": int(machine.get("client_id") or 0),
            "machine_id": int(machine.get("machine_id") or 0),
            "collector_machine_id": int(machine.get("machine_id") or 0),
            "status": status,
            "record": machine,
        })
    for target in snmp_rows:
        label = str(target.get("client_label") or "")
        if client_label is not None and label != client_label:
            continue
        status = normalize_host_status(target.get("status"))
        if wanted and status != wanted:
            continue
        hosts.append({
            "kind": "snmp",
            "key": f"snmp:{int(target.get('collector_machine_id') or 0)}:{target.get('target_name')}:{target.get('target_host')}",
            "name": str(target.get("target_name") or target.get("target_host") or "Alvo SNMP"),
            "client_label": label,
            "client_id": int(target.get("client_id") or 0),
            "machine_id": int(target.get("target_machine_id") or 0),
            "collector_machine_id": int(target.get("collector_machine_id") or 0),
            "status": status,
            "record": target,
        })
    hosts.sort(key=lambda h: (h["client_label"].casefold(), h["kind"] != "agent", h["name"].casefold()))
    return hosts


def monitoring_status_counts(hosts: Iterable[dict[str, Any]]) -> dict[str, int]:
    """Contagem por estado com todas as chaves sempre presentes."""
    counts = {code: 0 for code in STATUS_LABELS}
    for host in hosts:
        counts[normalize_host_status(host.get("status"))] += 1
    return counts


def monitoring_counts_by_client(hosts: Iterable[dict[str, Any]]) -> dict[str, dict[str, int]]:
    grouped: dict[str, dict[str, int]] = {}
    for host in hosts:
        grouped.setdefault(str(host.get("client_label") or "Cliente"), {code: 0 for code in STATUS_LABELS})
    for host in hosts:
        grouped[str(host.get("client_label") or "Cliente")][normalize_host_status(host.get("status"))] += 1
    return grouped


def load_user_client_filter(conn: Any, username: str) -> str | None:
    """Última escolha do usuário ('Todos os clientes' ou nome do cliente)."""
    row = conn.execute(
        "SELECT client_filter FROM monitoring_user_preferences WHERE username=%s",
        (str(username or ""),),
    ).fetchone()
    if not row:
        return None
    value = row[0] if not hasattr(row, "keys") else row["client_filter"]
    return str(value) if value not in (None, "") else None


def save_user_client_filter(conn: Any, username: str, client_filter: str | None, updated_at: str) -> None:
    conn.execute(
        """INSERT INTO monitoring_user_preferences(username, client_filter, updated_at)
           VALUES(%s,%s,%s) ON CONFLICT(username) DO UPDATE SET
           client_filter=excluded.client_filter, updated_at=excluded.updated_at""",
        (str(username or ""), ALL_CLIENTS_LABEL if client_filter is None else str(client_filter), str(updated_at)),
    )
