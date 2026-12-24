# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Helpers for administrator-defined ticket fields and reusable customer replies.

Database schema is created by the application's fresh-install bootstrap.
"""
from __future__ import annotations

import re
from typing import Any

ALLOWED_VARIABLES = {
    "chamado": "Número do chamado",
    "assunto": "Assunto",
    "solicitante": "Nome do solicitante",
    "cliente": "Cliente",
    "maquina": "Máquina",
    "status": "Status",
    "prioridade": "Prioridade",
    "resolucao": "Resolução/descrição",
    "categoria": "Classificação do chamado (campos encadeados)",
    "email_solicitante": "E-mail do solicitante",
}
_TOKEN_RE = re.compile(r"\[([a-zA-Z_][a-zA-Z0-9_]*)\]")

DEFAULT_REPLY_TEMPLATES = (
    {
        "name": "Chamado Cancelado",
        "status": "Cancelado",
        "body": (
            "Olá [cliente], tudo bem?\n\n"
            "Seu chamado com o Assunto: [assunto] e número: #[chamado] foi cancelado pois foi aberto erroneamente ou por duplicidade a outra ocorrência.\n\n"
            "Qualquer dúvida estamos à disposição.\n\n"
            "Até logo!"
        ),
    },
    {
        "name": "Finalizado com Sucesso",
        "status": "Resolvido",
        "body": (
            "Olá [cliente], tudo bem?\n\n"
            "Seu chamado com o Assunto: [assunto] e número: #[chamado] foi finalizado com sucesso.\n\n"
            "Para qualquer dúvida, entre em contato com nossa equipe.\n\n"
            "Obrigado!"
        ),
    },
    {
        "name": "Chamado Pendente",
        "status": "Em andamento",
        "body": (
            "Olá [cliente], tudo bem?\n\n"
            "Seu chamado com o Assunto: [assunto] e número: #[chamado] está pendente com nossa equipe.\n\n"
            "Assim que possível entraremos em contato.\n\n"
            "Até logo."
        ),
    },
    {
        "name": "Chamado Transferido",
        "status": "Em triagem",
        "body": (
            "Olá [cliente], tudo bem?\n\n"
            "Seu chamado com o Assunto: [assunto] e número: #[chamado] foi transferido para o responsável.\n\n"
            "Qualquer dúvida estamos à disposição.\n\n"
            "Até logo!"
        ),
    },
)


def validate_field_name(value: str) -> str:
    value = " ".join(str(value or "").split()).strip()
    if not value or len(value) > 100:
        raise ValueError("O nome do campo deve conter de 1 a 100 caracteres.")
    return value


def validate_option(value: str) -> str:
    value = " ".join(str(value or "").split()).strip()
    if not value or len(value) > 200:
        raise ValueError("A opção deve conter de 1 a 200 caracteres.")
    return value


def validate_template(name: str, body: str) -> tuple[str, str]:
    name = " ".join(str(name or "").split()).strip()
    body = str(body or "").strip()
    if not name or len(name) > 120:
        raise ValueError("O nome do modelo deve conter de 1 a 120 caracteres.")
    if not body or len(body) > 10000:
        raise ValueError("O texto do modelo deve conter de 1 a 10.000 caracteres.")
    unknown = sorted({token for token in _TOKEN_RE.findall(body) if token not in ALLOWED_VARIABLES})
    if unknown:
        raise ValueError("Variáveis não permitidas: " + ", ".join(f"[{item}]" for item in unknown))
    return name, body


def render_template(body: str, values: dict[str, Any]) -> str:
    """Substitute only the allowlisted tokens; unknown tokens are rejected."""
    text = str(body or "")
    unknown = sorted({token for token in _TOKEN_RE.findall(text) if token not in ALLOWED_VARIABLES})
    if unknown:
        raise ValueError("O modelo contém variáveis desconhecidas.")
    return _TOKEN_RE.sub(lambda match: str(values.get(match.group(1), "") or ""), text)


def build_field_tree(fields: list[dict], options: list[dict]) -> list[dict]:
    """Return ordered field objects with options grouped by parent option ID."""
    by_field: dict[int, list[dict]] = {}
    for option in options:
        by_field.setdefault(int(option["field_id"]), []).append(dict(option))
    result = []
    for field in fields:
        item = dict(field)
        field_options = by_field.get(int(field["id"]), [])
        item["options"] = field_options
        item["children"] = [child for child in fields if child.get("parent_field_id") == field["id"]]
        result.append(item)
    return result


def validate_selected_options(fields: list[dict], selected: dict[int, int | None]) -> dict[int, dict]:
    """Validate selections and parent-option dependency on the server side."""
    field_by_id = {int(row["id"]): row for row in fields}
    option_by_id = {int(opt["id"]): opt for row in fields for opt in row.get("options", [])}
    chosen: dict[int, dict] = {}
    for field in fields:
        field_id = int(field["id"])
        option_id = selected.get(field_id)
        if option_id is None:
            continue
        option = option_by_id.get(int(option_id))
        if not option or int(option["field_id"]) != field_id or not option.get("enabled", True):
            raise ValueError("Uma opção escolhida não pertence ao campo ou está desativada.")
        parent_field_id = field.get("parent_field_id")
        expected_parent = None
        if parent_field_id is not None:
            parent = chosen.get(int(parent_field_id))
            if not parent:
                raise ValueError("Selecione o campo superior antes de preencher o campo dependente.")
            expected_parent = int(parent["option_id"])
        if option.get("parent_option_id") != expected_parent:
            raise ValueError("A opção selecionada não corresponde à escolha do campo superior.")
        chosen[field_id] = {"option_id": int(option_id), "label": str(option["label"]), "value": str(option["value"])}
    return chosen


def interpolate_ticket_reply(body: str, ticket: dict, client_name: str = "", machine_name: str = "", classification: str = "") -> str:
    values = {
        "chamado": ticket.get("id", ""), "assunto": ticket.get("subject", ""),
        "solicitante": ticket.get("requester_name", ""), "cliente": client_name,
        "maquina": machine_name, "status": ticket.get("status", ""),
        "prioridade": ticket.get("priority", ""), "resolucao": ticket.get("description", ""),
        "categoria": classification, "email_solicitante": ticket.get("requester_email", ""),
    }
    return render_template(body, values)
