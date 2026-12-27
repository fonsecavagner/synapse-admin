# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Códigos internos gravados no banco e rótulos exibidos (preparação da tradução).

Regra: o banco guarda sempre o **código** (valor imutável, aqui escrito em português
por ser o idioma de origem). Telas, e-mails, Telegram e PDFs exibem o **rótulo**,
obtido por ``*_label(code)``. Quando a tradução do sistema for ativada, somente os
dicionários ``*_LABELS`` mudam; nenhum dado gravado é alterado.

Valores que vêm da interface (selectbox, radio, e-mail, API) devem passar por
``coerce_*`` antes de serem gravados, para que um rótulo traduzido nunca entre no
banco no lugar do código.
"""
from __future__ import annotations

from typing import Any, Iterable

# ---------------------------------------------------------------------------
# Chamados
# ---------------------------------------------------------------------------
TICKET_STATUS_NEW = "Novo"
TICKET_STATUS_TRIAGE = "Em triagem"
TICKET_STATUS_IN_PROGRESS = "Em andamento"
TICKET_STATUS_WAITING_CLIENT = "Aguardando cliente"  # legado: aceito, não oferecido
TICKET_STATUS_RESOLVED = "Resolvido"
TICKET_STATUS_CLOSED = "Fechado"
TICKET_STATUS_CANCELED = "Cancelado"
TICKET_STATUS_CODES: tuple[str, ...] = (
    TICKET_STATUS_NEW, TICKET_STATUS_TRIAGE, TICKET_STATUS_IN_PROGRESS, TICKET_STATUS_WAITING_CLIENT,
    TICKET_STATUS_RESOLVED, TICKET_STATUS_CLOSED, TICKET_STATUS_CANCELED,
)
# Opções oferecidas nos seletores da interface (códigos; a ordem é a exibida).
TICKET_STATUS_SELECTABLE: tuple[str, ...] = (
    TICKET_STATUS_NEW, TICKET_STATUS_TRIAGE, TICKET_STATUS_IN_PROGRESS,
    TICKET_STATUS_RESOLVED, TICKET_STATUS_CLOSED, TICKET_STATUS_CANCELED,
)
TICKET_STATUS_ACTIVE: tuple[str, ...] = (TICKET_STATUS_NEW, TICKET_STATUS_TRIAGE, TICKET_STATUS_IN_PROGRESS,
                                         TICKET_STATUS_WAITING_CLIENT)
TICKET_STATUS_TERMINAL: tuple[str, ...] = (TICKET_STATUS_RESOLVED, TICKET_STATUS_CLOSED, TICKET_STATUS_CANCELED)
TICKET_STATUS_READ_ONLY: tuple[str, ...] = (TICKET_STATUS_RESOLVED, TICKET_STATUS_CLOSED)
# Rótulos exibidos (pt-BR; substituídos pelo catálogo de tradução na etapa de i18n).
TICKET_STATUS_LABELS: dict[str, str] = {code: code for code in TICKET_STATUS_CODES}


def ticket_status_label(code: Any) -> str:
    """Rótulo exibível para um código de status de chamado (desconhecido volta como está)."""
    text = str(code or "")
    return TICKET_STATUS_LABELS.get(text, text)


def coerce_ticket_status(value: Any, allowed: Iterable[str] | None = None,
                         default: str = TICKET_STATUS_NEW) -> str:
    """Converte rótulo ou código em código gravável; fora da lista permitida → ``default``."""
    allowed_set = set(allowed) if allowed is not None else set(TICKET_STATUS_CODES)
    text = str(value or "")
    if text in allowed_set:
        return text
    for code, label in TICKET_STATUS_LABELS.items():
        if text == label and code in allowed_set:
            return code
    return default


# ---------------------------------------------------------------------------
# Atividades do chamado
# ---------------------------------------------------------------------------
ACTIVITY_MODE_TICKET = "Atividade do chamado"
ACTIVITY_MODE_MACHINE = "Atividade de máquina executada"
ACTIVITY_MODE_CODES: tuple[str, ...] = (ACTIVITY_MODE_TICKET, ACTIVITY_MODE_MACHINE)
ACTIVITY_MODE_LABELS: dict[str, str] = {code: code for code in ACTIVITY_MODE_CODES}


def activity_mode_label(code: Any) -> str:
    text = str(code or "")
    return ACTIVITY_MODE_LABELS.get(text, text)


# ---------------------------------------------------------------------------
# Classificação automática de chamados por e-mail
# ---------------------------------------------------------------------------
CATEGORY_STATUS_RULE = "Automática por regra"
CATEGORY_STATUS_DOMAIN = "Automática por domínio"
CATEGORY_STATUS_AMBIGUOUS = "Ambígua"
CATEGORY_STATUS_NONE = "Sem categorização"
CATEGORY_STATUS_LABELS: dict[str, str] = {
    code: code for code in (CATEGORY_STATUS_RULE, CATEGORY_STATUS_DOMAIN, CATEGORY_STATUS_AMBIGUOUS,
                            CATEGORY_STATUS_NONE)
}


def category_status_label(code: Any) -> str:
    text = str(code or "")
    return CATEGORY_STATUS_LABELS.get(text, text)


# ---------------------------------------------------------------------------
# Autoauditoria de segurança do sistema
# ---------------------------------------------------------------------------
AUDIT_RESULT_OK = "OK"
AUDIT_RESULT_WARN = "Atenção"
AUDIT_RESULT_ERROR = "Erro"
AUDIT_RESULT_LABELS: dict[str, str] = {c: c for c in (AUDIT_RESULT_OK, AUDIT_RESULT_WARN, AUDIT_RESULT_ERROR)}


def audit_result_label(code: Any) -> str:
    text = str(code or "")
    return AUDIT_RESULT_LABELS.get(text, text)


# ---------------------------------------------------------------------------
# Limite de métrica de plugin violado (telemetria)
# ---------------------------------------------------------------------------
METRIC_BREACH_CRIT = "crítico"
METRIC_BREACH_WARN = "alerta"


# ---------------------------------------------------------------------------
# CRM · oportunidades
# ---------------------------------------------------------------------------
CRM_STAGES: tuple[str, ...] = ("Novo", "Qualificação", "Proposta", "Negociação", "Ganho", "Perdido")
CRM_STAGE_LABELS: dict[str, str] = {code: code for code in CRM_STAGES}


def crm_stage_label(code: Any) -> str:
    text = str(code or "")
    return CRM_STAGE_LABELS.get(text, text)


def coerce_crm_stage(value: Any, default: str = CRM_STAGES[0]) -> str:
    text = str(value or "")
    if text in CRM_STAGES:
        return text
    for code, label in CRM_STAGE_LABELS.items():
        if text == label:
            return code
    return default


# ---------------------------------------------------------------------------
# Financeiro · faturas e propostas
# ---------------------------------------------------------------------------
INVOICE_STATUS_CODES: tuple[str, ...] = ("Rascunho", "A emitir manualmente", "Emitida", "Paga", "Cancelada")
INVOICE_STATUS_LABELS: dict[str, str] = {code: code for code in INVOICE_STATUS_CODES}


def invoice_status_label(code: Any) -> str:
    text = str(code or "")
    return INVOICE_STATUS_LABELS.get(text, text)


def coerce_invoice_status(value: Any, default: str = INVOICE_STATUS_CODES[0]) -> str:
    text = str(value or "")
    if text in INVOICE_STATUS_CODES:
        return text
    for code, label in INVOICE_STATUS_LABELS.items():
        if text == label:
            return code
    return default
