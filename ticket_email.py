# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Utilities for deterministic email triage, IMAP intake and post-commit mailbox processing."""
from __future__ import annotations

from domain_codes import (CATEGORY_STATUS_AMBIGUOUS, CATEGORY_STATUS_DOMAIN, CATEGORY_STATUS_NONE,
                          CATEGORY_STATUS_RULE)

import email
import email.errors
import hashlib
import html
import imaplib
import ipaddress
import logging
import re
import ssl
from email import policy
from email.utils import parseaddr
from urllib.parse import urlsplit

from finance_integrations import _fetch_oauth_access_token
from ticket_history import ticket_is_read_only
import ticket_attachments

logger = logging.getLogger("synapse.ticket_email")

MAX_MESSAGE_BYTES = 16 * 1024 * 1024
MAX_BODY_CHARS = 8_000
MAX_EMAILS_PER_SYNC = 100
PROCESSED_MAILBOX_FOLDER = "Chamados Processados"
# Anexos recebidos por e-mail passam pela mesma validação do upload manual
# (tipo, tamanho e conteúdo). O total por sincronização limita a memória do lote.
MAX_EMAIL_ATTACHMENTS = 20
MAX_SYNC_ATTACHMENT_BYTES = 64 * 1024 * 1024
_INLINE_IMAGE_EXTENSIONS = {"image/png": ".png", "image/jpeg": ".jpg", "image/gif": ".gif", "image/webp": ".webp", "image/bmp": ".bmp"}
ATTACHMENT_NOTE_CHARS = 1_000


def normalize_domain(value: str) -> str:
    raw = (value or "").strip().lower().rstrip(".")
    if raw.startswith("@"):
        raw = raw[1:]
    if not raw or len(raw) > 253 or any(ch.isspace() for ch in raw) or any(ch in raw for ch in "/:@"):
        raise ValueError(f"Domínio inválido: {value!r}")
    try:
        ascii_domain = raw.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError(f"Domínio inválido: {value!r}") from exc
    labels = ascii_domain.split(".")
    if len(labels) < 2 or any(not label or len(label) > 63 or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label) for label in labels):
        raise ValueError(f"Domínio inválido: {value!r}")
    return ascii_domain


def normalize_client_domains(value: str) -> list[str]:
    domains = []
    for candidate in re.split(r"[\s,;]+", (value or "").strip()):
        if candidate:
            normalized = normalize_domain(candidate)
            if normalized not in domains:
                domains.append(normalized)
    if len(domains) > 50:
        raise ValueError("Cada cliente pode cadastrar no máximo 50 domínios.")
    return domains


def sender_domain(address: str) -> str:
    _, parsed = parseaddr(address or "")
    if parsed.count("@") != 1:
        return ""
    try:
        return normalize_domain(parsed.rsplit("@", 1)[1])
    except ValueError:
        return ""


def normalize_sender_address(value: str) -> str:
    """Return the bare, case-folded address of a From/Reply-To header value."""
    _, address = parseaddr(str(value or ""))
    address = (address or "").strip()
    if address.count("@") != 1 or address.startswith("@") or address.endswith("@"):
        return ""
    return address.casefold()


def match_client_domain(sender: str, clients: list[dict]) -> tuple[int | None, str]:
    domain = sender_domain(sender)
    if not domain:
        return None, CATEGORY_STATUS_NONE
    matched_ids = set()
    for client in clients:
        for configured in client.get("domains", []):
            try:
                normalized = normalize_domain(configured)
            except ValueError:
                continue
            if domain == normalized or domain.endswith("." + normalized):
                matched_ids.add(int(client["id"]))
    if len(matched_ids) == 1:
        return next(iter(matched_ids)), CATEGORY_STATUS_DOMAIN
    if len(matched_ids) > 1:
        return None, CATEGORY_STATUS_AMBIGUOUS
    return None, CATEGORY_STATUS_NONE


CLASSIFICATION_RULE_TYPES = {
    "email_exact",
    "email_regex",
    "domain",
    "domain_regex",
    "subject_exact",
    "subject_contains",
    "subject_regex",
    "body_exact",
    "body_contains",
    "body_regex",
}

# Como combinar os critérios de uma regra: "all" = E (todos), "any" = OU (qualquer um).
CLASSIFICATION_MATCH_MODES = {"all", "any"}


def _validate_safe_regex(pattern: str) -> str:
    """Allow a deliberately small, linear-time regex subset (one quantifier; no groups/alternation)."""
    if len(pattern) > 256 or any(ord(ch) < 32 for ch in pattern):
        raise ValueError("Regex deve ter até 256 caracteres e não pode conter controles.")
    if any(ch in pattern for ch in "()|"):
        raise ValueError("Regex não aceita grupos nem alternância; use uma expressão simples.")
    quantifiers = 0
    escaped = False
    in_class = False
    for index, char in enumerate(pattern):
        if escaped:
            escaped = False
            continue
        if char == "\\":
            escaped = True
            continue
        if char == "[":
            in_class = True
        elif char == "]":
            in_class = False
        elif not in_class and char in "*+?{":
            quantifiers += 1
            if quantifiers > 1:
                raise ValueError("Regex aceita no máximo um quantificador para evitar padrões lentos.")
            if char == "{":
                close = pattern.find("}", index + 1)
                if close < 0 or not re.fullmatch(r"\d{1,4}(?:,\d{0,4})?", pattern[index + 1:close]):
                    raise ValueError("Quantificador de regex inválido ou sem limite.")
                bounds = [int(item) for item in pattern[index + 1:close].split(",") if item]
                if any(bound > 1000 for bound in bounds):
                    raise ValueError("Limite de repetição regex deve ser no máximo 1000.")
        elif not in_class and char == "}":
            continue
    if escaped or in_class:
        raise ValueError("Regex incompleta.")
    try:
        re.compile(pattern, re.IGNORECASE)
    except re.error as exc:
        raise ValueError("Regex inválida.") from exc
    return pattern


def _normalize_classification_condition(condition: dict) -> dict:
    if not isinstance(condition, dict):
        raise ValueError("Cada critério precisa ser um objeto.")
    match_type = str(condition.get("match_type") or "").strip()
    value = str(condition.get("value") or "").strip()
    if match_type not in CLASSIFICATION_RULE_TYPES:
        raise ValueError("Critério de classificação inválido.")
    if not value:
        raise ValueError("Informe um valor para cada critério da regra.")
    if len(value) > 1000:
        raise ValueError("Cada valor de comparação deve ter até 1.000 caracteres.")
    if match_type.endswith("_regex"):
        value = _validate_safe_regex(value)
        return {"match_type": match_type, "value": value}
    if match_type == "email_exact":
        sender_name, address = parseaddr(value)
        if sender_name or address.casefold() != value.casefold() or address.count("@") != 1:
            raise ValueError("Informe um endereço de e-mail completo válido.")
        local, domain = address.rsplit("@", 1)
        if not local or len(local) > 64:
            raise ValueError("Informe um endereço de e-mail completo válido.")
        value = f"{local.casefold()}@{normalize_domain(domain)}"
    elif match_type == "domain":
        value = normalize_domain(value)
    else:
        value = value.casefold()
    return {"match_type": match_type, "value": value}


def validate_email_classification_rule(rule: dict) -> dict:
    """Normalize one rule; by default all conditions must match ("all"/E).

    match_mode="any" (OU) makes the rule match when at least one condition
    matches. Legacy rules without match_mode remain "all".
    """
    if not isinstance(rule, dict):
        raise ValueError("A regra de classificação deve ser um objeto.")
    rule_id = str(rule.get("id") or "").strip()[:80]
    name = str(rule.get("name") or "").strip()[:100]
    raw_conditions = rule.get("conditions")
    if raw_conditions is None:
        raw_conditions = [{"match_type": rule.get("match_type"), "value": rule.get("value")}]
    if not isinstance(raw_conditions, list) or not 1 <= len(raw_conditions) <= 10:
        raise ValueError("A regra deve conter de 1 a 10 critérios de comparação.")
    conditions = [_normalize_classification_condition(condition) for condition in raw_conditions]
    try:
        client_id = int(rule.get("client_id"))
        sort_order = int(rule.get("sort_order", 0))
    except (TypeError, ValueError):
        raise ValueError("Selecione um cliente válido para a regra.") from None
    if not rule_id or not name:
        raise ValueError("Informe um identificador e um nome para a regra.")
    if client_id < 1:
        raise ValueError("Selecione um cliente válido para a regra.")
    match_mode = str(rule.get("match_mode") or "all").strip().lower()
    if match_mode not in CLASSIFICATION_MATCH_MODES:
        raise ValueError("Selecione como combinar os itens de comparação (E ou OU).")
    first_condition = conditions[0]
    return {
        "id": rule_id,
        "name": name,
        "match_type": first_condition["match_type"],
        "value": first_condition["value"],
        "conditions": conditions,
        "match_mode": match_mode,
        "client_id": client_id,
        "sort_order": max(0, min(sort_order, 10000)),
        "enabled": bool(rule.get("enabled", True)),
    }


def classify_client_by_email_rules(message: dict, clients: list[dict], rules: list[dict]) -> tuple[int | None, str, str]:
    """Apply enabled rules; conflicting client targets remain unclassified for manual review."""
    client_ids = {int(client["id"]) for client in clients if client.get("id") is not None}
    valid_rules = []
    for raw_rule in rules if isinstance(rules, list) else []:
        try:
            rule = validate_email_classification_rule(raw_rule)
        except (TypeError, ValueError):
            continue
        if rule["enabled"] and rule["client_id"] in client_ids:
            valid_rules.append(rule)

    sender = str(message.get("sender_email") or "").strip()
    parsed_sender = normalize_sender_address(sender)
    domain = sender_domain(parsed_sender or sender)
    raw_subject = str(message.get("subject") or "").strip()
    subject = " ".join(raw_subject.casefold().split())
    # "RE: FWD: Erro na impressora" must match a rule written for "Erro na impressora".
    subject_normalized = normalize_email_subject(raw_subject)
    body = str(message.get("body") or "")[:MAX_BODY_CHARS].strip().casefold()
    matches = []
    for rule in sorted(valid_rules, key=lambda item: (item["sort_order"], item["id"])):
        combine_any = rule["match_mode"] == "any"
        matched = not combine_any  # OU começa falso e vira verdadeiro no primeiro critério atendido.
        for condition in rule["conditions"]:
            kind, value = condition["match_type"], condition["value"]
            condition_matched = (
                parsed_sender == value if kind == "email_exact" else
                _safe_regex_search(value, parsed_sender) if kind == "email_regex" else
                (domain == value or domain.endswith("." + value)) if kind == "domain" else
                _safe_regex_search(value, domain) if kind == "domain_regex" else
                (subject == value or subject_normalized == value) if kind == "subject_exact" else
                (value in subject or value in subject_normalized) if kind == "subject_contains" else
                _safe_regex_search(value, str(message.get("subject") or "")[:200]) if kind == "subject_regex" else
                body == value if kind == "body_exact" else
                value in body if kind == "body_contains" else
                _safe_regex_search(value, str(message.get("body") or "")[:MAX_BODY_CHARS]) if kind == "body_regex" else False
            )
            if not condition_matched and parsed_sender and kind.startswith("email_"):
                # Replies and contact forms sometimes carry an empty/odd From;
                # the Reply-To address is the real sender in those cases.
                reply_sender = normalize_sender_address(message.get("reply_to") or "")
                condition_matched = bool(reply_sender) and (
                    reply_sender == value if kind == "email_exact" else _safe_regex_search(value, reply_sender)
                )
            if combine_any:
                if condition_matched:
                    matched = True
                    break
            elif not condition_matched:
                matched = False
                break
        if matched:
            matches.append(rule)

    target_ids = {rule["client_id"] for rule in matches}
    if len(target_ids) == 1:
        return next(iter(target_ids)), CATEGORY_STATUS_RULE, "Regra administrativa de classificação aplicada."
    if len(target_ids) > 1:
        return None, CATEGORY_STATUS_AMBIGUOUS, "Regras correspondentes apontam para clientes diferentes; classifique manualmente."
    # No rule matched (or none exists): fall back to the domains registered on
    # the clients, using the same From -> Reply-To resolution as the rules.
    sender_for_domain = parsed_sender or normalize_sender_address(message.get("reply_to") or "")
    client_id, status = match_client_domain(sender_for_domain, clients)
    if client_id is not None:
        return client_id, status, "Domínio cadastrado no cliente aplicado como regra de domínio."
    if status == CATEGORY_STATUS_AMBIGUOUS:
        return None, status, "O domínio corresponde a mais de um cliente; classifique manualmente."
    return None, CATEGORY_STATUS_NONE, "Nenhuma regra correspondeu; classifique manualmente."


def _safe_regex_search(pattern: str, text: str) -> bool:
    # Patterns were restricted/compiled during validation; bound data sizes too.
    try:
        return re.search(pattern, str(text)[:MAX_BODY_CHARS], re.IGNORECASE) is not None
    except re.error:
        return False


def normalize_email_subject(value: str) -> str:
    subject = " ".join(str(value or "").casefold().split())
    while True:
        stripped = re.sub(
            r"^(?:(?:re|fw|fwd|enc)\s*:\s*|\[[^\]]{1,40}\]\s*|atualiza[cç][aã]o\s+do\s+chamado\s+#\d+\s*:\s*|ticket\s+update\s+#\d+\s*:\s*)",
            "", subject, count=1, flags=re.IGNORECASE,
        )
        if stripped == subject:
            break
        subject = stripped.strip()
    return subject[:200]


def format_ticket_reply_subject(ticket_id: int, subject: str) -> str:
    """Keep the language-neutral ticket token at the start, even for long subjects.

    The token ``[SA-#N]`` is accepted in any language; legacy subjects with
    ``[Chamado #N]`` are still recognized by ``extract_ticket_id_from_subject``.
    """
    prefix = f"[SA-#{int(ticket_id)}] "
    return prefix + str(subject or "").strip()[: max(0, 250 - len(prefix))]


def extract_ticket_id_from_subject(subject: str) -> int | None:
    """Extract only explicit ticket tokens in current or legacy subject formats."""
    text = str(subject or "")[:2000]
    patterns = (
        r"\[\s*sa-\s*#(\d{1,18})\s*\]",
        r"\[\s*chamado\s*#(\d{1,18})\s*\]",
        r"\batualiza[cç][aã]o\s+do\s+chamado\s*#(\d{1,18})\b",
        r"\bchamado\s*#(\d{1,18})\b",
    )
    found = {int(match.group(1)) for pattern in patterns for match in re.finditer(pattern, text, re.IGNORECASE)}
    return next(iter(found)) if len(found) == 1 else None


def _looks_like_reply_subject(value: str) -> bool:
    return bool(re.match(
        r"^\s*(?:(?:re|fw|fwd)\s*:|\[[^\]]{1,40}\]\s*re\s*:|atualiza[cç][aã]o\s+do\s+chamado\s+#\d+\s*:)\s*",
        str(value or ""), re.IGNORECASE,
    ))


def _safe_message_id(value, *, limit=500) -> str:
    """Accept one bounded RFC-style message identifier; reject header injection/noise."""
    raw = str(value or "").strip()
    if len(raw) > limit or any(ord(ch) < 33 or ord(ch) > 126 for ch in raw):
        return ""
    match = re.fullmatch(r"<?([A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,250}@[A-Za-z0-9.-]{1,240})>?", raw)
    if not match:
        return ""
    return "<" + match.group(1) + ">"


_REPLY_QUOTE_MARKERS = re.compile(
    r"^\s*(?:-{2,}\s*(?:original message|forwarded message|mensagem original|mensagem encaminhada)\s*-{2,}|"
    r"(?:on|em)\s+.{1,240}\s+(?:wrote|escreveu):|"
    r"(?:from|de|sent|enviado|to|para|subject|assunto):.*|_{5,})\s*$",
    re.IGNORECASE,
)


def _reply_text_key(value: str) -> str:
    return re.sub(r"\s+", " ", (value or "").replace("\u00a0", " ")).strip().casefold()


def extract_new_reply_content(body: str, previously_processed: list[str] | tuple[str, ...] = ()) -> str:
    """Keep only new reply text, removing common quote blocks and known repeats.

    The parser is deliberately conservative: it recognizes common mail-client
    quote separators, RFC-style quoted lines, and exact paragraphs already in
    the ticket description/history. It never alters the source message or stores
    a quote when no new content remains.
    """
    text = str(body or "")[:MAX_BODY_CHARS].replace("\r\n", "\n").replace("\r", "\n")
    kept = []
    for line in text.split("\n"):
        if _REPLY_QUOTE_MARKERS.match(line):
            break
        if re.match(r"^\s*>+", line):
            continue
        kept.append(line.rstrip())
    text = "\n".join(kept).strip()
    if not text:
        return ""

    prior_keys = set()
    for prior in previously_processed:
        prior = str(prior or "").strip()
        if not prior:
            continue
        prior_keys.add(_reply_text_key(prior))
        for paragraph in re.split(r"\n\s*\n|\n", prior):
            key = _reply_text_key(paragraph)
            if len(key) >= 3:
                prior_keys.add(key)

    # Remove exact previously stored lines/paragraphs even if the sender's
    # client omitted a visible quote header. Keep line breaks between new text.
    pieces = re.split(r"(\n\s*\n|\n)", text)
    filtered = []
    for piece in pieces:
        if piece.strip() and _reply_text_key(piece) in prior_keys:
            continue
        filtered.append(piece)
    text = "".join(filtered).strip()
    if _reply_text_key(text) in prior_keys:
        return ""
    return re.sub(r"\n{3,}", "\n\n", text)[:MAX_BODY_CHARS].strip()


def persist_incoming_tickets(conn, messages: list[dict], mailbox_key: str, clients: list[dict], timestamp: str, actor: str, audit_callback, movement_audit_callback=None, classification_rules=None) -> dict:
    """Persist parsed email as tickets in the caller's transaction; do not expose message bodies to audit."""
    if len(messages) > MAX_EMAILS_PER_SYNC:
        raise ValueError(f"A sincronização aceita no máximo {MAX_EMAILS_PER_SYNC} mensagens por execução.")
    created = duplicates = moved = empty_replies = 0
    created_tickets = []
    movements = []
    attachments_imported = 0
    attachment_budget = {"bytes": 0}
    history_columns = {row["column_name"] for row in conn.execute("SELECT column_name FROM information_schema.columns WHERE table_schema=current_schema() AND table_name=%s", ("ticket_history",))}
    has_entry_kind = "entry_kind" in history_columns
    ticket_columns = {row["column_name"] for row in conn.execute("SELECT column_name FROM information_schema.columns WHERE table_schema=current_schema() AND table_name=%s", ("tickets",))}
    has_updated_at = "updated_at" in ticket_columns
    for message in messages:
        message_id = _safe_message_id(message.get("message_id"), limit=500) or str(message.get("message_id", "")).strip()
        if not message_id:
            raise ValueError("Mensagem sem identificador para deduplicação.")
        if conn.execute("SELECT 1 FROM ticket_email_messages WHERE mailbox_key=%s AND message_id=%s", (mailbox_key, message_id)).fetchone():
            duplicates += 1
            continue
        # Message-ID ancestry is authoritative. Subject matching is only a
        # conservative fallback, and is never used when it yields a conflict.
        ancestors = []
        possible_subject_ticket_ids: list[int] = []
        subject_header_conflict = False
        in_reply_to = _safe_message_id(message.get("in_reply_to"))
        refs = message.get("references", [])
        if isinstance(refs, (list, tuple)):
            reference_ids = [_safe_message_id(item) for item in refs[:20]]
        elif isinstance(refs, str):
            reference_ids = [_safe_message_id(item) for item in re.findall(r"<[^<>\s]{1,500}>", refs)[:20]]
        else:
            reference_ids = []
        # In-Reply-To is the immediate parent and takes precedence over older
        # References, which may point to tickets closed before a follow-up was
        # split into a new ticket.
        direct_parent = conn.execute("SELECT ticket_id FROM ticket_email_messages WHERE mailbox_key=%s AND message_id=%s", (mailbox_key, in_reply_to)).fetchone() if in_reply_to else None
        if direct_parent:
            ancestors.append(int(direct_parent[0]))
        else:
            for candidate in dict.fromkeys(item for item in reference_ids if item):
                row = conn.execute("SELECT ticket_id FROM ticket_email_messages WHERE mailbox_key=%s AND message_id=%s", (mailbox_key, candidate)).fetchone()
                if row:
                    ancestors.append(int(row[0]))
        ancestor_tickets = set(ancestors)
        subject_ticket_id = extract_ticket_id_from_subject(str(message.get("subject") or ""))
        subject_ticket_row = None
        if subject_ticket_id is not None:
            subject_ticket_row = conn.execute(
                "SELECT id,description,status,requester_email FROM tickets WHERE id=%s",
                (subject_ticket_id,),
            ).fetchone()
            if subject_ticket_row:
                sender_address = parseaddr(str(message.get("sender_email") or ""))[1].casefold()
                ticket_sender = parseaddr(str(subject_ticket_row.get("requester_email") or ""))[1].casefold()
                sender_matches = bool(sender_address and ticket_sender and sender_address == ticket_sender)
                if ancestor_tickets and subject_ticket_id not in ancestor_tickets:
                    # Conflicting RFC ancestry and subject token must never be
                    # guessed into a ticket; create a reviewable new ticket.
                    subject_header_conflict = True
                    possible_subject_ticket_ids = list(dict.fromkeys([*ancestor_tickets, subject_ticket_id]))
                    ancestor_tickets.clear()
                elif not ancestor_tickets and sender_matches:
                    # Stable ticket ID is the fallback when headers are missing
                    # or point to an unrecognized Message-ID.
                    ancestor_tickets = {subject_ticket_id}
                elif not ancestor_tickets:
                    possible_subject_ticket_ids = [subject_ticket_id]
        if not ancestor_tickets and not subject_header_conflict and not in_reply_to and not reference_ids and not (subject_ticket_row and subject_ticket_id is not None):
            sender_address = parseaddr(str(message.get("sender_email") or ""))[1].casefold()
            normalized_subject = normalize_email_subject(str(message.get("subject") or ""))
            if sender_address and normalized_subject:
                recent = conn.execute(
                    "SELECT id,subject,status FROM tickets WHERE lower(requester_email)=lower(%s) AND source='E-mail' ORDER BY created_at DESC,id DESC LIMIT 100",
                    (sender_address,),
                ).fetchall()
                possible_subject_ticket_ids = [
                    int(row["id"]) for row in recent
                    if normalize_email_subject(str(row["subject"] or "")) == normalized_subject
                ]
                open_candidates = [
                    row for row in recent
                    if int(row["id"]) in possible_subject_ticket_ids
                    and not ticket_is_read_only(row["status"])
                ]
                # A reply prefix plus exactly one still-open candidate is
                # sufficient for automatic association. All weaker signals
                # remain a manual-review suggestion on the new ticket.
                if _looks_like_reply_subject(str(message.get("subject") or "")) and len(open_candidates) == 1:
                    ancestor_tickets = {int(open_candidates[0]["id"])}
        terminal_parent_reply = None
        if len(ancestor_tickets) == 1:
            ticket_id = next(iter(ancestor_tickets))
            ticket_row = conn.execute("SELECT description,status FROM tickets WHERE id=%s", (ticket_id,)).fetchone()
            prior_content = [str(ticket_row["description"] or "")] if ticket_row else []
            comment_query = "SELECT new_value FROM ticket_history WHERE ticket_id=%s AND entry_kind='comment' ORDER BY id"
            if not has_entry_kind:
                comment_query = "SELECT new_value FROM ticket_history WHERE ticket_id=%s AND event_type IN ('Comentário','Comentário recebido por e-mail','Resposta por e-mail') ORDER BY id"
            prior_content.extend(str(row["new_value"] or "") for row in conn.execute(comment_query, (ticket_id,)).fetchall())
            body = extract_new_reply_content(str(message.get("body", "")), prior_content)
            has_attachments = bool(message.get("attachments"))
            if ticket_row and ticket_is_read_only(ticket_row["status"]):
                if not body and not has_attachments:
                    conn.execute("INSERT INTO ticket_email_messages(mailbox_key,message_id,ticket_id,received_at) VALUES(%s,%s,%s,%s)", (mailbox_key, message_id[:500], ticket_id, timestamp))
                    empty_replies += 1
                    continue
                # Do not append to a terminal ticket. A new issue is created
                # below using only the new, non-quoted reply text.
                terminal_parent_reply = body or "(E-mail recebido com anexos, sem texto.)"
                ancestor_tickets.clear()
            else:
                conn.execute("INSERT INTO ticket_email_messages(mailbox_key,message_id,ticket_id,received_at) VALUES(%s,%s,%s,%s)", (mailbox_key, message_id[:500], ticket_id, timestamp))
                if not body and not has_attachments:
                    empty_replies += 1
                    continue
                attachment_note = _import_message_attachments(conn, ticket_id, message, attachment_budget)
                if attachment_note:
                    attachments_imported += 1
                    body = (body or "(E-mail recebido com anexos, sem texto.)") + "\n\n" + attachment_note
                if has_entry_kind:
                    conn.execute("INSERT INTO ticket_history(ticket_id,event_type,old_value,new_value,actor,created_at,entry_kind) VALUES(%s,'Comentário recebido por e-mail','',%s,%s,%s,'comment')", (ticket_id, body, actor, timestamp))
                else:
                    conn.execute("INSERT INTO ticket_history(ticket_id,event_type,old_value,new_value,actor,created_at) VALUES(%s,'Comentário recebido por e-mail','',%s,%s,%s)", (ticket_id, body, actor, timestamp))
                if has_updated_at:
                    # Preserva status, resolved_at e arquivamento; atualiza apenas a marca de movimentação.
                    conn.execute("UPDATE tickets SET updated_at=%s WHERE id=%s", (timestamp, ticket_id))
                mid_hash = hashlib.sha256(message_id.encode("utf-8")).hexdigest()[:16]
                if movement_audit_callback:
                    movement_audit_callback(ticket_id, mid_hash, len(body))
                movements.append({"ticket_id": ticket_id})
                moved += 1
                continue
        client_id, categorization, categorization_note = classify_client_by_email_rules(
            message, clients, classification_rules or []
        )
        ancestry_conflict = len(ancestor_tickets) > 1
        if subject_header_conflict or ancestry_conflict:
            client_id, categorization = None, "Ambígua"
            categorization_note = "Conflito entre ID explícita no assunto e headers de thread; vínculo automático não realizado." if subject_header_conflict else "Conflito entre chamados ancestrais indexados."
        elif possible_subject_ticket_ids:
            candidate_text = ", ".join(f"#{ticket_id}" for ticket_id in possible_subject_ticket_ids[:5])
            if not _looks_like_reply_subject(str(message.get("subject") or "")) or len(possible_subject_ticket_ids) != 1:
                client_id, categorization = None, "Ambígua"
                categorization_note = f"Possível resposta relacionada ao(s) chamado(s) {candidate_text}; vínculo não automático por ambiguidade. Revise manualmente."
        subject = str(message.get("subject", "(sem assunto)")).strip()[:200] or "(sem assunto)"
        body = (terminal_parent_reply or str(message.get("body", "")))[:MAX_BODY_CHARS]
        ticket = conn.execute("""INSERT INTO tickets(client_id,requester_name,requester_email,subject,description,status,priority,source,categorization,categorization_note,created_by,created_at,updated_at)
            VALUES(%s,%s,%s,%s,%s,'Novo','Normal','E-mail',%s,%s,%s, %s,%s) RETURNING id""", (client_id, str(message.get("sender_name", ""))[:200], str(message.get("sender_email", ""))[:320], subject, body, categorization, categorization_note, "email", timestamp, timestamp))
        ticket_id = ticket.fetchone()["id"]
        conn.execute("INSERT INTO ticket_email_messages(mailbox_key,message_id,ticket_id,received_at) VALUES(%s,%s,%s,%s)", (mailbox_key, message_id[:500], ticket_id, timestamp))
        attachment_note = _import_message_attachments(conn, ticket_id, message, attachment_budget)
        if attachment_note:
            attachments_imported += 1
            conn.execute("UPDATE tickets SET description = description || %s WHERE id=%s", ("\n\n" + attachment_note, ticket_id))
        if has_entry_kind:
            conn.execute("INSERT INTO ticket_history(ticket_id,event_type,old_value,new_value,actor,created_at,entry_kind) VALUES(%s,'Criação','',%s,%s,%s,'system')", (ticket_id, f"Chamado recebido por e-mail; categorização: {categorization}", actor, timestamp))
        else:
            conn.execute("INSERT INTO ticket_history(ticket_id,event_type,old_value,new_value,actor,created_at) VALUES(%s,'Criação','',%s,%s,%s)", (ticket_id, f"Chamado recebido por e-mail; categorização: {categorization}", actor, timestamp))
        audit_callback(ticket_id, client_id, categorization, hashlib.sha256(message_id.encode("utf-8")).hexdigest()[:16])
        created_tickets.append({"ticket_id": ticket_id})
        created += 1
    return {"created": created, "duplicates": duplicates, "empty_replies": empty_replies, "tickets": created_tickets, "movements": movements, "moved": moved, "attachments": attachments_imported}


def _decode_part(part) -> str:
    try:
        value = part.get_content()
    except Exception:
        payload = part.get_payload(decode=True) or b""
        charset = part.get_content_charset() or "utf-8"
        value = payload.decode(charset, errors="replace")
    return str(value or "")


def _message_body(message) -> str:
    part = message.get_body(preferencelist=("plain", "html")) if message.is_multipart() else message
    if part is None or part.get_content_type() not in ("text/plain", "text/html"):
        return ""
    text = _decode_part(part)
    if part.get_content_type() == "text/html":
        text = re.sub(r"(?is)<(script|style)\b.*?</\1\s*>", " ", text)
        text = re.sub(r"(?s)<[^>]*>", " ", text)
        text = html.unescape(text)
    text = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", text)
    # Imagens embutidas chegam como referências técnicas [cid:...]; o operador
    # só precisa saber que havia uma imagem anexada na mensagem.
    # Preserva alinhamento de blocos de texto (logs); normaliza só a linha marcada.
    text = re.sub(r"\[cid:[^\]]*\]", " [imagem inline] ", text, flags=re.IGNORECASE)
    if "[imagem inline]" in text:
        text = "\n".join(re.sub(r"[ \t]{2,}", " ", line) if "[imagem inline]" in line else line for line in text.split("\n"))
    return re.sub(r"\n{3,}", "\n\n", text).strip()[:MAX_BODY_CHARS]


def _extract_attachments(message) -> list[dict]:
    """Return raw parts that are real attachments (body text/html parts excluded).

    Nothing is validated here: bytes are kept in memory only until
    persist_incoming_tickets applies ticket_attachments.validate_upload().
    """
    attachments: list[dict] = []
    if not message.is_multipart():
        return attachments
    for part in message.walk():
        if part.is_multipart() or len(attachments) >= MAX_EMAIL_ATTACHMENTS:
            continue
        disposition = str(part.get("Content-Disposition") or "").split(";")[0].strip().lower()
        content_type = str(part.get_content_type() or "").lower()
        try:
            filename = str(part.get_filename() or "").strip()
        except (UnicodeError, ValueError, email.errors.HeaderParseError):
            filename = ""
        is_inline = disposition == "inline"
        if not filename:
            if is_inline and content_type in _INLINE_IMAGE_EXTENSIONS:
                # Imagem colada no corpo (cid): guarda com nome neutro.
                filename = f"imagem-inline-{len(attachments) + 1}{_INLINE_IMAGE_EXTENSIONS[content_type]}"
            else:
                continue  # corpo (text/plain, text/html) ou parte sem nome
        if content_type in {"text/plain", "text/html"} and not is_inline and disposition != "attachment":
            continue  # corpo em texto/HTML (sem nome ou alternativa do corpo)
        try:
            content = part.get_payload(decode=True)
        except (ValueError, email.errors.MessageError, UnicodeError):
            continue
        if not isinstance(content, bytes) or not content:
            continue
        attachments.append({"filename": filename, "content": content, "content_type": content_type, "is_inline": is_inline})
    return attachments


def _import_message_attachments(conn, ticket_id: int, message: dict, budget: dict) -> str:
    """Validate, store and link the e-mail attachments of one message to a ticket.

    Same rules as the manual upload (ticket_attachments.validate_upload). Files that
    fail stay out of the ticket and are reported by name and reason; the e-mail is
    never lost because of one bad attachment. Returns the note for the ticket text.
    """
    attachments = message.get("attachments") or []
    note = str(message.get("attachments_note") or "").strip()
    if not attachments and not note:
        return ""
    try:
        with conn.transaction():  # savepoint: falha na migração não aborta o e-mail
            scope = "received" if ticket_attachments.ensure_attachment_scope_values(conn) else "client"
    except Exception as exc:  # noqa: BLE001 — sem a migração o anexo fica como "Vai ao cliente"
        logger.warning("Não foi possível preparar o escopo 'received' de anexos (%s); usando 'client'.", type(exc).__name__, exc_info=True)
        scope = "client"
    sender = str(message.get("sender_email") or "e-mail")[:200]
    saved: list[str] = []
    skipped: list[str] = []
    for item in attachments:
        name = str(item.get("filename") or "").strip()[:180] or "arquivo sem nome"
        content = item.get("content") or b""
        if budget["bytes"] + len(content) > MAX_SYNC_ATTACHMENT_BYTES:
            skipped.append(f"{name} (limite de anexos por sincronização)")
            continue
        try:
            upload = ticket_attachments.validate_upload(name, content)
        except ValueError as exc:
            skipped.append(f"{name} ({exc})")
            continue
        budget["bytes"] += len(content)
        try:
            # keep_existing_scope: arquivo já no chamado (interno do técnico, "vai ao
            # cliente"…) não muda de marcação só porque o cliente o devolveu por e-mail.
            linked, attachment_id = ticket_attachments.persist_attachment(conn, int(ticket_id), upload, sender, scope=scope, keep_existing_scope=True)
        except Exception:  # noqa: BLE001 — disco/objeto inválido não impede o chamado
            logger.warning("Falha ao armazenar anexo %r do chamado %s.", upload["filename"], ticket_id, exc_info=True)
            skipped.append(f"{name} (falha ao armazenar)")
            continue
        if linked:
            saved.append(upload["filename"])
    parts = []
    if saved:
        parts.append("Anexos recebidos: " + ", ".join(saved))
    if skipped:
        parts.append("Anexos ignorados: " + "; ".join(skipped))
    if note:
        parts.append(note)
    return " · ".join(parts)[:ATTACHMENT_NOTE_CHARS]


def parse_email(raw: bytes) -> dict:
    if not raw or len(raw) > MAX_MESSAGE_BYTES:
        raise ValueError("Mensagem vazia ou maior que o limite de 16 MiB.")
    message = email.message_from_bytes(raw, policy=policy.default)
    sender_name, sender_address = parseaddr(str(message.get("From", "")))
    subject = str(message.get("Subject", "")).strip()[:200] or "(sem assunto)"
    message_id = _safe_message_id(message.get("Message-ID", ""), limit=500)
    if not message_id:
        import hashlib
        message_id = "sha256:" + hashlib.sha256(raw).hexdigest()
    in_reply_to = _safe_message_id(message.get("In-Reply-To", ""))
    references = []
    for raw_id in re.findall(r"<[^<>\s]{1,500}>", str(message.get("References", "")))[:20]:
        parsed_id = _safe_message_id(raw_id)
        if parsed_id and parsed_id not in references:
            references.append(parsed_id)
    return {
        "message_id": message_id,
        "in_reply_to": in_reply_to,
        "references": references,
        "sender_name": str(sender_name or "").strip()[:200],
        "sender_email": str(sender_address or "").strip()[:320],
        "reply_to": str(message.get("Reply-To", "") or "")[:320],
        "subject": subject,
        "body": _message_body(message),
        "attachments": _extract_attachments(message),
    }


def _oauth_config(config: dict) -> dict[str, str]:
    return {
        "oauth_token_url": config.get("token_url", ""),
        "oauth_client_id": config.get("client_id", ""),
        "oauth_client_secret": config.get("client_secret", ""),
        "oauth_refresh_token": config.get("refresh_token", ""),
        "oauth_scope": config.get("oauth_scope", ""),
    }


def validate_mailbox_settings(config: dict, *, require_credentials: bool = False) -> None:
    """Validate saved IMAP settings locally; never contacts the provider."""
    provider = str(config.get("provider", "Conta comum de e-mail")).strip()
    mode = str(config.get("auth_mode", "password")).strip().lower()
    supported = {"Conta comum de e-mail": "password", "Google": "oauth2", "Microsoft 365": "oauth2", "OAuth2 genérico": "oauth2"}
    if provider not in supported or mode != supported[provider]:
        raise ValueError("Selecione um provedor e um tipo de autenticação compatíveis.")
    host = str(config.get("host", "")).strip().rstrip(".")
    username = str(config.get("username", "")).strip()
    folder = str(config.get("folder", "INBOX")).strip() or "INBOX"
    try:
        port = int(config.get("port", 993))
    except (TypeError, ValueError) as exc:
        raise ValueError("A porta IMAP precisa ser numérica.") from exc
    if not 1 <= port <= 65535:
        raise ValueError("A porta IMAP deve estar entre 1 e 65535.")
    if host:
        try:
            ipaddress.ip_address(host.strip("[]"))
        except ValueError:
            if any(ch in host for ch in "/:@?#") or any(ch.isspace() or ord(ch) < 32 for ch in host):
                raise ValueError("Informe somente o nome do servidor IMAP, sem URL ou caminho.") from None
            try:
                ascii_host = host.encode("idna").decode("ascii")
            except UnicodeError as exc:
                raise ValueError("O nome do servidor IMAP não é válido.") from exc
            labels = ascii_host.split(".")
            if len(labels) < 2 or any(not label or len(label) > 63 or not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?", label) for label in labels):
                raise ValueError("O nome do servidor IMAP não é válido.") from None
    if len(username) > 320 or any(ord(ch) < 32 for ch in username):
        raise ValueError("O usuário da caixa IMAP não é válido.")
    if len(folder) > 200 or any(ord(ch) < 32 for ch in folder):
        raise ValueError("O nome da pasta IMAP não é válido.")
    if require_credentials and (not host or not username):
        raise ValueError("Informe servidor IMAP e endereço/usuário da caixa.")
    if provider == "Google" and host and host.casefold() != "imap.gmail.com":
        raise ValueError("Para Google, o servidor IMAP deve ser imap.gmail.com.")
    if provider == "Microsoft 365" and host and host.casefold() != "outlook.office365.com":
        raise ValueError("Para Microsoft 365, o servidor IMAP deve ser outlook.office365.com.")

    if mode == "password":
        password = str(config.get("password", ""))
        if require_credentials and not password:
            raise ValueError("Informe uma senha ou token de aplicativo para a conta de e-mail.")
        return

    token_url = str(config.get("token_url", "")).strip()
    client_id = str(config.get("client_id", "")).strip()
    client_secret = str(config.get("client_secret", ""))
    refresh_token = str(config.get("refresh_token", ""))
    scope = str(config.get("oauth_scope", "")).strip()
    if require_credentials and not all((token_url, client_id, client_secret, refresh_token, scope)):
        raise ValueError("Para OAuth2, informe URL do token, client ID/segredo, refresh token e escopo.")
    parsed = None
    if token_url:
        try:
            parsed = urlsplit(token_url)
            valid_url = parsed.scheme == "https" and bool(parsed.hostname) and not parsed.username and not parsed.password and not parsed.fragment
        except ValueError:
            valid_url = False
        if not valid_url:
            raise ValueError("A URL do token OAuth2 deve usar HTTPS e não pode conter usuário, senha ou fragmento.")
        scope_tokens = set(scope.split())
        if provider == "Google" and (parsed.hostname.casefold() != "oauth2.googleapis.com" or parsed.path != "/token"):
            raise ValueError("Confira o endpoint e o escopo IMAP OAuth2 do Google.")
    scope_tokens = set(scope.split())
    if provider == "Google" and scope and "https://mail.google.com/" not in scope_tokens:
        raise ValueError("O escopo do Google deve incluir https://mail.google.com/.")
    if provider == "Microsoft 365" and token_url:
        assert parsed is not None
        tenant_path = re.fullmatch(r"/(?:common|organizations|consumers|[0-9a-fA-F-]{36})/oauth2/v2\.0/token", parsed.path)
        if parsed.hostname.casefold() != "login.microsoftonline.com" or not tenant_path:
            raise ValueError("Confira o endpoint OAuth2 do tenant Microsoft.")
    if provider == "Microsoft 365" and scope:
        required_scopes = {"https://outlook.office.com/IMAP.AccessAsUser.All", "offline_access"}
        if not required_scopes.issubset(scope_tokens):
            raise ValueError("O escopo da Microsoft deve incluir IMAP.AccessAsUser.All e offline_access.")


def _connect(config: dict, timeout: int):
    host = str(config.get("host", "")).strip()
    username = str(config.get("username", "")).strip()
    try:
        port = int(config.get("port", 993))
    except (TypeError, ValueError) as exc:
        raise ValueError("A porta IMAP precisa ser numérica.") from exc
    if not host or not username or not 1 <= port <= 65535:
        raise ValueError("Configure servidor, porta e endereço da caixa IMAP.")
    client = imaplib.IMAP4_SSL(host, port, ssl_context=ssl.create_default_context(), timeout=timeout)
    mode = config.get("auth_mode", "password")
    try:
        if mode == "oauth2":
            access_token = _fetch_oauth_access_token(_oauth_config(config), timeout)
            auth_string = f"user={username}\x01auth=Bearer {access_token}\x01\x01"
            client.authenticate("XOAUTH2", lambda _: auth_string.encode("utf-8"))
        elif mode == "password":
            password = str(config.get("password", ""))
            if not password:
                raise ValueError("Configure uma senha ou token de aplicativo IMAP.")
            client.login(username, password)
        else:
            raise ValueError("O modo de autenticação da caixa não é válido.")
    except Exception:
        try:
            client.logout()
        except Exception:
            pass
        raise
    return client


def fetch_recent_emails(config: dict, *, limit: int = MAX_EMAILS_PER_SYNC, timeout: int = 20) -> list[dict]:
    """Read (never mark seen/delete) at most the newest messages from one IMAP folder."""
    if limit < 1 or limit > MAX_EMAILS_PER_SYNC:
        raise ValueError(f"A sincronização aceita de 1 a {MAX_EMAILS_PER_SYNC} mensagens por execução.")
    folder = str(config.get("folder", "INBOX")).strip() or "INBOX"
    if len(folder) > 200 or any(ord(ch) < 32 for ch in folder):
        raise ValueError("Nome de pasta IMAP inválido.")
    client = _connect(config, timeout)
    try:
        status, _ = client.select(folder, readonly=True)
        if status != "OK":
            raise RuntimeError("Não foi possível abrir a pasta IMAP configurada em modo somente leitura.")
        status, data = client.uid("search", None, "UNDELETED")
        if status != "OK" or not data or not data[0]:
            return []
        uids = data[0].split()[-limit:]
        results = []
        attachment_budget = MAX_SYNC_ATTACHMENT_BYTES
        for uid in uids:
            status, fetched = client.uid("fetch", uid, "(BODY.PEEK[] RFC822.SIZE)")
            if status != "OK":
                continue
            # RFC822.SIZE is returned in FETCH metadata before BODY; skip oversized
            # messages without transferring their full payload to the application.
            metadata = b" ".join(item[0] for item in fetched if isinstance(item, tuple) and isinstance(item[0], bytes))
            size_match = re.search(rb"RFC822\.SIZE\s+(\d+)", metadata, re.IGNORECASE)
            if size_match and int(size_match.group(1)) > MAX_MESSAGE_BYTES:
                continue
            raw = next((item[1] for item in fetched if isinstance(item, tuple) and isinstance(item[1], bytes)), None)
            if raw is None:
                continue
            try:
                parsed = parse_email(raw)
            except (ValueError, email.errors.MessageError, UnicodeError):
                # A malformed/oversized single message must not abort the sync batch.
                continue
            pending = sum(len(item.get("content") or b"") for item in parsed.get("attachments") or [])
            if pending > attachment_budget:
                # Mantém a memória do lote limitada; o texto do e-mail continua sendo importado.
                parsed["attachments"] = []
                parsed["attachments_note"] = (
                    "Anexos não importados: limite de 64 MiB de anexos por sincronização atingido. "
                    "Ajuste o limite de mensagens por execução ou importe manualmente da caixa de e-mail."
                )
            else:
                attachment_budget -= pending
            results.append({**parsed, "uid": uid.decode("ascii", "ignore")})
        return results
    except (imaplib.IMAP4.error, OSError, ssl.SSLError) as exc:
        raise RuntimeError("Não foi possível ler a caixa IMAP. Confira rede, servidor, pasta e autenticação.") from exc
    finally:
        try:
            client.logout()
        except Exception:
            pass


def move_processed_emails(config: dict, messages: list[dict], *, timeout: int = 20) -> dict[str, int]:
    """Mark persisted messages as read and move them out of the source folder.

    The caller must invoke this only after the ticket transaction commits. The
    standard MOVE command is preferred; COPY plus UID EXPUNGE is used when the
    server advertises UIDPLUS. On older servers, messages are copied and marked
    deleted without a global EXPUNGE, which could otherwise delete unrelated
    messages another mail client had marked for deletion.
    """
    source_folder = str(config.get("folder", "INBOX")).strip() or "INBOX"
    if source_folder.casefold() == PROCESSED_MAILBOX_FOLDER.casefold():
        raise ValueError("A pasta de origem não pode ser a pasta Chamados Processados.")
    uids = list(dict.fromkeys(
        str(message.get("uid", "")).strip()
        for message in messages
        if isinstance(message, dict) and re.fullmatch(r"[0-9]{1,20}", str(message.get("uid", "")).strip())
    ))
    if not uids:
        return {"moved": 0, "copied": 0, "deferred": 0}

    client = _connect(config, timeout)
    moved = copied = deferred = 0
    try:
        status, _ = client.select(source_folder, readonly=False)
        if status != "OK":
            raise RuntimeError("Não foi possível abrir a pasta IMAP de origem para processar mensagens.")

        status, folders = client.list()
        if status != "OK":
            raise RuntimeError("Não foi possível listar as pastas IMAP.")
        target_bytes = PROCESSED_MAILBOX_FOLDER.encode("ascii")
        target_exists = any(
            isinstance(row, bytes)
            and (row.rstrip().endswith(b'"' + target_bytes + b'"') or row.rstrip().endswith(b" " + target_bytes))
            for row in (folders or [])
        )
        if not target_exists:
            create_status, _ = client.create(client._quote(PROCESSED_MAILBOX_FOLDER))
            if create_status != "OK":
                check_status, check_folders = client.list()
                target_exists = check_status == "OK" and any(
                    isinstance(row, bytes)
                    and (row.rstrip().endswith(b'"' + target_bytes + b'"') or row.rstrip().endswith(b" " + target_bytes))
                    for row in (check_folders or [])
                )
                if not target_exists:
                    raise RuntimeError("Não foi possível criar a pasta Chamados Processados.")

        capabilities = {
            item.decode("ascii", "ignore").upper() if isinstance(item, bytes) else str(item).upper()
            for item in getattr(client, "capabilities", ())
        }
        destination = client._quote(PROCESSED_MAILBOX_FOLDER)
        for uid in uids:
            seen_status, _ = client.uid("store", uid, "+FLAGS.SILENT", r"(\Seen)")
            if seen_status != "OK":
                deferred += 1
                continue
            if "MOVE" in capabilities:
                move_status, _ = client.uid("move", uid, destination)
                if move_status == "OK":
                    moved += 1
                    continue

            copy_status, _ = client.uid("copy", uid, destination)
            if copy_status != "OK":
                deferred += 1
                continue
            copied += 1
            delete_status, _ = client.uid("store", uid, "+FLAGS.SILENT", r"(\Deleted)")
            if delete_status != "OK":
                deferred += 1
                continue
            if "UIDPLUS" in capabilities:
                expunge_status, _ = client.uid("expunge", uid)
                if expunge_status == "OK":
                    moved += 1
                else:
                    deferred += 1
            else:
                # Do not call global EXPUNGE: it can permanently remove mail
                # deleted by another client in this same source folder.
                deferred += 1
        return {"moved": moved, "copied": copied, "deferred": deferred}
    except (imaplib.IMAP4.error, OSError, ssl.SSLError) as exc:
        raise RuntimeError("Não foi possível organizar as mensagens processadas na caixa IMAP.") from exc
    finally:
        try:
            client.logout()
        except Exception:
            pass


def test_mailbox_connection(config: dict, *, timeout: int = 15) -> None:
    """Authenticate and check folder access read-only, without searching or fetching mail."""
    validate_mailbox_settings(config, require_credentials=True)
    folder = str(config.get("folder", "INBOX")).strip() or "INBOX"
    client = None
    try:
        client = _connect(config, timeout)
        status, _ = client.select(folder, readonly=True)
        if status != "OK":
            raise RuntimeError("Pasta IMAP indisponível.")
    except Exception:
        raise RuntimeError("Falha no teste de conexão. Confira servidor, TLS, pasta e credenciais.") from None
    finally:
        if client is not None:
            try:
                client.logout()
            except Exception:
                pass


# This production helper has a ``test_`` prefix for UI/API compatibility; it
# is imported by test modules and must not be mistaken for a pytest test.
test_mailbox_connection.__test__ = False
