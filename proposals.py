# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

from __future__ import annotations

import hashlib
import json
import secrets
from datetime import date, datetime, time as dt_time, timedelta
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from html import escape
from io import BytesIO
from typing import Any, Callable
from urllib.parse import quote, urlsplit

from client_scope import client_selector_options, get_allowed_client_ids, is_client_allowed, sql_client_filter
from crm import normalize_email, money_to_cents
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Image as ReportImage, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

PROPOSAL_TYPES = ("Pontual", "Recorrente")
MAX_TITLE = 200
MAX_HEADING = 120
MAX_TEXT = 5000
MAX_SHORT_TEXT = 1000
MAX_SUMMARY = 2000
MAX_TERM_MONTHS = 120
MAX_HOURS = 100000


def _text(value: Any, field: str, limit: int, required: bool = False) -> str:
    result = str(value or "").strip()
    if required and not result:
        raise ValueError(f"Informe {field}.")
    if len(result) > limit:
        raise ValueError(f"{field.capitalize()} deve ter até {limit} caracteres.")
    return result


def _date_iso(value: Any, field: str = "Validade") -> str:
    if isinstance(value, date):
        parsed = value
    else:
        raw = str(value or "").strip()
        try:
            parsed = date.fromisoformat(raw) if "-" in raw else datetime.strptime(raw, "%d/%m/%Y").date()
        except ValueError as exc:
            raise ValueError(f"{field}: informe uma data real no formato DD/MM/AAAA.") from exc
    if parsed.isoformat() < date.today().isoformat():
        raise ValueError(f"{field}: a data não pode estar no passado.")
    return parsed.isoformat()


def _hours_hundredths(value: Any, label: str) -> int | None:
    if value in (None, ""):
        return None
    try:
        amount = Decimal(str(value)).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
    except (InvalidOperation, TypeError, ValueError) as exc:
        raise ValueError(f"Informe uma quantidade válida para {label}.") from exc
    if not amount.is_finite() or amount < 0 or amount > MAX_HOURS:
        raise ValueError(f"{label.capitalize()} deve estar entre 0 e {MAX_HOURS} horas.")
    return int(amount * 100) if amount else None


def validate_proposal_payload(data: dict[str, Any], today: date | None = None) -> dict[str, Any]:
    """Validate a commercial proposal revision and normalize amounts to cents."""
    proposal_type = str(data.get("proposal_type") or "").strip()
    if proposal_type not in PROPOSAL_TYPES:
        raise ValueError("Selecione se a proposta é pontual ou recorrente.")
    title = _text(data.get("title"), "o título da proposta", MAX_TITLE, True)
    heading = _text(data.get("heading") or "Proposta Comercial", "o cabeçalho", MAX_HEADING, True)
    summary = _text(data.get("summary"), "o resumo/objetivo", MAX_SUMMARY, True)
    scope = _text(data.get("scope"), "o escopo", MAX_TEXT, True)
    deliverables = _text(data.get("deliverables"), "os entregáveis", MAX_TEXT, True)
    valid_until = _date_iso(data.get("valid_until"), "Validade")
    if today is not None and date.fromisoformat(valid_until) < today:
        raise ValueError("A validade da proposta não pode estar no passado.")
    orientation = str(data.get("orientation") or "portrait")
    if orientation not in ("portrait", "landscape"):
        raise ValueError("Selecione uma orientação A4 válida.")
    result = {
        "proposal_type": proposal_type,
        "title": title,
        "heading": heading,
        "subtitle": _text(data.get("subtitle"), "o subtítulo", MAX_SHORT_TEXT),
        "summary": summary,
        "scope": scope,
        "activities": _text(data.get("activities"), "as atividades", MAX_TEXT),
        "deliverables": deliverables,
        "schedule": _text(data.get("schedule"), "o cronograma", MAX_TEXT),
        "assumptions": _text(data.get("assumptions"), "as premissas", MAX_TEXT),
        "exclusions": _text(data.get("exclusions"), "os itens fora do escopo", MAX_TEXT),
        "commercial_conditions": _text(data.get("commercial_conditions"), "as condições comerciais", MAX_TEXT),
        "payment_terms": _text(data.get("payment_terms"), "as condições de pagamento", MAX_SHORT_TEXT),
        "valid_until": valid_until,
        "orientation": orientation,
    }
    if proposal_type == "Pontual":
        fixed_cents = money_to_cents(data.get("fixed_amount", 0))
        if fixed_cents <= 0:
            raise ValueError("Informe um preço total maior que zero para a proposta pontual.")
        result.update({
            "fixed_amount_cents": fixed_cents,
            "estimated_hours_hundredths": _hours_hundredths(data.get("estimated_hours"), "horas estimadas"),
            "monthly_amount_cents": 0,
            "term_months": 0,
            "included_hours_hundredths": None,
            "total_amount_cents": fixed_cents,
        })
    else:
        monthly_cents = money_to_cents(data.get("monthly_amount", 0))
        try:
            term_months = int(data.get("term_months", 0))
        except (TypeError, ValueError) as exc:
            raise ValueError("Informe um prazo mensal inteiro válido.") from exc
        if monthly_cents <= 0:
            raise ValueError("Informe uma mensalidade maior que zero para a proposta recorrente.")
        if not 1 <= term_months <= MAX_TERM_MONTHS:
            raise ValueError(f"O prazo recorrente deve estar entre 1 e {MAX_TERM_MONTHS} meses.")
        total_cents = monthly_cents * term_months
        if total_cents > 9_000_000_000_000:
            raise ValueError("O total comercial da recorrência excede o limite permitido.")
        result.update({
            "fixed_amount_cents": 0,
            "estimated_hours_hundredths": None,
            "monthly_amount_cents": monthly_cents,
            "term_months": term_months,
            "included_hours_hundredths": _hours_hundredths(data.get("included_hours"), "horas incluídas"),
            "total_amount_cents": total_cents,
        })
    return result


def validate_proposal_public_url(value: str) -> str:
    raw = str(value or "").strip().rstrip("/")
    parsed = urlsplit(raw)
    if parsed.scheme != "https" or not parsed.netloc or parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ValueError("Configure PUBLIC_APP_URL com a URL HTTPS pública do Synapse Admin, sem parâmetros ou fragmento.")
    return raw


def token_digest(raw_token: str) -> str:
    return hashlib.sha256(str(raw_token or "").encode("utf-8")).hexdigest()


def revision_digest(payload_json: str, logo_bytes: bytes | None = None) -> str:
    logo_digest = hashlib.sha256(logo_bytes or b"").hexdigest()
    return hashlib.sha256((payload_json + ":" + logo_digest).encode("utf-8")).hexdigest()


def _canonical_payload(payload: dict[str, Any]) -> str:
    return json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _format_brl(cents: int) -> str:
    value = int(cents or 0) / 100
    return "R$ " + f"{value:,.2f}".replace(",", "X").replace(".", ",").replace("X", ".")


def _format_hours(hundredths: int | None) -> str:
    return f"{int(hundredths) / 100:g} horas" if hundredths else "Não especificadas"


def _paragraph_text(value: str) -> str:
    return "<br/>".join(escape(line) for line in str(value or "").splitlines())


def build_proposal_pdf(payload: dict[str, Any], logo_bytes: bytes | None = None) -> bytes:
    """Build a standalone A4 commercial proposal PDF; portrait is the default."""
    output = BytesIO()
    page_size = A4 if payload.get("orientation", "portrait") == "portrait" else landscape(A4)
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle("ProposalTitle", parent=styles["Title"], alignment=TA_CENTER, textColor=colors.HexColor("#1D4560"), spaceAfter=7 * mm)
    heading_style = ParagraphStyle("ProposalSection", parent=styles["Heading2"], textColor=colors.HexColor("#245579"), spaceBefore=4 * mm, spaceAfter=2 * mm)
    body_style = ParagraphStyle("ProposalBody", parent=styles["BodyText"], leading=14, spaceAfter=2 * mm)
    small_style = ParagraphStyle("ProposalSmall", parent=styles["BodyText"], fontSize=8, leading=10, textColor=colors.HexColor("#52606d"))
    story = []
    if logo_bytes:
        try:
            story.extend([ReportImage(BytesIO(logo_bytes), width=42 * mm, height=22 * mm, kind="proportional"), Spacer(1, 3 * mm)])
        except Exception:
            pass
    provider = payload.get("provider") or {}
    provider_name = provider.get("trade_name") or provider.get("display_name") or ""
    story.append(Paragraph(_paragraph_text(payload.get("heading") or "Proposta Comercial"), title_style))
    if payload.get("subtitle"):
        story.append(Paragraph(_paragraph_text(payload["subtitle"]), body_style))
    story.append(Paragraph(f"<b>Proposta:</b> {_paragraph_text(payload.get('title',''))} · <b>Revisão:</b> {int(payload.get('revision_number',1))}", body_style))
    story.append(Paragraph(f"<b>Cliente:</b> {_paragraph_text(payload.get('client_company',''))}", body_style))
    if payload.get("client_contact"):
        story.append(Paragraph(f"<b>Contato:</b> {_paragraph_text(payload['client_contact'])}", body_style))
    story.append(Paragraph(f"<b>Empresa:</b> {_paragraph_text(provider_name)}", body_style))
    story.append(Spacer(1, 3 * mm))
    sections = [
        ("Objetivo", payload.get("summary")),
        ("Escopo", payload.get("scope")),
        ("Atividades previstas", payload.get("activities")),
        ("Entregáveis", payload.get("deliverables")),
        ("Cronograma / fases", payload.get("schedule")),
        ("Premissas e responsabilidades", payload.get("assumptions")),
        ("Itens fora do escopo", payload.get("exclusions")),
        ("Condições comerciais", payload.get("commercial_conditions")),
    ]
    for section_title, text in sections:
        if text:
            story.append(Paragraph(escape(section_title), heading_style))
            story.append(Paragraph(_paragraph_text(text), body_style))
    story.append(Paragraph("Investimento comercial", heading_style))
    if payload.get("proposal_type") == "Recorrente":
        price_rows = [
            ["Modelo", "Serviço recorrente"],
            ["Mensalidade", _format_brl(payload.get("monthly_amount_cents", 0))],
            ["Prazo", f"{int(payload.get('term_months',0))} meses"],
            ["Horas incluídas por mês", _format_hours(payload.get("included_hours_hundredths"))],
            ["Total comercial no prazo", _format_brl(payload.get("total_amount_cents", 0))],
        ]
    else:
        price_rows = [["Modelo", "Serviço pontual"], ["Preço total", _format_brl(payload.get("fixed_amount_cents", 0))]]
        if payload.get("estimated_hours_hundredths"):
            price_rows.append(["Estimativa de esforço", _format_hours(payload["estimated_hours_hundredths"])])
    table = Table(price_rows, colWidths=[70 * mm, min(100 * mm, page_size[0] - 48 * mm)])
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#245579")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#9aa7b2")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 5), ("RIGHTPADDING", (0, 0), (-1, -1), 5),
        ("TOPPADDING", (0, 0), (-1, -1), 5), ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f3f6f8")]),
    ]))
    story.append(table)
    if payload.get("payment_terms"):
        story.append(Paragraph("Pagamento", heading_style))
        story.append(Paragraph(_paragraph_text(payload["payment_terms"]), body_style))
    story.append(Paragraph(f"<b>Validade:</b> até {_paragraph_text(payload.get('valid_until',''))}", body_style))
    story.append(Spacer(1, 5 * mm))
    story.append(Paragraph("Este documento é uma proposta comercial, não um contrato nem documento fiscal. Qualquer contratação formal deverá ser documentada separadamente. Valores são comerciais e não incluem cálculo de tributos ou cobrança bancária.", small_style))

    def footer(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(colors.HexColor("#52606d"))
        canvas.drawRightString(page_size[0] - 15 * mm, 7 * mm, f"Página {doc.page}")
        canvas.restoreState()

    doc = SimpleDocTemplate(output, pagesize=page_size, rightMargin=15 * mm, leftMargin=15 * mm, topMargin=15 * mm, bottomMargin=14 * mm, title=str(payload.get("title", "Proposta comercial"))[:200], author="Synapse Admin")
    doc.build(story, onFirstPage=footer, onLaterPages=footer)
    return output.getvalue()


def proposals_user_can_edit(conn, user_id: int) -> bool:
    row = conn.execute("SELECT role,active,module_permissions FROM users WHERE id=%s", (user_id,)).fetchone()
    if not row or not row["active"]:
        return False
    if row["role"] == "admin":
        return True
    try:
        permissions = json.loads(row["module_permissions"] or "{}")
    except (TypeError, json.JSONDecodeError):
        permissions = {}
    return bool(isinstance(permissions, dict) and permissions.get("proposals") == "edit")


def proposals_user_can_view(conn, user_id: int) -> bool:
    row = conn.execute("SELECT role,active,module_permissions FROM users WHERE id=%s", (user_id,)).fetchone()
    if not row or not row["active"]:
        return False
    if row["role"] == "admin":
        return True
    try:
        permissions = json.loads(row["module_permissions"] or "{}")
    except (TypeError, json.JSONDecodeError):
        permissions = {}
    return bool(isinstance(permissions, dict) and permissions.get("proposals") in ("view", "edit"))


def proposal_client_is_allowed(conn, user: dict | None, client_id: int | None) -> bool:
    """Revalidate current proposal tenant scope; null clients fail closed when restricted."""
    return is_client_allowed(conn, user, client_id)


def _revision_insert(conn, proposal_id: int, revision_number: int, payload: dict[str, Any], logo_bytes: bytes | None, actor: str, stamp: str) -> int:
    snapshot = dict(payload)
    snapshot["revision_number"] = int(revision_number)
    payload_json = _canonical_payload(snapshot)
    digest = revision_digest(payload_json, logo_bytes)
    cursor = conn.execute(
        "INSERT INTO proposal_revisions(proposal_id,revision_number,payload_json,payload_sha256,logo_png,created_at,created_by) VALUES(%s,%s,%s,%s,%s,%s,%s) RETURNING id",
        (proposal_id, revision_number, payload_json, digest, logo_bytes, stamp, actor),
    )
    return int(cursor.fetchone()["id"])


def create_proposal(db, client_id: int, payload: dict[str, Any], logo_bytes: bytes | None, actor: str, user_id: int, stamp: str, audit_event: Callable, source_template_id: int | None = None, user: dict | None = None, mark_as_template: bool = False) -> tuple[int, int]:
    with db() as conn:
        conn.execute("BEGIN")
        if not proposals_user_can_edit(conn, user_id):
            raise PermissionError("Sua permissão de edição de propostas foi revogada. Atualize a página.")
        client = conn.execute("SELECT id FROM clients WHERE id=%s", (client_id,)).fetchone()
        if not proposal_client_is_allowed(conn, user or {"id": user_id}, client_id):
            raise PermissionError("O cliente selecionado não está autorizado para esta conta.")
        if not client:
            raise ValueError("A proposta precisa estar vinculada a um cliente cadastrado.")
        if source_template_id is not None:
            source_template = conn.execute("SELECT p.status,p.current_revision_id,p.client_id FROM proposals p JOIN proposal_templates pt ON pt.proposal_id=p.id WHERE p.id=%s", (int(source_template_id),)).fetchone()
            if source_template and not proposal_client_is_allowed(conn, user or {"id": user_id}, source_template["client_id"]):
                raise PermissionError("O modelo selecionado não está autorizado para esta conta.")
            if not source_template or source_template["status"] not in ("Sent", "Accepted") or not source_template["current_revision_id"]:
                raise ValueError("O modelo selecionado precisa estar marcado como modelo e ter sido enviado ou aceito.")
        cursor = conn.execute("INSERT INTO proposals(client_id,status,created_at,updated_at,created_by) VALUES(%s,'Draft',%s,%s,%s) RETURNING id", (client_id, stamp, stamp, actor))
        proposal_id = int(cursor.fetchone()["id"])
        if mark_as_template:
            conn.execute("INSERT INTO proposal_templates(proposal_id,created_at,created_by) VALUES(%s,%s,%s)", (proposal_id, stamp, actor))
        revision_id = _revision_insert(conn, proposal_id, 1, payload, logo_bytes, actor, stamp)
        conn.execute("UPDATE proposals SET current_revision_id=%s WHERE id=%s", (revision_id, proposal_id))
        audit_details = {"client_id": client_id, "revision_id": revision_id, "revision_sha256": revision_digest(_canonical_payload({**payload, "revision_number": 1}), logo_bytes), "proposal_type": payload["proposal_type"]}
        if source_template_id is not None:
            audit_details["source_template_proposal_id"] = int(source_template_id)
        if mark_as_template:
            audit_details["marked_as_template"] = True
        audit_event("CREATE_PROPOSAL", "proposal", proposal_id, audit_details, connection=conn)
        return proposal_id, revision_id


def set_proposal_template(db, proposal_id: int, enabled: bool, actor: str, user_id: int, stamp: str, audit_event: Callable, user: dict | None = None) -> None:
    """Explicitly mark/unmark a proposal for reuse; its immutable revision is untouched."""
    with db() as conn:
        conn.execute("BEGIN")
        if not proposals_user_can_edit(conn, user_id):
            raise PermissionError("Sua permissão de edição de propostas foi revogada. Atualize a página.")
        proposal = conn.execute("SELECT id,client_id FROM proposals WHERE id=%s", (int(proposal_id),)).fetchone()
        if not proposal or not proposal_client_is_allowed(conn, user or {"id": user_id}, proposal["client_id"]):
            raise PermissionError("A proposta não existe ou não está autorizada para esta conta.")
        if enabled:
            conn.execute("INSERT INTO proposal_templates(proposal_id,created_at,created_by) VALUES(%s,%s,%s) ON CONFLICT(proposal_id) DO NOTHING", (int(proposal_id), stamp, actor))
        else:
            conn.execute("DELETE FROM proposal_templates WHERE proposal_id=%s", (int(proposal_id),))
        audit_event("SET_PROPOSAL_TEMPLATE", "proposal", int(proposal_id), {"is_template": bool(enabled)}, connection=conn)


def create_proposal_revision(db, proposal_id: int, payload: dict[str, Any], logo_bytes: bytes | None, actor: str, user_id: int, stamp: str, audit_event: Callable, user: dict | None = None) -> int:
    with db() as conn:
        conn.execute("BEGIN")
        if not proposals_user_can_edit(conn, user_id):
            raise PermissionError("Sua permissão de edição de propostas foi revogada. Atualize a página.")
        proposal = conn.execute("SELECT * FROM proposals WHERE id=%s", (proposal_id,)).fetchone()
        if proposal and not proposal_client_is_allowed(conn, user or {"id": user_id}, proposal["client_id"]):
            raise PermissionError("A proposta não está autorizada para esta conta.")
        if not proposal or not proposal["client_id"] or not conn.execute("SELECT 1 FROM clients WHERE id=%s", (proposal["client_id"],)).fetchone():
            raise ValueError("O cliente vinculado não está mais cadastrado; não é possível revisar ou enviar a proposta.")
        if int(payload.get("client_id") or 0) != int(proposal["client_id"]):
            raise PermissionError("A revisão não corresponde ao cliente atual da proposta.")
        current_revision = int(proposal["current_revision_id"] or 0)
        revision_number = int(conn.execute("SELECT COALESCE(MAX(revision_number),0)+1 FROM proposal_revisions WHERE proposal_id=%s", (proposal_id,)).fetchone()[0])
        if current_revision:
            conn.execute("UPDATE proposal_acceptance_tokens SET status='invalidated' WHERE proposal_id=%s AND status IN ('pending','sent') AND used_at=''", (proposal_id,))
        revision_id = _revision_insert(conn, proposal_id, revision_number, payload, logo_bytes, actor, stamp)
        conn.execute("UPDATE proposals SET current_revision_id=%s,status='Draft',updated_at=%s WHERE id=%s", (revision_id, stamp, proposal_id))
        audit_event("CREATE_PROPOSAL_REVISION", "proposal", proposal_id, {"previous_revision_id": current_revision, "revision_id": revision_id, "revision_number": revision_number, "revision_sha256": revision_digest(_canonical_payload({**payload, "revision_number": revision_number}), logo_bytes), "invalidated_unconsumed_links": bool(current_revision)}, connection=conn)
        return revision_id


def registered_client_emails(db, client_id: int) -> list[dict[str, str]]:
    with db() as conn:
        client = conn.execute("SELECT email FROM clients WHERE id=%s", (client_id,)).fetchone()
        if not client:
            return []
        rows = []
        if str(client["email"] or "").strip():
            rows.append({"description": "Principal", "email": normalize_email(client["email"])})
        rows.extend({"description": str(row["description"] or "Contato"), "email": normalize_email(row["email"])} for row in conn.execute("SELECT description,email FROM client_emails WHERE client_id=%s ORDER BY id", (client_id,)).fetchall() if str(row["email"] or "").strip())
    unique = {}
    for row in rows:
        if row["email"]:
            unique.setdefault(row["email"], row)
    return list(unique.values())


def _registered_recipient(conn, client_id: int, email: str) -> str:
    recipient = normalize_email(email)
    row = conn.execute("SELECT email FROM clients WHERE id=%s", (client_id,)).fetchone()
    registered = set()
    if row and str(row["email"] or "").strip():
        registered.add(normalize_email(row["email"]))
    if row:
        registered.update(normalize_email(item[0]) for item in conn.execute("SELECT email FROM client_emails WHERE client_id=%s", (client_id,)).fetchall() if str(item[0] or "").strip())
    if recipient not in registered:
        raise ValueError("Selecione um e-mail ainda cadastrado no cliente vinculado.")
    return recipient


def _expiry_timestamp(valid_until: str, now_stamp: str) -> str:
    tz = datetime.fromisoformat(now_stamp).astimezone().tzinfo
    expiry_date = date.fromisoformat(valid_until)
    return datetime.combine(expiry_date, dt_time(23, 59, 59), tzinfo=tz).isoformat(timespec="seconds")


def proposal_public_link(public_url: str, raw_token: str) -> str:
    base = validate_proposal_public_url(public_url)
    return f"{base}/?proposal_accept={quote(raw_token, safe='')}"


def send_proposal_email(db, proposal_id: int, revision_id: int, recipient_email: str, smtp_config: dict, public_url: str, email_sender: Callable, actor: str, user_id: int, stamp: str, audit_event: Callable, user: dict | None = None) -> str:
    if not bool(smtp_config.get("enabled")):
        raise PermissionError("O SMTP não está habilitado; nenhuma proposta foi enviada.")
    public_link = validate_proposal_public_url(public_url)
    with db() as conn:
        conn.execute("BEGIN")
        if not proposals_user_can_edit(conn, user_id):
            raise PermissionError("Sua permissão para enviar propostas foi revogada. Atualize a página.")
        proposal = conn.execute("SELECT * FROM proposals WHERE id=%s", (proposal_id,)).fetchone()
        if proposal and not proposal_client_is_allowed(conn, user or {"id": user_id}, proposal["client_id"]):
            raise PermissionError("A proposta não está autorizada para esta conta.")
        if not proposal or int(proposal["current_revision_id"] or 0) != int(revision_id) or proposal["status"] == "Accepted":
            raise ValueError("A revisão selecionada não é a revisão atual enviável.")
        recipient = _registered_recipient(conn, int(proposal["client_id"]), recipient_email)
        revision = conn.execute("SELECT * FROM proposal_revisions WHERE id=%s AND proposal_id=%s", (revision_id, proposal_id)).fetchone()
        if not revision:
            raise ValueError("A revisão da proposta não foi encontrada.")
        payload = json.loads(revision["payload_json"])
        if date.fromisoformat(payload["valid_until"]) < date.today():
            raise ValueError("A validade da proposta já terminou; crie uma nova revisão com validade futura.")
        client_name = conn.execute("SELECT COALESCE(NULLIF(company,''),name) FROM clients WHERE id=%s", (proposal["client_id"],)).fetchone()[0]
        raw_token = secrets.token_urlsafe(32)
        digest = token_digest(raw_token)
        conn.execute("UPDATE proposal_acceptance_tokens SET status='invalidated' WHERE proposal_id=%s AND status IN ('pending','sent') AND used_at=''", (proposal_id,))
        expires_at = _expiry_timestamp(payload["valid_until"], stamp)
        conn.execute("INSERT INTO proposal_acceptance_tokens(proposal_id,revision_id,token_hash,recipient_email,created_at,expires_at,status) VALUES(%s,%s,%s,%s,%s,%s,'pending')", (proposal_id, revision_id, digest, recipient, stamp, expires_at))
        audit_event("ISSUE_PROPOSAL_ACCEPTANCE_LINK", "proposal", proposal_id, {"revision_id": revision_id, "revision_sha256": revision["payload_sha256"], "token_hash": digest, "recipient_email": recipient, "expires_at": expires_at}, connection=conn)
        payload["client_company"] = client_name or payload.get("client_company", "")
        pdf_bytes = build_proposal_pdf(payload, bytes(revision["logo_png"]) if revision["logo_png"] else None)
        link = proposal_public_link(public_link, raw_token)
        subject = f"Proposta comercial: {payload['title']}"
        body = (
            f"Olá,\n\nSegue a proposta comercial {payload['title']} (revisão {revision['revision_number']}) para {client_name}.\n"
            f"O PDF está anexado. Para consultar a revisão e registrar o aceite eletrônico, acesse o link individual abaixo:\n\n{link}\n\n"
            f"Validade: {payload['valid_until']}. O aceite registra manifestação no sistema, mas não é apresentado como assinatura qualificada ICP-Brasil nem como garantia de efeito jurídico.\n"
        )
    try:
        email_sender(smtp_config, recipient, subject, body, attachments=[(f"proposta-{proposal_id}-r{revision['revision_number']}.pdf", "application/pdf", pdf_bytes)])
    except Exception as exc:
        with db() as conn:
            conn.execute("UPDATE proposal_acceptance_tokens SET status='failed' WHERE token_hash=%s AND status='pending'", (digest,))
            audit_event("SEND_PROPOSAL_FAILED", "proposal", proposal_id, {"revision_id": revision_id, "recipient_email": recipient, "error_type": type(exc).__name__}, connection=conn)
        raise RuntimeError("Não foi possível enviar a proposta pelo SMTP configurado. Verifique a configuração e tente novamente.") from exc
    with db() as conn:
        conn.execute("BEGIN")
        if not proposals_user_can_edit(conn, user_id):
            conn.execute("UPDATE proposal_acceptance_tokens SET status='invalidated' WHERE token_hash=%s AND status='pending'", (digest,))
            raise PermissionError("A permissão de envio foi revogada após a preparação do e-mail; o link foi invalidado.")
        current = conn.execute("SELECT client_id,current_revision_id,status FROM proposals WHERE id=%s", (proposal_id,)).fetchone()
        if not current or int(current["current_revision_id"] or 0) != int(revision_id) or not proposal_client_is_allowed(conn, user or {"id": user_id}, current["client_id"]):
            conn.execute("UPDATE proposal_acceptance_tokens SET status='invalidated' WHERE token_hash=%s AND status='pending'", (digest,))
            raise PermissionError("A proposta mudou de escopo durante o envio; o link foi invalidado.")
        changed = conn.execute("UPDATE proposal_acceptance_tokens SET status='sent' WHERE token_hash=%s AND status='pending'", (digest,)).rowcount
        if changed != 1:
            raise RuntimeError("O link de aceite foi invalidado antes da confirmação do envio; gere outro link.")
        conn.execute("UPDATE proposals SET status='Sent',updated_at=%s WHERE id=%s AND current_revision_id=%s", (stamp, proposal_id, revision_id))
        audit_event("SEND_PROPOSAL", "proposal", proposal_id, {"revision_id": revision_id, "revision_sha256": revision["payload_sha256"], "token_hash": digest, "recipient_email": recipient, "expires_at": expires_at}, connection=conn)
    return digest


def _token_context(conn, raw_token: str, now_stamp: str) -> dict[str, Any] | None:
    if not isinstance(raw_token, str) or not 30 <= len(raw_token) <= 100:
        return None
    row = conn.execute(
        """SELECT t.*,p.client_id,p.status AS proposal_status,p.current_revision_id,
                  r.revision_number,r.payload_json,r.payload_sha256,r.logo_png
           FROM proposal_acceptance_tokens t JOIN proposals p ON p.id=t.proposal_id
           JOIN proposal_revisions r ON r.id=t.revision_id
           WHERE t.token_hash=%s""",
        (token_digest(raw_token),),
    ).fetchone()
    if not row:
        return None
    if row["status"] == "accepted" or row["used_at"]:
        return {"state": "used"}
    if row["status"] != "sent" or row["proposal_status"] != "Sent" or int(row["current_revision_id"] or 0) != int(row["revision_id"]) or not row["client_id"]:
        return None
    now_dt = datetime.fromisoformat(now_stamp)
    expires_dt = datetime.fromisoformat(row["expires_at"])
    if now_dt > expires_dt:
        return {"state": "expired"}
    payload = json.loads(row["payload_json"])
    if date.fromisoformat(payload["valid_until"]) < now_dt.date():
        return {"state": "expired"}
    if payload.get("client_company") is None:
        client = conn.execute("SELECT COALESCE(NULLIF(company,''),name) FROM clients WHERE id=%s", (row["client_id"],)).fetchone()
        payload["client_company"] = client[0] if client else ""
    return {"state": "available", "token_hash": row["token_hash"], "proposal_id": int(row["proposal_id"]), "revision_id": int(row["revision_id"]), "revision_number": int(row["revision_number"]), "revision_sha256": row["payload_sha256"], "recipient_email": row["recipient_email"], "expires_at": row["expires_at"], "payload": payload, "logo_bytes": bytes(row["logo_png"]) if row["logo_png"] else None}


def get_public_proposal_context(db, raw_token: str, now_stamp: str) -> dict[str, Any] | None:
    with db() as conn:
        return _token_context(conn, raw_token, now_stamp)


def validate_acceptance(data: dict[str, Any]) -> dict[str, str]:
    name = _text(data.get("signer_name"), "o nome do signatário", 200, True)
    title = _text(data.get("signer_title"), "o cargo/função", 150, True)
    email = normalize_email(data.get("signer_email"))
    if not email:
        raise ValueError("Informe o e-mail do signatário.")
    if not bool(data.get("accepted")):
        raise ValueError("Marque a confirmação para registrar o aceite.")
    return {"signer_name": name, "signer_title": title, "signer_email": email}


def record_proposal_acceptance(db, raw_token: str, signer_data: dict[str, Any], stamp: str, audit_event: Callable) -> dict[str, Any]:
    signer = validate_acceptance(signer_data)
    digest = token_digest(raw_token)
    with db() as conn:
        conn.execute("BEGIN")
        context = _token_context(conn, raw_token, stamp)
        if not context or context.get("state") != "available":
            raise ValueError("Este link de aceite é inválido, expirado, revogado ou já utilizado.")
        changed = conn.execute(
            "UPDATE proposal_acceptance_tokens SET status='accepted',used_at=%s,accepted_at=%s,signer_name=%s,signer_title=%s,signer_email=%s WHERE token_hash=%s AND status='sent' AND used_at=''",
            (stamp, stamp, signer["signer_name"], signer["signer_title"], signer["signer_email"], digest),
        ).rowcount
        if changed != 1:
            raise ValueError("Este link já foi utilizado ou foi invalidado por uma nova revisão.")
        proposal_changed = conn.execute("UPDATE proposals SET status='Accepted',updated_at=%s WHERE id=%s AND current_revision_id=%s AND status='Sent'", (stamp, context["proposal_id"], context["revision_id"])).rowcount
        if proposal_changed != 1:
            raise ValueError("A proposta mudou antes da confirmação; solicite ao prestador um link atualizado.")
        conn.execute("UPDATE proposal_acceptance_tokens SET status='invalidated' WHERE proposal_id=%s AND revision_id=%s AND token_hash<>%s AND status='sent' AND used_at=''", (context["proposal_id"], context["revision_id"], digest))
        audit_event("ACCEPT_PROPOSAL", "proposal", context["proposal_id"], {
            "revision_id": context["revision_id"],
            "revision_sha256": context["revision_sha256"],
            "token_hash": context["token_hash"],
            "recipient_email": context["recipient_email"],
            "signer_name": signer["signer_name"],
            "signer_title": signer["signer_title"],
            "signer_email": signer["signer_email"],
            "accepted_at": stamp,
        }, actor={"id": None, "username": "public_acceptance"}, connection=conn)
    return {"proposal_id": context["proposal_id"], "revision_id": context["revision_id"], "accepted_at": stamp}


def _ui_payload_form(st, prefix: str, settings: dict[str, Any], existing: dict[str, Any] | None = None) -> dict[str, Any]:
    previous = existing or {}
    proposal_type = st.selectbox("Modalidade", list(PROPOSAL_TYPES), index=PROPOSAL_TYPES.index(previous.get("proposal_type", "Pontual")) if previous.get("proposal_type", "Pontual") in PROPOSAL_TYPES else 0, key=f"{prefix}_type")
    title = st.text_input("Título da proposta *", value=previous.get("title", ""), max_chars=MAX_TITLE, key=f"{prefix}_title")
    subtitle = st.text_input("Subtítulo (opcional)", value=previous.get("subtitle", ""), max_chars=MAX_SHORT_TEXT, key=f"{prefix}_subtitle")
    summary = st.text_area("Objetivo / resumo *", value=previous.get("summary", settings.get("default_intro", "")), max_chars=MAX_SUMMARY, key=f"{prefix}_summary")
    scope = st.text_area("Escopo *", value=previous.get("scope", ""), max_chars=MAX_TEXT, height=120, key=f"{prefix}_scope")
    activities = st.text_area("Atividades previstas (opcional)", value=previous.get("activities", ""), max_chars=MAX_TEXT, key=f"{prefix}_activities")
    deliverables = st.text_area("Entregáveis *", value=previous.get("deliverables", ""), max_chars=MAX_TEXT, height=100, key=f"{prefix}_deliverables")
    schedule = st.text_area("Cronograma / fases (opcional)", value=previous.get("schedule", ""), max_chars=MAX_TEXT, key=f"{prefix}_schedule")
    assumptions = st.text_area("Premissas e responsabilidades (opcional)", value=previous.get("assumptions", ""), max_chars=MAX_TEXT, key=f"{prefix}_assumptions")
    exclusions = st.text_area("Itens fora do escopo (opcional)", value=previous.get("exclusions", ""), max_chars=MAX_TEXT, key=f"{prefix}_exclusions")
    commercial_conditions = st.text_area("Condições comerciais (opcional)", value=previous.get("commercial_conditions", ""), max_chars=MAX_TEXT, key=f"{prefix}_commercial")
    payment_terms = st.text_input("Condições de pagamento (opcional)", value=previous.get("payment_terms", ""), max_chars=MAX_SHORT_TEXT, key=f"{prefix}_payment")
    default_valid_until = date.today() + timedelta(days=int(settings.get("default_validity_days", 30)))
    try:
        default_valid_until = date.fromisoformat(previous.get("valid_until", "")) if previous.get("valid_until") else default_valid_until
    except ValueError:
        pass
    valid_until = st.date_input("Validade até", value=default_valid_until, key=f"{prefix}_valid_until")
    orientation_labels = {"portrait": "Retrato (A4 vertical)", "landscape": "Paisagem (A4)"}
    default_orientation = previous.get("orientation", settings.get("default_orientation", "portrait"))
    orientation_options = ["portrait", "landscape"]
    orientation = st.selectbox("Orientação do PDF", orientation_options, index=orientation_options.index(default_orientation) if default_orientation in orientation_options else 0, format_func=lambda item: orientation_labels[item], key=f"{prefix}_orientation")
    if proposal_type == "Pontual":
        fixed_amount = st.number_input("Preço total (R$)", min_value=0.0, value=int(previous.get("fixed_amount_cents", 0)) / 100, step=100.0, format="%.2f", key=f"{prefix}_fixed_amount")
        estimated_hours = st.number_input("Horas estimadas (0 = não informar)", min_value=0.0, max_value=float(MAX_HOURS), value=int(previous.get("estimated_hours_hundredths") or 0) / 100, step=1.0, format="%.2f", key=f"{prefix}_estimated_hours")
        monthly_amount, term_months, included_hours = 0, 0, 0
    else:
        fixed_amount, estimated_hours = 0, 0
        monthly_amount = st.number_input("Mensalidade (R$)", min_value=0.0, value=int(previous.get("monthly_amount_cents", 0)) / 100, step=100.0, format="%.2f", key=f"{prefix}_monthly_amount")
        term_months = st.number_input("Prazo (meses)", min_value=1, max_value=MAX_TERM_MONTHS, value=max(1, int(previous.get("term_months", 12) or 12)), step=1, key=f"{prefix}_term_months")
        included_hours = st.number_input("Horas incluídas por mês (0 = não especificadas)", min_value=0.0, max_value=float(MAX_HOURS), value=int(previous.get("included_hours_hundredths") or 0) / 100, step=1.0, format="%.2f", key=f"{prefix}_included_hours")
    heading = st.text_input("Cabeçalho personalizado", value=previous.get("heading", settings.get("default_heading", "Proposta Comercial")), max_chars=MAX_HEADING, key=f"{prefix}_heading")
    return {
        "proposal_type": proposal_type,
        "title": title,
        "heading": heading,
        "subtitle": subtitle,
        "summary": summary,
        "scope": scope,
        "activities": activities,
        "deliverables": deliverables,
        "schedule": schedule,
        "assumptions": assumptions,
        "exclusions": exclusions,
        "commercial_conditions": commercial_conditions,
        "payment_terms": payment_terms,
        "valid_until": valid_until,
        "orientation": orientation,
        "fixed_amount": fixed_amount,
        "estimated_hours": estimated_hours,
        "monthly_amount": monthly_amount,
        "term_months": term_months,
        "included_hours": included_hours,
    }


def _snapshot_payload(db, client_id: int, company_label: Callable, data: dict[str, Any], provider_settings: dict[str, Any], logo_bytes: bytes | None) -> dict[str, Any]:
    payload = validate_proposal_payload(data)
    with db() as conn:
        client = conn.execute("SELECT id,name,company FROM clients WHERE id=%s", (client_id,)).fetchone()
        provider = conn.execute("SELECT * FROM provider_company WHERE id=1").fetchone()
    if not client:
        raise ValueError("Selecione um cliente cadastrado válido para a proposta.")
    client_dict = dict(client)
    provider_dict = dict(provider) if provider else {}
    provider_dict["display_name"] = provider_dict.get("trade_name") or ""
    payload.update({
        "client_id": int(client_id),
        "client_company": (client_dict.get("company") or client_dict.get("name") or company_label(client_dict)).strip(),
        "client_contact": client_dict.get("name", ""),
        "provider": {key: provider_dict.get(key, "") or "" for key in ("display_name", "trade_name", "legal_name", "cnpj", "email", "phone", "website", "street", "address_number", "city", "state")},
        "logo_sha256": hashlib.sha256(logo_bytes or b"").hexdigest(),
    })
    return payload


def _email_options(db, client_id: int) -> dict[str, str]:
    result = {}
    for index, row in enumerate(registered_client_emails(db, client_id), start=1):
        description = row["description"] or "Contato"
        result[f"{description} · {row['email']}"] = row["email"]
    return result


def render_public_acceptance_page(st, db, raw_token: str, now: Callable[[], str], audit_event: Callable) -> None:
    st.title("Aceite eletrônico da proposta")
    st.caption("A abertura deste link não registra nem consome o aceite. O aceite somente é gravado após o envio explícito do formulário.")
    context = get_public_proposal_context(db, raw_token, now())
    if not context:
        st.error("Este link de aceite é inválido, expirado, revogado ou já utilizado. Solicite ao prestador um link atualizado.")
        return
    if context["state"] == "expired":
        st.warning("A validade desta proposta terminou. Solicite ao prestador uma revisão e um novo link.")
        return
    if context["state"] == "used":
        st.info("Este link já foi utilizado. Se precisar de uma cópia ou esclarecimento, entre em contato com o prestador.")
        return
    payload = context["payload"]
    st.subheader(payload.get("title", "Proposta comercial"))
    st.write(f"**Cliente:** {payload.get('client_company','—')} · **Revisão:** {context['revision_number']}")
    st.write(f"**Destinatário do link:** {context['recipient_email']} · **Válida até:** {payload.get('valid_until','—')}")
    st.caption("Este aceite registra a manifestação informada no sistema. Não é assinatura digital qualificada ICP-Brasil nem garantia de efeito jurídico.")
    st.download_button("Baixar PDF da proposta", data=build_proposal_pdf(payload, context["logo_bytes"]), file_name=f"proposta-{context['proposal_id']}-r{context['revision_number']}.pdf", mime="application/pdf", key="public_proposal_pdf")
    with st.form("public_proposal_acceptance_form"):
        signer_name = st.text_input("Nome completo do signatário *", max_chars=200)
        signer_title = st.text_input("Cargo / função *", max_chars=150)
        signer_email = st.text_input("E-mail do signatário *", max_chars=254)
        accepted = st.checkbox("Confirmo que li esta revisão da proposta e registro o aceite em nome da organização.")
        submit = st.form_submit_button("Confirmar aceite", type="primary")
    if submit:
        try:
            result = record_proposal_acceptance(db, raw_token, {"signer_name": signer_name, "signer_title": signer_title, "signer_email": signer_email, "accepted": accepted}, now(), audit_event)
        except ValueError as exc:
            st.error(str(exc))
        else:
            st.success(f"Aceite registrado para a revisão #{result['revision_id']} em {result['accepted_at']}.")
            st.info("Guarde o PDF da proposta e esta confirmação. O registro não é apresentado como assinatura qualificada ICP-Brasil.")


def render_proposals_page(st, db, user, clients, company_label, audit_event, now, smtp_config: dict, public_url: str, email_sender: Callable) -> None:
    user_id = int(user["id"])
    with db() as conn:
        fresh_user = conn.execute("SELECT role,active,module_permissions FROM users WHERE id=%s", (user_id,)).fetchone()
        editable = proposals_user_can_edit(conn, user_id)
        if not proposals_user_can_view(conn, user_id):
            st.error("Você não tem permissão para acessar Propostas.")
            st.stop()
        allowed_client_ids = get_allowed_client_ids(conn, user)
        settings_row = conn.execute("SELECT * FROM proposal_settings WHERE id=1").fetchone()
        report_row = conn.execute("SELECT company_name,logo_png FROM report_settings WHERE id=1").fetchone()
    settings = dict(settings_row) if settings_row else {"default_heading": "Proposta Comercial", "default_validity_days": 30, "default_orientation": "portrait", "default_intro": ""}
    provider_settings = dict(report_row) if report_row else {}
    logo_bytes = bytes(provider_settings["logo_png"]) if provider_settings.get("logo_png") else None
    st.subheader("Propostas comerciais")
    st.caption("Propostas pontuais e recorrentes, com revisões imutáveis, PDF A4 e aceite eletrônico por link. Proposta comercial e contrato são documentos separados; cláusulas jurídicas dos exemplos não são importadas.")
    if logo_bytes:
        st.caption("O PDF usa o logo configurado em Relatórios › Personalização do relatório.")
    if editable:
        with st.expander("Personalização padrão de propostas", expanded=False):
            with st.form("proposal_defaults_form"):
                default_heading = st.text_input("Cabeçalho padrão", value=settings.get("default_heading", "Proposta Comercial"), max_chars=MAX_HEADING)
                default_validity_days = st.number_input("Validade padrão (dias)", min_value=1, max_value=365, value=int(settings.get("default_validity_days", 30)), step=1)
                orientations = ["portrait", "landscape"]
                default_orientation = st.selectbox("Orientação padrão", orientations, index=orientations.index(settings.get("default_orientation", "portrait")) if settings.get("default_orientation") in orientations else 0, format_func=lambda value: "Retrato (A4 vertical)" if value == "portrait" else "Paisagem (A4)")
                default_intro = st.text_area("Texto padrão para objetivo / resumo", value=settings.get("default_intro", ""), max_chars=2000)
                save_defaults = st.form_submit_button("Salvar personalização")
            if save_defaults:
                heading = _text(default_heading, "o cabeçalho", MAX_HEADING, True)
                with db() as conn:
                    if not proposals_user_can_edit(conn, user_id):
                        raise PermissionError("Sua permissão de edição de propostas foi revogada.")
                    conn.execute("UPDATE proposal_settings SET default_heading=%s,default_validity_days=%s,default_orientation=%s,default_intro=%s,updated_at=%s,updated_by=%s WHERE id=1", (heading, int(default_validity_days), default_orientation, _text(default_intro, "o texto padrão", 2000), now(), user["username"]))
                    audit_event("UPDATE_PROPOSAL_SETTINGS", "proposal_settings", 1, {"default_heading": heading, "default_validity_days": int(default_validity_days), "default_orientation": default_orientation}, connection=conn)
                st.success("Personalização padrão salva.")
                st.rerun()

    new_tab, manage_tab = st.tabs(["Criar proposta", "Gerenciar propostas"])
    with new_tab:
        if not editable:
            st.info("Seu perfil pode consultar e baixar propostas, mas não criar, revisar ou enviar.")
        elif not clients:
            st.info("Cadastre um cliente antes de criar uma proposta. Leads sem cliente permanecem no CRM e não podem receber propostas por este fluxo.")
        else:
            p_scope_clause, p_scope_params = sql_client_filter("p.client_id", allowed_client_ids)
            p_scope_and = f" AND {p_scope_clause}" if p_scope_clause else ""
            with db() as conn:
                template_rows = conn.execute(f"""SELECT p.id,p.status,p.client_id,r.payload_json,c.name AS client_name,c.company AS client_company
                    FROM proposals p JOIN proposal_revisions r ON r.id=p.current_revision_id
                    LEFT JOIN clients c ON c.id=p.client_id
                    JOIN proposal_templates pt ON pt.proposal_id=p.id
                    WHERE p.status IN ('Sent','Accepted'){p_scope_and} ORDER BY p.updated_at DESC,p.id DESC LIMIT 200""", p_scope_params).fetchall()
            template_options = {"Criar sem modelo": None}
            template_payloads = {}
            for template_row in template_rows:
                try:
                    model_payload = json.loads(template_row["payload_json"])
                except (TypeError, json.JSONDecodeError):
                    continue
                template_client = template_row["client_company"] or template_row["client_name"] or "Cliente removido"
                model_title = str(model_payload.get("title") or "Proposta")[:120]
                template_options[f"#{template_row['id']} · {template_row['status']} · {model_title} · {template_client}"] = int(template_row["id"])
                template_payloads[int(template_row["id"])] = model_payload
            st.info("Para reutilizar uma proposta enviada: marque-a como modelo na criação ou em Gerenciar propostas. Depois selecione-a aqui; o sistema criará um novo rascunho e preservará a proposta original e suas revisões.")
            selected_template_label = st.selectbox("Usar um modelo salvo (proposta enviada ou aceita)", list(template_options), key="proposal_new_template")
            source_template_id = template_options[selected_template_label]
            existing_payload = dict(template_payloads[source_template_id]) if source_template_id is not None else None
            if existing_payload:
                if not existing_payload.get("valid_until") or str(existing_payload.get("valid_until")) < date.today().isoformat():
                    existing_payload["valid_until"] = (date.today() + timedelta(days=int(settings.get("default_validity_days", 30)))).isoformat()
                st.caption("Será criada uma nova proposta em rascunho. O modelo enviado e seu histórico não serão alterados; todos os campos podem ser ajustados para o novo cliente.")
            client_options = client_selector_options(clients)
            with st.form("proposal_create_form"):
                client_label = st.selectbox("Cliente cadastrado *", list(client_options), key="proposal_new_client")
                form_prefix = f"proposal_new_model_{source_template_id}" if source_template_id is not None else "proposal_new"
                data = _ui_payload_form(st, form_prefix, settings, existing_payload)
                mark_as_template = st.checkbox("Salvar também como modelo reutilizável", help="A proposta só aparecerá na lista de modelos depois de enviada ou aceita. Usar o modelo sempre cria outra proposta e não altera esta.")
                submit_new = st.form_submit_button("Criar proposta e revisão 1", type="primary")
            if submit_new:
                try:
                    payload = _snapshot_payload(db, client_options[client_label], company_label, data, provider_settings, logo_bytes)
                    proposal_id, revision_id = create_proposal(db, client_options[client_label], payload, logo_bytes, user["username"], user_id, now(), audit_event, source_template_id=source_template_id, user=user, mark_as_template=mark_as_template)
                except (ValueError, PermissionError) as exc:
                    st.error(str(exc))
                else:
                    st.success(f"Proposta #{proposal_id}, revisão #{revision_id}, criada como rascunho{', marcada para ser modelo' if mark_as_template else ''}. Nenhum e-mail foi enviado.")
                    st.rerun()

    with manage_tab:
        search = st.text_input("Buscar proposta por título ou cliente", max_chars=200, key="proposal_manage_search")
        query = """SELECT p.id,p.status,p.updated_at,p.client_id,c.name AS client_name,c.company AS client_company,
                         r.id AS revision_id,r.revision_number,r.payload_json
                  FROM proposals p LEFT JOIN clients c ON c.id=p.client_id
                  LEFT JOIN proposal_revisions r ON r.id=p.current_revision_id"""
        params = []
        where_clauses = []
        if search.strip():
            where_clauses.append("(POSITION(lower(%s) IN lower(COALESCE(r.payload_json::jsonb->>'title','')))>0 OR POSITION(lower(%s) IN lower(COALESCE(c.company,c.name,'')))>0)")
            params.extend([search.strip(), search.strip()])
        p_scope_clause, p_scope_params = sql_client_filter("p.client_id", allowed_client_ids)
        if p_scope_clause:
            where_clauses.append(p_scope_clause)
            params.extend(p_scope_params)
        if where_clauses:
            query += " WHERE " + " AND ".join(where_clauses)
        query += " ORDER BY p.updated_at DESC,p.id DESC LIMIT 501"
        with db() as conn:
            proposal_rows = conn.execute(query, params).fetchall()
        more = len(proposal_rows) > 500
        proposal_rows = proposal_rows[:500]
        if more:
            st.info("A lista mostra as 500 propostas mais recentes; refine a busca para localizar outros registros.")
        if not proposal_rows:
            st.info("Nenhuma proposta cadastrada corresponde à busca.")
        else:
            proposal_options = {}
            for row in proposal_rows:
                try:
                    title = json.loads(row["payload_json"] or "{}").get("title", "Proposta")
                except (TypeError, json.JSONDecodeError):
                    title = "Proposta"
                client_name = row["client_company"] or row["client_name"] or "Cliente removido"
                proposal_options[f"#{row['id']} · {row['status']} · {title} · {client_name} · revisão {row['revision_number'] or '—'}"] = int(row["id"])
            selected_label = st.selectbox("Proposta", list(proposal_options), key="proposal_manage_select")
            proposal_id = proposal_options[selected_label]
            with db() as conn:
                selected = conn.execute("SELECT p.*,c.name AS client_name,c.company AS client_company,r.id AS revision_id,r.revision_number,r.payload_json,r.payload_sha256,r.logo_png,r.created_at AS revision_created_at,EXISTS(SELECT 1 FROM proposal_templates pt WHERE pt.proposal_id=p.id) AS is_template FROM proposals p LEFT JOIN clients c ON c.id=p.client_id LEFT JOIN proposal_revisions r ON r.id=p.current_revision_id WHERE p.id=%s", (proposal_id,)).fetchone()
                selected_allowed = bool(selected and proposal_client_is_allowed(conn, user, selected["client_id"]))
                if not selected_allowed:
                    selected = None
                    revisions = []
                    acceptance = None
                else:
                    revisions = conn.execute("SELECT id,revision_number,payload_sha256,created_at,created_by FROM proposal_revisions WHERE proposal_id=%s ORDER BY revision_number DESC LIMIT 100", (proposal_id,)).fetchall()
                    acceptance = conn.execute("SELECT signer_name,signer_title,signer_email,recipient_email,accepted_at,revision_id FROM proposal_acceptance_tokens WHERE proposal_id=%s AND status='accepted' ORDER BY accepted_at DESC LIMIT 1", (proposal_id,)).fetchone()
            if selected and selected["revision_id"]:
                payload = json.loads(selected["payload_json"])
                client_name = selected["client_company"] or selected["client_name"] or "Cliente removido"
                payload["client_company"] = client_name
                st.write(f"**Status:** {selected['status']} · **Revisão atual:** {selected['revision_number']} · **Cliente:** {client_name}")
                if editable:
                    with st.form(f"proposal_template_form_{proposal_id}"):
                        is_template = st.checkbox("Manter esta proposta como modelo reutilizável", value=bool(selected["is_template"]), help="Modelos enviados/aceitos aparecem em Criar proposta. O uso cria um novo rascunho; não altera nem reenvia esta proposta.")
                        save_template = st.form_submit_button("Salvar configuração do modelo")
                    if save_template:
                        try:
                            set_proposal_template(db, proposal_id, is_template, user["username"], user_id, now(), audit_event, user=user)
                        except (ValueError, PermissionError) as exc:
                            st.error(str(exc))
                        else:
                            st.success("Configuração do modelo salva. A proposta original não foi alterada.")
                            st.rerun()
                pdf_bytes = build_proposal_pdf(payload, bytes(selected["logo_png"]) if selected["logo_png"] else None)
                st.download_button("Baixar PDF da revisão atual", data=pdf_bytes, file_name=f"proposta-{proposal_id}-r{selected['revision_number']}.pdf", mime="application/pdf", key=f"proposal_pdf_{proposal_id}_{selected['revision_id']}")
                if revisions:
                    st.dataframe([{"Revisão": row["revision_number"], "SHA-256": row["payload_sha256"], "Criada em": row["created_at"], "Criada por": row["created_by"]} for row in revisions], width="stretch", hide_index=True)
                if acceptance:
                    st.success(f"Aceite registrado na revisão #{acceptance['revision_id']} em {acceptance['accepted_at']} por {acceptance['signer_name']} ({acceptance['signer_title']}; {acceptance['signer_email']}). Destinatário do link: {acceptance['recipient_email']}.")
                if editable:
                    recipients = _email_options(db, int(selected["client_id"])) if selected["client_id"] else {}
                    if recipients:
                        with st.form(f"proposal_send_form_{proposal_id}"):
                            recipient_label = st.selectbox("Enviar para e-mail cadastrado do cliente", list(recipients), key=f"proposal_recipient_{proposal_id}")
                            send_disabled = not bool(smtp_config.get("enabled")) or not _public_url_ready(public_url)
                            send = st.form_submit_button("Enviar proposta e link de aceite por e-mail", disabled=send_disabled, type="primary")
                        if not smtp_config.get("enabled"):
                            st.warning("SMTP não habilitado. A proposta pode ser baixada, mas não será enviada.")
                        elif not _public_url_ready(public_url):
                            st.warning("Configure PUBLIC_APP_URL com HTTPS público antes de enviar links de aceite.")
                        if send:
                            try:
                                digest = send_proposal_email(db, proposal_id, int(selected["revision_id"]), recipients[recipient_label], smtp_config, public_url, email_sender, user["username"], user_id, now(), audit_event, user=user)
                            except (ValueError, PermissionError, RuntimeError) as exc:
                                st.error(str(exc))
                            else:
                                st.success(f"Proposta enviada. Hash do link de aceite registrado: {digest[:12]}…")
                                st.rerun()
                    else:
                        st.warning("Este cliente não tem e-mail principal ou adicional cadastrado. Cadastre um e-mail do cliente para enviar.")
                    with st.expander("Criar nova revisão", expanded=False):
                        with st.form(f"proposal_revision_form_{proposal_id}"):
                            revision_data = _ui_payload_form(st, f"proposal_rev_{proposal_id}", settings, payload)
                            save_revision = st.form_submit_button("Salvar como nova revisão", type="primary")
                        if save_revision:
                            try:
                                new_payload = _snapshot_payload(db, int(selected["client_id"]), company_label, revision_data, provider_settings, logo_bytes)
                                new_revision_id = create_proposal_revision(db, proposal_id, new_payload, logo_bytes, user["username"], user_id, now(), audit_event, user=user)
                            except (ValueError, PermissionError) as exc:
                                st.error(str(exc))
                            else:
                                st.success(f"Nova revisão #{new_revision_id} criada. Links não utilizados da revisão anterior foram invalidados.")
                                st.rerun()
            elif selected:
                st.warning("A revisão atual está ausente. O histórico, se houver, permanece disponível para auditoria.")


def _public_url_ready(value: str) -> bool:
    try:
        validate_proposal_public_url(value)
    except ValueError:
        return False
    return True
