# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

from __future__ import annotations

import json
import re
from datetime import date, datetime
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from typing import Any
from client_scope import client_selector_options, get_allowed_client_ids, sql_client_filter
from domain_codes import CRM_STAGES, crm_stage_label, coerce_crm_stage
from locale_format import format_brl as _format_brl_locale, format_date as _format_date, parse_date_input

CRM_STAGE_PROBABILITY = {
    "Novo": 10,
    "Qualificação": 25,
    "Proposta": 50,
    "Negociação": 75,
    "Ganho": 100,
    "Perdido": 0,
}
CRM_SOURCES = ("Indicação", "E-mail", "Site", "Chamado", "Outro")
CRM_ACTIVITY_TYPES = ("Tarefa", "Ligação", "Reunião", "E-mail", "Nota")
MAX_CRM_TITLE = 200
MAX_CRM_COMPANY = 200
MAX_CRM_CONTACT = 150
MAX_CRM_NOTES = 5000
MAX_CRM_ACTIVITY_SUMMARY = 200
MAX_CRM_ACTIVITY_DETAILS = 2000

_EMAIL_RE = re.compile(r"^[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+$")


def normalize_email(value: Any) -> str:
    """Return a trimmed lowercase e-mail address or raise a field-specific error."""
    email = str(value or "").strip()
    if not email:
        return ""
    if len(email) > 254 or not _EMAIL_RE.fullmatch(email):
        raise ValueError("Informe um e-mail válido ou deixe o campo vazio.")
    local, domain = email.rsplit("@", 1)
    if len(local) > 64 or len(domain) > 253 or domain.startswith(".") or domain.endswith(".") or ".." in domain:
        raise ValueError("O e-mail informado contém um domínio inválido.")
    return email.lower()


def parse_br_date(value: Any, field_label: str = "Data") -> str:
    """Normalize optional DD/MM/AAAA to ISO, rejecting impossible dates."""
    raw = str(value or "").strip()
    if not raw:
        return ""
    try:
        parsed = parse_date_input(raw)
    except ValueError as exc:
        raise ValueError(f"{field_label}: informe uma data real no formato DD/MM/AAAA.") from exc
    if parsed is None:
        raise ValueError(f"{field_label}: informe a data no formato DD/MM/AAAA.")
    return parsed.isoformat()


def money_to_cents(value: Any) -> int:
    """Convert a numeric BRL amount to integer cents without float arithmetic."""
    try:
        amount = Decimal(str(value)).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
    except (InvalidOperation, ValueError, TypeError) as exc:
        raise ValueError("Informe um valor monetário válido.") from exc
    if not amount.is_finite() or amount < 0:
        raise ValueError("O valor estimado não pode ser negativo ou inválido.")
    cents = int(amount * 100)
    if cents > 9_000_000_000_000:
        raise ValueError("O valor estimado excede o limite permitido.")
    return cents


def validate_opportunity(data: dict[str, Any]) -> dict[str, Any]:
    """Validate and normalize fields shared by CRM create and edit forms."""
    title = str(data.get("title") or "").strip()
    company_name = str(data.get("company_name") or "").strip()
    contact_name = str(data.get("contact_name") or "").strip()
    contact_phone = str(data.get("contact_phone") or "").strip()
    source = str(data.get("source") or "Outro").strip()
    stage = coerce_crm_stage(data.get("stage") or CRM_STAGES[0])
    notes = str(data.get("notes") or "").strip()
    lost_reason = str(data.get("lost_reason") or "").strip()
    if not title or len(title) > MAX_CRM_TITLE:
        raise ValueError(f"Informe o nome da oportunidade (até {MAX_CRM_TITLE} caracteres).")
    if not company_name or len(company_name) > MAX_CRM_COMPANY:
        raise ValueError(f"Informe a empresa/prospecto (até {MAX_CRM_COMPANY} caracteres).")
    if len(contact_name) > MAX_CRM_CONTACT or len(contact_phone) > 50:
        raise ValueError("O nome ou telefone de contato excede o limite permitido.")
    if source not in CRM_SOURCES:
        raise ValueError("Selecione uma origem válida para a oportunidade.")
    if stage not in CRM_STAGES:
        raise ValueError("Selecione uma etapa válida do pipeline.")
    if len(notes) > MAX_CRM_NOTES:
        raise ValueError(f"As observações devem ter até {MAX_CRM_NOTES} caracteres.")
    if stage == "Perdido" and not lost_reason:
        raise ValueError("Informe o motivo antes de marcar a oportunidade como Perdido.")
    probability = data.get("probability", CRM_STAGE_PROBABILITY[stage])
    try:
        probability = int(probability)
    except (TypeError, ValueError) as exc:
        raise ValueError("A probabilidade deve ser um número entre 0 e 100.") from exc
    if not 0 <= probability <= 100:
        raise ValueError("A probabilidade deve estar entre 0 e 100.")
    expected_value_cents = data.get("expected_value_cents", 0)
    try:
        expected_value_cents = int(expected_value_cents)
    except (TypeError, ValueError) as exc:
        raise ValueError("O valor estimado precisa ser um valor monetário válido.") from exc
    if not 0 <= expected_value_cents <= 9_000_000_000_000:
        raise ValueError("O valor estimado é inválido ou excede o limite permitido.")
    expected_close_date = str(data.get("expected_close_date") or "").strip()
    if expected_close_date:
        try:
            date.fromisoformat(expected_close_date)
        except ValueError as exc:
            raise ValueError("A data prevista de fechamento não é válida.") from exc
    client_id = data.get("client_id")
    if client_id in (None, ""):
        client_id = None
    else:
        try:
            client_id = int(client_id)
        except (TypeError, ValueError) as exc:
            raise ValueError("Selecione um cliente cadastrado válido.") from exc
        if client_id <= 0:
            raise ValueError("Selecione um cliente cadastrado válido.")
    assigned_to = data.get("assigned_to")
    if assigned_to in (None, ""):
        assigned_to = None
    else:
        try:
            assigned_to = int(assigned_to)
        except (TypeError, ValueError) as exc:
            raise ValueError("Selecione um responsável válido.") from exc
        if assigned_to <= 0:
            raise ValueError("Selecione um responsável válido.")
    return {
        "title": title,
        "company_name": company_name,
        "client_id": client_id,
        "contact_name": contact_name,
        "contact_email": normalize_email(data.get("contact_email")),
        "contact_phone": contact_phone,
        "source": source,
        "stage": stage,
        "probability": probability,
        "expected_value_cents": expected_value_cents,
        "expected_close_date": expected_close_date,
        "assigned_to": assigned_to,
        "notes": notes,
        "lost_reason": lost_reason if stage == "Perdido" else "",
    }


def validate_activity(data: dict[str, Any]) -> dict[str, Any]:
    activity_type = str(data.get("activity_type") or "").strip()
    summary = str(data.get("summary") or "").strip()
    details = str(data.get("details") or "").strip()
    due_date = str(data.get("due_date") or "").strip()
    if activity_type not in CRM_ACTIVITY_TYPES:
        raise ValueError("Selecione um tipo de atividade válido.")
    if not summary or len(summary) > MAX_CRM_ACTIVITY_SUMMARY:
        raise ValueError(f"Informe um resumo de atividade (até {MAX_CRM_ACTIVITY_SUMMARY} caracteres).")
    if len(details) > MAX_CRM_ACTIVITY_DETAILS:
        raise ValueError(f"Os detalhes da atividade devem ter até {MAX_CRM_ACTIVITY_DETAILS} caracteres.")
    if due_date:
        try:
            date.fromisoformat(due_date)
        except ValueError as exc:
            raise ValueError("A data da atividade não é válida.") from exc
    assigned_to = data.get("assigned_to")
    if assigned_to in (None, ""):
        assigned_to = None
    else:
        try:
            assigned_to = int(assigned_to)
        except (TypeError, ValueError) as exc:
            raise ValueError("Selecione um responsável válido.") from exc
        if assigned_to <= 0:
            raise ValueError("Selecione um responsável válido.")
    return {
        "activity_type": activity_type,
        "summary": summary,
        "details": details,
        "due_date": due_date,
        "assigned_to": assigned_to,
    }


def crm_user_can_edit(connection, user_id: int) -> bool:
    """Fail closed if the account is absent, inactive, or lacks CRM edit access."""
    row = connection.execute(
        "SELECT role,active,module_permissions FROM users WHERE id=%s",
        (user_id,),
    ).fetchone()
    if not row or not row["active"]:
        return False
    if row["role"] == "admin":
        return True
    try:
        permissions = json.loads(row["module_permissions"] or "{}")
    except (TypeError, json.JSONDecodeError):
        permissions = {}
    return bool(isinstance(permissions, dict) and permissions.get("crm") == "edit")



def is_client_id_allowed(conn, user, client_id: int | None) -> bool:
    """Re-check current client scope; restricted users cannot access unlinked records."""
    allowed = get_allowed_client_ids(conn, user)
    if allowed is None:
        return True
    if client_id is None:
        return False
    try:
        return int(client_id) in allowed
    except (TypeError, ValueError):
        return False


def _display_date(value: str) -> str:
    if not value:
        return "—"
    try:
        return _format_date(date.fromisoformat(value))
    except ValueError:
        return "—"


def _level_for_user(user: Any) -> str:
    if not user or not user["active"]:
        return "none"
    if user["role"] == "admin":
        return "edit"
    try:
        permissions = json.loads(user["module_permissions"] or "{}")
    except (TypeError, json.JSONDecodeError):
        permissions = {}
    return permissions.get("crm", "none") if isinstance(permissions, dict) else "none"


def render_crm_page(st, db, user, clients, company_label, audit_event, now, currency) -> None:
    """Render the CRM workspace. Writes re-check fresh permissions inside PostgreSQL."""
    user_id = int(user["id"])
    with db() as conn:
        fresh_user = conn.execute("SELECT role,active,module_permissions FROM users WHERE id=%s", (user_id,)).fetchone()
        level = _level_for_user(fresh_user) if fresh_user else "none"
        allowed_client_ids = get_allowed_client_ids(conn, user)
    if level == "none":
        st.error("Você não tem permissão para acessar o CRM.")
        st.stop()
    editable = level == "edit"
    st.subheader("CRM · Oportunidades")
    st.caption("Acompanhe cada oportunidade da entrada ao fechamento. Leads podem existir sem cliente; vincule um cliente cadastrado quando houver correspondência. E-mails de atividade são apenas registros, não são enviados.")

    client_options = {"Lead / prospecto sem cliente cadastrado": None, **client_selector_options(clients)}
    client_label_by_id = {value: label for label, value in client_options.items() if value is not None}

    with db() as conn:
        active_users = conn.execute("SELECT id,username,full_name,role,active,module_permissions FROM users WHERE active=1 ORDER BY lower(full_name)").fetchall()
    assignee_options = {"Sem responsável": None}
    for candidate in active_users:
        if _level_for_user(candidate) != "none":
            assignee_options[f"{candidate['full_name']} (@{candidate['username']})"] = int(candidate["id"])
    user_label_by_id = {value: label for label, value in assignee_options.items() if value is not None}

    scope_clause, scope_params = sql_client_filter("client_id", allowed_client_ids)
    scope_and = f" AND {scope_clause}" if scope_clause else ""
    with db() as conn:
        metric_rows = conn.execute(
            f"SELECT stage,COUNT(*) AS item_count,COALESCE(SUM(expected_value_cents),0) AS total_cents FROM crm_opportunities WHERE is_archived=0{scope_and} GROUP BY stage",
            scope_params,
        ).fetchall()
        weighted_cents = 0
        for metric_row in conn.execute(
            f"SELECT expected_value_cents,probability FROM crm_opportunities WHERE is_archived=0 AND stage NOT IN ('Ganho','Perdido'){scope_and}",
            scope_params,
        ):
            weighted_cents += int(metric_row["expected_value_cents"] or 0) * int(metric_row["probability"] or 0) // 100
    metric_summary = {row["stage"]: (int(row["item_count"]), int(row["total_cents"] or 0)) for row in metric_rows}
    metric_columns = st.columns(len(CRM_STAGES))
    for column, stage in zip(metric_columns, CRM_STAGES):
        count, amount = metric_summary.get(stage, (0, 0))
        column.metric(crm_stage_label(stage), count, currency(amount / 100) if amount else None)
    st.caption(f"Previsão ponderada de oportunidades abertas: {currency(weighted_cents / 100)}. Estimativa comercial; não é lançamento financeiro.")
    with db() as conn:
        overdue_row = conn.execute(
            """SELECT COUNT(*) AS item_count FROM crm_activities a
               JOIN crm_opportunities o ON o.id=a.opportunity_id
               WHERE a.status='Pendente' AND a.due_date<>'' AND a.due_date<CURRENT_DATE::text
               AND o.is_archived=0 AND o.stage NOT IN ('Ganho','Perdido')"""
            + (f" AND {scope_clause}" if scope_clause else ""), scope_params,
        ).fetchone()
        no_followup_row = conn.execute(
            """SELECT COUNT(*) AS item_count FROM crm_opportunities o
               WHERE o.is_archived=0 AND o.stage NOT IN ('Ganho','Perdido')
               AND NOT EXISTS (SELECT 1 FROM crm_activities a WHERE a.opportunity_id=o.id AND a.status='Pendente')"""
            + (f" AND {scope_clause}" if scope_clause else ""), scope_params,
        ).fetchone()
    followup_cols = st.columns(2)
    followup_cols[0].metric("Atividades atrasadas", int(overdue_row["item_count"] or 0))
    followup_cols[1].metric("Oportunidades abertas sem atividade pendente", int(no_followup_row["item_count"] or 0))
    st.caption("Para acompanhar: filtre as oportunidades, abra um registro, mova a etapa após cada avanço e registre a próxima tarefa, ligação ou reunião com prazo e responsável.")

    archive_filter = st.selectbox("Oportunidades", ["active", "archived", "all"], key="crm_archive_filter",
                                  format_func=lambda v: {"active": "Ativas", "archived": "Arquivadas", "all": "Todas"}[v])
    stage_filter = st.selectbox("Filtrar etapa", ["", *CRM_STAGES], key="crm_stage_filter",
                                format_func=lambda v: crm_stage_label(v) or "Todas")
    search_query = st.text_input("Buscar por oportunidade, empresa ou contato", max_chars=200, key="crm_search")
    where_parts = []
    query_params = []
    if archive_filter == "active":
        where_parts.append("o.is_archived=0")
    elif archive_filter == "archived":
        where_parts.append("o.is_archived=1")
    if stage_filter:
        where_parts.append("o.stage=%s")
        query_params.append(stage_filter)
    if search_query.strip():
        where_parts.append("(POSITION(lower(%s) IN lower(o.title))>0 OR POSITION(lower(%s) IN lower(o.company_name))>0 OR POSITION(lower(%s) IN lower(o.contact_name))>0 OR POSITION(lower(%s) IN lower(o.contact_email))>0)")
        query_params.extend([search_query.strip()] * 4)
    o_scope_clause, o_scope_params = sql_client_filter("o.client_id", allowed_client_ids)
    if o_scope_clause:
        where_parts.append(o_scope_clause)
        query_params.extend(o_scope_params)
    where_sql = " WHERE " + " AND ".join(where_parts) if where_parts else ""
    with db() as conn:
        fetched_rows = conn.execute(
            """SELECT o.*,c.name AS linked_client_name,c.company AS linked_client_company,u.full_name AS assignee_name
               FROM crm_opportunities o LEFT JOIN clients c ON c.id=o.client_id
               LEFT JOIN users u ON u.id=o.assigned_to""" + where_sql +
            " ORDER BY CASE o.stage WHEN 'Ganho' THEN 4 WHEN 'Perdido' THEN 5 ELSE 0 END,o.updated_at DESC,o.id DESC LIMIT 501",
            query_params,
        ).fetchall()
    truncated = len(fetched_rows) > 500
    rows = fetched_rows[:500]
    if truncated:
        st.info("A lista mostra até 500 oportunidades por vez; refine a etapa ou a busca para localizar outros registros.")
    shown_rows = rows
    if shown_rows:
        st.dataframe([
            {
                "ID": f"#{row['id']}",
                "Oportunidade": row["title"],
                "Empresa / prospecto": row["linked_client_company"] or row["linked_client_name"] or row["company_name"],
                "Etapa": row["stage"],
                "Valor estimado": currency(int(row["expected_value_cents"] or 0) / 100),
                "Probabilidade": f"{row['probability']}%",
                "Fechamento previsto": _display_date(row["expected_close_date"]),
                "Responsável": row["assignee_name"] or "—",
            } for row in shown_rows
        ], width="stretch", hide_index=True)
    else:
        st.info("Nenhuma oportunidade corresponde aos filtros.")

    if editable:
        with st.expander("Criar lead / oportunidade", expanded=False):
            with st.form("crm_create_opportunity_form"):
                title = st.text_input("Nome da oportunidade *", max_chars=MAX_CRM_TITLE, key="crm_new_title")
                linked_client_label = st.selectbox("Cliente cadastrado (opcional)", list(client_options), key="crm_new_client")
                company_name = st.text_input("Empresa / prospecto *", max_chars=MAX_CRM_COMPANY, key="crm_new_company", help="Obrigatório para lead sem cliente cadastrado; ao vincular um cliente, o nome é preenchido pelo cadastro.")
                contact_col1, contact_col2 = st.columns(2)
                contact_name = contact_col1.text_input("Contato principal", max_chars=MAX_CRM_CONTACT, key="crm_new_contact_name")
                contact_email = contact_col2.text_input("E-mail do contato (opcional)", max_chars=254, key="crm_new_contact_email")
                contact_phone = st.text_input("Telefone do contato (opcional)", max_chars=50, key="crm_new_contact_phone")
                source = st.selectbox("Origem", CRM_SOURCES, key="crm_new_source")
                initial_value = st.number_input("Valor estimado (R$)", min_value=0.0, value=0.0, step=100.0, format="%.2f", key="crm_new_expected_value")
                probability = st.slider("Probabilidade (%)", 0, 100, CRM_STAGE_PROBABILITY["Novo"], key="crm_new_probability")
                expected_close_date = st.text_input("Data prevista de fechamento (DD/MM/AAAA, opcional)", max_chars=10, key="crm_new_close_date")
                assignee_label = st.selectbox("Responsável", list(assignee_options), key="crm_new_assignee")
                notes = st.text_area("Observações", max_chars=MAX_CRM_NOTES, height=100, key="crm_new_notes")
                save_new = st.form_submit_button("Salvar oportunidade", type="primary")
            if save_new:
                try:
                    linked_client_id = client_options[linked_client_label]
                    company_snapshot = company_name.strip()
                    if linked_client_id:
                        with db() as conn:
                            linked = conn.execute("SELECT id,name,company FROM clients WHERE id=%s", (linked_client_id,)).fetchone()
                            if not is_client_id_allowed(conn, user, linked_client_id):
                                raise PermissionError("O cliente selecionado não está autorizado para esta conta.")
                        if not linked:
                            raise ValueError("O cliente selecionado não existe mais. Atualize a página e tente novamente.")
                        company_snapshot = (linked["company"] or linked["name"]).strip()
                    data = validate_opportunity({
                        "title": title,
                        "company_name": company_snapshot,
                        "client_id": linked_client_id,
                        "contact_name": contact_name,
                        "contact_email": contact_email,
                        "contact_phone": contact_phone,
                        "source": source,
                        "stage": "Novo",
                        "probability": probability,
                        "expected_value_cents": money_to_cents(initial_value),
                        "expected_close_date": parse_br_date(expected_close_date, "Data prevista de fechamento"),
                        "assigned_to": assignee_options[assignee_label],
                        "notes": notes,
                    })
                    stamp = now()
                    with db() as conn:
                        if not crm_user_can_edit(conn, user_id):
                            raise PermissionError("Sua permissão de edição do CRM foi revogada. Atualize a página.")
                        if not is_client_id_allowed(conn, user, data["client_id"]):
                            raise PermissionError("O cliente selecionado não está autorizado para esta conta.")
                        cursor = conn.execute(
                            """INSERT INTO crm_opportunities(title,company_name,client_id,contact_name,contact_email,contact_phone,source,stage,probability,expected_value_cents,expected_close_date,assigned_to,notes,lost_reason,created_at,updated_at,created_by)
                               VALUES(%s,%s,%s,%s,%s,%s,%s,'Novo',%s,%s,%s,%s,%s,'',%s,%s,%s) RETURNING id""",
                            (data["title"], data["company_name"], data["client_id"], data["contact_name"], data["contact_email"], data["contact_phone"], data["source"], data["probability"], data["expected_value_cents"], data["expected_close_date"], data["assigned_to"], data["notes"], stamp, stamp, user["username"]),
                        )
                        audit_event("CREATE_CRM_OPPORTUNITY", "crm_opportunity", cursor.fetchone()["id"], {"client_id": data["client_id"], "stage": "Novo", "source": data["source"], "estimated_value_cents": data["expected_value_cents"]}, connection=conn)
                    st.success("Oportunidade criada.")
                    st.rerun()
                except (ValueError, PermissionError) as exc:
                    st.error(str(exc))

    if shown_rows:
        opportunity_choices = {
            f"#{row['id']} · {row['title']} · {row['linked_client_company'] or row['linked_client_name'] or row['company_name']}": int(row["id"])
            for row in shown_rows
        }
        selected_opportunity_label = st.selectbox("Selecione uma oportunidade para editar e acompanhar atividades", list(opportunity_choices), key="crm_selected_opportunity")
        selected_opportunity_id = opportunity_choices[selected_opportunity_label]
        shown_rows = [row for row in shown_rows if int(row["id"]) == selected_opportunity_id]

    for row in shown_rows:
        with db() as conn:
            current_scope = conn.execute("SELECT client_id FROM crm_opportunities WHERE id=%s", (row["id"],)).fetchone()
            if not current_scope or not is_client_id_allowed(conn, user, current_scope["client_id"]):
                continue
        linked_company = row["linked_client_company"] or row["linked_client_name"] or row["company_name"]
        expander_label = f"#{row['id']} · {row['stage']} · {row['title']} · {linked_company}" + (" · Arquivada" if row["is_archived"] else "")
        with st.expander(expander_label, expanded=False):
            if editable and not row["is_archived"]:
                with st.form(f"crm_stage_move_{row['id']}"):
                    move_cols = st.columns([2, 3, 1])
                    move_stage = move_cols[0].selectbox(
                        "Etapa atualizada", CRM_STAGES,
                        index=CRM_STAGES.index(row["stage"]) if row["stage"] in CRM_STAGES else 0,
                        format_func=crm_stage_label, key=f"crm_move_stage_{row['id']}",
                    )
                    move_lost_reason = move_cols[1].text_input(
                        "Motivo da perda (se aplicável)", value=row["lost_reason"] or "",
                        max_chars=500, key=f"crm_move_lost_reason_{row['id']}",
                    )
                    move_submit = move_cols[2].form_submit_button("Atualizar etapa", type="primary")
                if move_submit:
                    try:
                        validated_move = validate_opportunity({
                            "title": row["title"], "company_name": linked_company,
                            "source": row["source"], "stage": move_stage,
                            "probability": CRM_STAGE_PROBABILITY[move_stage],
                            "expected_value_cents": row["expected_value_cents"],
                            "expected_close_date": row["expected_close_date"],
                            "lost_reason": move_lost_reason,
                        })
                        stamp = now()
                        with db() as conn:
                            if not crm_user_can_edit(conn, user_id):
                                raise PermissionError("Sua permissão de edição do CRM foi revogada. Atualize a página.")
                            fresh = conn.execute("SELECT client_id,stage,probability FROM crm_opportunities WHERE id=%s AND is_archived=0", (row["id"],)).fetchone()
                            if not fresh or not is_client_id_allowed(conn, user, fresh["client_id"]):
                                raise PermissionError("A oportunidade não está mais autorizada para esta conta.")
                            if fresh["stage"] != move_stage:
                                conn.execute(
                                    "UPDATE crm_opportunities SET stage=%s,probability=%s,lost_reason=%s,updated_at=%s WHERE id=%s AND is_archived=0",
                                    (move_stage, validated_move["probability"], validated_move["lost_reason"], stamp, row["id"]),
                                )
                                audit_event(
                                    "MOVE_CRM_OPPORTUNITY_STAGE", "crm_opportunity", row["id"],
                                    {"previous_stage": fresh["stage"], "new_stage": move_stage,
                                     "previous_probability": fresh["probability"], "new_probability": validated_move["probability"],
                                     "lost_reason_chars": len(validated_move["lost_reason"])}, connection=conn,
                                )
                        st.success("Etapa atualizada. Registre a próxima atividade abaixo para manter o acompanhamento em dia.")
                        st.rerun()
                    except (ValueError, PermissionError) as exc:
                        st.error(str(exc))
                current_client_label = client_label_by_id.get(row["client_id"], list(client_options)[0])
                current_assignee_label = user_label_by_id.get(row["assigned_to"], "Sem responsável")
                with st.form(f"crm_edit_opportunity_{row['id']}"):
                    edit_title = st.text_input("Nome da oportunidade *", value=row["title"], max_chars=MAX_CRM_TITLE, key=f"crm_title_{row['id']}")
                    edit_client_label = st.selectbox("Cliente cadastrado (opcional)", list(client_options), index=list(client_options).index(current_client_label), key=f"crm_client_{row['id']}")
                    edit_company_name = st.text_input("Empresa / prospecto *", value=row["company_name"], max_chars=MAX_CRM_COMPANY, key=f"crm_company_{row['id']}")
                    edit_contact1, edit_contact2 = st.columns(2)
                    edit_contact_name = edit_contact1.text_input("Contato principal", value=row["contact_name"], max_chars=MAX_CRM_CONTACT, key=f"crm_contact_name_{row['id']}")
                    edit_contact_email = edit_contact2.text_input("E-mail do contato (opcional)", value=row["contact_email"], max_chars=254, key=f"crm_contact_email_{row['id']}")
                    edit_contact_phone = st.text_input("Telefone do contato (opcional)", value=row["contact_phone"], max_chars=50, key=f"crm_contact_phone_{row['id']}")
                    edit_source = st.selectbox("Origem", CRM_SOURCES, index=CRM_SOURCES.index(row["source"]) if row["source"] in CRM_SOURCES else len(CRM_SOURCES)-1, key=f"crm_source_{row['id']}")
                    edit_stage = st.selectbox("Etapa", CRM_STAGES, index=CRM_STAGES.index(row["stage"]) if row["stage"] in CRM_STAGES else 0, key=f"crm_stage_{row['id']}",
                                              format_func=crm_stage_label)
                    edit_value = st.number_input("Valor estimado (R$)", min_value=0.0, value=int(row["expected_value_cents"] or 0) / 100, step=100.0, format="%.2f", key=f"crm_value_{row['id']}")
                    edit_probability = st.slider("Probabilidade (%)", 0, 100, int(row["probability"] or 0), key=f"crm_probability_{row['id']}")
                    edit_close_date = st.text_input("Data prevista de fechamento (DD/MM/AAAA, opcional)", value=(_format_date(date.fromisoformat(row["expected_close_date"])) if row["expected_close_date"] else ""), max_chars=10, key=f"crm_close_date_{row['id']}")
                    edit_assignee_label = st.selectbox("Responsável", list(assignee_options), index=list(assignee_options).index(current_assignee_label), key=f"crm_assignee_{row['id']}")
                    edit_lost_reason = st.text_input("Motivo da perda (obrigatório se Perdido)", value=row["lost_reason"], max_chars=500, key=f"crm_lost_reason_{row['id']}")
                    edit_notes = st.text_area("Observações", value=row["notes"], max_chars=MAX_CRM_NOTES, height=100, key=f"crm_notes_{row['id']}")
                    save_edit = st.form_submit_button("Salvar alterações")
                if save_edit:
                    try:
                        edit_client_id = client_options[edit_client_label]
                        company_snapshot = edit_company_name.strip()
                        if edit_client_id:
                            with db() as conn:
                                linked = conn.execute("SELECT id,name,company FROM clients WHERE id=%s", (edit_client_id,)).fetchone()
                                if not is_client_id_allowed(conn, user, edit_client_id):
                                    raise PermissionError("O cliente selecionado não está autorizado para esta conta.")
                            if not linked:
                                raise ValueError("O cliente selecionado não existe mais. Atualize a página e tente novamente.")
                            company_snapshot = (linked["company"] or linked["name"]).strip()
                        data = validate_opportunity({
                            "title": edit_title,
                            "company_name": company_snapshot,
                            "client_id": edit_client_id,
                            "contact_name": edit_contact_name,
                            "contact_email": edit_contact_email,
                            "contact_phone": edit_contact_phone,
                            "source": edit_source,
                            "stage": edit_stage,
                            "probability": edit_probability,
                            "expected_value_cents": money_to_cents(edit_value),
                            "expected_close_date": parse_br_date(edit_close_date, "Data prevista de fechamento"),
                            "assigned_to": assignee_options[edit_assignee_label],
                            "notes": edit_notes,
                            "lost_reason": edit_lost_reason,
                        })
                        old_values = {"title": row["title"], "client_id": row["client_id"], "stage": row["stage"], "expected_value_cents": row["expected_value_cents"], "probability": row["probability"], "assigned_to": row["assigned_to"]}
                        new_values = {"title": data["title"], "client_id": data["client_id"], "stage": data["stage"], "expected_value_cents": data["expected_value_cents"], "probability": data["probability"], "assigned_to": data["assigned_to"]}
                        stamp = now()
                        with db() as conn:
                            if not crm_user_can_edit(conn, user_id):
                                raise PermissionError("Sua permissão de edição do CRM foi revogada. Atualize a página.")
                            old_scoped = conn.execute("SELECT client_id FROM crm_opportunities WHERE id=%s", (row["id"],)).fetchone()
                            if not old_scoped or not is_client_id_allowed(conn, user, old_scoped["client_id"]) or not is_client_id_allowed(conn, user, data["client_id"]):
                                raise PermissionError("A oportunidade ou o novo cliente não está autorizado para esta conta.")
                            conn.execute(
                                """UPDATE crm_opportunities SET title=%s,company_name=%s,client_id=%s,contact_name=%s,contact_email=%s,contact_phone=%s,source=%s,stage=%s,probability=%s,expected_value_cents=%s,expected_close_date=%s,assigned_to=%s,notes=%s,lost_reason=%s,updated_at=%s WHERE id=%s AND is_archived=0""",
                                (data["title"], data["company_name"], data["client_id"], data["contact_name"], data["contact_email"], data["contact_phone"], data["source"], data["stage"], data["probability"], data["expected_value_cents"], data["expected_close_date"], data["assigned_to"], data["notes"], data["lost_reason"], stamp, row["id"]),
                            )
                            audit_event("UPDATE_CRM_OPPORTUNITY", "crm_opportunity", row["id"], {"previous": old_values, "new": new_values, "lost_reason_chars": len(data["lost_reason"])}, connection=conn)
                        st.success("Oportunidade atualizada.")
                        st.rerun()
                    except (ValueError, PermissionError) as exc:
                        st.error(str(exc))
                if st.button("Arquivar oportunidade", key=f"crm_archive_{row['id']}"):
                    stamp = now()
                    with db() as conn:
                        if not crm_user_can_edit(conn, user_id):
                            st.error("Sua permissão de edição do CRM foi revogada.")
                            st.stop()
                        scoped = conn.execute("SELECT client_id FROM crm_opportunities WHERE id=%s", (row["id"],)).fetchone()
                        if not scoped or not is_client_id_allowed(conn, user, scoped["client_id"]):
                            raise PermissionError("A oportunidade não está autorizada para esta conta.")
                        conn.execute("UPDATE crm_opportunities SET is_archived=1,archived_at=%s,archived_by=%s,updated_at=%s WHERE id=%s AND is_archived=0", (stamp, user["username"], stamp, row["id"]))
                        audit_event("ARCHIVE_CRM_OPPORTUNITY", "crm_opportunity", row["id"], {"stage": row["stage"]}, connection=conn)
                    st.rerun()
            elif row["is_archived"] and editable:
                if st.button("Restaurar oportunidade", key=f"crm_restore_{row['id']}"):
                    stamp = now()
                    with db() as conn:
                        if not crm_user_can_edit(conn, user_id):
                            st.error("Sua permissão de edição do CRM foi revogada.")
                            st.stop()
                        scoped = conn.execute("SELECT client_id FROM crm_opportunities WHERE id=%s", (row["id"],)).fetchone()
                        if not scoped or not is_client_id_allowed(conn, user, scoped["client_id"]):
                            raise PermissionError("A oportunidade não está autorizada para esta conta.")
                        conn.execute("UPDATE crm_opportunities SET is_archived=0,archived_at='',archived_by='',updated_at=%s WHERE id=%s AND is_archived=1", (stamp, row["id"]))
                        audit_event("RESTORE_CRM_OPPORTUNITY", "crm_opportunity", row["id"], {"stage": row["stage"]}, connection=conn)
                    st.rerun()
            else:
                st.write(f"**Contato:** {row['contact_name'] or '—'} · {row['contact_email'] or '—'} · {row['contact_phone'] or '—'}")
                st.write(f"**Origem:** {row['source']} · **Valor:** {currency(int(row['expected_value_cents'] or 0) / 100)} · **Probabilidade:** {row['probability']}% · **Fechamento previsto:** {_display_date(row['expected_close_date'])}")
                if row["notes"]:
                    st.write(row["notes"])

            with db() as conn:
                current_parent = conn.execute("SELECT client_id,is_archived FROM crm_opportunities WHERE id=%s", (row["id"],)).fetchone()
                can_read_current = bool(current_parent and is_client_id_allowed(conn, user, current_parent["client_id"]))
                activities = conn.execute("SELECT a.*,u.full_name AS assignee_name FROM crm_activities a LEFT JOIN users u ON u.id=a.assigned_to WHERE a.opportunity_id=%s ORDER BY CASE a.status WHEN 'Pendente' THEN 0 ELSE 1 END,COALESCE(NULLIF(a.due_date,''),'9999-12-31'),a.id DESC LIMIT 100", (row["id"],)).fetchall() if can_read_current else []
            if not can_read_current:
                st.info("A oportunidade não está mais autorizada para esta conta.")
                continue
            st.markdown("**Atividades e notas**")
            if editable and not row["is_archived"]:
                with st.form(f"crm_activity_create_{row['id']}"):
                    activity_type = st.selectbox("Tipo de atividade", CRM_ACTIVITY_TYPES, key=f"crm_activity_type_{row['id']}", format_func=lambda value: "E-mail (registro, sem envio)" if value == "E-mail" else value)
                    activity_summary = st.text_input("Resumo da atividade *", max_chars=MAX_CRM_ACTIVITY_SUMMARY, key=f"crm_activity_summary_{row['id']}")
                    activity_due = st.text_input("Prazo (DD/MM/AAAA, opcional)", max_chars=10, key=f"crm_activity_due_{row['id']}")
                    activity_assignee = st.selectbox("Responsável pela atividade", list(assignee_options), key=f"crm_activity_assignee_{row['id']}")
                    activity_details = st.text_area("Detalhes / nota", max_chars=MAX_CRM_ACTIVITY_DETAILS, key=f"crm_activity_details_{row['id']}")
                    add_activity = st.form_submit_button("Registrar atividade")
                if add_activity:
                    try:
                        activity = validate_activity({
                            "activity_type": activity_type,
                            "summary": activity_summary,
                            "details": activity_details,
                            "due_date": parse_br_date(activity_due, "Prazo"),
                            "assigned_to": assignee_options[activity_assignee],
                        })
                        stamp = now()
                        with db() as conn:
                            if not crm_user_can_edit(conn, user_id):
                                raise PermissionError("Sua permissão de edição do CRM foi revogada. Atualize a página.")
                            parent = conn.execute("SELECT client_id FROM crm_opportunities WHERE id=%s AND is_archived=0", (row["id"],)).fetchone()
                            if not parent:
                                raise ValueError("A oportunidade foi arquivada ou removida; atualize a página.")
                            if not is_client_id_allowed(conn, user, parent["client_id"]):
                                raise PermissionError("A oportunidade não está autorizada para esta conta.")
                            cursor = conn.execute("INSERT INTO crm_activities(opportunity_id,activity_type,summary,details,due_date,assigned_to,status,created_at,created_by) VALUES(%s,%s,%s,%s,%s,%s,'Pendente',%s,%s) RETURNING id", (row["id"], activity["activity_type"], activity["summary"], activity["details"], activity["due_date"], activity["assigned_to"], stamp, user["username"]))
                            audit_event("CREATE_CRM_ACTIVITY", "crm_opportunity", row["id"], {"activity_id": cursor.fetchone()["id"], "activity_type": activity["activity_type"], "due_date": activity["due_date"], "assigned_to": activity["assigned_to"], "summary_chars": len(activity["summary"]), "details_chars": len(activity["details"])}, connection=conn)
                        st.success("Atividade registrada.")
                        st.rerun()
                    except (ValueError, PermissionError) as exc:
                        st.error(str(exc))
            if activities:
                for activity in activities:
                    st.write(f"**{activity['activity_type']} · {activity['summary']}** — {activity['status']} · prazo: {_display_date(activity['due_date'])} · responsável: {activity['assignee_name'] or '—'}")
                    if activity["details"]:
                        st.caption(activity["details"])
                    st.caption(f"Registrada por {activity['created_by']} · {activity['created_at']}")
                    if editable and not row["is_archived"] and activity["status"] == "Pendente":
                        if st.button("Marcar como concluída", key=f"crm_activity_done_{activity['id']}"):
                            stamp = now()
                            with db() as conn:
                                if not crm_user_can_edit(conn, user_id):
                                    st.error("Sua permissão de edição do CRM foi revogada.")
                                    st.stop()
                                parent = conn.execute("SELECT o.client_id FROM crm_activities a JOIN crm_opportunities o ON o.id=a.opportunity_id WHERE a.id=%s", (activity["id"],)).fetchone()
                                if not parent or not is_client_id_allowed(conn, user, parent["client_id"]):
                                    raise PermissionError("A atividade não está autorizada para esta conta.")
                                updated = conn.execute("UPDATE crm_activities SET status='Concluída',completed_at=%s WHERE id=%s AND status='Pendente'", (stamp, activity["id"])).rowcount
                                if updated:
                                    audit_event("COMPLETE_CRM_ACTIVITY", "crm_activity", activity["id"], {"opportunity_id": row["id"], "activity_type": activity["activity_type"]}, connection=conn)
                            st.rerun()
            else:
                st.caption("Nenhuma atividade registrada.")
