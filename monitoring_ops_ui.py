# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

"""Telas de operação da monitoração:

* Problemas ativos (filtros, reconhecimento, manutenção, abertura de chamado,
  ações em lote e resumo por cliente);
* Agendas de manutenção e dependências pai/filho;
* Regras de limiar por cliente, host ou rótulo;
* Descoberta de serviços · aprovação (Monitorados / Não decididos /
  Desaparecidos / Desabilitados);
* Parâmetros efetivos, Medidor de uso e previsão de tendência;
* Gráfico interativo com várias séries e gráficos salvos ("Meus gráficos");
* Relatório de SLA/disponibilidade (tela + PDF);
* Catálogo de checks nativos enviados ao agente pela política.

O módulo recebe ``st`` e as conexões prontas; a lógica de dados fica em
``monitoring_operations.py`` para ser testada sem Streamlit.
"""
from __future__ import annotations
from ui_labels import (MAINT_SCOPE_CLIENT, MAINT_SCOPE_HOST, MAINT_SCOPE_TAG, MAINT_SCOPE_OPTIONS, MAINT_SCOPE_LABELS, maintenance_scope_code,
    MAINT_KIND_ONCE, MAINT_KIND_RECURRING, MAINT_KIND_OPTIONS, MAINT_KIND_LABELS, maintenance_kind_code,
    MAINT_SNMP_ALL, MAINT_SNMP_SPECIFIC, MAINT_SNMP_SCOPE_OPTIONS, MAINT_SNMP_SCOPE_LABELS, maintenance_snmp_scope_code,
    SLA_PERIOD_CURRENT_MONTH, SLA_PERIOD_PREVIOUS_MONTH, SLA_PERIOD_LAST_30, SLA_PERIOD_OPTIONS, SLA_PERIOD_LABELS, label_func)

import html
import io
import json
import logging
from datetime import datetime, timedelta, UTC
from typing import Any
from collections.abc import Iterable

import plotly.graph_objects as go

import monitoring_operations as ops
from client_scope import client_selector_label
from server_time import parse_timestamp, server_now
from locale_format import format_date, format_datetime, format_month, pdf_fonts

_LOGGER = logging.getLogger("synapse_monitoring_ops")

SEVERITY_LABELS = {"CRIT": "CRIT", "WARN": "WARN", "UNKNOWN": "UNK", "OFFLINE": "OFF", "OK": "OK"}
SEVERITY_STYLES = {
    "CRIT": ("#7F1D1D", "#FECACA"),
    "WARN": ("#78350F", "#FDE68A"),
    "UNKNOWN": ("#374151", "#E5E7EB"),
    "OFFLINE": ("#4C0519", "#FDA4AF"),
    "OK": ("#14532D", "#BBF7D0"),
}
DURATION_CHOICES = {
    "Até o item recuperar (sem prazo)": 0.0,
    "1 hora": 1.0,
    "4 horas": 4.0,
    "8 horas": 8.0,
    "24 horas": 24.0,
    "7 dias": 24.0 * 7.0,
    "30 dias": 24.0 * 30.0,
}
WEEKDAY_LABELS = {"1": "Seg", "2": "Ter", "3": "Qua", "4": "Qui", "5": "Sex", "6": "Sáb", "7": "Dom"}
SITUATION_OPTIONS = (
    "Não reconhecidos",
    "Todos",
    "Reconhecidos",
    "Em manutenção",
    "Ocultados por dependência",
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _local(iso: Any) -> datetime | None:
    dt = parse_timestamp(iso)
    return dt.astimezone() if dt else None


def _fmt_dt(iso: Any, fmt: str = "%d/%m %H:%M") -> str:
    dt = _local(iso)
    return dt.strftime(fmt) if dt else "—"


def _humanize(seconds: float) -> str:
    seconds = max(0, int(seconds))
    if seconds < 60:
        return f"{seconds} s"
    minutes = seconds // 60
    if minutes < 60:
        return f"{minutes} min"
    hours = minutes // 60
    if hours < 48:
        return f"{hours} h {minutes % 60:02d} min"
    days = hours // 24
    return f"{days} d {hours % 24:02d} h"


def _severity_badge(severity: str) -> str:
    sev = str(severity or "").upper()
    bg, fg = SEVERITY_STYLES.get(sev, SEVERITY_STYLES["UNKNOWN"])
    return (
        f"<span style='display:inline-block;min-width:52px;white-space:nowrap;text-align:center;padding:2px 10px;border-radius:999px;"
        f"background:{bg};color:{fg};font-weight:700;font-size:0.78rem;letter-spacing:.04em'>"
        f"{SEVERITY_LABELS.get(sev, html.escape(sev[:6] or '?'))}</span>"
    )


def _pill(text: str, bg: str, fg: str) -> str:
    return (
        f"<span style='display:inline-block;padding:2px 8px;margin:1px 4px 1px 0;border-radius:999px;white-space:nowrap;"
        f"background:{bg};color:{fg};font-size:0.76rem'>{html.escape(text)}</span>"
    )


def _client_ids(scoped_clients: Iterable[dict[str, Any]]) -> list[int]:
    return sorted({int(c.get("id") or 0) for c in scoped_clients if int(c.get("id") or 0) > 0})


def _safe_key(text: str) -> str:
    import hashlib
    return hashlib.sha1(str(text).encode("utf-8")).hexdigest()[:12]


def _machine_label(item: dict[str, Any]) -> str:
    return f"{item.get('client_label') or ''} · ID{int(item.get('client_machine_number') or 0):04d} · {item.get('machine_name') or ''}"


def _host_tags(main_conn: Any, machine_ids: Iterable[int]) -> dict[int, list[str]]:
    ids = sorted({int(m) for m in machine_ids if int(m) > 0})
    if main_conn is None or not ids:
        return {}
    try:
        rows = main_conn.execute(
            "SELECT machine_id, tag FROM monitoring_host_tags WHERE machine_id = ANY(%s) ORDER BY tag", (ids,)
        ).fetchall()
        out: dict[int, list[str]] = {}
        for row in rows:
            out.setdefault(int(row["machine_id"]), []).append(str(row["tag"]))
        return out
    except Exception:
        return {}


def _theme(palette: dict[str, str], height: int = 300, title: str = "") -> dict[str, Any]:
    text = palette.get("text", "#e5e7eb")
    border = palette.get("border", "#374151")
    return {
        "height": height,
        "margin": {"l": 24, "r": 24, "t": 40 if title else 20, "b": 56},
        "paper_bgcolor": "rgba(0,0,0,0)",
        "plot_bgcolor": "rgba(0,0,0,0)",
        "font": {"color": text, "size": 12},
        "title": {"text": title, "font": {"size": 14, "color": text}, "x": 0.02} if title else None,
        "xaxis": {"gridcolor": border, "zerolinecolor": border},
        "yaxis": {"gridcolor": border, "zerolinecolor": border},
        "legend": {"orientation": "h", "yanchor": "top", "y": -0.2, "xanchor": "left", "x": 0},
        "hoverlabel": {"bgcolor": palette.get("surface", "#161B22"), "bordercolor": border, "font": {"color": text, "size": 12}},
        "modebar": {"bgcolor": "rgba(0,0,0,0)", "color": palette.get("muted", "#A7B3C2"), "activecolor": text},
        "hovermode": "x unified",
        "legend": {"orientation": "h", "yanchor": "top", "y": -0.2, "xanchor": "left", "x": 0},
        "hovermode": "x unified",
    }


def _machines_snmp_names(machine_id: int, snmp_rows: Iterable[dict[str, Any]]) -> list[str]:
    return sorted({str(s.get("target_name") or "") for s in snmp_rows
                   if int(s.get("collector_machine_id") or 0) == int(machine_id) and s.get("target_name")})


def _problem_target_name(problem: dict[str, Any]) -> str:
    label = str(problem.get("label") or "")
    return label.split(" · ", 1)[-1] if label else str(problem.get("item_key") or "item")


def _now_local() -> datetime:
    return datetime.now().astimezone()


# ---------------------------------------------------------------------------
# Problemas ativos
# ---------------------------------------------------------------------------

def sync_problems(
    db_path: str,
    enriched: list[dict[str, Any]],
    snmp_rows: list[dict[str, Any]],
    client_ids: list[int] | None,
    *,
    main_conn: Any = None,
    include_resolved: bool = False,
    resolved_days: int = 7,
) -> dict[str, Any]:
    """Recalcula o snapshot de problemas, grava no banco e devolve a lista
    anotada (reconhecimento, manutenção e dependência)."""
    from telemetry import ensure_telemetry_schema, open_telemetry_db

    stamp = ops.utc_stamp()
    tags = _host_tags(main_conn, [int(i.get("machine_id") or 0) for i in enriched])
    problems = ops.compute_snapshot_problems(enriched, snmp_rows, stamp)
    for problem in problems:
        problem["tags"] = tags.get(int(problem.get("machine_id") or 0), [])
    ids = sorted({int(c) for c in (client_ids or [])}) or None
    result: dict[str, Any] = {"open": [], "resolved": [], "stats": {}, "acks": 0, "maintenance": [], "dependencies": []}
    try:
        with open_telemetry_db(db_path) as tconn:
            ensure_telemetry_schema(tconn)
            rules = ops.list_threshold_rules(tconn)
            problems = ops.apply_threshold_rules(problems, rules)
            result["stats"] = ops.upsert_problems(tconn, problems, stamp)
            open_rows = ops.load_open_problems(tconn, ids)
            acks = ops.list_acks(tconn, ids)
            maint = ops.list_maintenance(tconn, ids)
            deps = ops.list_dependencies(tconn)
            resolved: list[dict[str, Any]] = []
            if include_resolved:
                since = ops.utc_stamp(datetime.now(UTC) - timedelta(days=max(1, int(resolved_days))))
                sql = "SELECT * FROM monitoring_problems WHERE resolved_at<>'' AND resolved_at>=%s"
                params: list[Any] = [since]
                if ids:
                    sql += " AND client_id = ANY(%s)"
                    params.append(ids)
                sql += " ORDER BY resolved_at DESC LIMIT 500"
                resolved = [dict(r) for r in tconn.execute(sql, tuple(params)).fetchall()]
            result["acks"] = len(acks)
            result["maintenance"] = maint
            result["dependencies"] = deps
    except Exception:
        _LOGGER.warning("Falha ao sincronizar problemas de monitoração", exc_info=True)
        return result
    result["open"] = ops.annotate_problems(
        open_rows, acks=acks, maintenance=maint, dependencies=deps, host_tags=tags, now=_now_local(),
    )
    for row in resolved:
        row["tags"] = tags.get(int(row.get("machine_id") or 0), [])
    result["resolved"] = resolved
    return result


def _problem_situation(problem: dict[str, Any]) -> str:
    if problem.get("ack"):
        return "Reconhecidos"
    if problem.get("maintenance"):
        return "Em manutenção"
    if problem.get("suppressed_by"):
        return "Ocultados por dependência"
    return "Não reconhecidos"


def _filter_problems(problems: list[dict[str, Any]], *, severity: str, situation: str, search: str) -> list[dict[str, Any]]:
    min_rank = ops.SEVERITY_RANK.get(severity, 1)
    needle = search.strip().casefold()
    out = []
    for problem in problems:
        sev = str(problem.get("severity") or "").upper()
        if sev != "OFFLINE" and ops.SEVERITY_RANK.get(sev, 0) < min_rank:
            continue
        if situation != "Todos" and _problem_situation(problem) != situation:
            continue
        if needle:
            haystack = " ".join((
                str(problem.get("label") or ""), str(problem.get("detail") or ""),
                str(problem.get("item_key") or ""), " ".join(problem.get("tags") or []),
            )).casefold()
            if needle not in haystack:
                continue
        out.append(problem)
    order = {"CRIT": 0, "OFFLINE": 0, "WARN": 1, "UNKNOWN": 2}
    out.sort(key=lambda p: (order.get(str(p.get("severity")).upper(), 3), str(p.get("first_seen") or "")))
    return out


def _ack_problem(tconn: Any, problem: dict[str, Any], *, user: str, hours: float, comment: str) -> None:
    ops.acknowledge_problem(
        tconn, machine_id=int(problem.get("machine_id") or 0), client_id=int(problem.get("client_id") or 0),
        problem_key=str(problem.get("problem_key") or ""), item_key=str(problem.get("item_key") or ""),
        snmp_target_name=str(problem.get("snmp_target_name") or ""), status=str(problem.get("severity") or ""),
        acked_by=user, duration_hours=hours, comment=comment,
    )


def _quick_maintenance(tconn: Any, problem: dict[str, Any], *, user: str, hours: float, name: str | None = None) -> int:
    now = datetime.now(UTC)
    label = name or f"Manutenção · {_problem_target_name(problem)}"
    return ops.save_maintenance(
        tconn,
        {
            "name": label[:120], "kind": "once", "client_id": int(problem.get("client_id") or 0) or None,
            "machine_id": int(problem.get("machine_id") or 0) or None,
            "starts_at": ops.utc_stamp(now), "ends_at": ops.utc_stamp(now + timedelta(hours=float(hours))),
            "collect_data": True, "suppress_notifications": True, "exclude_sla": True,
        },
        created_by=user,
    )


def open_ticket_for_problem(main_conn: Any, problem: dict[str, Any], *, user: str) -> int | None:
    """Abre (ou reaproveita) um chamado para o host/alvo do problema usando a
    mesma ponte idempotente da abertura automática."""
    from monitoring_ticket_bridge import apply_monitoring_transition

    severity = str(problem.get("severity") or "WARN").upper()
    if severity not in ("WARN", "CRIT", "OFFLINE"):
        severity = "CRIT"
    is_snmp = bool(problem.get("snmp_target_name"))
    target_kind = "snmp" if is_snmp else "machine"
    owner = main_conn.execute("SELECT m.name FROM machines m WHERE m.id=%s", (int(problem.get("machine_id") or 0),)).fetchone()
    host_name = str(owner["name"]) if owner else f"Máquina {problem.get('machine_id')}"
    target_name = str(problem.get("snmp_target_name")) if is_snmp else host_name
    detail = f"{problem.get('label') or ''}: {problem.get('detail') or ''}".strip()
    return apply_monitoring_transition(
        main_conn,
        machine_id=int(problem.get("machine_id") or 0),
        claimed_client_id=int(problem.get("client_id") or 0),
        target_kind=target_kind,
        target_name=target_name,
        previous_status="OK",
        new_status=severity,
        notification_rule_id=f"manual:{str(user)[:80]}",
        notification_eligible=True,
        transition_id=f"manual:{problem.get('problem_key')}:{ops.utc_stamp()}",
        details=detail,
        auto_open_target_kinds=None,
        auto_open_states={severity},
        auto_open_only_from_ok=False,
    )


PROBLEM_ROW_COLUMNS = [0.35, 1.3, 1.9, 2.4, 1.0, 1.0, 1.6, 4.6]

_PROBLEM_ROW_CSS = """
<style>
[class*="st-key-mon_prob_row_"] button p { font-size:0.85rem !important; white-space:nowrap; letter-spacing:0; }
[class*="st-key-mon_prob_row_"] [data-testid="stPopover"] button, [class*="st-key-mon_prob_row_"] button { padding-left:0.6rem !important; padding-right:0.6rem !important; }
[class*="st-key-mon_prob_row_"] button svg { width:1rem; height:1rem; }
</style>
"""


def _render_problem_actions(st: Any, problem: dict[str, Any], *, db_path: str, user: str, can_edit: bool,
                            can_ticket: bool, main_conn: Any) -> None:
    from telemetry import open_telemetry_db

    key = _safe_key(problem.get("problem_key"))
    host = _problem_target_name(problem)
    ack = problem.get("ack")
    if ack:
        if st.button("Rever reconhecimento", key=f"mon_prob_unack_{key}", width="stretch",
                     help=f"Reconhecido por {ack.get('acked_by')} em {_fmt_dt(ack.get('acked_at'))}"):
            with open_telemetry_db(db_path) as tconn:
                ops.clear_ack(tconn, int(ack.get("id") or 0))
            st.rerun()
        return
    a1, a2 = st.columns(2, vertical_alignment="center")
    with a1.popover("Reconhecer", key=f"mon_prob_ack_{key}", width="stretch", disabled=not can_edit):
        st.caption("Reconhecer informa quem está tratando o item; as notificações dele ficam suspensas no prazo escolhido.")
        duration = st.radio("Duração", list(DURATION_CHOICES), index=0, key=f"mon_prob_ack_dur_{key}")
        comment = st.text_area("Comentário (opcional)", key=f"mon_prob_ack_cmt_{key}", max_chars=300, height=80)
        if st.button("Confirmar reconhecimento", key=f"mon_prob_ack_ok_{key}", type="primary", width="stretch"):
            with open_telemetry_db(db_path) as tconn:
                _ack_problem(tconn, problem, user=user, hours=DURATION_CHOICES[duration], comment=comment)
            st.rerun()
    with a2.popover("Manutenção", key=f"mon_prob_mnt_{key}", width="stretch", disabled=not can_edit):
        st.caption(f"Agenda uma janela de manutenção para o host de **{host}** começando agora.")
        hours = st.selectbox("Duração da janela", [0.5, 1.0, 2.0, 4.0, 8.0, 24.0],
                             format_func=lambda h: f"{h:g} h", index=1, key=f"mon_prob_mnt_h_{key}")
        if st.button("Agendar janela", key=f"mon_prob_mnt_ok_{key}", type="primary", width="stretch"):
            with open_telemetry_db(db_path) as tconn:
                _quick_maintenance(tconn, problem, user=user, hours=hours)
            st.rerun()
    if can_ticket:
        if st.button("Abrir chamado", key=f"mon_prob_tk_{key}", width="stretch",
                     help="Cria (ou reaproveita) o chamado do host/alvo deste problema."):
            try:
                ticket_id = open_ticket_for_problem(main_conn, problem, user=user)
                try:
                    main_conn.commit()
                except Exception:
                    pass
                if ticket_id:
                    st.session_state["mon_ops_notice"] = f"Chamado #{int(ticket_id)} aberto/atualizado para {host}."
                else:
                    st.session_state["mon_ops_notice"] = "Não foi possível abrir o chamado (sem permissão para o cliente)."
            except Exception as exc:  # pragma: no cover - depende do banco
                st.session_state["mon_ops_notice"] = f"Falha ao abrir chamado: {exc}"
            st.rerun()
    else:
        st.caption("Sem permissão para abrir chamado neste cliente.")


def _render_batch_actions(st: Any, selected: list[dict[str, Any]], *, db_path: str, user: str, can_edit: bool) -> None:
    from telemetry import open_telemetry_db

    if not selected:
        st.caption("Marque os itens na tabela para reconhecer, colocar em manutenção ou silenciar em lote.")
        return
    st.caption(f"{len(selected)} item(ns) selecionado(s).")
    b1, b2, b3, b4 = st.columns([1.3, 1, 1, 1.2], vertical_alignment="center")
    with b1.popover("Reconhecer selecionados", key="mon_prob_bulk_ack", width="stretch", disabled=not can_edit):
        duration = st.radio("Duração", list(DURATION_CHOICES), index=1, key="mon_prob_bulk_ack_dur")
        comment = st.text_input("Comentário", key="mon_prob_bulk_ack_cmt", max_chars=300)
        if st.button("Confirmar", key="mon_prob_bulk_ack_ok", type="primary", width="stretch"):
            with open_telemetry_db(db_path) as tconn:
                for problem in selected:
                    if not problem.get("ack"):
                        _ack_problem(tconn, problem, user=user, hours=DURATION_CHOICES[duration], comment=comment)
            st.rerun()
    if b2.button("Manutenção 1 h", key="mon_prob_bulk_mnt", width="stretch", disabled=not can_edit):
        with open_telemetry_db(db_path) as tconn:
            for mid in sorted({int(p.get("machine_id") or 0) for p in selected}):
                first = next(p for p in selected if int(p.get("machine_id") or 0) == mid)
                _quick_maintenance(tconn, first, user=user, hours=1.0)
        st.rerun()
    if b3.button("Silenciar 8 h", key="mon_prob_bulk_mute", width="stretch", disabled=not can_edit,
                 help="Reconhece os itens por 8 horas, suspendo as notificações deles."):
        with open_telemetry_db(db_path) as tconn:
            for problem in selected:
                if not problem.get("ack"):
                    _ack_problem(tconn, problem, user=user, hours=8.0, comment="Silenciado em lote")
        st.rerun()
    if b4.button("Limpar seleção", key="mon_prob_bulk_clear", width="stretch"):
        for problem in selected:
            st.session_state.pop(f"mon_prob_sel_{_safe_key(problem.get('problem_key'))}", None)
        st.rerun()


def render_problems_tab(
    st: Any, *, db_ctx: Any, db_path: str, enriched: list[dict[str, Any]], snmp_rows: list[dict[str, Any]],
    scoped_clients: list[dict[str, Any]], user: dict[str, Any], can_edit: bool, palette: dict[str, str],
    can_ticket: bool = True,
) -> None:
    st.markdown("#### Problemas ativos")
    st.markdown(_PROBLEM_ROW_CSS, unsafe_allow_html=True)
    st.caption(
        "Um único lugar para tudo o que está CRIT, WARN ou UNKNOWN, agrupado por cliente e host. "
        "Reconhecimento, manutenção e dependências suspendem notificações; itens ocultados por dependência não abrem chamado."
    )
    notice = st.session_state.pop("mon_ops_notice", None)
    if notice:
        st.success(notice)
    f1, f2, f3, f4 = st.columns([1, 1, 1, 2.4], vertical_alignment="bottom")
    severity = f1.selectbox("Severidade mínima", ["WARN", "CRIT"], key="mon_prob_min_sev", persist_state="page")
    situation = f2.selectbox("Situação", list(SITUATION_OPTIONS), key="mon_prob_situation", persist_state="page")
    show_resolved = f3.toggle("Exibir resolvidos", value=False, key="mon_prob_resolved", persist_state="page",
                              help="Mostra os itens que voltaram a OK nos últimos 7 dias.")
    search = f4.text_input("Filtrar host, item, detalhe ou rótulo (tag)", key="mon_prob_search", persist_state="page")

    client_ids = _client_ids(scoped_clients)
    with db_ctx() as main_conn:
        state = sync_problems(db_path, enriched, snmp_rows, client_ids, main_conn=main_conn,
                              include_resolved=bool(show_resolved))
        username = str(user.get("username") or "operador")
        problems = state.get("open") or []
        visible = _filter_problems(problems, severity=severity, situation=situation, search=search)
        if problems:
            crit = sum(1 for p in problems if str(p.get("severity")).upper() in ("CRIT", "OFFLINE"))
            warn = sum(1 for p in problems if str(p.get("severity")).upper() == "WARN")
            unk = len(problems) - crit - warn
            suppressed = sum(1 for p in problems if p.get("suppressed_by"))
            st.caption(f"{len(problems)} aberto(s): **{crit}** crítico(s) · **{warn}** atenção · **{unk}** desconhecido(s) · "
                       f"{state.get('acks', 0)} reconhecido(s) · {suppressed} ocultado(s) por dependência")
        if any(p.get("suppressed_by") for p in problems):
            names = sorted({str(p.get("suppressed_by")) for p in problems if p.get("suppressed_by")})
            st.info("Regra de dependência aplicada: " + ", ".join(names)
                    + ". Os itens que dependem de um pai em falha aparecem como 'ocultado pela dependência' e não geram notificação.")

        if not visible:
            st.success("Nenhum problema aberto para os filtros atuais.")
        else:
            head = st.columns(PROBLEM_ROW_COLUMNS, vertical_alignment="center")
            for col, text in zip(head, ("&nbsp;", "Sev.", "Host · item", "Problema", "Duração", "Início", "Situação", "Ações")):
                col.markdown(f"**{text}**")
            selected: list[dict[str, Any]] = []
            now = datetime.now(UTC)
            limit = 150
            for problem in visible[:limit]:
                pkey = _safe_key(problem.get("problem_key"))
                sel_key = f"mon_prob_sel_{pkey}"
                with st.container(border=True, key=f"mon_prob_row_{pkey}"):
                    cols = st.columns(PROBLEM_ROW_COLUMNS, vertical_alignment="center")
                    if cols[0].checkbox("Selecionar", key=sel_key, label_visibility="collapsed"):
                        selected.append(problem)
                    cols[1].markdown(_severity_badge(problem.get("severity")), unsafe_allow_html=True)
                    label = str(problem.get("label") or "")
                    host_part, _, item_part = label.partition(" · ")
                    tags_html = "".join(_pill(t, "#1F2937", "#93C5FD") for t in (problem.get("tags") or [])[:4])
                    cols[2].markdown(
                        f"**{html.escape(host_part)}**<br><span style='font-size:.82rem;opacity:.8'>{html.escape(item_part or '')}</span>"
                        + (f"<br>{tags_html}" if tags_html else ""), unsafe_allow_html=True,
                    )
                    first = _local(problem.get("first_seen"))
                    age = (now - first).total_seconds() if first else 0
                    cols[3].markdown(
                        f"{html.escape(str(problem.get('detail') or '—'))[:260]}"
                        + (f"<br><span style='font-size:.8rem;opacity:.75'>Ação sugerida: {html.escape(str(problem.get('suggestion'))[:200])}</span>"
                           if problem.get("suggestion") else ""),
                        unsafe_allow_html=True,
                    )
                    cols[4].markdown(_humanize(age))
                    cols[5].markdown(_fmt_dt(problem.get("first_seen")))
                    situation_html = []
                    if problem.get("ack"):
                        ack = problem["ack"]
                        until = f" até {_fmt_dt(ack.get('until_at'))}" if ack.get("until_at") else ""
                        situation_html.append(_pill(f"Reconhecido por {ack.get('acked_by')}{until}", "#1E3A8A", "#BFDBFE"))
                    if problem.get("maintenance"):
                        situation_html.append(_pill(f"Manutenção: {problem['maintenance'].get('name')}", "#064E3B", "#A7F3D0"))
                    if problem.get("suppressed_by"):
                        situation_html.append(_pill(f"Ocultado pela dependência de {problem['suppressed_by']}", "#4C1D95", "#DDD6FE"))
                    cols[6].markdown("".join(situation_html) or "<span style='opacity:.6'>Novo</span>", unsafe_allow_html=True)
                    with cols[7]:
                        _render_problem_actions(st, problem, db_path=db_path, user=username, can_edit=can_edit,
                                                can_ticket=can_ticket, main_conn=main_conn)
            if len(visible) > limit:
                st.caption(f"Exibindo os {limit} primeiros de {len(visible)}; refine os filtros para ver os demais.")
            with st.container(border=True):
                st.markdown("**Ações em lote**")
                _render_batch_actions(st, selected, db_path=db_path, user=username, can_edit=can_edit)

        # Resumo por cliente
        summary: dict[int, dict[str, int]] = {}
        names = {int(c.get("id") or 0): client_selector_label(c) for c in scoped_clients}
        for problem in problems:
            cid = int(problem.get("client_id") or 0)
            row = summary.setdefault(cid, {"Cliente": names.get(cid, f"Cliente {cid}"), "Crítico": 0, "Atenção": 0, "Desconhecido": 0, "Reconhecidos": 0})
            sev = str(problem.get("severity")).upper()
            if sev in ("CRIT", "OFFLINE"):
                row["Crítico"] += 1
            elif sev == "WARN":
                row["Atenção"] += 1
            else:
                row["Desconhecido"] += 1
            if problem.get("ack"):
                row["Reconhecidos"] += 1
        if summary:
            st.markdown("**Resumo por cliente**")
            st.dataframe(sorted(summary.values(), key=lambda r: r["Cliente"].casefold()), hide_index=True, width="stretch")

        if show_resolved:
            st.markdown("**Resolvidos nos últimos 7 dias**")
            resolved_rows = [
                {
                    "Cliente": names.get(int(r.get("client_id") or 0), ""),
                    "Host · item": r.get("label") or "",
                    "Início": _fmt_dt(r.get("first_seen")),
                    "Resolvido": _fmt_dt(r.get("resolved_at")),
                    "Duração": _humanize((( _local(r.get("resolved_at")) or now) - (_local(r.get("first_seen")) or now)).total_seconds()),
                    "Último detalhe": str(r.get("detail") or "")[:200],
                }
                for r in (state.get("resolved") or [])
            ]
            if resolved_rows:
                st.dataframe(resolved_rows, hide_index=True, width="stretch")
            else:
                st.caption("Nenhum problema resolvido no período.")


# ---------------------------------------------------------------------------
# Agendas de manutenção e dependências
# ---------------------------------------------------------------------------

def _maintenance_scope_label(maint: dict[str, Any], host_names: dict[int, str], client_names: dict[int, str]) -> str:
    if maint.get("machine_id"):
        scope_kind = str(maint.get("scope_kind") or "host")
        targets = ops.parse_maintenance_snmp_targets(maint.get("snmp_targets"))
        if scope_kind == TARGET_KIND_SNMP:
            return f"Dispositivo SNMP · {', '.join(targets) or host_names.get(int(maint['machine_id']), '')}"
        label = f"Host · {host_names.get(int(maint['machine_id']), f'#{maint["machine_id"]}')}"
        if scope_kind == TARGET_KIND_AGENT:
            return label + " · somente agente"
        if ops.ALL_SNMP_TARGETS in targets:
            label += " · SNMP: todos os alvos"
        elif targets:
            label += f" · SNMP: {', '.join(targets)}"
        return label
    if maint.get("client_id"):
        return f"Cliente · {client_names.get(int(maint['client_id']), f'#{maint["client_id"]}')}"
    return f"Rótulo · {maint.get('tag') or '—'}"


def _maintenance_window_label(maint: dict[str, Any]) -> str:
    if maint.get("kind") == "recurring":
        recurrence = ops.maintenance_recurrence(maint)
        hours = f"{maint.get('day_start')}–{maint.get('day_end')}"
        if recurrence == "daily":
            return f"Diária: todos os dias · {hours}"
        if recurrence == "monthly":
            days, last = ops.parse_month_days(maint.get("month_days"))
            labels = [f"dia {d}" for d in sorted(days)] + (["último dia"] if last else [])
            return f"Mensal: {', '.join(labels) or '—'} · {hours}"
        days = ", ".join(WEEKDAY_LABELS.get(d, d) for d in str(maint.get("weekdays") or "").split(",") if d)
        return f"Semanal: {days} · {hours}"
    return f"{_fmt_dt(maint.get('starts_at'))} → {_fmt_dt(maint.get('ends_at'))}"


TARGET_KIND_AGENT = "agent"
TARGET_KIND_SNMP = "snmp_target"
TARGET_KIND_COLLECTOR = "collector"

RECURRENCE_OPTIONS = {"Diária (todos os dias)": "daily", "Semanal (dias da semana)": "weekly",
                      "Mensal (dias do mês)": "monthly"}


def _known_host_tags(db_ctx: Any, host_ids: list[int]) -> list[str]:
    """Rótulos cadastrados nos hosts do filtro atual (para escolher na janela)."""
    if db_ctx is None or not host_ids:
        return []
    try:
        with db_ctx() as conn:
            rows = conn.execute("SELECT DISTINCT tag FROM monitoring_host_tags WHERE machine_id = ANY(%s) ORDER BY tag",
                                (sorted({int(h) for h in host_ids}),)).fetchall()
        return [str(r["tag"]) for r in rows if str(r["tag"] or "").strip()]
    except Exception:
        return []


def render_maintenance_tab(
    st: Any, *, db_path: str, scoped_clients: list[dict[str, Any]], scoped_enriched: list[dict[str, Any]],
    user: dict[str, Any], can_edit: bool, is_admin: bool, db_ctx: Any = None,
    snmp_rows: list[dict[str, Any]] | None = None,
) -> None:
    from telemetry import open_telemetry_db

    st.markdown("#### Agendas de manutenção e dependências")
    st.caption(
        "Janelas planejadas (pontuais ou recorrentes) suspendem notificações dos itens do cliente, host ou rótulo escolhido e "
        "podem ser excluídas do SLA. As dependências evitam uma enxurrada de alertas quando um item pai (ex.: link WAN) falha."
    )
    client_names = {int(c.get("id") or 0): client_selector_label(c) for c in scoped_clients}
    host_names = {int(m.get("machine_id") or 0): str(m.get("machine_name") or "") for m in scoped_enriched}
    # Alvos SNMP por host coletor (o coletor é o host com agente; os itens SNMP chegam com o
    # machine_id do coletor e o nome do alvo).
    snmp_by_collector: dict[int, list[str]] = {}
    for row in snmp_rows or []:
        cid = int(row.get("collector_machine_id") or 0)
        tname = str(row.get("target_name") or "").strip()
        if cid and tname:
            snmp_by_collector.setdefault(cid, []).append(tname)
    for cid in snmp_by_collector:
        snmp_by_collector[cid] = sorted(dict.fromkeys(snmp_by_collector[cid]), key=str.casefold)
    with open_telemetry_db(db_path) as tconn:
        maint_list = ops.list_maintenance(tconn, _client_ids(scoped_clients))
        deps = ops.list_dependencies(tconn)
        active_rows = []
        now_local = _now_local()
        for maint in maint_list:
            state = "Encerrada" if str(maint.get("status")) != "active" else ("Em andamento" if ops.maintenance_active(maint, now_local) else "Agendada")
            active_rows.append({
                "id": int(maint.get("id")),
                "Nome": maint.get("name"), "Escopo": _maintenance_scope_label(maint, host_names, client_names),
                "Janela": _maintenance_window_label(maint), "Estado": state,
                "Notificações": "Suprimidas" if int(maint.get("suppress_notifications") or 0) else "Normais",
                "SLA": "Fora do SLA" if int(maint.get("exclude_sla") or 0) else "Conta no SLA",
                "Criada por": maint.get("created_by") or "",
            })

        st.markdown("**Janelas cadastradas**")
        if not active_rows:
            st.caption("Nenhuma janela de manutenção cadastrada.")
        else:
            st.dataframe([{k: v for k, v in r.items() if k != "id"} for r in active_rows], hide_index=True, width="stretch")
            manageable = [r for r in active_rows if r["Estado"] != "Encerrada"]
            if manageable and can_edit:
                labels = {r["id"]: f"{r['Nome']} · {r['Janela']}" for r in manageable}
                e1, e2, e3 = st.columns([3, 1.2, 1.2], vertical_alignment="bottom")
                chosen = e1.selectbox("Gerenciar janela", list(labels), format_func=lambda i: labels[i],
                                      key="mon_maint_manage", persist_state="page")
                if e2.button("Encerrar agora", key="mon_maint_end", width="stretch"):
                    ops.end_maintenance(tconn, int(chosen))
                    st.rerun()
                if e3.button("Excluir", key="mon_maint_del", width="stretch", disabled=not (is_admin or can_edit)):
                    ops.delete_maintenance(tconn, int(chosen))
                    st.rerun()

        if can_edit:
            _maint_form_keys = ("mon_maint_name", "mon_maint_scope", "mon_maint_client", "mon_maint_host",
                                "mon_maint_tag", "mon_maint_tag_choice", "mon_maint_kind", "mon_maint_recurrence",
                                "mon_maint_start", "mon_maint_end_date", "mon_maint_days", "mon_maint_month_days",
                                "mon_maint_last_day", "mon_maint_ds", "mon_maint_de", "mon_maint_suppress",
                                "mon_maint_sla", "mon_maint_collect", "mon_maint_snmp_scope", "mon_maint_snmp_targets",
                                "mon_maint_target_kind", "mon_maint_snmp_device", "mon_maint_agent_host", "mon_maint_collector_host")
            # O reset precisa acontecer ANTES de os widgets existirem no ciclo; apagar depois
            # deixava a tela com o valor antigo enquanto o servidor já usava o padrão.
            if st.session_state.pop("mon_maint_reset", False):
                for k in (*_maint_form_keys, "mon_maint_ds2", "mon_maint_de2"):
                    st.session_state.pop(k, None)
                st.session_state.update({
                    "mon_maint_name": "", "mon_maint_scope": MAINT_SCOPE_CLIENT, "mon_maint_kind": MAINT_KIND_ONCE,
                    "mon_maint_suppress": True, "mon_maint_sla": True, "mon_maint_collect": True,
                })
            with st.expander("Nova janela de manutenção", expanded=not active_rows, key="mon_exp_maint_new", on_change="rerun") as _exp_m:
                # Sem st.form: cada escolha (escopo, tipo, recorrência) redesenha os campos dependentes.
                if _exp_m.open:
                    n1, n2, n3 = st.columns([2, 1.2, 1.4], vertical_alignment="bottom")
                    m_name = n1.text_input("Nome da janela", key="mon_maint_name", max_chars=120,
                                           placeholder="Ex.: Atualização do firewall · sábado")
                    scope = maintenance_scope_code(n2.selectbox("Escopo", list(MAINT_SCOPE_OPTIONS), key="mon_maint_scope", format_func=label_func(MAINT_SCOPE_LABELS)))
                    kind = maintenance_kind_code(n3.selectbox("Tipo", list(MAINT_KIND_OPTIONS), key="mon_maint_kind", format_func=label_func(MAINT_KIND_LABELS)))
                    scope_client: dict[str, Any] | None = None
                    if scope in ("Cliente", "Host") and client_names:
                        s_client = st.selectbox("Cliente", list(client_names.values()), key="mon_maint_client")
                        scope_client = next((c for c in scoped_clients if client_selector_label(c) == s_client), None)
                    elif scope == MAINT_SCOPE_TAG:
                        st.caption("O rótulo vale para os hosts (agente ou SNMP) de todos os clientes do filtro atual que tiverem esse rótulo.")
                    machine_id = 0
                    snmp_targets: list[str] = []
                    target_kind = "agent"
                    tag = ""
                    if scope == "Host":
                        client_id_scope = int(scope_client.get("id") or 0) if scope_client else 0
                        agent_client = {int(m.get("machine_id") or 0): int(m.get("client_id") or 0) for m in scoped_enriched}
                        agent_hosts = {k: host_names[k] for k in sorted(agent_client)}
                        if client_id_scope:
                            agent_hosts = {k: v for k, v in agent_hosts.items() if agent_client.get(k) == client_id_scope}
                        devices = [r for r in (snmp_rows or [])
                                   if str(r.get("target_name") or "").strip()
                                   and (not client_id_scope or int(r.get("client_id") or 0) == client_id_scope)]
                        devices.sort(key=lambda r: (str(r.get("target_name") or "").casefold(), str(r.get("target_host") or "")))
                        collectors_with_snmp = sorted({int(r.get("collector_machine_id") or 0) for r in devices} & set(agent_hosts))
                        kind_options = []
                        if agent_hosts:
                            kind_options.append((TARGET_KIND_AGENT, "Somente os itens do agente do host"))
                        if devices:
                            kind_options.append((TARGET_KIND_SNMP, "Dispositivo SNMP (host coletado via SNMP)"))
                        if collectors_with_snmp:
                            kind_options.append((TARGET_KIND_COLLECTOR, "Agente + alvos SNMP do host coletor"))
                        if not kind_options:
                            st.warning("Nenhum host com agente ou dispositivo SNMP no cliente escolhido.")
                        else:
                            k_cols = st.columns([1, 1], vertical_alignment="bottom")
                            t_label = k_cols[0].selectbox("Tipo de host", [lbl for _, lbl in kind_options], key="mon_maint_target_kind",
                                                          help="Escolha se a janela vale para um host com agente, para um dispositivo SNMP ou para o coletor com os alvos SNMP.")
                            target_kind = dict((lbl, k) for k, lbl in kind_options)[t_label]

                            def _agent_label(hid: int) -> str:
                                parts = [f"{agent_hosts[hid]} · cliente {client_names.get(agent_client.get(hid, 0), '—')}"]
                                n_targets = len(snmp_by_collector.get(hid, []))
                                if n_targets:
                                    parts.append(f"coleta {n_targets} alvo(s) SNMP")
                                return " · ".join(parts)

                            if target_kind == TARGET_KIND_AGENT:
                                h_ids = sorted(agent_hosts)
                                h_pick = k_cols[1].selectbox("Host", h_ids, key="mon_maint_agent_host", format_func=_agent_label)
                                machine_id = int(h_pick) if str(h_pick).lstrip("-").isdigit() else h_ids[0]
                            elif target_kind == TARGET_KIND_SNMP:
                                d_idx = k_cols[1].selectbox(
                                    "Dispositivo SNMP", list(range(len(devices))), key="mon_maint_snmp_device",
                                    format_func=lambda i: (f"{devices[i].get('target_name')} · {devices[i].get('target_host') or '—'} · "
                                                           f"coletado por {host_names.get(int(devices[i].get('collector_machine_id') or 0), '—')}"),
                                )
                                dev = devices[int(d_idx)]
                                machine_id = int(dev.get("target_machine_id") or dev.get("collector_machine_id") or 0)
                                snmp_targets = [str(dev.get("target_name"))]
                            else:  # TARGET_KIND_COLLECTOR
                                h_ids = collectors_with_snmp
                                h_pick = k_cols[1].selectbox("Host coletor", h_ids, key="mon_maint_collector_host", format_func=_agent_label)
                                machine_id = int(h_pick) if str(h_pick).lstrip("-").isdigit() else h_ids[0]
                                s1, s2 = st.columns([1.2, 3.8], vertical_alignment="bottom")
                                snmp_scope = s1.selectbox(
                                    "Alvos SNMP deste host", list(MAINT_SNMP_SCOPE_OPTIONS),
                                    key="mon_maint_snmp_scope", format_func=label_func(MAINT_SNMP_SCOPE_LABELS),
                                    help="A janela sempre cobre os itens do agente do coletor; aqui você escolhe se vale para todos os alvos SNMP ou só alguns.",
                                )
                                if snmp_scope == MAINT_SNMP_ALL:
                                    snmp_targets = [ops.ALL_SNMP_TARGETS]
                                else:
                                    picked = s2.multiselect("Alvos SNMP", snmp_by_collector.get(machine_id, []),
                                                            key="mon_maint_snmp_targets", placeholder="Escolha os alvos")
                                    snmp_targets = [str(t) for t in picked]
                    if scope == MAINT_SCOPE_TAG:
                        known_tags = _known_host_tags(db_ctx, list(host_names))
                        custom_tag_label = "Outro rótulo (digitar)"
                        options = ["— Escolher rótulo —", *known_tags, custom_tag_label] if known_tags else [custom_tag_label]
                        t_choice = st.selectbox("Rótulo", options, key="mon_maint_tag_choice",
                                                help="Rótulos cadastrados na configuração dos agentes (Host tags).")
                        if t_choice == custom_tag_label or not known_tags:
                            tag = st.text_input("Rótulo (ex.: os:windows, site:matriz)", key="mon_maint_tag", max_chars=100).strip()
                        elif t_choice != options[0]:
                            tag = t_choice
                    if kind == MAINT_KIND_ONCE:
                        d1, d2, d3, d4 = st.columns(4, vertical_alignment="bottom")
                        today = server_now().date()
                        start_date = d1.date_input("Início · data", value=today, key="mon_maint_start")
                        start_time = d2.time_input("Início · hora", value=datetime(today.year, today.month, today.day, 22, 0).time(), key="mon_maint_ds")
                        end_date = d3.date_input("Fim · data", value=today, key="mon_maint_end_date")
                        end_time = d4.time_input("Fim · hora", value=datetime(today.year, today.month, today.day, 23, 0).time(), key="mon_maint_de")
                    else:
                        r1, _r2 = st.columns([1.2, 3.8], vertical_alignment="bottom")
                        r_label = r1.selectbox("Recorrência", list(RECURRENCE_OPTIONS), key="mon_maint_recurrence")
                        recurrence = RECURRENCE_OPTIONS[r_label]
                        days: list[str] = []
                        month_days_raw = ""
                        if recurrence == "daily":
                            st.caption("Diária: todos os dias, no horário abaixo.")
                        elif recurrence == "weekly":
                            days = st.multiselect("Dias da semana", list(WEEKDAY_LABELS), format_func=lambda d: WEEKDAY_LABELS[d],
                                                  placeholder="Escolha os dias (ex.: Seg e Qua)", key="mon_maint_days")
                        else:
                            m1, m2 = st.columns([3.4, 1.6], vertical_alignment="bottom")
                            month_days = m1.multiselect(
                                "Dias do mês", list(range(1, 32)), format_func=lambda d: f"Dia {d}",
                                placeholder="Escolha os dias (ex.: 1 e 15)", key="mon_maint_month_days",
                            )
                            last_day = m2.checkbox("Último dia do mês", value=False, key="mon_maint_last_day")
                            st.caption("Dias que não existem no mês (ex.: 31 em fevereiro) são ignorados naquele mês.")
                            month_days_raw = ",".join([str(int(d)) for d in month_days] + (["last"] if last_day else []))
                        t1, t2 = st.columns(2, vertical_alignment="bottom")
                        day_start = t1.time_input("Hora inicial (horário local do servidor)", value=datetime(2000, 1, 1, 2, 0).time(), key="mon_maint_ds2")
                        day_end = t2.time_input("Hora final (horário local do servidor)", value=datetime(2000, 1, 1, 3, 0).time(), key="mon_maint_de2")
                        st.caption("Janela que cruza a meia-noite (ex.: 22:00–02:00) continua no dia seguinte quando o dia anterior foi escolhido.")
                    o1, o2, o3 = st.columns([1.4, 1.4, 1.4], vertical_alignment="center")
                    suppress = o1.checkbox("Suprimir notificações", value=True, key="mon_maint_suppress")
                    exclude_sla = o2.checkbox("Excluir do SLA", value=True, key="mon_maint_sla")
                    collect = o3.checkbox("Continuar coletando dados", value=True, key="mon_maint_collect")
                    b1, b2 = st.columns([1, 1], vertical_alignment="center")
                    save_clicked = b1.button("Agendar manutenção", type="primary", width="stretch", key="mon_maint_save")
                    cancel_clicked = b2.button("Cancelar", width="stretch", key="mon_maint_cancel")
                    if cancel_clicked:
                        st.session_state["mon_maint_reset"] = True
                        st.rerun()
                    if save_clicked:
                        try:
                            local_tz = _now_local().tzinfo
                            raw: dict[str, Any] = {
                                "name": m_name, "client_id": int(scope_client.get("id") or 0) if scope_client else None,
                                "machine_id": machine_id or None, "tag": tag if scope == MAINT_SCOPE_TAG else "",
                                "snmp_targets": snmp_targets if scope == MAINT_SCOPE_HOST else [],
                                "scope_kind": target_kind if scope == MAINT_SCOPE_HOST else "host",
                                "kind": kind,
                                "suppress_notifications": suppress, "exclude_sla": exclude_sla, "collect_data": collect,
                            }
                            if scope == MAINT_SCOPE_HOST and target_kind == TARGET_KIND_COLLECTOR \
                                    and maintenance_snmp_scope_code(st.session_state.get("mon_maint_snmp_scope")) == MAINT_SNMP_SPECIFIC and not snmp_targets:
                                raise ValueError("Escolha pelo menos um alvo SNMP (ou 'Todos os alvos SNMP coletados').")
                            if kind == MAINT_KIND_ONCE:
                                raw["starts_at"] = ops.utc_stamp(datetime.combine(start_date, start_time, tzinfo=local_tz))
                                raw["ends_at"] = ops.utc_stamp(datetime.combine(end_date, end_time, tzinfo=local_tz))
                            else:
                                raw["recurrence"] = recurrence
                                raw["weekdays"] = ",".join(days)
                                raw["month_days"] = month_days_raw
                                raw["day_start"] = day_start.strftime("%H:%M")
                                raw["day_end"] = day_end.strftime("%H:%M")
                            maint_id = ops.save_maintenance(tconn, raw, created_by=str(user.get("username") or "admin"))
                            st.session_state["mon_maint_reset"] = True
                            st.session_state["mon_maint_notice"] = f"Janela de manutenção #{maint_id} agendada."
                            st.rerun()
                        except ValueError as exc:
                            st.error(str(exc))
                    if st.session_state.get("mon_maint_notice"):
                        st.success(st.session_state.pop("mon_maint_notice"))

        st.divider()
        st.markdown("**Dependências (pai → filhos)**")
        st.caption("Enquanto o pai estiver em WARN/CRIT, os problemas dos filhos aparecem como 'ocultado pela dependência' e não geram notificação nem chamado.")
        host_choices = dict(host_names.items())
        dep_rows = []
        for dep in deps:
            parent = (host_names.get(int(dep.get("parent_value") or 0), f"Host #{dep.get('parent_value')}") if dep.get("parent_kind") == "machine"
                      else client_names.get(int(dep.get("parent_value") or 0), f"Cliente #{dep.get('parent_value')}"))
            if dep.get("child_kind") == "tag":
                child = f"Rótulo · {dep.get('child_value')}"
            elif dep.get("child_kind") == "machine":
                child = f"Host · {host_names.get(int(dep.get('child_value') or 0), dep.get('child_value'))}"
            else:
                child = f"Cliente · {client_names.get(int(dep.get('child_value') or 0), dep.get('child_value'))}"
            dep_rows.append({"id": int(dep.get("id")), "Nome": dep.get("name"), "Pai": parent, "Filhos": child,
                             "Ativa": "Sim" if int(dep.get("enabled") or 0) else "Não"})
        if dep_rows:
            st.dataframe([{k: v for k, v in r.items() if k != "id"} for r in dep_rows], hide_index=True, width="stretch")
            if can_edit:
                dc1, dc2 = st.columns([3, 1.2], vertical_alignment="bottom")
                dep_labels = {r["id"]: f"{r['Nome']} · {r['Pai']} → {r['Filhos']}" for r in dep_rows}
                chosen_dep = dc1.selectbox("Remover dependência", list(dep_labels), format_func=lambda i: dep_labels[i], key="mon_dep_manage")
                if dc2.button("Remover", key="mon_dep_del", width="stretch"):
                    ops.delete_dependency(tconn, int(chosen_dep))
                    st.rerun()
        else:
            st.caption("Nenhuma dependência cadastrada.")
        if can_edit:
            with st.form("mon_dep_form", clear_on_submit=True, border=False):
                k1, k2 = st.columns(2, vertical_alignment="bottom")
                dep_name = k1.text_input("Nome da dependência", max_chars=120, placeholder="Ex.: RTR-Filial → Uplink WAN")
                parent_kind = k2.selectbox("Tipo de pai", ["machine", "client"], format_func=lambda v: "Host" if v == "machine" else "Cliente")
                if parent_kind == "machine":
                    parent_label = st.selectbox("Host pai", list(host_choices.values()) if host_choices else ["—"])
                    parent_value = next((k for k, v in host_choices.items() if v == parent_label), 0)
                else:
                    parent_label = st.selectbox("Cliente pai", list(client_names.values()) if client_names else ["—"])
                    parent_value = next((k for k, v in client_names.items() if v == parent_label), 0)
                child_kind = st.selectbox("Tipo de filhos", ["tag", "machine", "client"],
                                          format_func=lambda v: {"tag": "Rótulo (tag)", "machine": "Host", "client": "Cliente"}[v])
                child_value = ""
                if child_kind == "tag":
                    child_value = st.text_input("Rótulo dos filhos", max_chars=100, placeholder="site:filial")
                elif child_kind == "machine":
                    cl = st.selectbox("Host filho", list(host_choices.values()) if host_choices else ["—"])
                    child_value = str(next((k for k, v in host_choices.items() if v == cl), 0))
                else:
                    cl = st.selectbox("Cliente filho", list(client_names.values()) if client_names else ["—"])
                    child_value = str(next((k for k, v in client_names.items() if v == cl), 0))
                if st.form_submit_button("Adicionar dependência", type="primary"):
                    try:
                        ops.save_dependency(tconn, {"name": dep_name, "parent_kind": parent_kind, "parent_value": parent_value,
                                                    "child_kind": child_kind, "child_value": child_value},
                                            created_by=str(user.get("username") or "admin"))
                        st.success("Dependência adicionada.")
                        st.rerun()
                    except ValueError as exc:
                        st.error(str(exc))


# ---------------------------------------------------------------------------
# Regras de limiar
# ---------------------------------------------------------------------------

def render_threshold_rules_expander(st: Any, *, db_path: str, scoped_clients: list[dict[str, Any]], user: dict[str, Any], can_edit: bool) -> None:
    from telemetry import open_telemetry_db

    st.caption(
        "Precedência: padrão global < limiares da máquina < regras abaixo (a mais específica vence; empate, a de maior prioridade). "
        "A regra eleva ou baixa a severidade de itens numéricos: CPU, RAM, swap, TCP, discos e as métricas numéricas de plugins e scripts. "
        "Escolha os itens na lista para uma regra que vale em todos os hosts que tiverem o item; hosts sem o item não recebem a regra."
    )
    with open_telemetry_db(db_path) as tconn:
        rules = ops.list_threshold_rules(tconn)
        names = {int(c.get("id") or 0): client_selector_label(c) for c in scoped_clients}
        if rules:
            st.dataframe(
                [{"Nome": r["name"], "Prioridade": r["priority"], "Cliente": names.get(int(r["client_id"] or 0), "Todos"),
                  "Host (curinga)": r["host_pattern"] or "*", "Rótulo": r["tag"] or "—", "Item": ops.threshold_rule_item_text(r),
                  "Sentido": "acima é pior" if r["direction"] == "max" else "abaixo é pior",
                  "WARN": r["warn"], "CRIT": r["crit"], "Ativa": "Sim" if int(r["enabled"]) else "Não"}
                 for r in rules],
                hide_index=True, width="stretch",
            )
        else:
            st.caption("Nenhuma regra cadastrada.")
        if not can_edit:
            return
        if rules:
            d1, d2 = st.columns([3, 1.2], vertical_alignment="bottom")
            labels = {int(r["id"]): f"{r['name']} ({ops.threshold_rule_item_text(r)})" for r in rules}
            chosen = d1.selectbox("Excluir regra", list(labels), format_func=lambda i: labels[i], key="mon_thr_del_sel")
            if d2.button("Excluir regra", key="mon_thr_del", width="stretch"):
                ops.delete_threshold_rule(tconn, int(chosen))
                st.rerun()
        try:
            known_items = dict(ops.known_threshold_items(tconn))
        except Exception:  # noqa: BLE001 — sem a lista, o formulário continua com o regex
            known_items = dict(ops.THRESHOLD_FIXED_ITEMS)
        with st.form("mon_thr_form", clear_on_submit=True, border=False):
            r1, r2, r3 = st.columns([2, 1.2, 1.6], vertical_alignment="bottom")
            r_name = r1.text_input("Nome da regra", max_chars=120, placeholder="Ex.: Banco · disco rápido")
            r_client = r2.selectbox("Cliente", ["Todos"] + list(names.values()))
            r_prio = r3.number_input("Prioridade (maior vence)", min_value=0, max_value=10000, value=200, step=10)
            r4, r5, r6 = st.columns(3, vertical_alignment="bottom")
            r_host = r4.text_input("Host (curinga)", placeholder="PDV-*", max_chars=120)
            r_tag = r5.text_input("Rótulo (tag)", placeholder="site:matriz", max_chars=100)
            r_dir = r6.selectbox("Sentido", ["max", "min"], format_func=lambda v: "Acima é pior (uso, CPU)" if v == "max" else "Abaixo é pior (saúde, NTP)")
            r_items = st.multiselect(
                "Itens numéricos monitorados (opcional — vale em qualquer host que tiver o item)",
                list(known_items), format_func=lambda key: known_items.get(key, ops.threshold_item_label(key)),
                help="Somente itens com valor numérico comparável: CPU, RAM, swap, conexões TCP, discos (%) e as métricas "
                     "numéricas de plugins e scripts já reportados pelos agentes (nativos ou próprios, ex.: backup em horas, "
                     "dias do certificado, perda do ping, porta TCP). Plugin ou script novo aparece aqui sozinho depois do "
                     "primeiro reporte. A regra vale em todos os hosts que tiverem o item e é ignorada nos demais. "
                     "Nas métricas de plugin vale a direção do próprio check. Quando há itens escolhidos, o campo Item (regex) é ignorado.",
            )
            r7, r8, r9 = st.columns(3, vertical_alignment="bottom")
            r_warn = r7.number_input("WARN", value=70.0, step=1.0)
            r_crit = r8.number_input("CRIT", value=95.0, step=1.0)
            r_item = r9.text_input("Item (regex, avançado)", value="disk\\|.*", max_chars=200,
                                   help="Usado só quando nenhum item do sistema está selecionado acima.")
            if st.form_submit_button("Salvar regra", type="primary"):
                try:
                    client_id = None if r_client == "Todos" else next((k for k, v in names.items() if v == r_client), None)
                    ops.save_threshold_rule(tconn, {"name": r_name, "client_id": client_id, "priority": r_prio,
                                                    "host_pattern": r_host, "tag": r_tag, "item_pattern": r_item or ".*",
                                                    "item_keys": list(r_items),
                                                    "direction": r_dir, "warn": r_warn, "crit": r_crit, "enabled": True},
                                            created_by=str(user.get("username") or "admin"))
                    st.success("Regra salva.")
                    st.rerun()
                except ValueError as exc:
                    st.error(str(exc))


# ---------------------------------------------------------------------------
# Descoberta de serviços · aprovação
# ---------------------------------------------------------------------------

def _apply_item_rules(db_ctx: Any, audit_event: Any, mid: int, cid: int, rules: dict[str, Any],
                      entries: list[tuple[str, str]], *, enabled: bool, user: dict[str, Any], severity: str = "CRIT") -> None:
    from telemetry import ensure_monitoring_schema, normalize_monitoring_rules

    merged = normalize_monitoring_rules(ops.merge_item_rules(rules, entries, enabled=enabled, severity=severity))
    with db_ctx() as conn:
        ensure_monitoring_schema(conn)
        row = conn.execute("SELECT client_id FROM agent_registrations WHERE machine_id=%s", (int(mid),)).fetchone()
        if not row or int(row["client_id"]) != int(cid):
            raise ValueError("O vínculo cliente/máquina mudou; recarregue a tela.")
        conn.execute("UPDATE agent_registrations SET monitoring_rules_json=%s, updated_at=%s WHERE machine_id=%s",
                     (json.dumps(merged, separators=(",", ":")), ops.utc_stamp(), int(mid)))
    if audit_event:
        try:
            audit_event("UPDATE_ITEM_RULES", "agent_registration", int(mid),
                        {"enabled": enabled, "items": [f"{k}:{n}" for k, n in entries][:50],
                         "by": str(user.get("username") or "")})
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Parâmetros efetivos, Medidor de uso e previsão
# ---------------------------------------------------------------------------

def effective_parameters(item: dict[str, Any], snmp_targets: list[dict[str, Any]] | None = None) -> list[dict[str, Any]]:
    from telemetry import normalize_thresholds

    latest = item.get("latest") or {}
    thr = normalize_thresholds(item.get("thresholds_json"))
    rules = json.loads(item.get("monitoring_rules_json") or "{}") if isinstance(item.get("monitoring_rules_json"), str) else (item.get("monitoring_rules_json") or {})
    disk_rules = {str(r.get("mountpoint")): r for r in (rules.get("disk_rules") or []) if isinstance(r, dict)}
    crit_disk = ""
    try:
        from telemetry import resolve_critical_disk
        crit_disk = str(resolve_critical_disk(latest, item.get("monitoring_rules_json")).get("mountpoint") or "")
    except Exception:
        crit_disk = ""
    rows = [
        ("CPU (%)", latest.get("cpu_percent"), thr.get("cpu_warn"), thr.get("cpu_crit"), "%"),
        ("RAM (%)", latest.get("ram_percent"), thr.get("ram_warn"), thr.get("ram_crit"), "%"),
        ("Swap (%)", latest.get("swap_percent"), thr.get("swap_warn"), thr.get("swap_crit"), "%"),
        ("Conexões TCP", latest.get("tcp_total"), thr.get("tcp_warn"), thr.get("tcp_crit"), ""),
        (f"Disco {crit_disk or '(maior uso)'}", latest.get("disk_max_percent"),
         (disk_rules.get(crit_disk) or {}).get("warn", thr.get("disk_warn")),
         (disk_rules.get(crit_disk) or {}).get("crit", thr.get("disk_crit")), "%"),
    ]
    out = []
    for label, value, warn, crit, unit in rows:
        value = float(value or 0)
        warn = float(warn or 0)
        crit = float(crit or 0)
        status = "CRIT" if crit and value >= crit else ("WARN" if warn and value >= warn else "OK")
        out.append({"Item": label, "Atual": round(value, 2), "WARN": warn, "CRIT": crit, "Unidade": unit, "Estado": status})
    return out


def forecast_summary(db_path: str, machine_id: int, days: int = 14) -> list[dict[str, Any]]:
    """Previsão linear de CPU, RAM e disco crítico a partir de telemetry_samples."""
    from telemetry import open_telemetry_db

    since = ops.utc_stamp(datetime.now(UTC) - timedelta(days=days))
    with open_telemetry_db(db_path) as tconn:
        rows = tconn.execute(
            "SELECT collected_at,cpu_percent,ram_percent,disk_max_percent FROM telemetry_samples WHERE machine_id=%s AND collected_at>=%s ORDER BY collected_at",
            (int(machine_id), since),
        ).fetchall()
    series = {"CPU (%)": [], "RAM (%)": [], "Disco crítico (%)": []}
    for row in rows:
        ts = _local(row["collected_at"])
        if not ts:
            continue
        ts = ts.astimezone(UTC)
        for name, key in (("CPU (%)", "cpu_percent"), ("RAM (%)", "ram_percent"), ("Disco crítico (%)", "disk_max_percent")):
            if row[key] is not None:
                series[name].append((ts, float(row[key])))
    out = []
    for name, samples in series.items():
        result = ops.forecast_from_samples(samples, 90.0 if "%" in name else None)
        if not result:
            out.append({"Item": name, "Amostras": len(samples), "Tendência": "estável · dados insuficientes", "R²": "—", "Atual": round(samples[-1][1], 2) if samples else None, "Previsto CRIT": "—"})
            continue
        eta = result.get("eta")
        out.append({
            "Item": name, "Amostras": len(samples),
            "Tendência": f"{result['per_day']:+.2f} %/dia" if abs(result["per_day"]) >= 0.01 else "estável",
            "R²": f"{result['r2']:.2f}", "Atual": round(result["current"], 2),
            "Previsto CRIT": format_datetime(eta) if eta else "fora de 60 dias",
        })
    return out


def render_parameters_expander(st: Any, *, db_path: str, item: dict[str, Any], palette: dict[str, str]) -> None:
    mid = int(item.get("machine_id") or 0)
    params = effective_parameters(item)
    st.markdown("**Parâmetros efetivos e Medidor de uso**")
    st.caption("Valor atual contra os limiares que valem para esta máquina (padrão global ou limiares próprios, mais regras de limiar).")
    max_v = max([float(r["CRIT"] or 0) for r in params] + [10.0]) * 1.15
    table = [dict(r, **{"Uso": r["Atual"]}) for r in params]
    st.dataframe(
        table, hide_index=True, width="stretch",
        column_config={
            "Uso": st.column_config.ProgressColumn("Medidor de uso", min_value=0.0, max_value=round(max_v, 2), format="%.1f"),
            "Atual": st.column_config.NumberColumn(format="%.1f"),
        },
    )
    st.markdown("**Previsão (14 dias)**")
    try:
        forecast = forecast_summary(db_path, mid)
        st.dataframe(forecast, hide_index=True, width="stretch")
    except Exception:
        st.caption("Sem amostras suficientes para previsão.")


# ---------------------------------------------------------------------------
# Gráfico interativo (multi-série, mínimo/média/máximo, pausa e pontos fixados)
# ---------------------------------------------------------------------------

INTERACTIVE_SERIES: dict[str, tuple[str, str]] = {
    "CPU (%)": ("cpu_percent", "#38BDF8"),
    "RAM (%)": ("ram_percent", "#A78BFA"),
    "Swap (%)": ("swap_percent", "#F472B6"),
    "Disco crítico (%)": ("disk_max_percent", "#F59E0B"),
    "Load 1m": ("cpu_load_1m", "#FACC15"),
    "Rede RX (Mbps)": ("net_rx_bps", "#22C55E"),
    "Rede TX (Mbps)": ("net_tx_bps", "#06B6D4"),
    "TCP total": ("tcp_total", "#E5E7EB"),
    "TCP ESTABLISHED": ("tcp_established", "#22C55E"),
    "TCP TIME_WAIT": ("tcp_time_wait", "#F59E0B"),
    "TCP CLOSE_WAIT": ("tcp_close_wait", "#EF4444"),
    "Processos": ("process_count", "#93C5FD"),
    "Serviços com falha": ("services_failed", "#FCA5A5"),
}


def render_interactive_graph_expander(st: Any, *, db_path: str, item: dict[str, Any], linked_snmp: list[dict[str, Any]],
                                      hours: int, palette: dict[str, str]) -> None:
    from telemetry import open_telemetry_db

    mid = int(item.get("machine_id") or 0)
    st.caption("Escolha as séries, use o zoom arrastando e passe o mouse para ver todos os valores no mesmo instante. "
               "Clique em um ponto para fixá-lo; ele permanece visível mesmo com a atualização automática.")
    default_series = ["CPU (%)", "RAM (%)", "Disco crítico (%)"]
    chosen = st.multiselect("Séries", list(INTERACTIVE_SERIES), default=default_series, placeholder="Escolha as séries",
                            key=f"mon_int_series_{mid}", persist_state="page")
    p1, p2, p3 = st.columns([1, 1, 3], vertical_alignment="center")
    paused = p1.toggle("Pausar atualização", value=False, key=f"mon_int_pause_{mid}", persist_state="page")
    if p2.button("Atualizar agora", key=f"mon_int_refresh_{mid}", width="stretch"):
        st.session_state.pop(f"mon_int_cache_{mid}", None)
    if paused:
        p3.caption("Pausa ativa: o gráfico mostra a última coleta carregada.")
    cache_key = f"mon_int_cache_{mid}"
    if paused and cache_key in st.session_state:
        fig = go.Figure(json.loads(st.session_state[cache_key]["fig"]))
        stats = st.session_state[cache_key]["stats"]
    else:
        since = ops.utc_stamp(datetime.now(UTC) - timedelta(hours=int(hours)))
        with open_telemetry_db(db_path) as tconn:
            rows = [dict(r) for r in tconn.execute(
                "SELECT * FROM telemetry_samples WHERE machine_id=%s AND collected_at>=%s ORDER BY collected_at DESC LIMIT 2000",
                (mid, since),
            ).fetchall()][::-1]
            snmp_rows = [dict(r) for r in tconn.execute(
                "SELECT target_name,cpu_percent,ram_percent,collected_at FROM snmp_samples WHERE collector_machine_id=%s AND collected_at>=%s ORDER BY collected_at DESC LIMIT 2000",
                (mid, since),
            ).fetchall()][::-1]
        times = [_local(r["collected_at"]) for r in rows]
        fig = go.Figure()
        stats = []
        for label in chosen:
            col, color = INTERACTIVE_SERIES[label]
            values = []
            for r in rows:
                raw = r.get(col)
                if raw is None:
                    values.append(None)
                elif col in ("net_rx_bps", "net_tx_bps"):
                    values.append(round(float(raw) / 1_000_000.0, 3))
                else:
                    values.append(float(raw))
            clean = [v for v in values if v is not None]
            stats.append({"Série": label, "Mínimo": round(min(clean), 2) if clean else None,
                          "Média": round(sum(clean) / len(clean), 2) if clean else None,
                          "Máximo": round(max(clean), 2) if clean else None})
            fig.add_trace(go.Scatter(x=times, y=values, name=label, mode="lines", line={"color": color, "width": 2}))
        by_target: dict[str, list[dict[str, Any]]] = {}
        for row in snmp_rows:
            by_target.setdefault(str(row["target_name"]), []).append(row)
        snmp_names = {str(s.get("target_name")) for s in linked_snmp}
        for target, trows in by_target.items():
            if target not in snmp_names:
                continue
            if "CPU (%)" in chosen:
                fig.add_trace(go.Scatter(x=[_local(r["collected_at"]) for r in trows], y=[r["cpu_percent"] for r in trows],
                                         name=f"SNMP {target} · CPU (%)", mode="lines", line={"color": "#FB7185", "width": 1.5, "dash": "dot"}))
            if "RAM (%)" in chosen:
                fig.add_trace(go.Scatter(x=[_local(r["collected_at"]) for r in trows], y=[r["ram_percent"] for r in trows],
                                         name=f"SNMP {target} · RAM (%)", mode="lines", line={"color": "#F0ABFC", "width": 1.5, "dash": "dot"}))
        if any(label.endswith("(%)") for label in chosen):
            fig.add_hline(y=90, line={"color": "#EF4444", "width": 1, "dash": "dash"}, annotation_text="90%")
        fig.update_layout(**_theme(palette, height=360, title=f"Séries combinadas · {item.get('machine_name') or ''} — hora do sistema"))
        st.session_state[cache_key] = {"fig": fig.to_json(), "stats": stats}
    if not paused and not rows:
        st.info("Sem amostras na janela escolhida.")
    event = st.plotly_chart(fig, theme=None, width="stretch", key=f"mon_int_chart_{mid}", on_select="rerun", selection_mode="points")
    pinned = (event or {}).get("selection", {}).get("points", []) if isinstance(event, dict) else []
    if pinned:
        pin_rows = []
        for point in pinned[:20]:
            pin_rows.append({"Série": point.get("legendgroup") or point.get("curve_number"), "Instante": point.get("x"), "Valor": point.get("y")})
        st.caption(f"{len(pinned)} ponto(s) fixado(s) no gráfico")
        st.dataframe(pin_rows, hide_index=True, width="stretch")
    if stats:
        st.dataframe(stats, hide_index=True, width="stretch")


# ---------------------------------------------------------------------------
# "Meus gráficos" (Dispositivos › Meus gráficos)
# ---------------------------------------------------------------------------

def _series_options(enriched: list[dict[str, Any]], snmp_rows: list[dict[str, Any]], db_ctx: Any, get_fernet: Any) -> dict[str, dict[str, Any]]:
    from telemetry import SYSTEM_METRIC_CATALOG, discover_client_monitoring_items

    options: dict[str, dict[str, Any]] = {}
    with db_ctx() as conn:
        for machine in enriched:
            catalog = discover_client_monitoring_items([machine], [], main_conn=conn, fernet=get_fernet() if get_fernet else None)
            for entry in catalog:
                kind = entry.get("source_kind")
                if kind not in ("system_metric", "snmp_metric"):
                    continue
                key = str(entry.get("source_key") or "")
                if kind == "system_metric" and key not in SYSTEM_METRIC_CATALOG:
                    continue
                label = f"{machine.get('machine_name')} · {entry.get('item_name')} ({entry.get('unit') or ''})".replace(" ()", "")
                if kind == "snmp_metric":
                    label = f"SNMP {entry.get('snmp_target_name')} · {entry.get('item_name')} (coletado por {machine.get('machine_name')})"
                options[label] = {
                    "machine_id": int(machine["machine_id"]), "source_kind": kind, "source_key": key,
                    "snmp_target_name": entry.get("snmp_target_name") or "", "label": str(entry.get("item_name") or key)[:80],
                }
    return options


def _load_series_data(db_path: str, series: dict[str, Any], start: datetime) -> tuple[list[Any], list[Any]]:
    from telemetry import SYSTEM_METRIC_CATALOG, open_telemetry_db

    kind = series.get("source_kind")
    with open_telemetry_db(db_path) as tconn:
        if kind == "system_metric":
            meta = SYSTEM_METRIC_CATALOG.get(series["source_key"])
            if not meta:
                return [], []
            scale = float(meta.get("scale", 1.0))
            rows = tconn.execute(
                f"SELECT collected_at, {series['source_key']} AS v FROM telemetry_samples WHERE machine_id=%s AND collected_at>=%s ORDER BY collected_at",
                (int(series.get("machine_id") or 0), ops.utc_stamp(start)),
            ).fetchall()
            return [_local(r["collected_at"]) for r in rows], [None if r["v"] is None else round(float(r["v"]) * scale, 3) for r in rows]
        if kind == "snmp_metric" and series.get("source_key") in ("cpu_percent", "ram_percent"):
            rows = tconn.execute(
                f"SELECT collected_at, {series['source_key']} AS v FROM snmp_samples WHERE collector_machine_id=%s AND target_name=%s AND collected_at>=%s ORDER BY collected_at",
                (int(series.get("machine_id") or 0), series.get("snmp_target_name") or "", ops.utc_stamp(start)),
            ).fetchall()
            return [_local(r["collected_at"]) for r in rows], [None if r["v"] is None else float(r["v"]) for r in rows]
    return [], []


def render_my_graphs_tab(st: Any, *, db_path: str, db_ctx: Any, scoped_enriched: list[dict[str, Any]],
                         scoped_snmp: list[dict[str, Any]], scoped_clients: list[dict[str, Any]], user: dict[str, Any],
                         can_edit: bool, get_fernet: Any, palette: dict[str, str]) -> None:
    from telemetry import open_telemetry_db

    st.markdown("#### Meus gráficos")
    st.caption("Gráficos combinados salvos por cliente ou host: escolha as métricas (sistema, discos e SNMP), a janela e salve. "
               "Cada gráfico pode ser exibido, editado ou removido.")
    if not scoped_enriched:
        st.info("Nenhuma máquina com agente no filtro atual.")
        return
    options = _series_options(scoped_enriched, scoped_snmp, db_ctx, get_fernet)
    with open_telemetry_db(db_path) as tconn:
        graphs = ops.list_saved_graphs(tconn, _client_ids(scoped_clients))
    if graphs:
        names = {int(g["id"]): f"{g['name']} ({g.get('window_hours') or 24} h · {len(g.get('series') or [])} série(s))" for g in graphs}
        g1, g2, g3 = st.columns([3, 1.1, 1.1], vertical_alignment="bottom")
        chosen = g1.selectbox("Gráfico salvo", list(names), format_func=lambda i: names[i], key="mon_myg_select", persist_state="page")
        if g3.button("Remover", key="mon_myg_del", width="stretch", disabled=not can_edit):
            ops.delete_saved_graph(tconn, int(chosen))
            st.rerun()
        graph = next(g for g in graphs if int(g["id"]) == int(chosen))
        start = datetime.now(UTC) - timedelta(hours=int(graph.get("window_hours") or 24))
        fig = go.Figure()
        palette_colors = ["#38BDF8", "#A78BFA", "#F59E0B", "#22C55E", "#EF4444", "#06B6D4", "#F472B6", "#FACC15"]
        stats_rows = []
        for idx, series in enumerate(graph.get("series") or []):
            xs, ys = _load_series_data(db_path, series, start)
            if not xs:
                continue
            clean = [y for y in ys if y is not None]
            stats_rows.append({"Série": series.get("label") or series.get("source_key"), "Mínimo": round(min(clean), 2) if clean else None,
                               "Média": round(sum(clean) / len(clean), 2) if clean else None, "Máximo": round(max(clean), 2) if clean else None})
            fig.add_trace(go.Scatter(x=xs, y=ys, name=series.get("label") or series.get("source_key"), mode="lines",
                                     fill="tozeroy" if series.get("style") == "area" else None,
                                     line={"color": palette_colors[idx % len(palette_colors)], "width": 2}))
        fig.update_layout(**_theme(palette, height=360, title=f"{graph['name']} · últimas {int(graph.get('window_hours') or 24)} h — hora do sistema"))
        st.plotly_chart(fig, theme=None, width="stretch", key=f"mon_myg_chart_{graph['id']}")
        if stats_rows:
            st.dataframe(stats_rows, hide_index=True, width="stretch")
    else:
        st.caption("Nenhum gráfico salvo ainda.")
    if not can_edit:
        return
    if not options:
        st.caption("Ainda não há métricas descobertas para montar gráficos.")
        return
    with st.form("mon_myg_form", clear_on_submit=True, border=True):
        st.markdown("**Novo gráfico**")
        f1, f2, f3 = st.columns([2, 1.2, 1.2], vertical_alignment="bottom")
        name = f1.text_input("Nome do gráfico", max_chars=120, placeholder="Ex.: Banco · CPU, RAM e disco")
        client_choices = {client_selector_label(c): int(c.get("id") or 0) for c in scoped_clients}
        client_label = f2.selectbox("Cliente", list(client_choices) if client_choices else ["—"])
        window = f3.selectbox("Janela", [6, 24, 72, 168, 720], index=1, format_func=lambda h: f"{h} h" if h < 168 else f"{h // 24} dias")
        picked = st.multiselect("Métricas", list(options), placeholder="Selecione máquinas ou métricas", help="Use a busca para filtrar por máquina ou métrica.")
        submit = st.form_submit_button("Salvar gráfico", type="primary")
    if submit:
        try:
            cid = client_choices.get(client_label)
            series = []
            for label in picked:
                opt = options[label]
                if cid and int(opt["machine_id"]):
                    pass
                series.append({**opt, "label": label[:80], "style": "line"})
            with open_telemetry_db(db_path) as save_conn:
                graph_id = ops.save_saved_graph(save_conn, {"name": name, "scope": "host", "client_id": cid,
                                                    "machine_id": series[0]["machine_id"] if series else None,
                                                    "window_hours": window, "series": series},
                                                created_by=str(user.get("username") or "admin"))
            st.success(f"Gráfico #{graph_id} salvo.")
            st.rerun()
        except ValueError as exc:
            st.error(str(exc))


# ---------------------------------------------------------------------------
# SLA / disponibilidade
# ---------------------------------------------------------------------------

def _maintenance_intervals(maint_list: list[dict[str, Any]], machine: dict[str, Any], tags: list[str],
                           start: datetime, end: datetime) -> list[tuple[datetime, datetime]]:
    out = []
    for maint in maint_list:
        if int(maint.get("exclude_sla") or 0) != 1:
            continue
        # Janela restrita a alvos SNMP específicos não afeta o SLA do host (só a supressão dos alvos).
        maint_targets = ops.parse_maintenance_snmp_targets(maint.get("snmp_targets"))
        if maint_targets and ops.ALL_SNMP_TARGETS not in maint_targets:
            continue
        if not ops.maintenance_applies_to(maint, client_id=int(machine.get("client_id") or 0),
                                          machine_id=int(machine.get("machine_id") or 0), tags=tags):
            continue
        out.extend(ops.maintenance_occurrences(maint, start, end))
    return [(s, e) for s, e in out if e > s]


def compute_sla_rows(db_path: str, enriched: list[dict[str, Any]], *, start: datetime, end: datetime,
                     main_conn: Any = None) -> list[dict[str, Any]]:
    from telemetry import open_telemetry_db

    tags = _host_tags(main_conn, [int(m.get("machine_id") or 0) for m in enriched])
    rows = []
    with open_telemetry_db(db_path) as tconn:
        maint_list = [dict(r) for r in tconn.execute("SELECT * FROM monitoring_maintenance WHERE status='active'").fetchall()]
        behavior_rules = _sla_behavior_rules(tconn)
        machine_ids = [int(m.get("machine_id") or 0) for m in enriched]
        hosts_avail = ops.host_availability_from_counts_many(tconn, machine_ids, start, end)
        items_avail = ops.load_item_availability_many(tconn, machine_ids, start, end)
        for machine in enriched:
            mid = int(machine.get("machine_id") or 0)
            host = hosts_avail.get(mid)
            if host:
                intervals = _maintenance_intervals(maint_list, machine, tags.get(mid, []), start, end)
                if intervals:
                    maint_s = sum(max(0.0, (min(e, end) - max(s, start)).total_seconds()) for s, e in intervals)
                    total = max(1.0, (end - start).total_seconds() - maint_s)
                    host["availability"] = round(100.0 * host["seconds"]["OK"] / total, 3)
                    host["maintenance_seconds"] = round(maint_s)
            items = _sla_items_allowed(items_avail.get(mid, []), behavior_rules, machine, tags.get(mid, []))
            rows.append({"machine_id": mid, "client_id": int(machine.get("client_id") or 0),
                         "client": str(machine.get("client_label") or ""), "host": str(machine.get("machine_name") or ""),
                         "host_availability": host, "items": items})
    return rows


def _sla_behavior_rules(tconn: Any) -> list[dict[str, Any]]:
    try:
        from monitoring_behavior_rules import load_behavior_rules
        return [r for r in load_behavior_rules(tconn)
                if "include_in_sla" in (json.loads(r.get("actions_json") or "{}") or {})]
    except Exception:
        return []


def _sla_items_allowed(items: list[dict[str, Any]], rules: list[dict[str, Any]], machine: dict[str, Any],
                       tags: list[str]) -> list[dict[str, Any]]:
    """Remove do SLA os itens marcados com "Fora do SLA" pelas regras de comportamento."""
    if not rules:
        return items
    from monitoring_behavior_rules import item_kind, resolve_behavior
    host = {"machine_id": int(machine.get("machine_id") or 0), "client_id": int(machine.get("client_id") or 0),
            "host_name": str(machine.get("machine_name") or ""), "hostname": "", "category": "",
            "operating_system": "", "tags": list(tags or []), "target_kind": "machine"}
    kept = []
    for item in items:
        name = str(item.get("service_name") or item.get("name") or item.get("label") or "")
        result = resolve_behavior(rules, {**host, "item_name": name, "item_kind": item_kind("", name, "machine"), "state": ""})
        if result.get("include_in_sla") is False:
            continue
        kept.append(item)
    return kept


def _out_of_target_seconds(host: dict[str, Any] | None) -> float:
    secs = (host or {}).get("seconds") or {}
    return float(secs.get("WARN") or 0) + float(secs.get("CRIT") or 0)


def _sla_margin_text(fc: dict[str, Any]) -> str:
    remaining = float(fc.get("remaining") or 0)
    if fc.get("margin_status") == "perdida":
        return "meta já perdida"
    return _humanize(remaining)


def _sla_forecast_map(rows: list[dict[str, Any]], db_path: str, enriched: list[dict[str, Any]], *,
                      start: datetime, end: datetime, target: float, main_conn: Any = None) -> dict[int, dict[str, Any]]:
    """Margem até a meta e risco dos 7 dias por host (``predictive.sla_forecast``)."""
    from telemetry import open_telemetry_db
    import predictive

    try:
        with open_telemetry_db(db_path) as tconn:
            if not predictive.load_settings(tconn).get("sla_forecast", True):
                return {}
    except Exception:
        return {}
    now = datetime.now(UTC)
    period_seconds = max(1.0, (end - start).total_seconds())
    partial = end >= now - timedelta(minutes=2)
    seven = {r["machine_id"]: r.get("host_availability")
             for r in compute_sla_rows(db_path, enriched, start=now - timedelta(days=7), end=now, main_conn=main_conn)}
    out: dict[int, dict[str, Any]] = {}
    for row in rows:
        out[int(row["machine_id"])] = predictive.sla_forecast(
            row.get("host_availability"), period_seconds=period_seconds, target=float(target),
            partial=partial, seven_day=seven.get(int(row["machine_id"])),
        )
    return out


def build_sla_pdf(rows: list[dict[str, Any]], *, title: str, period: str, target: float,
                  company: str = "", logo_bytes: bytes | None = None) -> bytes:
    from reportlab.lib import colors
    from reportlab.lib.enums import TA_CENTER, TA_LEFT
    from reportlab.lib.pagesizes import A4, landscape
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.lib.units import mm
    from reportlab.platypus import Image, KeepTogether, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    buf = io.BytesIO()
    page = landscape(A4)
    margin = 12 * mm
    doc = SimpleDocTemplate(
        buf, pagesize=page, title=title, leftMargin=margin, rightMargin=margin,
        topMargin=10 * mm, bottomMargin=10 * mm,
    )
    usable = page[0] - 2 * margin
    _pdf_font, _pdf_font_bold = pdf_fonts()
    base = ParagraphStyle("sla_base", fontName=_pdf_font, fontSize=8.5, leading=10.5, alignment=TA_LEFT, wordWrap="CJK")
    cell = ParagraphStyle("sla_cell", parent=base)
    head = ParagraphStyle("sla_head", parent=base, textColor=colors.white, fontName=_pdf_font_bold, fontSize=7.8, leading=9.6, wordWrap=None)
    num = ParagraphStyle("sla_num", parent=base, alignment=TA_CENTER)
    num_head = ParagraphStyle("sla_num_head", parent=head, alignment=TA_CENTER)
    title_style = ParagraphStyle("sla_title", parent=base, fontName=_pdf_font_bold, fontSize=16, leading=19, alignment=TA_CENTER, spaceBefore=4, spaceAfter=2)
    sub = ParagraphStyle("sla_sub", parent=base, fontSize=9.5, leading=12, alignment=TA_CENTER, textColor=colors.HexColor("#374151"))
    note = ParagraphStyle("sla_note", parent=base, fontSize=8, leading=10, textColor=colors.HexColor("#4B5563"), spaceBefore=6)

    story: list[Any] = []
    if logo_bytes:
        try:
            from reportlab.lib.utils import ImageReader
            img = ImageReader(io.BytesIO(logo_bytes))
            iw, ih = img.getSize()
            h = 16 * mm
            w = min(45 * mm, h * iw / max(1, ih))
            story.append(Image(io.BytesIO(logo_bytes), width=w, height=h, hAlign="CENTER"))
        except Exception:
            pass
    story.append(Paragraph(html.escape(title), title_style))
    subtitle = f"Período: {html.escape(period)} · Meta de disponibilidade: {target:.2f}%"
    if company:
        subtitle += f" · {html.escape(company)}"
    story.append(Paragraph(subtitle, sub))
    story.append(Spacer(1, 6 * mm))

    # Larguras proporcionais à área útil (paisagem A4 sem margens), todas em pt.
    weights = [1.5, 1.4, 1.35, 1.2, 1.35, 1.2, 1.35, 1.0, 1.7]
    widths = [usable * w / sum(weights) for w in weights]
    headers = ["Cliente", "Host", "Disponibilidade", "Fora da meta (WARN+CRIT)", "Manutenção excluída", "Itens abaixo da meta",
               "Margem até a meta", "Risco 7 dias", "Pior item"]
    numeric_cols = {2, 3, 4, 5, 6, 7}
    data: list[list[Any]] = [[Paragraph(h, num_head if i in numeric_cols else head) for i, h in enumerate(headers)]]
    below_rows: list[int] = []
    margin_rows: list[int] = []
    risk_rows: list[int] = []
    for idx, row in enumerate(rows, start=1):
        host = row.get("host_availability") or {}
        items = row.get("items") or []
        below = [i for i in items if float(i.get("availability") or 0) < target]
        worst = min(items, key=lambda i: float(i.get("availability") or 0)) if items else None
        avail = float(host.get("availability") or 0)
        fc = row.get("sla_forecast") or {}
        values = [
            str(row.get("client") or "—"),
            str(row.get("host") or "—"),
            f"{avail:.2f}%" if host else "sem dados",
            _humanize(_out_of_target_seconds(host)) if host else "—",
            _humanize(host.get("maintenance_seconds") or 0) if host else "—",
            str(len(below)),
            _sla_margin_text(fc) if fc else "—",
            str(fc.get("risk_7d") or "—") if fc else "—",
            f"{worst['service_name']} ({float(worst['availability']):.2f}%)" if worst else "—",
        ]
        data.append([Paragraph(html.escape(v), num if i in numeric_cols else cell) for i, v in enumerate(values)])
        if host and avail < target:
            below_rows.append(idx)
        if fc and fc.get("margin_status") == "perdida":
            margin_rows.append(idx)
        if fc and fc.get("risk_7d") == "Alto":
            risk_rows.append(idx)

    style = [
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1F2937")),
        ("LINEBELOW", (0, 0), (-1, -1), 0.3, colors.HexColor("#D1D5DB")),
        ("BOX", (0, 0), (-1, -1), 0.5, colors.HexColor("#9CA3AF")),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 3),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
    ]
    for idx in range(2, len(data), 2):
        style.append(("BACKGROUND", (0, idx), (-1, idx), colors.HexColor("#F3F4F6")))
    for idx in below_rows:
        style.append(("TEXTCOLOR", (2, idx), (2, idx), colors.HexColor("#B91C1C")))
    for idx in margin_rows:
        style.append(("TEXTCOLOR", (6, idx), (6, idx), colors.HexColor("#B91C1C")))
    for idx in risk_rows:
        style.append(("TEXTCOLOR", (7, idx), (7, idx), colors.HexColor("#B91C1C")))
    table = Table(data, colWidths=widths, repeatRows=1, style=TableStyle(style))
    story.append(KeepTogether([table]) if len(data) <= 6 else table)
    story.append(Paragraph(
        "Disponibilidade do host calculada pelas coletas dos itens monitorados (CRIT = todos os itens em crítico; "
        "WARN = algum item em atenção). Janelas de manutenção com 'Excluir do SLA' não contam como indisponibilidade. "
        "Margem até a meta = indisponibilidade que ainda pode ser gasta no período sem perder a meta "
        "(no mês em curso, considera o tempo já decorrido); Risco 7 dias = disponibilidade da última semana "
        "comparada à meta (Alto = já abaixo, Médio = margem menor que 0,2 ponto).",
        note,
    ))
    doc.build(story)
    return buf.getvalue()


def render_sla_report(st: Any, *, db_ctx: Any, db_path: str, scoped_enriched: list[dict[str, Any]],
                      scoped_clients: list[dict[str, Any]], palette: dict[str, str], report_company_name: str = "",
                      report_logo_bytes: bytes | None = None) -> None:
    st.markdown("**SLA · disponibilidade por cliente e host**")
    now = server_now()
    months = []
    cursor = datetime(now.year, now.month, 1)
    for _ in range(12):
        months.append(cursor)
        prev = cursor - timedelta(days=1)
        cursor = datetime(prev.year, prev.month, 1)
    c1, c2, c3 = st.columns([1.6, 1, 1.2], vertical_alignment="bottom")
    period_label = c1.selectbox("Período", list(SLA_PERIOD_OPTIONS) + [m.strftime("%m/%Y") for m in months],
                                key="mon_sla_period", persist_state="page",
                                format_func=label_func({**SLA_PERIOD_LABELS, **{m.strftime("%m/%Y"): format_month(m) for m in months}}))
    target = c2.number_input("Meta (%)", min_value=90.0, max_value=100.0, value=99.5, step=0.1, key="mon_sla_target")
    generate = c3.button("Gerar PDF do SLA", key="mon_sla_pdf", width="stretch")
    if period_label == SLA_PERIOD_CURRENT_MONTH:
        start = datetime(now.year, now.month, 1, tzinfo=now.tzinfo).astimezone(UTC)
        end = now.astimezone(UTC)
    elif period_label == SLA_PERIOD_PREVIOUS_MONTH:
        first = datetime(now.year, now.month, 1)
        prev = first - timedelta(days=1)
        start = datetime(prev.year, prev.month, 1, tzinfo=now.tzinfo).astimezone(UTC)
        end = first.astimezone(now.tzinfo).astimezone(UTC)
    elif period_label == SLA_PERIOD_LAST_30:
        end = now.astimezone(UTC)
        start = end - timedelta(days=30)
    else:
        month, year = (int(x) for x in period_label.split("/"))
        start = datetime(year, month, 1, tzinfo=now.tzinfo).astimezone(UTC)
        end = min(datetime(year + (month == 12), (month % 12) + 1, 1, tzinfo=now.tzinfo).astimezone(UTC), now.astimezone(UTC))
    period_txt = f"{format_date(start.astimezone())} – {format_date(end.astimezone())}"
    with db_ctx() as main_conn:
        rows = compute_sla_rows(db_path, scoped_enriched, start=start, end=end, main_conn=main_conn)
        forecasts = _sla_forecast_map(rows, db_path, scoped_enriched, start=start, end=end, target=float(target),
                                      main_conn=main_conn)
    for row in rows:
        row["sla_forecast"] = forecasts.get(int(row["machine_id"]))
    if generate:
        pdf = build_sla_pdf(rows, title="Relatório de SLA · Monitoração", period=period_txt, target=float(target),
                            company=report_company_name, logo_bytes=report_logo_bytes)
        st.download_button("Baixar PDF", data=pdf, file_name=f"sla-monitoracao-{start.strftime('%Y%m%d')}.pdf",
                           mime="application/pdf", key="mon_sla_pdf_dl", type="primary")
    table = []
    for row in rows:
        host = row.get("host_availability") or {}
        avail = float(host.get("availability") or 0)
        below = [i for i in row.get("items") or [] if float(i.get("availability") or 0) < float(target)]
        worst = min(row.get("items") or [], key=lambda i: float(i.get("availability") or 0)) if row.get("items") else None
        table.append({"Cliente": row["client"], "Host": row["host"],
                      "Disponibilidade": f"{avail:.2f}%" if host else "sem dados",
                      "Fora da meta": _humanize(_out_of_target_seconds(host)),
                      "Manutenção excluída": _humanize(host.get("maintenance_seconds") or 0),
                      "Itens abaixo da meta": len(below),
                      "Margem até a meta": _sla_margin_text(row["sla_forecast"]) if row.get("sla_forecast") else "—",
                      "Risco 7 dias": (row.get("sla_forecast") or {}).get("risk_7d", "—"),
                      "Pior item": f"{worst['service_name']} ({float(worst['availability']):.2f}%)" if worst else "—",
                      "machine_id": row["machine_id"]})
    if not table:
        st.info("Nenhuma máquina no filtro atual.")
        return
    st.dataframe([{k: v for k, v in r.items() if k != "machine_id"} for r in table], hide_index=True, width="stretch")
    if forecasts:
        st.caption("**Margem até a meta**: indisponibilidade que ainda pode ser gasta no período sem perder a meta. "
                   "**Risco 7 dias**: disponibilidade da última semana frente à meta (Alto = já abaixo; Médio = margem < 0,2 ponto).")
    else:
        st.caption("Previsão de SLA desativada na aba Previsões (Monitoração).")
    labels = {r["machine_id"]: f"{r['Cliente']} · {r['Host']}" for r in table}
    if labels:
        chosen = st.selectbox("Detalhar itens do host", list(labels), format_func=lambda i: labels[i], key="mon_sla_detail")
        detail = next(r for r in rows if int(r["machine_id"]) == int(chosen))
        if detail.get("items"):
            st.dataframe([{"Item": i["service_name"], "Disponibilidade": f"{float(i['availability']):.2f}%",
                           "OK": _humanize(i["seconds"]["OK"]), "Atenção": _humanize(i["seconds"]["WARN"]),
                           "Crítico": _humanize(i["seconds"]["CRIT"]), "Estado atual": i.get("current")}
                          for i in detail["items"]], hide_index=True, width="stretch")
        else:
            st.caption("Sem histórico de itens monitorados no período.")


# ---------------------------------------------------------------------------
# Catálogo de checks nativos
# ---------------------------------------------------------------------------

def render_native_checks_catalog_expander(st: Any, *, db_path: str, scoped_enriched: list[dict[str, Any]],
                                          user: dict[str, Any], can_edit: bool, audit_event: Any = None,
                                          inline: bool = False) -> None:
    """Catálogo de checks nativos do agente.

    ``inline=True`` renderiza o conteúdo diretamente na sub-aba "Checks nativos do agente"
    (dentro de Modelos prontos Synapse), sem expander aninhado e sem repetir a explicação.
    """
    from telemetry import open_telemetry_db

    if not inline:
        st.caption(
            "Checks embutidos no agente (sem script externo) configurados pela web e entregues pela política cifrada "
            "na próxima telemetria: idade do último backup, validade de certificados TLS, ping multi-alvo (perda/latência) e "
            "listas de serviços obrigatórios. Resultados aparecem como 'Synapse: Backup/Certificado/Ping/Serviços: <nome>'."
        )
    if not scoped_enriched:
        st.info("Nenhuma máquina com agente no filtro atual.")
        return
    machine_options = {_machine_label(m): m for m in scoped_enriched}
    kind_labels = {k: v["label"] for k, v in ops.NATIVE_CHECK_KINDS.items()}
    sel1, sel2 = st.columns([2.6, 2], vertical_alignment="bottom")
    chosen = sel1.selectbox("Máquina com agente", list(machine_options), key="mon_nat_machine", persist_state="page")
    item = machine_options[chosen]
    mid, _cid = int(item["machine_id"]), int(item["client_id"])
    with open_telemetry_db(db_path) as tconn:
        checks = ops.list_native_checks(tconn, mid)
    sel2.caption("")
    active = sum(1 for c in checks if int(c["enabled"]))
    sel2.markdown(f"**{len(checks)}** check(s) · **{active}** ativo(s) · limite de 16 por máquina")

    if checks:
        rows = [{"Tipo": kind_labels.get(c["kind"], c["kind"]), "Nome": c["spec"].get("name"),
                 "Alvo": c["spec"].get("target") or c["spec"].get("host") or ", ".join(c["spec"].get("services") or []),
                 "Ativo": "Sim" if int(c["enabled"]) else "Não"} for c in checks]
        st.dataframe(rows, hide_index=True, width="stretch")
        if can_edit:
            c_labels = {int(c["id"]): f"{kind_labels.get(c['kind'])} · {c['spec'].get('name')}" for c in checks}
            cc1, cc2, cc3 = st.columns([3, 1.2, 1.6], vertical_alignment="bottom")
            pick = cc1.selectbox("Gerenciar check", list(c_labels), format_func=lambda i: c_labels[i], key="mon_nat_manage")
            row = next(c for c in checks if int(c["id"]) == int(pick))
            cc2.caption("Ativo")
            if cc2.toggle("Ativo", value=bool(int(row["enabled"])), key=f"mon_nat_toggle_{pick}",
                          label_visibility="collapsed"):
                if not int(row["enabled"]):
                    ops.set_native_check_enabled(tconn, int(pick), True)
                    st.rerun()
            elif int(row["enabled"]):
                ops.set_native_check_enabled(tconn, int(pick), False)
                st.rerun()
            cc3.caption("Ação")
            if cc3.button("Excluir check", key="mon_nat_del", width="stretch"):
                ops.delete_native_check(tconn, int(pick))
                if audit_event:
                    audit_event("DELETE_NATIVE_CHECK", "agent_registration", mid, {"kind": row["kind"], "name": row["spec"].get("name")})
                st.success("Check excluído; o agente deixa de executá-lo na próxima telemetria.")
                st.rerun()
    else:
        st.caption("Nenhum check nativo configurado para esta máquina.")
    if not can_edit:
        return
    _native_form(st, db_path=db_path, machine=item, kind_labels=kind_labels, user=user,
                 audit_event=audit_event, inline=inline)


def _native_form(st: Any, *, db_path: str, machine: dict[str, Any], kind_labels: dict[str, str],
                 user: dict[str, Any], audit_event: Any, inline: bool = False) -> None:
    import contextlib
    from telemetry import open_telemetry_db

    keys = [f"mon_nat_{k}" for k in ("name", "target", "bkind", "path", "wh", "ch", "sni", "wd", "cd", "host",
                                     "port", "count", "timeout", "wl", "cl", "wr", "cr", "os", "services")]
    if st.session_state.pop("mon_nat_cancelled", False):
        for k in keys:
            st.session_state.pop(k, None)

    def _fields(fs: Any) -> None:
        # No modo inline (sub-aba) o formulário vai direto para a página.
        with (fs if fs is not st else contextlib.nullcontext()):
            with fs.form("mon_nat_form", clear_on_submit=False, border=False):
                f1, f2 = st.columns([2.4, 1.4], vertical_alignment="bottom")
                kind = f1.selectbox("Tipo de check", list(kind_labels), format_func=lambda k: kind_labels[k], key="mon_nat_kind")
                name = f2.text_input("Nome do check", max_chars=120, key="mon_nat_name", placeholder="Ex.: Backup diário ERP")
                if kind == "backup":
                    b1, b2 = st.columns([1.4, 2.6], vertical_alignment="bottom")
                    b1.selectbox("Origem do backup", ["systemd_unit", "windows_task", "veeam", "path"], key="mon_nat_bkind",
                                 format_func=lambda v: {"systemd_unit": "Timer/unidade systemd", "windows_task": "Tarefa agendada do Windows",
                                                        "veeam": "Emprego Veeam", "path": "Diretório de destino"}[v])
                    if st.session_state.get("mon_nat_bkind") == "path":
                        b2.text_input("Diretório de backup", key="mon_nat_path", max_chars=400)
                    else:
                        b2.text_input("Unidade / tarefa / emprego", key="mon_nat_target", max_chars=160)
                    h1, h2 = st.columns(2, vertical_alignment="bottom")
                    h1.number_input("WARN · horas sem backup", min_value=1.0, max_value=8760.0, value=26.0, key="mon_nat_wh")
                    h2.number_input("CRIT · horas sem backup", min_value=2.0, max_value=9600.0, value=48.0, key="mon_nat_ch")
                elif kind == "certificates":
                    c1, c2 = st.columns(2, vertical_alignment="bottom")
                    c1.text_input("Host:porta ou arquivo .pem", key="mon_nat_target", max_chars=255, placeholder="exemplo.com:443")
                    c2.text_input("Nome do servidor (SNI, opcional)", key="mon_nat_sni", max_chars=255)
                    h1, h2 = st.columns(2, vertical_alignment="bottom")
                    h1.number_input("WARN · dias para expirar", min_value=1.0, max_value=3650.0, value=14.0, key="mon_nat_wd")
                    h2.number_input("CRIT · dias para expirar", min_value=0.0, max_value=3650.0, value=7.0, key="mon_nat_cd")
                elif kind == "ping":
                    p1, p2, p3, p4 = st.columns([2, 1, 1, 1], vertical_alignment="bottom")
                    p1.text_input("Destino (host ou IP)", key="mon_nat_host", max_chars=255)
                    p2.number_input("Porta TCP (0 = ICMP)", min_value=0, max_value=65535, value=0, step=1, key="mon_nat_port")
                    p3.number_input("Pacotes", min_value=1, max_value=10, value=4, step=1, key="mon_nat_count")
                    p4.number_input("Timeout (ms)", min_value=200, max_value=10000, value=2000, step=100, key="mon_nat_timeout")
                    t1, t2, t3, t4 = st.columns(4, vertical_alignment="bottom")
                    t1.number_input("WARN · perda %", min_value=0.0, max_value=100.0, value=20.0, key="mon_nat_wl")
                    t2.number_input("CRIT · perda %", min_value=0.0, max_value=100.0, value=50.0, key="mon_nat_cl")
                    t3.number_input("WARN · RTT ms", min_value=1.0, max_value=600000.0, value=150.0, key="mon_nat_wr")
                    t4.number_input("CRIT · RTT ms", min_value=1.0, max_value=600000.0, value=400.0, key="mon_nat_cr")
                else:
                    s1, s2 = st.columns([1.2, 3], vertical_alignment="bottom")
                    s1.selectbox("Sistema", ["", "linux", "windows", "bsd"], key="mon_nat_os",
                                 format_func=lambda v: {"": "Automático", "linux": "Linux", "windows": "Windows", "bsd": "BSD"}[v])
                    s2.text_input("Serviços (separados por vírgula)", key="mon_nat_services", max_chars=3000,
                                  placeholder="sshd, crond, docker")
                b1, b2, _b3 = st.columns([1, 1, 4], vertical_alignment="bottom")
                save = b1.form_submit_button("Adicionar check", type="primary", width="stretch")
                cancel = b2.form_submit_button("Cancelar", width="stretch")
        return kind, name, save, cancel

    def _after(kind: str, raw: dict[str, Any], save: bool, cancel: bool) -> None:
        if cancel:
            st.session_state["mon_nat_cancelled"] = True
            st.rerun()
        if not save:
            return
        raw.update({
            "kind": st.session_state.get("mon_nat_bkind"), "target": st.session_state.get("mon_nat_target"),
            "path": st.session_state.get("mon_nat_path"), "warn_hours": st.session_state.get("mon_nat_wh"),
            "crit_hours": st.session_state.get("mon_nat_ch"), "server_name": st.session_state.get("mon_nat_sni"),
            "warn_days": st.session_state.get("mon_nat_wd"), "crit_days": st.session_state.get("mon_nat_cd"),
            "host": st.session_state.get("mon_nat_host"), "port": st.session_state.get("mon_nat_port"),
            "count": st.session_state.get("mon_nat_count"), "timeout_ms": st.session_state.get("mon_nat_timeout"),
            "warn_loss": st.session_state.get("mon_nat_wl"), "crit_loss": st.session_state.get("mon_nat_cl"),
            "warn_rtt_ms": st.session_state.get("mon_nat_wr"), "crit_rtt_ms": st.session_state.get("mon_nat_cr"),
            "os": st.session_state.get("mon_nat_os"),
            "services": [s.strip() for s in str(st.session_state.get("mon_nat_services") or "").replace(";", ",").split(",") if s.strip()],
        })
        try:
            with open_telemetry_db(db_path) as tconn:
                check_id = ops.save_native_check(tconn, machine_id=int(machine["machine_id"]),
                                                 client_id=int(machine["client_id"]), kind=kind, spec=raw,
                                                 created_by=str(user.get("username") or "admin"))
            if audit_event:
                audit_event("CREATE_NATIVE_CHECK", "agent_registration", int(machine["machine_id"]),
                            {"kind": kind, "name": raw.get("name")})
            for k in keys:
                st.session_state.pop(k, None)
            st.success(f"Check nativo #{check_id} adicionado; o agente o recebe na próxima telemetria.")
            st.rerun()
        except ValueError as exc:
            st.error(str(exc))

    def _render(fields_st: Any) -> None:
        st.session_state["mon_nat_has"] = True
        kind, _name, save, cancel = _fields(fields_st)
        _after(kind, {"name": st.session_state.get("mon_nat_name")}, save, cancel)

    if inline:
        st.markdown("#### Adicionar check nativo a esta máquina")
        _render(st)
        return
    with st.expander("Adicionar check nativo a esta máquina", expanded=not st.session_state.get("mon_nat_has", False),
                     key=f"mon_exp_native_{machine['machine_id']}", on_change="rerun") as exp:
        if exp.open:
            _render(exp)
